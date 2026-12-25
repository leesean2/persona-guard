//! Outbound alerts for high-risk reports (Slack-compatible incoming webhook).
//!
//! How much the payload says is set by `ALERT_DETAIL` ([`AlertDetail`]):
//!
//! * `minimal` — ids, level, score and rule codes only.
//! * `reasons` (default) — also the top rules as fixed, human-readable labels with their weights
//!   and the kinds of attack they point to. Every string comes from this module, never from the
//!   report, so no handle, summary or message text can reach the channel.
//! * `full` — each reason additionally carries the rule's explanation, which quotes the report
//!   (a handle, a claimed title, a domain). Use it only for a receiver inside your own network.
//!
//! Two kinds of alert share the outbox ([`KIND_ASSESSMENT`], [`KIND_VERDICT`]). The second one
//! tells the channel how the analysts judged a case that was alerted earlier; see
//! [`verdict_payload`] and `ALERT_VERDICT` ([`VerdictAlerts`]).
//!
//! Delivery uses a transactional outbox (`alert_deliveries`):
//!
//! * [`enqueue`] runs inside the transaction that stores the assessment, so an alert exists if and
//!   only if the assessment does. A crash between "assessment saved" and "alert sent" no longer
//!   loses it, and an evaluation attempt that loses its lease rolls its alert back with it.
//! * [`deliver_one`] claims rows with `FOR UPDATE SKIP LOCKED`, POSTs them and retries transient
//!   failures (network errors, timeouts, 408/425/429, 5xx) with exponential backoff, up to
//!   `max_attempts`. Other 4xx and 3xx answers are configuration errors and fail at once.
//! * Delivery is **at least once**: if the process dies after the receiver accepted a POST but
//!   before the row is marked, it is sent again. Every request carries the same `Idempotency-Key`
//!   header and `delivery_id` field for a given alert so a receiver can drop duplicates.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgExecutor, PgPool, Row};
use uuid::Uuid;

use crate::{
    domain::{is_invisible, CaseVerdict, RiskLevel},
    queue::backoff_secs,
    quorum::{Basis, Tally},
    scoring::Signal,
    AppState,
};

/// A `RUNNING` delivery untouched for this long belongs to a dead worker (requests time out
/// after 5 seconds, so a live worker never holds a lease this long).
pub const STALE_AFTER_SECS: f64 = 120.0;
const IDLE_POLL: Duration = Duration::from_secs(2);

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        // Following a redirect would turn the POST into a GET, or send the alert somewhere the
        // operator never configured. Treat a redirect as a configuration error instead.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("static reqwest client configuration is valid")
}

/// How much an alert explains (`ALERT_DETAIL`). See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertDetail {
    Minimal,
    #[default]
    Reasons,
    Full,
}

impl AlertDetail {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "minimal" => Some(Self::Minimal),
            "reasons" => Some(Self::Reasons),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Most reasons listed in one alert; the rest are counted in `reasons_omitted`.
const MAX_REASONS: usize = 5;

/// Fixed, report-independent wording for a rule. Keep in step with `RULE_SPECS`
/// (a unit test fails when a rule has no label).
pub fn rule_label(code: &str) -> &'static str {
    match code {
        "META_NEW_ACCOUNT" => crate::tr!("최근에 만든 신생 계정", "Recently created account"),
        "META_CLAIM_MISMATCH" => crate::tr!(
            "신생 계정이 고위 직함을 주장",
            "New account claims a senior title"
        ),
        "META_SENDER_DOMAIN_LOOKALIKE" => crate::tr!(
            "발신 이메일 도메인이 회사 도메인을 흉내 냄",
            "Sender e-mail domain imitates the company's domain"
        ),
        "META_SENDER_DOMAIN_MISMATCH" => crate::tr!(
            "발신 이메일 도메인이 주장하는 회사와 다름",
            "Sender e-mail domain does not match the claimed company"
        ),
        "META_LOW_ACTIVITY_HIGH_CLAIM" => crate::tr!(
            "활동이 거의 없는데 경력을 내세움",
            "Little activity but presents a career history"
        ),
        "META_FOLLOW_IMBALANCE" => crate::tr!(
            "팔로잉이 팔로워보다 비정상적으로 많음",
            "Follows far more accounts than follow it"
        ),
        "REQ_FILE_INSTALL" => crate::tr!(
            "설치/실행 파일 요청 또는 첨부 파일 수신",
            "File install/run request, or an attachment was received"
        ),
        "REQ_CODING_TEST_EXTERNAL" => crate::tr!(
            "외부 저장소를 받아 실행하는 코딩 테스트 요청",
            "Coding test that requires fetching and running an external repository"
        ),
        "REQ_CHANNEL_MOVE" => crate::tr!(
            "비공식 메신저로 대화 이동 유도",
            "Pushes the conversation to an unofficial messenger"
        ),
        "REQ_VIDEO_AVOID" => crate::tr!("영상 통화 회피", "Avoids video calls"),
        "IOC_DOMAIN_MATCH" => {
            crate::tr!("알려진 위협 도메인과 일치", "Matches a known threat domain")
        }
        "IOC_DOMAIN_LOOKALIKE" => crate::tr!(
            "알려진 위협 도메인을 흉내 낸 도메인",
            "Imitates a known threat domain"
        ),
        "IOC_HANDLE_MATCH" => {
            crate::tr!("알려진 위협 계정과 일치", "Matches a known threat account")
        }
        "NET_BRAND_LOOKALIKE" => crate::tr!(
            "보호 대상 회사 도메인을 흉내 낸 링크",
            "Link imitating a protected company domain"
        ),
        "NET_MEETING_LOOKALIKE" => crate::tr!(
            "회의 플랫폼(Zoom·Teams·Meet 등)을 흉내 낸 링크",
            "Link imitating a meeting platform (Zoom, Teams, Meet, ...)"
        ),
        "REQ_REMOTE_CONTROL" => crate::tr!(
            "원격 제어·원격 접속 도구 요청",
            "Asks for remote control or a remote-access tool"
        ),
        "REQ_ACTION_DURING_CALL" => crate::tr!(
            "화상 통화 중 설치·원격 제어·링크 요구",
            "Install, remote-control or link demand during a video call"
        ),
        "REQ_UNSCHEDULED_CALL" => crate::tr!(
            "예고 없는·급한 통화 요구",
            "Demands a call without notice or in a hurry"
        ),
        "NET_DOMAIN_UNREGISTERED" => crate::tr!("등록되지 않은 도메인", "Unregistered domain"),
        "NET_DOMAIN_NEW" => crate::tr!("등록된 지 얼마 안 된 도메인", "Recently registered domain"),
        "NET_LINK_DOMAIN_NEW" => crate::tr!(
            "등록된 지 얼마 안 된 도메인으로 연결되는 링크",
            "Link to a recently registered domain"
        ),
        "IMG_HASH_REUSE" => crate::tr!(
            "다른 신고와 같은 프로필 사진 재사용",
            "Profile photo reused from another report"
        ),
        "TEXT_TEMPLATE_REUSE" => crate::tr!(
            "다른 신고와 같은 메시지 템플릿 재사용",
            "Message template reused from another report"
        ),
        "SEQ_GROOMING_TO_PAYLOAD" => crate::tr!(
            "친밀감 형성 후 파일/링크 실행을 요구하는 대화 흐름",
            "Conversation flow: build rapport, then ask to run a file/link"
        ),
        "SEQ_DIRECT_PAYLOAD" => crate::tr!(
            "채널 이동 없이 채용·화상 회의 맥락에서 바로 실행·설치 요구",
            "Asks to run/install directly in a hiring or video-call context without moving channels"
        ),
        _ => crate::tr!("기타 탐지 규칙", "Other detection rule"),
    }
}

/// The kinds of attack the fired rules point to, in a fixed order, without repeats.
pub fn attack_types(rules: &[&str]) -> Vec<&'static str> {
    const GROUPS: &[((&str, &str), &[&str])] = &[
        (
            (
                "악성 코드 설치·실행 유도",
                "Lure to install or run malicious code",
            ),
            &[
                "REQ_FILE_INSTALL",
                "REQ_CODING_TEST_EXTERNAL",
                "SEQ_GROOMING_TO_PAYLOAD",
                "SEQ_DIRECT_PAYLOAD",
            ],
        ),
        (
            ("신원·회사 사칭", "Impersonation of a person or company"),
            &[
                "META_CLAIM_MISMATCH",
                "META_SENDER_DOMAIN_LOOKALIKE",
                "META_SENDER_DOMAIN_MISMATCH",
                "NET_BRAND_LOOKALIKE",
                "NET_MEETING_LOOKALIKE",
                "META_LOW_ACTIVITY_HIGH_CLAIM",
            ],
        ),
        (
            (
                "알려진 위협 지표와 일치",
                "Matches a known threat indicator",
            ),
            &[
                "IOC_DOMAIN_MATCH",
                "IOC_DOMAIN_LOOKALIKE",
                "IOC_HANDLE_MATCH",
            ],
        ),
        (
            (
                "원격 제어·통화 중 요구",
                "Remote control or demands during a call",
            ),
            &[
                "REQ_REMOTE_CONTROL",
                "REQ_ACTION_DURING_CALL",
                "REQ_UNSCHEDULED_CALL",
            ],
        ),
        (
            ("비공식 채널로 유인", "Lure to an unofficial channel"),
            &["REQ_CHANNEL_MOVE", "REQ_VIDEO_AVOID"],
        ),
        (
            (
                "다른 신고와 같은 수법 재사용",
                "Technique reused from other reports",
            ),
            &["IMG_HASH_REUSE", "TEXT_TEMPLATE_REUSE"],
        ),
    ];
    GROUPS
        .iter()
        .filter(|(_, codes)| rules.iter().any(|r| codes.contains(r)))
        .map(|((ko, en), _)| crate::tr!(ko, en))
        .collect()
}

/// What the analyst should verify before trusting a call, for the fired rules, in a fixed order.
/// A real meeting platform can carry an AI-generated participant, so these checks never rest on
/// how the call looked.
pub fn analyst_checks(rules: &[&str]) -> Vec<&'static str> {
    let has = |c: &str| rules.contains(&c);
    let mut out = Vec::new();
    if has("REQ_ACTION_DURING_CALL") || has("REQ_UNSCHEDULED_CALL") || has("NET_MEETING_LOOKALIKE")
    {
        out.push(crate::tr!(
            "통화 상대의 신원은 영상으로 판단하지 말고, 회사 공식 사이트에 나온 연락처로 따로 확인",
            "Do not judge the caller's identity by video; verify it separately through the contact on the company's official site"
        ));
    }
    if has("REQ_REMOTE_CONTROL") {
        out.push(crate::tr!(
            "신고자가 원격 제어·접속을 이미 허용했는지 확인하고, 허용했다면 기기 격리 절차 진행",
            "Check whether the reporter already allowed remote control or access; if so, start the device-isolation procedure"
        ));
    }
    if has("NET_MEETING_LOOKALIKE") {
        out.push(crate::tr!(
            "신고자가 가짜 회의 페이지에서 무엇을 설치하거나 붙여넣었는지 확인",
            "Check what the reporter installed or pasted on the fake meeting page"
        ));
    }
    out
}

fn verdict(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Critical => {
            crate::tr!("실제 공격 가능성이 매우 높음", "Very likely a real attack")
        }
        RiskLevel::High => crate::tr!("실제 공격 가능성이 높음", "Likely a real attack"),
        RiskLevel::Medium => crate::tr!("주의 필요", "Needs attention"),
        RiskLevel::Low => crate::tr!("위험 신호 낮음", "Low risk signals"),
    }
}

/// Report fields and analyst notes are free text that ends up in the alert channel, and the
/// same body goes to Slack and to Mattermost, which read different markup:
///
/// * Slack turns `<!channel>` into a ping and `<https://evil.example|공지>` into a disguised link
///   — neutralised by escaping `& < >` as entities, which Slack requires anyway;
/// * Mattermost reads Markdown: `@channel` / `@all` / `@here` ping everyone and
///   `[보안팀 공지](https://evil.example)` is a disguised link, and the entity escape does
///   nothing against either.
///
/// So the text is also put in an inline code span, where neither app resolves mentions, links,
/// emphasis or (Mattermost) auto-linked URLs. Backticks inside would end the span early and are
/// replaced; line breaks, which can end a span or start a block, become spaces. Only the chat
/// `text` is quoted like this; the structured fields stay verbatim.
fn chat_escape(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| match c {
            '`' => '\'',
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => ' ',
            // A right-to-left override makes `gpj.exe` out of `exe.jpg`; show that it is there.
            c if is_invisible(c) => '\u{FFFD}',
            c => c,
        })
        .collect();
    let escaped = flat
        .trim()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!("`{escaped}`")
}

pub fn payload(
    report_id: Uuid,
    case_id: Uuid,
    level: RiskLevel,
    score: f64,
    signals: &[Signal],
    detail: AlertDetail,
) -> Value {
    let rules: Vec<&str> = signals.iter().map(|s| s.rule.as_str()).collect();
    let headline = crate::tr!(
        "[persona-guard] {} 위험 신고 접수 (점수 {:.0}) — 케이스 {}",
        "[persona-guard] {} risk report received (score {:.0}) — case {}",
        level.as_str(),
        score,
        case_id
    );
    let mut body = json!({
        "text": headline,
        "report_id": report_id,
        "case_id": case_id,
        "level": level.as_str(),
        "score": score,
        "rules": rules,
    });
    if detail == AlertDetail::Minimal {
        return body;
    }

    let mut ranked: Vec<&Signal> = signals.iter().collect();
    ranked.sort_by(|a, b| {
        b.contribution
            .total_cmp(&a.contribution)
            .then_with(|| a.rule.cmp(&b.rule))
    });
    let shown = &ranked[..ranked.len().min(MAX_REASONS)];
    let types = attack_types(&rules);
    let judgement = crate::tr!(
        "{} (자동 판별, 분석가 최종 판정 대기)",
        "{} (automatic assessment, awaiting the analysts' final verdict)",
        verdict(level)
    );

    let mut text = crate::trf!(
        "{headline}\n• 자동 판별 소견: {judgement}",
        "{headline}\n• Automatic assessment: {judgement}"
    );
    if !types.is_empty() {
        text.push_str(&crate::tr!(
            "\n• 의심 공격 유형: {}",
            "\n• Suspected attack type: {}",
            types.join(" + ")
        ));
    }
    text.push_str(&crate::tr!(
        "\n• 탐지된 신호 ({}건):",
        "\n• Detected signals ({}):",
        ranked.len()
    ));
    let mut reasons = Vec::new();
    for s in shown {
        let label = rule_label(&s.rule);
        let mut line = format!("\n  - {label}");
        let mut r = json!({ "rule": s.rule, "label": label, "weight": s.contribution });
        if detail == AlertDetail::Full {
            // Many explanations are the label word for word; say it once.
            if s.explanation != label {
                line.push_str(&format!(": {}", chat_escape(&s.explanation)));
            }
            r["detail"] = json!(s.explanation);
        }
        text.push_str(&line);
        reasons.push(r);
    }
    if ranked.len() > shown.len() {
        text.push_str(&crate::tr!(
            "\n  - 외 {}건",
            "\n  - and {} more",
            ranked.len() - shown.len()
        ));
    }
    let checks = analyst_checks(&rules);
    if !checks.is_empty() {
        text.push_str(crate::tr!("\n• 확인 절차:", "\n• Verification steps:"));
        for c in &checks {
            text.push_str(&format!("\n  - {c}"));
        }
        body["checks"] = json!(checks);
    }

    body["text"] = json!(text);
    body["assessment"] = json!(judgement);
    body["attack_types"] = json!(types);
    body["reasons"] = json!(reasons);
    body["reasons_omitted"] = json!(ranked.len() - shown.len());
    body
}

/// Alert threshold when `ALERT_MIN_LEVEL` is not set.
pub const DEFAULT_ALERT_MIN_LEVEL: RiskLevel = RiskLevel::High;

/// Whether an assessment at `level` reaches the configured alert threshold (`ALERT_MIN_LEVEL`).
pub fn should_alert(level: RiskLevel, min_level: RiskLevel) -> bool {
    level >= min_level
}

/// `alert_deliveries.kind` of the alert sent when a report reaches the alert level.
pub const KIND_ASSESSMENT: &str = "ASSESSMENT";
/// `alert_deliveries.kind` of the alert sent when an analyst closes a case.
pub const KIND_VERDICT: &str = "VERDICT";

/// Queues an assessment alert. Call it inside the transaction that stores the assessment.
pub async fn enqueue(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
    payload: &Value,
) -> Result<Uuid, sqlx::Error> {
    enqueue_kind(e, report_id, KIND_ASSESSMENT, payload).await
}

/// Queues an alert of the given kind (inside the transaction whose result it announces).
pub async fn enqueue_kind(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
    kind: &str,
    payload: &Value,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO alert_deliveries (report_id, kind, payload) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(report_id)
    .bind(kind)
    .bind(payload)
    .fetch_one(e)
    .await
}

/// Which closed cases announce their verdict (`ALERT_VERDICT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerdictAlerts {
    /// Every verdict, including cases that never produced an assessment alert (LOW reports).
    All,
    /// Only cases whose report was alerted: the initial assessment reached `ALERT_MIN_LEVEL`
    /// (default). The channel hears the outcome of exactly the cases it was told about.
    #[default]
    Alerted,
    Off,
}

impl VerdictAlerts {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "alerted" => Some(Self::Alerted),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Whether closing a case sends a verdict alert.
///
/// * `changed` — the verdict is new: the case was not closed before, or closed with another
///   verdict. Repeating the same verdict (a double click, a client retry) sends nothing.
/// * `alerted` — the report's alert threshold was reached, see `api::cases::report_was_alerted`.
pub fn should_alert_verdict(mode: VerdictAlerts, changed: bool, alerted: bool) -> bool {
    changed
        && match mode {
            VerdictAlerts::Off => false,
            VerdictAlerts::All => true,
            VerdictAlerts::Alerted => alerted,
        }
}

/// Fixed channel wording for a verdict. Never taken from the report or the analyst.
pub fn verdict_phrase(v: CaseVerdict) -> &'static str {
    match v {
        CaseVerdict::TruePositive => {
            crate::tr!("🔴 실제 공격 — 정탐으로 확정", "🔴 Real attack — confirmed")
        }
        CaseVerdict::FalsePositive => crate::tr!(
            "🟢 정상 접촉·오탐 — 안심해도 됨",
            "🟢 Genuine contact, false alarm — no action needed"
        ),
        CaseVerdict::Undetermined => crate::tr!("⚪ 판단 불가", "⚪ Undetermined"),
    }
}

/// Short verdict name for vote counts and "previous verdict" lines.
pub fn verdict_short(v: CaseVerdict) -> &'static str {
    match v {
        CaseVerdict::TruePositive => crate::tr!("정탐", "true positive"),
        CaseVerdict::FalsePositive => crate::tr!("오탐", "false positive"),
        CaseVerdict::Undetermined => crate::tr!("판단 불가", "undetermined"),
    }
}

/// What the analysts concluded, for the final-verdict alert.
pub struct VerdictAlert<'a> {
    pub report_id: Uuid,
    pub case_id: Uuid,
    pub verdict: CaseVerdict,
    /// Level and score of the first automatic assessment (the one that raised the first alert).
    pub initial: Option<(RiskLevel, f64)>,
    /// Signals the analysts marked correct / wrong while judging (merged by majority).
    pub signals_correct: usize,
    pub signals_wrong: usize,
    /// Review round: 1 for the first verdict, 2+ when an analyst reopened the case for re-review.
    pub round: i32,
    /// The verdict the previous round ended with (re-reviews only), so the channel can tell that
    /// this alert replaces an earlier one and whether the conclusion changed.
    pub previous: Option<CaseVerdict>,
    /// How the round ended and how the analysts voted. Counts only: who voted what stays out.
    pub basis: Basis,
    pub tally: Tally,
    pub quorum: u32,
    /// The analysts' notes; only sent with [`AlertDetail::Full`].
    pub note: Option<&'a str>,
}

/// Payload of a final-verdict alert. Like [`payload`] it names no handle, summary or message; the
/// analyst's note is free text that easily carries personal data, so it joins the message only
/// with [`AlertDetail::Full`] (a receiver inside your own network).
pub fn verdict_payload(a: &VerdictAlert<'_>, detail: AlertDetail) -> Value {
    let phrase = verdict_phrase(a.verdict);
    // A re-review says so in the headline: the same case already announced a verdict once.
    let headline = if a.round > 1 {
        crate::tr!(
            "[persona-guard] 재검토({}차) 최종 판정: {phrase} — 케이스 {}",
            "[persona-guard] Re-review (round {}) final verdict: {phrase} — case {}",
            a.round,
            a.case_id
        )
    } else {
        crate::tr!(
            "[persona-guard] 최종 판정: {phrase} — 케이스 {}",
            "[persona-guard] Final verdict: {phrase} — case {}",
            a.case_id
        )
    };
    let mut body = json!({
        "text": headline,
        "kind": KIND_VERDICT,
        "report_id": a.report_id,
        "case_id": a.case_id,
        "verdict": a.verdict.as_str(),
        "verdict_basis": a.basis.as_str(),
        "round": a.round,
        "votes": { "quorum": a.quorum, "cast": a.tally.cast(), "tally": a.tally.to_json() },
        "signal_feedback": { "correct": a.signals_correct, "wrong": a.signals_wrong },
    });
    if let Some(prev) = a.previous {
        body["previous_verdict"] = json!(prev.as_str());
    }
    if let Some((level, score)) = a.initial {
        body["initial_level"] = json!(level.as_str());
        body["initial_score"] = json!(score);
    }
    if detail == AlertDetail::Minimal {
        return body;
    }

    let mut text = headline;
    if let Some(prev) = a.previous {
        text.push_str(&crate::tr!(
            "\n• 재검토 결과: 이전 판정 {} → 이번 판정 {}{}",
            "\n• Re-review result: previous verdict {} → new verdict {}{}",
            verdict_short(prev),
            verdict_short(a.verdict),
            if prev == a.verdict {
                crate::tr!(" (유지)", " (unchanged)")
            } else {
                crate::tr!(" (변경)", " (changed)")
            }
        ));
    }
    text.push_str(&crate::tr!(
        "\n• 분석가 투표 {}명: 정탐 {} · 오탐 {} · 판단 불가 {}",
        "\n• {} analyst votes: true positive {} · false positive {} · undetermined {}",
        a.tally.cast(),
        a.tally.true_positive,
        a.tally.false_positive,
        a.tally.undetermined
    ));
    if a.basis == Basis::NoMajority {
        text.push_str(crate::tr!(
            "\n• 과반 없음 — 분석가 판정이 갈려 판단 불가로 확정",
            "\n• No majority — the analysts split, so the case is closed as undetermined"
        ));
    }
    if let Some((level, score)) = a.initial {
        text.push_str(&crate::tr!(
            "\n• 초기 자동 평가: {} (점수 {score:.0})",
            "\n• Initial automatic assessment: {} (score {score:.0})",
            level.as_str()
        ));
    }
    if a.signals_correct + a.signals_wrong > 0 {
        text.push_str(&crate::tr!(
            "\n• 신호 피드백: 정탐 {}건 / 오탐 {}건",
            "\n• Signal feedback: {} correct / {} wrong",
            a.signals_correct,
            a.signals_wrong
        ));
    }
    if detail == AlertDetail::Full {
        if let Some(note) = a.note.filter(|n| !n.trim().is_empty()) {
            text.push_str(&crate::tr!(
                "\n• 분석가 메모: {}",
                "\n• Analyst note: {}",
                chat_escape(note)
            ));
            body["note"] = json!(note);
        }
    }
    body["text"] = json!(text);
    body
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    /// Worth trying again later.
    Retry(String),
    /// Will not get better by retrying (bad url, auth, payload rejected, redirect).
    Permanent(String),
}

/// How the receiver's HTTP status is treated.
pub fn classify_status(status: u16) -> Outcome {
    match status {
        200..=299 => Outcome::Delivered,
        408 | 425 | 429 | 500..=599 => Outcome::Retry(format!("receiver answered {status}")),
        _ => Outcome::Permanent(format!("receiver answered {status}")),
    }
}

struct Claimed {
    id: Uuid,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
    /// Lease marker; every later write for this attempt must still match it.
    locked_at: DateTime<Utc>,
}

async fn claim(pool: &PgPool) -> Result<Option<Claimed>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE alert_deliveries SET status = 'RUNNING', locked_at = now(), attempts = attempts + 1
         WHERE id = (
             SELECT id FROM alert_deliveries
             WHERE (status = 'PENDING' AND run_after <= now())
                OR (status = 'RUNNING' AND locked_at < now() - make_interval(secs => $1::float8))
             ORDER BY run_after, created_at
             FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, payload, attempts, max_attempts, locked_at",
    )
    .bind(STALE_AFTER_SECS)
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(Claimed {
            id: r.try_get("id")?,
            payload: r.try_get("payload")?,
            attempts: r.try_get("attempts")?,
            max_attempts: r.try_get("max_attempts")?,
            locked_at: r.try_get("locked_at")?,
        })
    })
    .transpose()
}

async fn send(st: &AppState, url: &str, c: &Claimed) -> (Outcome, Option<i32>) {
    let mut body = c.payload.clone();
    if let Some(o) = body.as_object_mut() {
        o.insert("delivery_id".into(), json!(c.id));
    }
    match st
        .http
        .post(url)
        .header("Idempotency-Key", c.id.to_string())
        .json(&body)
        .send()
        .await
    {
        Ok(res) => {
            let status = res.status().as_u16();
            (classify_status(status), Some(i32::from(status)))
        }
        // Timeouts, refused connections, DNS failures. `without_url`: a Slack-style webhook url
        // carries its secret in the path and must not end up in logs or in `last_error`.
        Err(e) => (
            Outcome::Retry(format!("request failed: {}", e.without_url())),
            None,
        ),
    }
}

/// Records the outcome if this attempt still holds the lease. Returns the new status, or `None`
/// when the lease was lost (another worker took the row over).
async fn finish(
    pool: &PgPool,
    c: &Claimed,
    outcome: &Outcome,
    http_status: Option<i32>,
) -> Result<Option<String>, sqlx::Error> {
    let q = match outcome {
        Outcome::Delivered => sqlx::query_scalar(
            "UPDATE alert_deliveries
             SET status = 'DONE', finished_at = now(), locked_at = NULL, last_error = NULL,
                 last_status = $3
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(http_status),
        Outcome::Retry(msg) => sqlx::query_scalar(
            "UPDATE alert_deliveries SET
                 status = CASE WHEN attempts >= max_attempts THEN 'FAILED' ELSE 'PENDING' END,
                 run_after = now() + make_interval(secs => $3::float8),
                 finished_at = CASE WHEN attempts >= max_attempts THEN now() END,
                 locked_at = NULL, last_error = $4, last_status = $5
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(backoff_secs(c.attempts))
        .bind(msg.chars().take(500).collect::<String>())
        .bind(http_status),
        Outcome::Permanent(msg) => sqlx::query_scalar(
            "UPDATE alert_deliveries
             SET status = 'FAILED', finished_at = now(), locked_at = NULL, last_error = $3,
                 last_status = $4
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(msg.chars().take(500).collect::<String>())
        .bind(http_status),
    };
    q.fetch_optional(pool).await
}

/// Claims and attempts one alert. `Ok(true)` means one was handled (whatever the outcome);
/// `Ok(false)` when there is nothing due, or no webhook is configured (rows then wait).
pub async fn deliver_one(st: &AppState) -> Result<bool, sqlx::Error> {
    let Some(url) = st.webhook_url.as_deref() else {
        return Ok(false);
    };
    let Some(c) = claim(&st.pool).await? else {
        return Ok(false);
    };
    if c.attempts > c.max_attempts {
        // Only reachable when earlier attempts died without recording a result.
        finish(
            &st.pool,
            &c,
            &Outcome::Permanent("exceeded max attempts".into()),
            None,
        )
        .await?;
        return Ok(true);
    }
    let (outcome, http_status) = send(st, url, &c).await;
    match finish(&st.pool, &c, &outcome, http_status)
        .await?
        .as_deref()
    {
        None => {
            tracing::warn!(alert = %c.id, "alert lease lost while sending; another worker owns it")
        }
        Some("FAILED") => {
            tracing::error!(alert = %c.id, attempt = c.attempts, ?outcome, "alert delivery failed permanently")
        }
        Some("PENDING") => {
            tracing::warn!(alert = %c.id, attempt = c.attempts, ?outcome, "alert delivery will be retried")
        }
        _ => {}
    }
    Ok(true)
}

/// Starts the delivery worker. Rows left `RUNNING` by a crash are picked up through the
/// stale-lease rule.
///
/// Like the evaluation workers it finishes the alert in flight and then stops once `shutdown`
/// turns `true` (or its sender is dropped).
pub fn spawn_deliverer(
    st: AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tracing::info!("alert delivery worker started");
        while !*shutdown.borrow() {
            match deliver_one(&st).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => tracing::error!(error = ?e, "alert poll failed"),
            }
            tokio::select! {
                _ = tokio::time::sleep(IDLE_POLL) => {}
                r = shutdown.changed() => if r.is_err() { break },
            }
        }
        tracing::info!("alert delivery worker stopped");
    })
}

#[cfg(test)]
mod tests;
