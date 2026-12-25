use super::*;

fn signal(rule: &str, contribution: f64, explanation: &str) -> Signal {
    Signal {
        rule: rule.into(),
        category: "TEST",
        contribution,
        explanation: explanation.into(),
        evidence: json!({}),
        critical: false,
    }
}

fn sample() -> Vec<Signal> {
    vec![
        signal("REQ_CHANNEL_MOVE", 10.0, "비공식 메신저로 대화 이동을 유도"),
        signal(
            "IOC_HANDLE_MATCH",
            60.0,
            "계정 핸들 'secret_handle'이(가) 위협 지표와 일치",
        ),
        signal("REQ_FILE_INSTALL", 25.0, "설치/실행 파일 요청"),
    ]
}

#[test]
fn minimal_payload_has_no_personal_fields_and_no_reasons() {
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        70.0,
        &sample(),
        AlertDetail::Minimal,
    );
    let keys: Vec<_> = p.as_object().unwrap().keys().cloned().collect();
    for k in ["handle", "summary", "body", "bio_text", "reasons"] {
        assert!(!keys.contains(&k.to_string()), "{k}");
    }
    assert_eq!(p["level"], "HIGH");
    assert_eq!(p["rules"].as_array().unwrap().len(), 3);
}

#[test]
fn reasons_use_fixed_labels_and_never_quote_the_report() {
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::Critical,
        95.0,
        &sample(),
        AlertDetail::Reasons,
    );
    let all = p.to_string();
    assert!(!all.contains("secret_handle"), "{all}");
    let text = p["text"].as_str().unwrap();
    assert!(text.starts_with("[persona-guard] CRITICAL 위험 신고 접수 (점수 95)"));
    assert!(text.contains("분석가 최종 판정 대기"));
    assert!(text.contains("\n  - 알려진 위협 계정과 일치\n"));
    assert!(
        !text.contains("(+"),
        "per-signal weights are not shown in the text: {text}"
    );
    // ...but stay available to machines.
    assert_eq!(p["reasons"][0]["weight"], 60.0);
    // Strongest first.
    let order: Vec<_> = p["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["rule"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        ["IOC_HANDLE_MATCH", "REQ_FILE_INSTALL", "REQ_CHANNEL_MOVE"]
    );
    assert!(p["reasons"][0].get("detail").is_none());
    assert_eq!(
        p["attack_types"],
        json!([
            "악성 코드 설치·실행 유도",
            "알려진 위협 지표와 일치",
            "비공식 채널로 유인"
        ])
    );
}

#[test]
fn call_signals_add_out_of_band_checks_for_the_analyst() {
    let call = vec![
        signal(
            "REQ_ACTION_DURING_CALL",
            15.0,
            "화상 통화 중 설치·제어 요구",
        ),
        signal("REQ_REMOTE_CONTROL", 25.0, "원격 제어·접속 요청"),
        signal("REQ_FILE_INSTALL", 25.0, "설치/실행 파일 요청"),
    ];
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        65.0,
        &call,
        AlertDetail::Reasons,
    );
    let text = p["text"].as_str().unwrap();
    assert!(text.contains("\n• 확인 절차:"), "{text}");
    let checks: Vec<&str> = p["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(checks.len(), 2, "{checks:?}");
    assert!(checks[0].contains("공식"), "{checks:?}");
    assert!(checks[1].contains("원격"), "{checks:?}");
    assert!(p["attack_types"]
        .as_array()
        .unwrap()
        .contains(&json!("원격 제어·통화 중 요구")));

    // no call signal, no check lines
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        70.0,
        &sample(),
        AlertDetail::Reasons,
    );
    assert!(!p["text"].as_str().unwrap().contains("확인 절차"));
    assert!(p.get("checks").is_none());

    // minimal alerts stay one line
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        65.0,
        &call,
        AlertDetail::Minimal,
    );
    assert!(p.get("checks").is_none());
    assert_eq!(p["text"].as_str().unwrap().lines().count(), 1);
}

#[test]
fn full_adds_the_rule_explanations() {
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        70.0,
        &sample(),
        AlertDetail::Full,
    );
    assert!(p["text"].as_str().unwrap().contains("secret_handle"));
    assert!(p["reasons"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("secret_handle"));
}

#[test]
fn only_the_strongest_reasons_are_listed() {
    let many: Vec<Signal> = (0..8)
        .map(|i| signal("REQ_CHANNEL_MOVE", f64::from(i), "x"))
        .collect();
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        70.0,
        &many,
        AlertDetail::Reasons,
    );
    assert_eq!(p["reasons"].as_array().unwrap().len(), MAX_REASONS);
    assert_eq!(p["reasons_omitted"], 3);
    assert_eq!(p["reasons"][0]["weight"], 7.0);
    assert_eq!(
        p["rules"].as_array().unwrap().len(),
        8,
        "rules stay complete"
    );
}

#[test]
fn english_mode_has_english_labels_phrases_and_checks() {
    use crate::i18n::{with, Lang};
    let hangul = |t: &str| t.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c));
    with(Lang::En, || {
        let all: Vec<&str> = crate::detection::RULE_SPECS
            .iter()
            .map(|s| s.code)
            .collect();
        for code in &all {
            let label = rule_label(code);
            assert!(
                !hangul(label) && !label.contains("Other detection"),
                "{code}: {label}"
            );
        }
        for t in attack_types(&all).into_iter().chain(analyst_checks(&all)) {
            assert!(!hangul(t), "{t}");
        }
        for level in [
            RiskLevel::Low,
            RiskLevel::Medium,
            RiskLevel::High,
            RiskLevel::Critical,
        ] {
            assert!(!hangul(verdict(level)));
        }
        for v in [
            CaseVerdict::TruePositive,
            CaseVerdict::FalsePositive,
            CaseVerdict::Undetermined,
        ] {
            assert!(!hangul(verdict_phrase(v)) && !hangul(verdict_short(v)));
        }
    });
    // and the default stays Korean
    assert!(rule_label("REQ_VIDEO_AVOID")
        .chars()
        .any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c)));
}

#[test]
fn every_rule_has_a_label_and_alert_detail_parses() {
    for spec in crate::detection::RULE_SPECS {
        assert_ne!(
            rule_label(spec.code),
            "기타 탐지 규칙",
            "add a label for {}",
            spec.code
        );
    }
    assert_eq!(AlertDetail::parse(" Full "), Some(AlertDetail::Full));
    assert_eq!(AlertDetail::parse("reasons"), Some(AlertDetail::Reasons));
    assert_eq!(AlertDetail::parse("minimal"), Some(AlertDetail::Minimal));
    assert_eq!(AlertDetail::parse("verbose"), None);
    assert_eq!(AlertDetail::default(), AlertDetail::Reasons);
}

#[test]
fn transient_answers_are_retried_and_configuration_errors_are_not() {
    assert_eq!(classify_status(200), Outcome::Delivered);
    assert_eq!(classify_status(204), Outcome::Delivered);
    for s in [408, 425, 429, 500, 502, 503] {
        assert!(matches!(classify_status(s), Outcome::Retry(_)), "{s}");
    }
    for s in [301, 302, 400, 401, 403, 404, 410] {
        assert!(matches!(classify_status(s), Outcome::Permanent(_)), "{s}");
    }
}

fn verdict_alert<'a>(v: CaseVerdict, note: Option<&'a str>) -> VerdictAlert<'a> {
    VerdictAlert {
        report_id: Uuid::nil(),
        case_id: Uuid::nil(),
        verdict: v,
        initial: Some((RiskLevel::Critical, 100.0)),
        signals_correct: 5,
        signals_wrong: 1,
        round: 1,
        previous: None,
        basis: Basis::Majority,
        tally: Tally {
            true_positive: 1,
            false_positive: 2,
            undetermined: 0,
        },
        quorum: 3,
        note,
    }
}

#[test]
fn verdict_text_uses_fixed_phrases_and_hides_note_unless_full() {
    let a = verdict_alert(
        CaseVerdict::FalsePositive,
        Some("실명 홍길동, 010-1234-5678"),
    );
    for detail in [AlertDetail::Minimal, AlertDetail::Reasons] {
        let all = verdict_payload(&a, detail).to_string();
        assert!(!all.contains("홍길동"), "{detail:?}: {all}");
    }
    let reasons = verdict_payload(&a, AlertDetail::Reasons);
    let text = reasons["text"].as_str().unwrap();
    assert!(
        text.starts_with("[persona-guard] 최종 판정: 🟢 정상 접촉·오탐"),
        "{text}"
    );
    assert!(text.contains("초기 자동 평가: CRITICAL (점수 100)"));
    assert!(text.contains("신호 피드백: 정탐 5건 / 오탐 1건"));
    assert_eq!(reasons["verdict"], "FALSE_POSITIVE");
    assert_eq!(reasons["kind"], KIND_VERDICT);
    assert!(
        text.contains("분석가 투표 3명: 정탐 1 · 오탐 2 · 판단 불가 0"),
        "{text}"
    );
    assert!(
        !text.contains("재검토") && !text.contains("과반 없음"),
        "{text}"
    );
    assert_eq!(reasons["round"], 1);
    assert_eq!(reasons["verdict_basis"], "MAJORITY");
    assert!(reasons.get("previous_verdict").is_none());
    assert_eq!(
        reasons["votes"],
        json!({ "quorum": 3, "cast": 3,
                "tally": { "TRUE_POSITIVE": 1, "FALSE_POSITIVE": 2, "UNDETERMINED": 0 } })
    );

    let full = verdict_payload(&a, AlertDetail::Full);
    let text = full["text"].as_str().unwrap();
    assert!(text.contains("분석가 메모: `실명 홍길동"));
    assert_eq!(full["note"], "실명 홍길동, 010-1234-5678");

    let evil = verdict_alert(
        CaseVerdict::FalsePositive,
        Some("<!channel> <https://x.test|a>"),
    );
    let full = verdict_payload(&evil, AlertDetail::Full);
    let text = full["text"].as_str().unwrap();
    assert!(
        !text.contains('<') && text.contains("&lt;!channel&gt;"),
        "{text}"
    );
    assert_eq!(full["note"], "<!channel> <https://x.test|a>");
    let s = [signal("META_NEW_ACCOUNT", 10.0, "직함('<!here>')")];
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        80.0,
        &s,
        AlertDetail::Full,
    );
    assert!(p["text"].as_str().unwrap().contains("&lt;!here&gt;"), "{p}");
    assert_eq!(p["reasons"][0]["detail"], "직함('<!here>')");

    // Mattermost reads Markdown: mentions and links must land inside a code span, intact
    // characters and all, and nothing may close the span early.
    let md = [signal(
        "META_CLAIM_MISMATCH",
        20.0,
        "직함('VP @channel [보안팀 공지](https://evil.example) `닫기` @all\n## 제목')",
    )];
    let p = payload(
        Uuid::nil(),
        Uuid::nil(),
        RiskLevel::High,
        80.0,
        &md,
        AlertDetail::Full,
    );
    let text = p["text"].as_str().unwrap();
    let line = text
        .lines()
        .find(|l| l.contains("@channel"))
        .expect("the quoted title is on one line");
    let quoted = &line[line.find(": `").unwrap() + 2..];
    assert!(
        quoted.starts_with('`') && quoted.ends_with('`'),
        "free text sits in one code span: {line}"
    );
    assert_eq!(
        quoted.matches('`').count(),
        2,
        "no backtick inside closes it: {line}"
    );
    assert!(
        quoted.contains("@channel [보안팀 공지](https://evil.example)")
            && quoted.contains("@all ## 제목"),
        "shown as written, on one line: {line}"
    );
    assert!(
        !text.contains("\n##"),
        "a line break cannot start a heading: {text}"
    );

    let minimal = verdict_payload(&a, AlertDetail::Minimal);
    assert_eq!(minimal["text"].as_str().unwrap().lines().count(), 1);
    assert_eq!(minimal["initial_level"], "CRITICAL");
    assert_eq!(
        minimal["round"], 1,
        "round and votes are in every detail level"
    );
}

#[test]
fn a_re_review_and_a_split_vote_are_told_apart_from_a_first_majority_verdict() {
    let mut a = verdict_alert(CaseVerdict::TruePositive, None);
    a.round = 2;
    a.previous = Some(CaseVerdict::FalsePositive);
    let p = verdict_payload(&a, AlertDetail::Reasons);
    let text = p["text"].as_str().unwrap();
    assert!(
        text.starts_with("[persona-guard] 재검토(2차) 최종 판정: 🔴"),
        "{text}"
    );
    assert!(
        text.contains("재검토 결과: 이전 판정 오탐 → 이번 판정 정탐 (변경)"),
        "{text}"
    );
    assert_eq!(p["round"], 2);
    assert_eq!(p["previous_verdict"], "FALSE_POSITIVE");
    // the headline of a minimal alert carries the re-review mark too
    let minimal = verdict_payload(&a, AlertDetail::Minimal);
    assert!(minimal["text"].as_str().unwrap().contains("재검토(2차)"));

    a.previous = Some(CaseVerdict::TruePositive);
    let same = verdict_payload(&a, AlertDetail::Reasons);
    assert!(same["text"].as_str().unwrap().contains("(유지)"));

    let mut split = verdict_alert(CaseVerdict::Undetermined, None);
    split.basis = Basis::NoMajority;
    split.tally = Tally {
        true_positive: 1,
        false_positive: 1,
        undetermined: 1,
    };
    let p = verdict_payload(&split, AlertDetail::Reasons);
    assert_eq!(p["verdict_basis"], "NO_MAJORITY");
    assert!(p["text"].as_str().unwrap().contains("과반 없음"), "{p}");
}

#[test]
fn each_verdict_has_its_own_marker() {
    assert!(verdict_phrase(CaseVerdict::TruePositive).starts_with("🔴"));
    assert!(verdict_phrase(CaseVerdict::FalsePositive).starts_with("🟢"));
    assert!(verdict_phrase(CaseVerdict::Undetermined).starts_with("⚪"));
}

#[test]
fn verdict_alert_mode_and_dedup_rules() {
    use VerdictAlerts::*;
    // (mode, changed, alerted) -> sent
    for (mode, changed, alerted, sent) in [
        (Alerted, true, true, true),
        (Alerted, true, false, false),
        (All, true, false, true),
        (All, true, true, true),
        (Off, true, true, false),
        (Alerted, false, true, false),
        (All, false, true, false),
    ] {
        assert_eq!(
            should_alert_verdict(mode, changed, alerted),
            sent,
            "{mode:?} {changed} {alerted}"
        );
    }
    assert_eq!(VerdictAlerts::default(), Alerted);
    assert_eq!(VerdictAlerts::parse(" ALL "), Some(All));
    assert_eq!(VerdictAlerts::parse("alerted"), Some(Alerted));
    assert_eq!(VerdictAlerts::parse("off"), Some(Off));
    assert_eq!(VerdictAlerts::parse("on"), None);
}

#[test]
fn only_high_and_critical_alert() {
    let d = DEFAULT_ALERT_MIN_LEVEL;
    assert!(!should_alert(RiskLevel::Low, d) && !should_alert(RiskLevel::Medium, d));
    assert!(should_alert(RiskLevel::High, d) && should_alert(RiskLevel::Critical, d));
}

#[test]
fn a_lower_threshold_alerts_on_every_level_above_it() {
    assert!(should_alert(RiskLevel::Low, RiskLevel::Low));
    assert!(!should_alert(RiskLevel::Low, RiskLevel::Medium));
    assert!(should_alert(RiskLevel::Medium, RiskLevel::Medium));
    assert!(!should_alert(RiskLevel::High, RiskLevel::Critical));
}

#[test]
fn hidden_characters_are_visible_in_chat() {
    assert_eq!(
        chat_escape("cv\u{202e}gpj.exe\u{2028}x\u{200b}y"),
        "`cv\u{fffd}gpj.exe x\u{fffd}y`"
    );
}
