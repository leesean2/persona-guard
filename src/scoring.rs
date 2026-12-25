use serde::Serialize;
use serde_json::Value;

use crate::domain::RiskLevel;

#[derive(Debug, Clone, Serialize)]
pub struct Signal {
    pub rule: String,
    pub category: &'static str,
    pub contribution: f64,
    pub explanation: String,
    pub evidence: Value,
    #[serde(skip)]
    pub critical: bool,
}

pub fn level_for_score(score: f64) -> RiskLevel {
    match score {
        s if s < 30.0 => RiskLevel::Low,
        s if s < 55.0 => RiskLevel::Medium,
        s if s < 80.0 => RiskLevel::High,
        _ => RiskLevel::Critical,
    }
}

/// `score = min(100, sum(contributions))`. A critical signal forces `Critical` regardless of score.
pub fn combine(signals: &[Signal]) -> (f64, RiskLevel) {
    let score = signals
        .iter()
        .map(|s| s.contribution)
        .sum::<f64>()
        .clamp(0.0, 100.0)
        // An empty sum is `-0.0`, which would reach the API as `"score": -0.0`; `+ 0.0` makes it `0.0`.
        + 0.0;
    let level = if signals.iter().any(|s| s.critical) {
        RiskLevel::Critical
    } else {
        level_for_score(score)
    };
    (score, level)
}

/// Plain-language next steps for the reporter. Deliberately conservative: never "block", only
/// "stop and verify" — the final judgement belongs to a human analyst.
pub fn recommended_actions<'a>(
    level: RiskLevel,
    rule_codes: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    recommended_actions_for(level, rule_codes, false)
}

/// Same, worded for one person on their own (the extension's on-device quick check): there is no
/// security team or analyst to wait for, so the steps point at the official channel and at the
/// person's own organization or platform instead.
pub fn recommended_actions_for<'a>(
    level: RiskLevel,
    rule_codes: impl IntoIterator<Item = &'a str>,
    personal: bool,
) -> Vec<String> {
    let codes: Vec<&str> = rule_codes.into_iter().collect();
    let has = |c: &str| codes.contains(&c);
    let mut out: Vec<String> = Vec::new();
    fn say(out: &mut Vec<String>, ko: &str, en: &str) {
        out.push(crate::tr!(ko, en).to_string());
    }

    // A personal computer is no safe place either: malware from a "coding test" run at home has
    // reached employers through the accounts and connections on that computer.
    if has("REQ_FILE_INSTALL")
        || has("REQ_CODING_TEST_EXTERNAL")
        || has("SEQ_GROOMING_TO_PAYLOAD")
        || has("SEQ_DIRECT_PAYLOAD")
    {
        say(
            &mut out,
            "받은 파일·저장소·명령을 업무 기기는 물론, 회사 계정이나 업무 기기에 연결된 개인 기기에서도 실행하거나 설치하지 마세요.",
            "Do not run or install the files, repositories or commands you received on a work device, nor on a personal device that is signed in to work accounts or connected to a work device.",
        );
        if personal {
            say(
                &mut out,
                "이미 실행했다면 그 기기를 네트워크에서 분리하고, 다른 기기에서 비밀번호를 바꾸고 로그인 세션·Git 토큰·SSH 키·클라우드 키를 폐기하세요. 회사 계정을 쓰던 기기라면 회사의 보안 담당자에게도 알리세요.",
                "If you already ran it, take that device off the network, then from another device change your passwords and revoke its sign-in sessions, Git tokens, SSH keys and cloud keys. If it was signed in to work accounts, tell your company's security contact too.",
            );
        } else {
            say(
                &mut out,
                "이미 실행했다면 개인 기기였더라도 네트워크에서 분리하고 즉시 보안팀에 알리세요. 그 기기의 로그인 세션·Git 토큰·SSH 키·클라우드 키를 폐기해야 합니다.",
                "If you already ran it, even on a personal device, take that device off the network and tell the security team at once: its sign-in sessions, Git tokens, SSH keys and cloud keys must be revoked.",
            );
        }
    }
    if has("IOC_DOMAIN_MATCH") || has("IOC_HANDLE_MATCH") {
        if personal {
            say(
                &mut out,
                "알려진 위협 지표와 일치합니다. 링크를 열지 말고 상대와의 대화를 멈추세요. 회사 기기라면 회사의 보안 담당자에게 알리세요.",
                "This matches a known threat indicator. Do not open the link and stop talking to them. If this is a work device, tell your company's security contact.",
            );
        } else {
            say(
                &mut out,
                "알려진 위협 지표와 일치합니다. 링크를 열지 말고 즉시 보안팀에 알리세요.",
                "This matches a known threat indicator. Do not open the link and tell the security team at once.",
            );
        }
    }
    // Calls: a real Zoom/Teams meeting can carry an AI-generated face, so nothing asked on a call
    // is approved on that call. The face check is offered as friction, not as proof.
    if has("REQ_ACTION_DURING_CALL") || has("REQ_UNSCHEDULED_CALL") {
        say(
            &mut out,
            "통화에서 받은 설치·원격 제어·링크 요구는 통화 안에서 승인하지 마세요. 통화를 끝낸 뒤 회사 공식 사이트에 나온 연락처로 따로 확인하세요.",
            "Do not approve an install, remote-control or link request made on a call while on that call. End the call, then verify through the contact listed on the company's official site.",
        );
    }
    if has("REQ_ACTION_DURING_CALL") {
        say(
            &mut out,
            "상대 얼굴이 의심되면 손으로 얼굴을 가리거나 옆얼굴을 보여 달라고 요청해 볼 수 있습니다. 다만 화면이 자연스러워도 진짜라는 증거가 아닙니다.",
            "If the other face looks suspicious, you can ask them to cover it with a hand or show their profile. A natural-looking picture is still no proof that it is real.",
        );
    }
    if has("REQ_REMOTE_CONTROL") {
        if personal {
            say(
                &mut out,
                "원격 제어·원격 접속을 이미 허용했다면 즉시 연결을 끊고 기기를 네트워크에서 분리한 뒤, 중요한 계정의 비밀번호를 다른 기기에서 바꾸세요. 회사 기기라면 회사의 보안 담당자에게 알리세요.",
                "If you already allowed remote control or remote access, disconnect at once, take the device off the network and change the passwords of your important accounts from another device. If it is a work device, tell your company's security contact.",
            );
        } else {
            say(
                &mut out,
                "원격 제어·원격 접속을 이미 허용했다면 즉시 연결을 끊고 기기를 네트워크에서 분리한 뒤 보안팀에 알리세요.",
                "If you already allowed remote control or remote access, disconnect at once, take the device off the network and tell the security team.",
            );
        }
    }
    if has("NET_MEETING_LOOKALIKE") {
        say(
            &mut out,
            "회의 링크가 진짜 플랫폼 주소가 아닙니다. 그 페이지에서 설치·붙여넣기를 하지 말고, 회의는 공식 앱에서 회의 ID로 직접 들어가세요.",
            "The meeting link is not the real platform's address. Do not install or paste anything on that page; join the meeting from the official app with the meeting ID.",
        );
    }
    if has("NET_LINK_DOMAIN_NEW") {
        say(
            &mut out,
            "링크가 최근에 만들어진 사이트로 연결됩니다. 그 페이지에서 로그인·설치·다운로드를 하지 마세요.",
            "The link leads to a recently created site. Do not log in, install or download anything from that page.",
        );
    }
    if has("REQ_CHANNEL_MOVE") || has("REQ_VIDEO_AVOID") {
        say(
            &mut out,
            "처음 대화한 채널이 아닌 별도 경로(공식 회사 메일·전화)로 상대 신원을 재확인하세요.",
            "Re-verify the person through a separate route (official company e-mail or phone), not the channel you first talked on.",
        );
    }
    if level >= RiskLevel::High {
        if personal {
            say(
                &mut out,
                "대화 기록과 링크는 지우지 말고 그대로 두세요. 필요하면 회사의 보안 담당자나 해당 플랫폼에 신고할 때 증거가 됩니다.",
                "Do not delete the conversation or the links: they are evidence if you report it to your company's security contact or to the platform.",
            );
        } else {
            say(
                &mut out,
                "대화 기록과 링크를 보존한 채 보안팀 검토를 기다리세요.",
                "Keep the conversation and links as they are and wait for the security team's review.",
            );
        }
    } else if level == RiskLevel::Medium {
        if personal {
            say(
                &mut out,
                "파일·링크 요청이 있으면 응하기 전에 상대 회사의 공식 채널로 신원부터 확인하세요.",
                "If you are asked for a file or link, verify who they are through the company's official channel before complying.",
            );
        } else {
            say(
                &mut out,
                "파일·링크 요청이 있으면 응하기 전에 보안팀에 문의하세요.",
                "If you are asked for a file or link, ask the security team before complying.",
            );
        }
    }
    if out.is_empty() {
        if personal {
            say(
                &mut out,
                "현재 뚜렷한 위험 신호는 없습니다. 이상한 요청이 이어지면 다시 확인하세요.",
                "There are no clear risk signals right now. Check again if odd requests continue.",
            );
        } else {
            say(
                &mut out,
                "현재 뚜렷한 위험 신호는 없습니다. 이상한 요청이 이어지면 다시 신고하세요.",
                "There are no clear risk signals right now. Report again if odd requests continue.",
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sig(c: f64, critical: bool) -> Signal {
        Signal {
            rule: "T".into(),
            category: "METADATA",
            contribution: c,
            explanation: String::new(),
            evidence: json!({}),
            critical,
        }
    }

    #[test]
    fn thresholds() {
        assert_eq!(level_for_score(0.0), RiskLevel::Low);
        assert_eq!(level_for_score(29.99), RiskLevel::Low);
        assert_eq!(level_for_score(30.0), RiskLevel::Medium);
        assert_eq!(level_for_score(55.0), RiskLevel::High);
        assert_eq!(level_for_score(80.0), RiskLevel::Critical);
    }

    #[test]
    fn no_signals_score_is_positive_zero() {
        let (score, level) = combine(&[]);
        assert!(
            score.is_sign_positive(),
            "an empty sum must not serialize as -0.0"
        );
        assert_eq!(score, 0.0);
        assert_eq!(level, RiskLevel::Low);
    }

    #[test]
    fn score_is_capped() {
        let (score, level) = combine(&[sig(70.0, false), sig(70.0, false)]);
        assert_eq!(score, 100.0);
        assert_eq!(level, RiskLevel::Critical);
    }

    #[test]
    fn critical_signal_overrides_low_score() {
        let (score, level) = combine(&[sig(5.0, true)]);
        assert_eq!(score, 5.0);
        assert_eq!(level, RiskLevel::Critical);
    }

    #[test]
    fn actions_are_never_empty() {
        assert!(!recommended_actions(RiskLevel::Low, []).is_empty());
        let a = recommended_actions(RiskLevel::High, ["REQ_FILE_INSTALL"]);
        assert!(a.iter().any(|s| s.contains("실행하거나 설치하지")));
    }

    #[test]
    fn a_run_request_covers_personal_devices_and_what_to_do_afterwards() {
        for code in [
            "REQ_FILE_INSTALL",
            "REQ_CODING_TEST_EXTERNAL",
            "SEQ_GROOMING_TO_PAYLOAD",
            "SEQ_DIRECT_PAYLOAD",
        ] {
            for personal in [false, true] {
                let a = recommended_actions_for(RiskLevel::Low, [code], personal).join(" ");
                assert!(a.contains("개인 기기"), "{code}: {a}");
                assert!(a.contains("Git 토큰"), "{code}: {a}");
            }
        }
    }

    #[test]
    fn call_requests_are_verified_outside_the_call() {
        let has = |codes: &[&str], needle: &str| {
            recommended_actions(RiskLevel::Medium, codes.iter().copied())
                .iter()
                .any(|s| s.contains(needle))
        };
        // what was asked on a call is never approved on that call
        assert!(has(&["REQ_ACTION_DURING_CALL"], "통화 안에서 승인하지"));
        assert!(has(&["REQ_UNSCHEDULED_CALL"], "통화 안에서 승인하지"));
        // the face check is offered as friction, never as proof
        assert!(has(&["REQ_ACTION_DURING_CALL"], "증거가 아닙니다"));
        // remote control already granted: disconnect first
        assert!(has(&["REQ_REMOTE_CONTROL"], "연결을 끊고"));
        // a fake meeting page: rejoin from the official app
        assert!(has(&["NET_MEETING_LOOKALIKE"], "공식 앱"));
        // a link to a freshly registered site
        assert!(has(&["NET_LINK_DOMAIN_NEW"], "최근에 만들어진 사이트"));
        // nothing call-related, no call advice
        assert!(!has(&["REQ_FILE_INSTALL"], "통화"));
        // the same line is not repeated when several call rules fire
        let a = recommended_actions(
            RiskLevel::High,
            [
                "REQ_ACTION_DURING_CALL",
                "REQ_UNSCHEDULED_CALL",
                "REQ_REMOTE_CONTROL",
            ],
        );
        let n = a
            .iter()
            .filter(|s| s.contains("통화 안에서 승인하지"))
            .count();
        assert_eq!(n, 1, "{a:?}");
    }
}
