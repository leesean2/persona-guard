//! Contact-sequence analysis: rapport building → move to another channel → ask for a file/link.
//!
//! Each stage on its own is common in honest conversations; the *ordered* combination is what
//! social-engineering scripts look like. Only inbound messages are considered, and the evidence
//! records stage names and message positions, never message text.

use serde_json::json;

use super::normalize::{contains_any, fold};
use super::{host_of, ContextMessage, Hit, Rule, RuleConfig, RuleContext};

pub const STAGE_NAMES: [&str; 3] = ["RAPPORT", "CHANNEL_MOVE", "PAYLOAD_REQUEST"];

// All lists are matched against `normalize::fold`ed text (lowercase, look-alikes and invisible
// characters removed) with word boundaries on ASCII edges. Keep entries lowercase.

const RAPPORT: &[&str] = &[
    "came across your",
    "impressed",
    "your background",
    "your experience",
    "great profile",
    "love your work",
    "reaching out",
    "great opportunity",
    "job opportunity",
    "open position",
    "recruiter",
    "headhunter",
    "hiring manager",
    "we are hiring",
    "remote role",
    "프로필을 보고",
    "인상 깊",
    "인상깊",
    "연락드",
    "제안드",
    "좋은 기회",
    "스카우트",
    "스카웃",
    "경력을 보고",
    "채용",
    "리크루터",
    "헤드헌터",
    "이직",
    "포지션",
];

/// Named messengers and deep links to them. Generic phrases such as "move to" or "switch to" are
/// not listed: on their own they are ordinary office talk.
const CHANNEL: &[&str] = &[
    "telegram",
    "whatsapp",
    "whats app",
    "discord",
    "wechat",
    "skype",
    "viber",
    "wickr",
    "threema",
    "signal app",
    "on signal",
    "via signal",
    "to signal",
    "kakaotalk",
    "line app",
    "line id",
    "t.me/",
    "wa.me/",
    "discord.gg/",
    "signal.me/",
    "join.skype.com",
    "카톡",
    "카카오톡",
    "텔레그램",
    "디스코드",
    "위챗",
    "메신저",
    "오픈채팅",
    "오픈 채팅",
];

/// Requests that are dangerous by themselves: running fetched code, executables, scripts,
/// archives, code-hosting links, or pasting commands into a shell.
const PAYLOAD_STRONG: &[&str] = &[
    "git clone",
    "clone the repo",
    "clone this repo",
    "clone the repository",
    "clone this repository",
    "clone my repo",
    "clone my repository",
    "build script",
    "run the attached",
    "open the attached",
    "install the attached",
    "npm install",
    "npm i",
    "npm start",
    "npm run",
    "yarn install",
    "yarn start",
    "pnpm install",
    "pip install",
    "cargo run",
    "go run",
    "docker run",
    "docker compose",
    "docker-compose",
    "package.json",
    "powershell",
    "chmod +x",
    "curl ",
    "| sh",
    "| bash",
    "paste this",
    "paste the command",
    "your terminal",
    "open a terminal",
    "open terminal",
    "command prompt",
    "installer",
    "setup file",
    ".zip",
    ".rar",
    ".7z",
    ".exe",
    ".msi",
    ".dmg",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".lnk",
    ".scr",
    ".iso",
    ".jar",
    ".apk",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "codeberg.org",
    "압축",
    "터미널",
    "명령어를 붙여",
    "명령어 붙여",
    "실행 파일",
    "실행파일",
    "깃 클론",
];

/// Everyday words that only count as a payload request when the same message carries a link to an
/// unfamiliar host (see [`has_untrusted_link`]).
const PAYLOAD_WEAK: &[&str] = &[
    "download",
    "downloading",
    "install",
    "installing",
    "execute",
    "run the",
    "run this",
    "run it",
    "coding test",
    "take-home",
    "assessment",
    "코딩 테스트",
    "코딩테스트",
    "과제",
    "설치",
    "다운로드",
    "실행해",
];

/// Hosts whose links are routine in genuine hiring and scheduling conversations.
pub(super) const TRUSTED_HOSTS: &[&str] = &[
    "linkedin.com",
    "lnkd.in",
    "indeed.com",
    "glassdoor.com",
    "greenhouse.io",
    "lever.co",
    "workable.com",
    "ashbyhq.com",
    "wanted.co.kr",
    "saramin.co.kr",
    "jobkorea.co.kr",
    "zoom.us",
    "teams.microsoft.com",
    "meet.google.com",
    "calendly.com",
    "hackerrank.com",
    "codility.com",
    "codesignal.com",
    "coderpad.io",
    "leetcode.com",
    "programmers.co.kr",
];

const SHORTENERS: &[&str] = &[
    "bit.ly/",
    "tinyurl.com/",
    "t.co/",
    "rb.gy/",
    "cutt.ly/",
    "is.gd/",
    "goo.gl/",
    "ow.ly/",
];

fn host_is_trusted(host: &str) -> bool {
    TRUSTED_HOSTS
        .iter()
        .any(|t| host == *t || host.ends_with(&format!(".{t}")))
}

/// True if the (folded) text links to a host that is not on the trusted list, or uses a URL
/// shortener that hides the destination.
fn has_untrusted_link(folded: &str) -> bool {
    folded.split_whitespace().any(|raw| {
        let tok = raw.trim_matches(|c: char| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ',' | ';' | '.' | '!' | '?'
            )
        });
        if SHORTENERS.iter().any(|s| {
            tok.starts_with(s) || tok.contains(&format!("//{s}")) || tok.contains(&format!(".{s}"))
        }) {
            return true;
        }
        (tok.contains("://") || tok.starts_with("www."))
            && host_of(tok).is_some_and(|h| !host_is_trusted(&h))
    })
}

fn is_payload(folded: &str) -> bool {
    contains_any(folded, PAYLOAD_STRONG)
        || (contains_any(folded, PAYLOAD_WEAK) && has_untrusted_link(folded))
}

/// Which stages (index 0..3) a message body touches.
pub fn stages_of(body: &str) -> [bool; 3] {
    let t = fold(body);
    [
        contains_any(&t, RAPPORT),
        contains_any(&t, CHANNEL),
        is_payload(&t),
    ]
}

/// Longest chain of strictly increasing stages (1..=3) over the inbound messages, ending at each
/// stage. Returns `(stage, message_index)` pairs. Skipping stages is allowed; a single message may
/// advance several stages in order.
pub fn best_chain(messages: &[ContextMessage]) -> Vec<(u8, usize)> {
    let mut chains: [Vec<(u8, usize)>; 3] = Default::default();
    for (i, m) in messages.iter().enumerate().filter(|(_, m)| m.inbound) {
        let present = stages_of(&m.body);
        for s in 0..3usize {
            if !present[s] {
                continue;
            }
            let prev = chains[..s]
                .iter()
                .max_by_key(|c| c.len())
                .cloned()
                .unwrap_or_default();
            if prev.len() + 1 > chains[s].len() {
                let mut next = prev;
                next.push((s as u8 + 1, i));
                chains[s] = next;
            }
        }
    }
    // Only a chain that ends in a payload request is an attack shape.
    chains[2].clone()
}

pub struct GroomingSequence;

impl Rule for GroomingSequence {
    fn code(&self) -> &'static str {
        "SEQ_GROOMING_TO_PAYLOAD"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let min = cfg.param_i64("min_stages", 3).clamp(2, 3) as usize;
        let chain = best_chain(ctx.messages);
        (chain.len() >= min).then(|| {
            let names: Vec<&str> = chain
                .iter()
                .map(|(s, _)| STAGE_NAMES[*s as usize - 1])
                .collect();
            Hit {
                explanation: format!(
                    "대화 흐름이 단계 순서와 일치: {}",
                    chain
                        .iter()
                        .map(|(s, _)| match s {
                            1 => "친밀감 형성",
                            2 => "채널 이동",
                            _ => "파일/링크 요청",
                        })
                        .collect::<Vec<_>>()
                        .join(" → ")
                ),
                evidence: json!({
                    "stages": names,
                    "message_positions": chain.iter().map(|(_, i)| i + 1).collect::<Vec<_>>(),
                }),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inbound(body: &str) -> ContextMessage {
        ContextMessage {
            inbound: true,
            body: body.into(),
        }
    }

    #[test]
    fn full_script_is_detected_in_order() {
        let msgs = vec![
            inbound("Hi, I came across your profile and was impressed"),
            inbound("Can we continue on Telegram? It is easier"),
            inbound("Please git clone https://github.com/x/test and run it"),
        ];
        let chain = best_chain(&msgs);
        assert_eq!(chain.iter().map(|c| c.0).collect::<Vec<_>>(), vec![1, 2, 3]);
    }

    #[test]
    fn order_matters_and_outbound_is_ignored() {
        // payload first, rapport after: no chain of length 2 ending in payload
        let reversed = vec![
            inbound("please download the zip"),
            inbound("I am impressed by your background"),
        ];
        assert!(best_chain(&reversed).len() < 2);

        let mut mine = inbound("telegram? and git clone it");
        mine.inbound = false;
        assert!(best_chain(&[mine]).is_empty());
    }

    #[test]
    fn early_channel_move_does_not_hide_the_full_chain() {
        let msgs = vec![
            inbound("add me on telegram"),
            inbound("sorry, I was reaching out because I am impressed by your experience"),
            inbound("here is the task: npm install and run it"),
        ];
        // channel→payload (2) and rapport→payload (2) tie; the DP must not do worse than 2
        assert!(best_chain(&msgs).len() >= 2);
    }

    #[test]
    fn plain_chat_is_quiet() {
        let msgs = vec![
            inbound("Thanks, see you at the meeting tomorrow"),
            inbound("Lunch at noon?"),
        ];
        assert!(best_chain(&msgs).is_empty());
    }
}
