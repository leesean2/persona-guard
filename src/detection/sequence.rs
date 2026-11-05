//! Contact-sequence analysis: rapport building → move to another channel → ask for a file/link.
//!
//! Each stage on its own is common in honest conversations; the *ordered* combination is what
//! social-engineering scripts look like. Only inbound messages are considered, and the evidence
//! records stage names and message positions, never message text.

use serde_json::json;

use super::{ContextMessage, Hit, Rule, RuleConfig, RuleContext};

pub const STAGE_NAMES: [&str; 3] = ["RAPPORT", "CHANNEL_MOVE", "PAYLOAD_REQUEST"];

const RAPPORT: &[&str] = &[
    "came across your", "impressed", "your background", "your experience", "great profile",
    "love your work", "reaching out", "great opportunity", "프로필을 보고", "인상 깊", "인상깊",
    "연락드", "제안드", "좋은 기회", "스카우트", "스카웃", "경력을 보고",
];
const CHANNEL: &[&str] = &[
    "telegram", "whatsapp", "signal app", "discord", "wechat", "skype", "move to", "continue on",
    "switch to", "카톡", "카카오톡", "텔레그램", "디스코드", "메신저", "옮겨",
];
const PAYLOAD: &[&str] = &[
    "git clone", "clone the", "clone this", "github.com", "gitlab.com", "bitbucket.org",
    "npm install", "pip install", "download", "install", "run the", "run this", "execute",
    ".zip", ".exe", ".msi", ".dmg", "docker", "코딩 테스트", "코딩테스트", "과제", "설치",
    "다운로드", "실행해", "압축",
];

/// Which stages (index 0..3) a message body touches.
pub fn stages_of(body: &str) -> [bool; 3] {
    let b = body.to_lowercase();
    let hit = |words: &[&str]| words.iter().any(|w| b.contains(w));
    [hit(RAPPORT), hit(CHANNEL), hit(PAYLOAD)]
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
            let prev = chains[..s].iter().max_by_key(|c| c.len()).cloned().unwrap_or_default();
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
            let names: Vec<&str> = chain.iter().map(|(s, _)| STAGE_NAMES[*s as usize - 1]).collect();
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
        ContextMessage { inbound: true, body: body.into() }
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
        let reversed = vec![inbound("please download the zip"), inbound("I am impressed by your background")];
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
        let msgs = vec![inbound("Thanks, see you at the meeting tomorrow"), inbound("Lunch at noon?")];
        assert!(best_chain(&msgs).is_empty());
    }
}
