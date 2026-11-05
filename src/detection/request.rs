use serde_json::json;

use super::{host_of, Hit, Rule, RuleConfig, RuleContext};
use crate::domain::RequestType;

const CODE_HOSTS: &[&str] = &["github.com", "gitlab.com", "bitbucket.org", "codeberg.org"];

fn asked(ctx: &RuleContext<'_>, t: RequestType) -> bool {
    ctx.request_types.contains(&t)
}

pub struct FileInstall;

impl Rule for FileInstall {
    fn code(&self) -> &'static str {
        "REQ_FILE_INSTALL"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        let asked_to_install = asked(ctx, RequestType::FileInstall);
        (asked_to_install || ctx.attachments_received).then(|| Hit {
            explanation: "설치/실행 파일 요청 또는 첨부 파일 수신".to_string(),
            evidence: json!({
                "asked_to_install": asked_to_install,
                "attachments_received": ctx.attachments_received,
            }),
        })
    }
}

pub struct CodingTestExternal;

impl Rule for CodingTestExternal {
    fn code(&self) -> &'static str {
        "REQ_CODING_TEST_EXTERNAL"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        if !asked(ctx, RequestType::CodingTest) {
            return None;
        }
        let repos: Vec<&String> = ctx
            .urls
            .iter()
            .filter(|u| {
                host_of(u).is_some_and(|h| {
                    CODE_HOSTS
                        .iter()
                        .any(|c| h == *c || h.ends_with(&format!(".{c}")))
                })
            })
            .collect();
        Some(Hit {
            explanation: "외부 저장소를 받아 실행하는 코딩 테스트 요청 포함".to_string(),
            evidence: json!({ "code_host_urls": repos }),
        })
    }
}

pub struct ChannelMove;

impl Rule for ChannelMove {
    fn code(&self) -> &'static str {
        "REQ_CHANNEL_MOVE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        asked(ctx, RequestType::ChannelMove).then(|| Hit {
            explanation: "비공식 메신저로 대화 이동을 유도".to_string(),
            evidence: json!({}),
        })
    }
}

pub struct VideoAvoid;

impl Rule for VideoAvoid {
    fn code(&self) -> &'static str {
        "REQ_VIDEO_AVOID"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        asked(ctx, RequestType::VideoCallAvoid).then(|| Hit {
            explanation: "영상 통화를 반복적으로 회피".to_string(),
            evidence: json!({}),
        })
    }
}
