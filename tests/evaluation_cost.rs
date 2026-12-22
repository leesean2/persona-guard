//! The cost of one evaluation must stay bounded: whoever files a report or asks for a pre-check
//! chooses how many links it holds, and the evaluation runs on the thread that serves requests.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use persona_guard::detection::{DomainChecks, Engine, IocSet, RuleContext};
use persona_guard::domain::SnapshotInput;

#[test]
fn many_links_against_a_long_indicator_list_stay_cheap() {
    let mut iocs = IocSet::default();
    iocs.domains
        .extend((0..5000).map(|i| format!("evil{i:04}.com")));
    // Thousands of harmless links around one near copy of an indicator.
    let mut urls: Vec<String> = (0..5000).map(|i| format!("https://a{i:05}b.co")).collect();
    urls.push("https://evil0042-login.net/x".into());
    let (snapshot, checks) = (SnapshotInput::default(), DomainChecks::new());
    let engine = Engine::new(&HashMap::new());

    let t0 = Instant::now();
    let eval = engine.evaluate(&RuleContext {
        now: chrono::Utc::now(),
        contact_at: None,
        handle: "someone",
        snapshot: &snapshot,
        request_types: &[],
        attachments_received: false,
        urls: &urls,
        iocs: &iocs,
        image_hash_seen_elsewhere: false,
        messages: &[],
        template_reuse_accounts: 0,
        domain_checks: &checks,
    });
    let took = t0.elapsed();

    assert!(
        eval.signals
            .iter()
            .any(|s| s.rule == "IOC_DOMAIN_LOOKALIKE"),
        "the near copy is still found among the padding"
    );
    // Comparing every link with every indicator took 29 s in an optimized build (minutes in this
    // one); the limit leaves room for a slow, busy machine.
    assert!(took < Duration::from_secs(20), "{took:?}");
}
