use super::*;
use serde_json::json;

fn bootstrap() -> Bootstrap {
    Bootstrap::parse(&json!({
        "services": [
            [["com", "net"], ["http://rdap.example/com/", "https://rdap.example/com/v1/"]],
            [["kr"], ["https://rdap.kr.example/"]],
            [["onlyhttp"], ["http://plain.example/"]],
        ]
    }))
    .unwrap()
}

#[test]
fn bootstrap_picks_the_tld_service_and_prefers_https() {
    let b = bootstrap();
    assert_eq!(
        b.base_for("acme.com", true),
        Some("https://rdap.example/com/v1/")
    );
    assert_eq!(
        b.base_for("acme.co.kr", true),
        Some("https://rdap.kr.example/")
    );
    assert_eq!(b.base_for("acme.onlyhttp", true), None);
    assert_eq!(
        b.base_for("acme.onlyhttp", false),
        Some("http://plain.example/")
    );
    assert_eq!(b.base_for("acme.xyz", false), None);
}

#[test]
fn registration_date_is_read_from_events() {
    let v = json!({ "objectClassName": "domain", "events": [
        { "eventAction": "last changed", "eventDate": "2024-01-02T00:00:00Z" },
        { "eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z" },
    ]});
    assert_eq!(
        registration_date(&v).map(|d| d.to_rfc3339()),
        Some("1997-09-15T04:00:00+00:00".to_string())
    );
    assert_eq!(registration_date(&json!({ "events": [] })), None);
    assert_eq!(registration_date(&json!({})), None);
}

/// Manual check against the real IANA bootstrap and registries:
/// `cargo test real_registries -- --ignored --nocapture`
#[tokio::test]
#[ignore = "needs internet access"]
async fn real_registries_answer() {
    use chrono::Datelike;
    let c = Checker::new(DEFAULT_BOOTSTRAP_URL);
    for d in ["google.com", "naver.com", "example.org"] {
        let r = c.lookup(d).await;
        println!("{d}: {r:?}");
        assert!(matches!(r, Lookup::Registered(_)), "{d}: {r:?}");
    }
    match c.lookup("google.com").await {
        Lookup::Registered(Some(at)) => assert!(at.year() < 2000, "{at}"),
        other => panic!("google.com: {other:?}"),
    }
    let missing = "persona-guard-unregistered-7f3a9c2e.com";
    let r = c.lookup(missing).await;
    println!("{missing}: {r:?}");
    assert_eq!(r, Lookup::NotFound);
    let kr = c.lookup("naver.co.kr").await;
    println!("naver.co.kr: {kr:?}");
}

#[test]
fn only_publicly_routable_addresses_count_as_public() {
    let refused = [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "127.0.0.1",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.169.254", // cloud metadata
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.8",
        "192.0.2.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.7",
        "203.0.113.9",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd12:3456::1",
        "ff02::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1",
        "64:ff9b::a00:1",      // NAT64 wrapping 10.0.0.1
        "64:ff9b:1::a00:1",    // local-use NAT64
        "2002:a9fe:a9fe::1",   // 6to4 wrapping 169.254.169.254
        "2001:0:a9fe:a9fe::1", // Teredo
        "fec0::1",
        "100::1",
    ];
    for ip in refused {
        assert!(!is_public(ip.parse().unwrap()), "{ip} must be refused");
    }
    let allowed = [
        "8.8.8.8",
        "1.1.1.1",
        "172.32.0.1",
        "100.128.0.1",
        "192.0.1.1",
        "198.20.0.1",
        "104.18.24.232",
        "2001:4860:4860::8888",
        "2606:4700::6810:18e8",
        "::ffff:8.8.8.8",
        "64:ff9b::808:808", // NAT64 wrapping 8.8.8.8
    ];
    for ip in allowed {
        assert!(is_public(ip.parse().unwrap()), "{ip} must be allowed");
    }
}

#[test]
fn service_and_redirect_urls_must_be_plain_https_domains() {
    let ok = |u: &str| url_allowed(&Url::parse(u).unwrap(), true);
    assert!(ok("https://rdap.verisign.com/com/v1/"));
    assert!(ok("https://rdap.example:443/")); // default port is fine
    for bad in [
        "http://rdap.example/",
        "https://10.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/",
        "https://localhost/",
        "https://rdap.localhost/",
        "https://intranet/",
        "https://user:pw@rdap.example/",
        "https://rdap.example:8443/",
        "ftp://rdap.example/",
    ] {
        assert!(!ok(bad), "{bad} must be refused");
    }
    // the test checker is lenient on purpose (local fake registry over http)
    assert!(url_allowed(
        &Url::parse("http://127.0.0.1:9/x").unwrap(),
        false
    ));
}

#[tokio::test]
async fn the_production_checker_never_connects_to_a_local_address() {
    // `localhost` resolves locally, so this needs no network: the resolver must refuse it,
    // whatever port or path, before any connection is attempted.
    assert!(resolve_public("localhost".into())
        .await
        .err()
        .is_some_and(|e| e.to_string().contains(NON_PUBLIC)));

    let checker = Checker::new("https://localhost/rdap/dns.json");
    match checker.lookup("acme.com").await {
        Lookup::Unknown(reason) => {
            assert!(reason.contains("refused"), "unexpected reason: {reason}")
        }
        other => panic!("must not decide anything from a local address: {other:?}"),
    }
}

#[tokio::test]
async fn relay_mode_asks_only_the_relay_and_maps_its_answers() {
    use axum::{extract::Path, http::StatusCode, response::IntoResponse, routing::get, Json};

    let app = axum::Router::new().route(
        "/rdap/domain/{domain}",
        get(|Path(d): Path<String>| async move {
            match d.as_str() {
                "old.com" => Json(json!({ "objectClassName": "domain",
                    "events": [{ "eventAction": "registration",
                                 "eventDate": "2000-01-02T00:00:00Z" }] }))
                .into_response(),
                "gone.com" => StatusCode::NOT_FOUND.into_response(),
                // a relay must never be able to send the app elsewhere
                "moved.com" => {
                    (StatusCode::FOUND, [("location", "/rdap/domain/old.com")]).into_response()
                }
                _ => StatusCode::BAD_GATEWAY.into_response(),
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/rdap", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let c = Checker::via_relay(base);
    let at = DateTime::parse_from_rfc3339("2000-01-02T00:00:00Z").unwrap();
    assert_eq!(
        c.lookup("old.com").await,
        Lookup::Registered(Some(at.with_timezone(&Utc)))
    );
    assert_eq!(c.lookup("gone.com").await, Lookup::NotFound);
    assert_eq!(
        c.lookup("down.com").await,
        Lookup::Unknown("relay http 502".into())
    );
    assert_eq!(
        c.lookup("moved.com").await,
        Lookup::Unknown("relay http 302".into())
    );
    // report input never shapes the request beyond a domain name
    assert!(matches!(c.lookup("../admin").await, Lookup::Unknown(_)));
}

#[test]
fn relay_url_must_be_a_plain_http_url() {
    for ok in ["http://rdap-relay:8080", "https://relay.internal/rdap/"] {
        assert!(relay_url_ok(ok).is_some(), "{ok}");
    }
    for bad in [
        "rdap-relay:8080",
        "ftp://relay/",
        "http://user:pw@relay/",
        "http://relay/?x=1",
        "http://relay/#f",
    ] {
        assert!(relay_url_ok(bad).is_none(), "{bad}");
    }
}

#[test]
fn request_url_contains_nothing_but_the_domain() {
    let u = rdap_url("https://rdap.example/com/v1", "acme.com").unwrap();
    assert_eq!(u.as_str(), "https://rdap.example/com/v1/domain/acme.com");
    let u = rdap_url("https://rdap.example/com/v1/", "xn--cme-8cd.com").unwrap();
    assert_eq!(
        u.as_str(),
        "https://rdap.example/com/v1/domain/xn--cme-8cd.com"
    );
    for bad in [
        "",
        "acme",
        "../admin.com",
        "acme.com/x",
        "acme.com?q=1",
        "a b.com",
        "ACME.com",
    ] {
        assert!(rdap_url("https://rdap.example/", bad).is_none(), "{bad}");
    }
}

#[tokio::test]
async fn oversized_registry_response_is_rejected_without_buffering_all_of_it() {
    use axum::{body::Body, routing::get};

    let big = "x".repeat(MAX_BODY + 4096);
    let app = axum::Router::new().route(
        "/dns.json",
        get(move || {
            let big = big.clone();
            async move { Body::from(big) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/dns.json", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let c = Checker::insecure_for_tests(url);
    assert_eq!(
        c.lookup("example.com").await,
        Lookup::Unknown("response too large".into())
    );
}
