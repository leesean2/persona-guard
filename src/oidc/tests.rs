use super::testkit::{jwks, EcKey};
use super::*;
use serde_json::json;

const ISS: &str = "https://sso.example.test";
const AUD: &str = "persona-guard";

// Independent known answers, produced with `openssl` (not with this code or ring):
// an RS256 token and an ES256 token over the same claims, and the matching public keys.
const KAT_CLAIMS_SUB: &str = "kat-user-1";
const RS_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImthdC1yc2EifQ.eyJpc3MiOiJodHRwczovL3Nzby5leGFtcGxlLnRlc3QiLCJhdWQiOiJwZXJzb25hLWd1YXJkIiwic3ViIjoia2F0LXVzZXItMSIsImV4cCI6NDEwMjQ0NDgwMCwiZW1haWwiOiJrYXRAZXhhbXBsZS50ZXN0In0.aPP1yJ-OhjaagDDbZObReumNGXLFumvVLQ3r5LV160v-LL4Oc5cFvm5ybXUMzdfDI1cgtbuX69d2Gb8VPv_tL-DRdFTT6LG752avW9ERjcyr8remC9ihJf9WsUbuGiTTrlFVIm6ku64xVIt_DkQy1UM3dYdrdSqzVW0HmZv4HcFxs0OsYBfksnpoQQmupdjzF1WTvhqhc_IdQ8uhqB6KmsFukQguoGhQNSbpqNGoKQRgHLmb6hdK0elvV05ueMZoA7K0AjkPj1wo2WuDr6T9RZOSti49i_q6WtM1DSpORSRPjse2UiCpCaWaYjQDM2xdgR2FRYboW6fmfBRhFS9SFQ";
const RS_N: &str = "xnnbNnpWLGRRpaCXqZa9_nzFfjjPL8fM-3rcA4THYyHmOOqmOo5u1k1cT6fDQeW3lW7Rl3phqGnbhNsns9pBnJKKtjsI-h_RXrnidoHbdchpWFu2yHKRsCRtz9FD1pbOoHxwzGCx7JcGPLRWKj8t6wNQNCMt7rnMBJ-Zb8GDMB4ssjZysWZkIQByuENmnOPTlInr1xqEOe-FJ3civIPvWPgmODMXR2Fen3vcrhg4rEM7N8tfYp0k9Vh9AgLyX7BeCUfJLZ4mSMeqGVW01xuKz3KZ3Vm0eJipywukKrBIrQjITbWNNg-q-roJvYC77mFZv0Qr9_C7NtgqZWryW0o_sQ";
const ES_TOKEN: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImthdC1lYyJ9.eyJpc3MiOiJodHRwczovL3Nzby5leGFtcGxlLnRlc3QiLCJhdWQiOiJwZXJzb25hLWd1YXJkIiwic3ViIjoia2F0LXVzZXItMSIsImV4cCI6NDEwMjQ0NDgwMCwiZW1haWwiOiJrYXRAZXhhbXBsZS50ZXN0In0.W65ElIY3S95aixYD9LF1xZtwiP0Db_mTw-7BVTrd011j0N0-6yjRTWOgu4XOcmNOVAbmi-GDZegRL9UnKLPGcg";
const ES_X: &str = "H3ixtRgUGkvAtctwNeJyCDHHQFFTJMfvPNz9QaKPy4c";
const ES_Y: &str = "uQTyaxii20U37kfRNbyYOS-9F1J49_PANlRmGbcyW9s";

fn cfg() -> OidcConfig {
    OidcConfig {
        issuer: ISS.into(),
        audience: AUD.into(),
        // nothing listens here: a refetch (unknown kid) fails at once instead of hitting DNS
        jwks_url: Some("http://127.0.0.1:9/jwks".into()),
        role_claim: "roles".into(),
        admin_roles: vec!["pg-admins".into()],
        analyst_roles: vec!["pg-analysts".into()],
        leeway_secs: 5,
        ca_file: None,
    }
}

fn future() -> u64 {
    (chrono::Utc::now().timestamp() + 3600) as u64
}

fn claims(extra: Value) -> Value {
    let mut c = json!({ "iss": ISS, "aud": AUD, "sub": "alice", "exp": future() });
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

async fn oidc_with(keys: &[Value]) -> Oidc {
    let o = Oidc::insecure_for_tests(cfg()).unwrap();
    o.seed(&jwks(keys)).await;
    o
}

fn kat_jwks() -> Value {
    jwks(&[
        json!({ "kty": "RSA", "kid": "kat-rsa", "use": "sig", "alg": "RS256", "n": RS_N, "e": "AQAB" }),
        json!({ "kty": "EC", "crv": "P-256", "kid": "kat-ec", "use": "sig", "alg": "ES256", "x": ES_X, "y": ES_Y }),
    ])
}

#[tokio::test]
async fn openssl_signed_rs256_and_es256_tokens_verify() {
    let o = Oidc::insecure_for_tests(cfg()).unwrap();
    o.seed(&kat_jwks()).await;
    for token in [RS_TOKEN, ES_TOKEN] {
        let c = o
            .verify(token)
            .await
            .expect("independent token must verify");
        assert_eq!(c.role, Role::Member);
        assert_eq!(c.email.as_deref(), Some("kat@example.test"));
        assert_eq!(c.sub, subject_uuid(ISS, KAT_CLAIMS_SUB));
    }
}

#[tokio::test]
async fn tampering_and_key_confusion_are_rejected() {
    let o = Oidc::insecure_for_tests(cfg()).unwrap();
    o.seed(&kat_jwks()).await;
    for token in [RS_TOKEN, ES_TOKEN] {
        // flip the first signature character
        let (head, sig) = token.rsplit_once('.').unwrap();
        let flipped = format!(
            "{head}.{}{}",
            if sig.starts_with('A') { 'B' } else { 'A' },
            &sig[1..]
        );
        assert!(o.verify(&flipped).await.is_err());
        // swap in another payload under the old signature
        let parts: Vec<&str> = token.split('.').collect();
        let other = EcKey::generate("x").token(&claims(json!({ "sub": "mallory" })));
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            other.split('.').nth(1).unwrap(),
            parts[2]
        );
        assert!(o.verify(&forged).await.is_err());
    }
}

#[tokio::test]
async fn claims_are_validated() {
    let key = EcKey::generate("k1");
    let o = oidc_with(&[key.jwk()]).await;
    assert!(o.verify(&key.token(&claims(json!({})))).await.is_ok());
    for (why, extra) in [
        ("wrong audience", json!({ "aud": "someone-else" })),
        ("wrong issuer", json!({ "iss": "https://evil.example" })),
        (
            "issuer with trailing slash",
            json!({ "iss": "https://sso.example.test/" }),
        ),
        ("expired", json!({ "exp": 1000u64 })),
        ("not yet valid", json!({ "nbf": future() })),
        ("no subject", json!({ "sub": "" })),
    ] {
        assert!(o.verify(&key.token(&claims(extra))).await.is_err(), "{why}");
    }
    // missing exp / aud / iss are refused even though the signature is valid
    for missing in ["exp", "aud", "iss", "sub"] {
        let mut c = claims(json!({}));
        c.as_object_mut().unwrap().remove(missing);
        assert!(o.verify(&key.token(&c)).await.is_err(), "missing {missing}");
    }
    // audience as an array containing ours is fine
    assert!(o
        .verify(&key.token(&claims(json!({ "aud": [AUD, "other"] }))))
        .await
        .is_ok());
}

#[tokio::test]
async fn only_the_allowed_algorithms_and_known_keys_are_accepted() {
    let key = EcKey::generate("k1");
    let o = oidc_with(&[key.jwk()]).await;
    let c = claims(json!({}));
    // unknown kid, wrong declared algorithm, alg=none, HS256 with the public key as secret
    let unknown_kid = key.token_with_header(json!({ "alg": "ES256", "kid": "nope" }), &c);
    assert!(o.verify(&unknown_kid).await.is_err());
    let as_rs256 = key.token_with_header(json!({ "alg": "RS256", "kid": "k1" }), &c);
    assert!(o.verify(&as_rs256).await.is_err());
    let none = key.token_with_header(json!({ "alg": "none", "kid": "k1" }), &c);
    assert!(o.verify(&none).await.is_err());
    let hs = key.token_with_header(json!({ "alg": "HS256", "kid": "k1" }), &c);
    assert!(o.verify(&hs).await.is_err());
    // header-supplied key locations are never followed
    let evil = key.token_with_header(
        json!({ "alg": "ES256", "kid": "k1", "jku": "https://evil.example/jwks", "jwk": key.jwk() }),
        &c,
    );
    assert!(
        o.verify(&evil).await.is_ok(),
        "ignored, not rejected: the configured key signed it"
    );
    let other = EcKey::generate("k1");
    let signed_by_other = other.token_with_header(
        json!({ "alg": "ES256", "kid": "k1", "jwk": other.jwk() }),
        &c,
    );
    assert!(
        o.verify(&signed_by_other).await.is_err(),
        "a key embedded in the token header must not be trusted"
    );
}

#[test]
fn weak_and_unsuitable_keys_are_not_admitted() {
    let k = EcKey::generate("e").jwk();
    assert_eq!(parse_jwks(&jwks(std::slice::from_ref(&k))).len(), 1);
    // a 2048-bit modulus is the smallest that is admitted
    let rsa2048 = json!({ "kty": "RSA", "kid": "ok", "use": "sig", "alg": "RS256",
                          "n": testkit::b64u(&vec![0xC1; 256]), "e": "AQAB" });
    assert_eq!(parse_jwks(&jwks(&[rsa2048])).len(), 1);
    let mut enc = k.clone();
    enc["use"] = json!("enc");
    let mut wrong_alg = k.clone();
    wrong_alg["alg"] = json!("ES384");
    let p384 = json!({ "kty": "EC", "crv": "P-384", "kid": "p", "x": "AA", "y": "AA" });
    let short_x = json!({ "kty": "EC", "crv": "P-256", "kid": "s", "x": "AA", "y": "AA" });
    // Well-formed base64url, so only the size check can reject these: 1024 and 2040 bits.
    let rsa_n = |bytes: usize| testkit::b64u(&vec![0xC1; bytes]);
    let rsa1024 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                          "n": rsa_n(128), "e": "AQAB" });
    let rsa2040 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                         "n": rsa_n(255), "e": "AQAB" });
    let rsa16384 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                          "n": rsa_n(2048), "e": "AQAB" });
    let rsa_e1 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                        "n": rsa_n(256), "e": "AQ" });
    let rsa_e2 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                        "n": rsa_n(256), "e": "Ag" });
    let oct = json!({ "kty": "oct", "kid": "o", "k": "c2VjcmV0" });
    let garbage = json!("not a key");
    for bad in [
        enc, wrong_alg, p384, short_x, rsa1024, rsa2040, rsa16384, rsa_e1, rsa_e2, oct, garbage,
    ] {
        assert!(
            parse_jwks(&jwks(std::slice::from_ref(&bad))).is_empty(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn roles_come_from_the_configured_claim() {
    let key = EcKey::generate("k1");
    let o = oidc_with(&[key.jwk()]).await;
    let role = |extra: Value| {
        let (o, key) = (&o, &key);
        async move { o.verify(&key.token(&claims(extra))).await.unwrap().role }
    };
    assert_eq!(role(json!({})).await, Role::Member);
    assert_eq!(role(json!({ "roles": ["staff"] })).await, Role::Member);
    assert_eq!(
        role(json!({ "roles": ["staff", "pg-analysts"] })).await,
        Role::Analyst
    );
    assert_eq!(
        role(json!({ "roles": ["pg-analysts", "pg-admins"] })).await,
        Role::Admin
    );
    // names are matched exactly
    assert_eq!(role(json!({ "roles": ["PG-ADMINS"] })).await, Role::Member);
    // a string claim, split on commas and spaces
    assert_eq!(
        role(json!({ "roles": "staff, pg-admins" })).await,
        Role::Admin
    );
    // another claim name is ignored unless configured
    assert_eq!(role(json!({ "groups": ["pg-admins"] })).await, Role::Member);
}

#[test]
fn claim_paths_nested_and_url_style() {
    let c = json!({
        "realm_access": { "roles": ["a", "b"] },
        "resource_access": { "persona-guard": { "roles": ["c"] } },
        "https://example.test/roles": ["d"],
        "scalar": 5,
    });
    assert_eq!(claim_strings(&c, "realm_access.roles"), ["a", "b"]);
    assert_eq!(
        claim_strings(&c, "resource_access.persona-guard.roles"),
        ["c"]
    );
    assert_eq!(claim_strings(&c, "https://example.test/roles"), ["d"]);
    assert!(claim_strings(&c, "scalar").is_empty());
    assert!(claim_strings(&c, "missing.path").is_empty());
}

#[test]
fn subjects_map_to_stable_distinct_uuids() {
    let a = subject_uuid(ISS, "alice");
    assert_eq!(a, subject_uuid(ISS, "alice"));
    assert_ne!(a, subject_uuid(ISS, "bob"));
    assert_ne!(a, subject_uuid("https://other.example", "alice"));
    // a UUID subject is used as is
    let u = Uuid::new_v4();
    assert_eq!(subject_uuid(ISS, &u.to_string()), u);
    assert_eq!(a.get_version_num(), 8);
}

#[tokio::test]
async fn missing_kid_works_only_with_a_single_key() {
    let (k1, k2) = (EcKey::generate("k1"), EcKey::generate("k2"));
    let c = claims(json!({}));
    let no_kid = |k: &EcKey| k.token_with_header(json!({ "alg": "ES256" }), &c);
    let one = oidc_with(&[k1.jwk()]).await;
    assert!(one.verify(&no_kid(&k1)).await.is_ok());
    let two = oidc_with(&[k1.jwk(), k2.jwk()]).await;
    assert!(two.verify(&no_kid(&k1)).await.is_err());
}
