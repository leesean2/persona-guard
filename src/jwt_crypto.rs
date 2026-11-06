//! HS256-only crypto backend for `jsonwebtoken`.
//!
//! Since version 10, jsonwebtoken needs a crypto backend: either one of its `rust_crypto` /
//! `aws_lc_rs` features, or a [`CryptoProvider`] installed by the application. Tokens here are
//! HS256 with a shared secret (see `auth`), and nothing else is ever accepted, so the built-in
//! backends would only add code we do not want: `rust_crypto` builds the `rsa` crate (affected
//! by RUSTSEC-2023-0071 with no fixed release, so `cargo audit` would fail), and `aws_lc_rs`
//! builds a C library.
//!
//! This provider implements exactly HMAC-SHA256 with the RustCrypto `hmac`/`sha2` crates (already
//! in the build through sqlx), the same way jsonwebtoken's own `rust_crypto` backend does, with a
//! constant-time comparison (`Mac::verify_slice`). Every other algorithm is refused here as well
//! as by `Validation`, and JWK helpers are not supported.
//!
//! **Order matters:** jsonwebtoken fixes its process-wide provider the first time a token is
//! encoded or decoded. [`install`] must run before that; `auth::verify` and `main` call it, and
//! code that encodes tokens (tests) must call it first too.

use std::sync::Once;

// hmac 0.13: key construction (`new_from_slice`) lives on `KeyInit`.
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::crypto::{CryptoProvider, JwtSigner, JwtVerifier, KeyUtils};
use jsonwebtoken::errors::{ErrorKind, Result};
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey, EncodingKey};
use sha2::Sha256;
use signature::{Signer, Verifier};

type HmacSha256 = Hmac<Sha256>;

struct Hs256Signer(HmacSha256);

impl Signer<Vec<u8>> for Hs256Signer {
    fn try_sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, signature::Error> {
        let mut mac = self.0.clone();
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

impl JwtSigner for Hs256Signer {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HS256
    }
}

struct Hs256Verifier(HmacSha256);

impl Verifier<Vec<u8>> for Hs256Verifier {
    fn verify(&self, msg: &[u8], sig: &Vec<u8>) -> std::result::Result<(), signature::Error> {
        let mut mac = self.0.clone();
        mac.update(msg);
        // Constant-time comparison.
        mac.verify_slice(sig).map_err(|_| signature::Error::new())
    }
}

impl JwtVerifier for Hs256Verifier {
    fn algorithm(&self) -> Algorithm {
        Algorithm::HS256
    }
}

fn signer(alg: &Algorithm, key: &EncodingKey) -> Result<Box<dyn JwtSigner>> {
    if *alg != Algorithm::HS256 {
        return Err(ErrorKind::InvalidAlgorithm.into());
    }
    if key.family() != AlgorithmFamily::Hmac {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }
    let mac =
        HmacSha256::new_from_slice(key.as_bytes()).map_err(|_| ErrorKind::InvalidKeyFormat)?;
    Ok(Box::new(Hs256Signer(mac)))
}

fn verifier(alg: &Algorithm, key: &DecodingKey) -> Result<Box<dyn JwtVerifier>> {
    if *alg != Algorithm::HS256 {
        return Err(ErrorKind::InvalidAlgorithm.into());
    }
    if key.family() != AlgorithmFamily::Hmac {
        return Err(ErrorKind::InvalidKeyFormat.into());
    }
    let mac = HmacSha256::new_from_slice(key.try_get_as_bytes()?)
        .map_err(|_| ErrorKind::InvalidKeyFormat)?;
    Ok(Box::new(Hs256Verifier(mac)))
}

static PROVIDER: CryptoProvider = CryptoProvider {
    signer_factory: signer,
    verifier_factory: verifier,
    // JWKs are not used: tokens are verified with the shared secret only.
    key_utils: KeyUtils::new_unimplemented(),
};

/// Installs the HS256 provider as jsonwebtoken's process-wide backend. Idempotent.
///
/// Panics if jsonwebtoken already fixed a different provider, which happens only when a token
/// was encoded or decoded before this call: failing loudly beats every token check panicking.
pub fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        if let Err(existing) = PROVIDER.install_default() {
            assert!(
                std::ptr::eq(existing, &PROVIDER),
                "jsonwebtoken fixed another CryptoProvider before persona-guard's HS256 provider \
                 was installed; call jwt_crypto::install() before encoding or decoding any token"
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{decode, encode, Header, Validation};
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct C {
        sub: String,
        exp: usize,
    }

    fn claims() -> C {
        C {
            sub: "x".into(),
            exp: (chrono::Utc::now().timestamp() + 600) as usize,
        }
    }

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn hs256_round_trips_and_matches_the_standard_signature() {
        install();
        install(); // idempotent
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims(),
            &EncodingKey::from_secret(SECRET),
        )
        .unwrap();
        let back = decode::<C>(
            &token,
            &DecodingKey::from_secret(SECRET),
            &Validation::new(Algorithm::HS256),
        )
        .unwrap();
        assert_eq!(back.claims, claims());

        // Known-answer check against an independent HMAC-SHA256 of the same signing input, so the
        // provider cannot be "consistent with itself" but wrong.
        let (signing_input, sig) = token.rsplit_once('.').unwrap();
        let mut mac = HmacSha256::new_from_slice(SECRET).unwrap();
        mac.update(signing_input.as_bytes());
        let expected = mac.finalize().into_bytes();
        use base64_check::decode_url_no_pad;
        assert_eq!(decode_url_no_pad(sig), expected.to_vec());
    }

    #[test]
    fn tampered_wrong_key_and_other_algorithms_are_rejected() {
        install();
        let token = encode(
            &Header::new(Algorithm::HS256),
            &claims(),
            &EncodingKey::from_secret(SECRET),
        )
        .unwrap();
        let v = Validation::new(Algorithm::HS256);

        // another secret
        assert!(decode::<C>(
            &token,
            &DecodingKey::from_secret(b"another secret, 32 bytes long!!!"),
            &v
        )
        .is_err());
        // one flipped signature character (the first one: the last base64 character partly
        // encodes padding bits, which a decoder may ignore)
        let (head, sig) = token.rsplit_once('.').unwrap();
        let first = sig.chars().next().unwrap();
        let bad = format!(
            "{head}.{}{}",
            if first == 'A' { 'B' } else { 'A' },
            &sig[1..]
        );
        assert!(decode::<C>(&bad, &DecodingKey::from_secret(SECRET), &v).is_err());
        // payload swapped under the old signature
        let parts: Vec<&str> = token.split('.').collect();
        let other = encode(
            &Header::new(Algorithm::HS256),
            &C {
                sub: "admin".into(),
                exp: claims().exp,
            },
            &EncodingKey::from_secret(b"k"),
        )
        .unwrap();
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            other.split('.').nth(1).unwrap(),
            parts[2]
        );
        assert!(decode::<C>(&forged, &DecodingKey::from_secret(SECRET), &v).is_err());

        // the provider itself refuses anything but HS256, independent of Validation
        assert!(signer(&Algorithm::HS384, &EncodingKey::from_secret(SECRET)).is_err());
        assert!(verifier(&Algorithm::RS256, &DecodingKey::from_secret(SECRET)).is_err());
        assert!(encode(
            &Header::new(Algorithm::HS512),
            &claims(),
            &EncodingKey::from_secret(SECRET)
        )
        .is_err());
    }

    /// Minimal base64url (no padding) decoder for the known-answer test, so the check does not
    /// rely on jsonwebtoken's own encoding.
    mod base64_check {
        pub fn decode_url_no_pad(s: &str) -> Vec<u8> {
            let val = |c: u8| -> u32 {
                match c {
                    b'A'..=b'Z' => (c - b'A') as u32,
                    b'a'..=b'z' => (c - b'a' + 26) as u32,
                    b'0'..=b'9' => (c - b'0' + 52) as u32,
                    b'-' => 62,
                    b'_' => 63,
                    _ => panic!("not base64url"),
                }
            };
            let bytes = s.as_bytes();
            let mut out = Vec::new();
            for chunk in bytes.chunks(4) {
                let mut acc = 0u32;
                for (i, &c) in chunk.iter().enumerate() {
                    acc |= val(c) << (18 - 6 * i);
                }
                let n = chunk.len() * 6 / 8;
                for i in 0..n {
                    out.push((acc >> (16 - 8 * i)) as u8);
                }
            }
            out
        }
    }
}
