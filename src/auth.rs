use axum::{
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts},
};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{domain::Role, error::AppError, AppState};

/// Claims issued by the company SSO / identity provider (HS256 shared secret in the MVP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: Uuid,
    pub role: Role,
    pub exp: usize,
    /// Optional profile claims, used only to fill the `users` row on first sight (see `provision`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

pub fn verify(token: &str, secret: &str) -> Result<Claims, AppError> {
    crate::jwt_crypto::install();
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::new(Algorithm::HS256),
    )
    .map(|d| d.claims)
    .map_err(|_| AppError::Unauthorized)
}

/// Extractor: rejects the request with 401 unless a valid bearer token is present.
pub struct Auth(pub Claims);

// axum 0.8: the extractor traits use native `async fn`, no `#[async_trait]`.
impl FromRequestParts<AppState> for Auth {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(AppError::Unauthorized)?;
        let claims = verify(token, &state.jwt_secret)?;
        crate::provision::ensure(state, &claims).await?;
        Ok(Auth(claims))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    fn token(role: Role, exp: usize, secret: &str) -> String {
        crate::jwt_crypto::install();
        encode(
            &Header::default(),
            &Claims {
                sub: Uuid::new_v4(),
                role,
                exp,
                email: None,
                name: None,
            },
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn far_future() -> usize {
        (chrono::Utc::now().timestamp() + 3600) as usize
    }

    #[test]
    fn valid_token_round_trips() {
        let c = verify(&token(Role::Analyst, far_future(), SECRET), SECRET).unwrap();
        assert_eq!(c.role, Role::Analyst);
    }

    #[test]
    fn wrong_secret_and_expired_tokens_are_rejected() {
        assert!(verify(
            &token(
                Role::Admin,
                far_future(),
                "another-secret-another-secret-12345"
            ),
            SECRET
        )
        .is_err());
        assert!(verify(&token(Role::Admin, 1, SECRET), SECRET).is_err());
        assert!(verify("not-a-jwt", SECRET).is_err());
    }
}
