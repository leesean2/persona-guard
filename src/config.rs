use anyhow::{Context, Result};

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub jwt_secret: String,
    pub bind_addr: String,
    pub retention_days: i64,
    pub webhook_url: Option<String>,
    /// Evaluation workers started in this process. 0 = only enqueue (workers run elsewhere).
    pub eval_workers: usize,
    /// Create `users` rows from SSO tokens on first request (default on).
    pub auto_provision: bool,
    /// How long a synced user is trusted before the database is consulted again.
    pub user_sync_ttl_secs: u64,
    /// Look up identity domains at their registry over RDAP (default on).
    pub domain_checks: bool,
    /// IANA RDAP bootstrap file (https only).
    pub rdap_bootstrap_url: String,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let jwt_secret = std::env::var("JWT_SECRET").context("JWT_SECRET is required")?;
        if jwt_secret.len() < 32 {
            anyhow::bail!("JWT_SECRET must be at least 32 characters");
        }
        let webhook_url = std::env::var("ALERT_WEBHOOK_URL")
            .ok()
            .filter(|u| !u.trim().is_empty());
        if let Some(u) = &webhook_url {
            if !(u.starts_with("https://") || u.starts_with("http://")) {
                anyhow::bail!("ALERT_WEBHOOK_URL must be an http(s) url");
            }
        }
        let eval_workers = match std::env::var("EVAL_WORKERS") {
            Ok(v) => v
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| *n <= 64)
                .context("EVAL_WORKERS must be an integer between 0 and 64")?,
            Err(_) => 2,
        };
        let auto_provision = match std::env::var("AUTO_PROVISION_USERS") {
            Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => anyhow::bail!("AUTO_PROVISION_USERS must be true or false"),
            },
            Err(_) => true,
        };
        let user_sync_ttl_secs = match std::env::var("USER_SYNC_TTL_SECS") {
            Ok(v) => v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=86_400).contains(n))
                .context("USER_SYNC_TTL_SECS must be between 1 and 86400")?,
            Err(_) => 60,
        };
        let domain_checks = match std::env::var("DOMAIN_CHECKS") {
            Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => anyhow::bail!("DOMAIN_CHECKS must be true or false"),
            },
            Err(_) => true,
        };
        let rdap_bootstrap_url = std::env::var("RDAP_BOOTSTRAP_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .unwrap_or_else(|| crate::domaincheck::DEFAULT_BOOTSTRAP_URL.to_string());
        if !rdap_bootstrap_url.starts_with("https://") {
            anyhow::bail!("RDAP_BOOTSTRAP_URL must be an https url");
        }
        Ok(Self {
            domain_checks,
            rdap_bootstrap_url,
            auto_provision,
            user_sync_ttl_secs,
            eval_workers,
            webhook_url,
            database_url: std::env::var("DATABASE_URL").context("DATABASE_URL is required")?,
            jwt_secret,
            bind_addr: std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into()),
            retention_days: std::env::var("RETENTION_DAYS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(90),
        })
    }
}
