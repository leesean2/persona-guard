use persona_guard::{api, config::Config, db, retention, AppState};
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = Config::from_env()?;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&cfg.database_url)
        .await?;

    sqlx::migrate!("./migrations").run(&pool).await?;
    db::seed_rules(&pool).await?;
    retention::spawn(pool.clone());

    let state = AppState {
        pool,
        jwt_secret: cfg.jwt_secret,
        retention_days: cfg.retention_days,
        webhook_url: cfg.webhook_url,
        http: persona_guard::notify::http_client(),
        queue_wake: Default::default(),
        provisioning: persona_guard::provision::Provisioning::new(
            cfg.auto_provision,
            std::time::Duration::from_secs(cfg.user_sync_ttl_secs),
        ),
    };
    persona_guard::queue::spawn_workers(state.clone(), cfg.eval_workers);
    if state.webhook_url.is_some() {
        persona_guard::notify::spawn_deliverer(state.clone());
    }

    let listener = tokio::net::TcpListener::bind(&cfg.bind_addr).await?;
    tracing::info!(addr = %cfg.bind_addr, "listening");
    axum::serve(listener, api::router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
