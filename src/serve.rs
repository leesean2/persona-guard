//! Serves the router over HTTP/1.1 with a deadline for request headers.
//!
//! `axum::serve` gives hyper no timer, so a client that connects and stays silent, or sends its
//! headers one byte at a time, keeps its connection (and file descriptor) for as long as it
//! likes. JSON bodies have their own deadline (see `error`).

use std::{future::Future, time::Duration};

use axum::{serve::Listener, Router};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    server::graceful::GracefulShutdown,
    service::TowerToHyperService,
};
use tokio::net::TcpListener;

/// How long a connection may wait for a complete request header. hyper starts the same clock on
/// an idle keep-alive connection, so this is also the idle timeout: it stays above the 60 s
/// that load balancers commonly keep idle connections, or they would reuse one we just closed.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(75);

/// Accepts connections until `shutdown` resolves, then waits for the requests in progress.
/// A handler may take longer than `header_timeout`; only waiting for headers is limited.
pub async fn serve(
    mut listener: TcpListener,
    app: Router,
    header_timeout: Duration,
    shutdown: impl Future<Output = ()>,
) {
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(header_timeout);
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);

    loop {
        // `Listener::accept` logs and retries accept errors (e.g. out of file descriptors).
        let (stream, _) = tokio::select! {
            conn = Listener::accept(&mut listener) => conn,
            _ = &mut shutdown => break,
        };
        let service = TowerToHyperService::new(app.clone());
        let conn = graceful.watch(http.serve_connection(TokioIo::new(stream), service));
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(error = %e, "connection ended");
            }
        });
    }
    drop(listener);
    graceful.shutdown().await;
}
