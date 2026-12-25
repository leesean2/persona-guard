//! The accept loop closes connections that never finish a request header, without cutting off
//! slow handlers or requests in progress at shutdown.

use std::{net::SocketAddr, time::Duration};

use axum::{routing::get, Router};
use persona_guard::serve::serve;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
    time::timeout,
};

const HEADER_TIMEOUT: Duration = Duration::from_millis(300);
const SLOW_HANDLER: Duration = Duration::from_millis(900);
/// Far above the header timeout: reaching it means the server never closed the connection.
const PATIENCE: Duration = Duration::from_secs(10);

async fn start() -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
    let app = Router::new()
        .route("/fast", get(|| async { "fast" }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(SLOW_HANDLER).await;
                "slow"
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(serve(listener, app, HEADER_TIMEOUT, async {
        let _ = stopped.await;
    }));
    (addr, stop, server)
}

/// Sends `bytes` and returns everything the server answers until it closes the connection.
async fn until_closed(addr: SocketAddr, bytes: &[u8]) -> String {
    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(bytes).await.unwrap();
    let mut answer = Vec::new();
    timeout(PATIENCE, conn.read_to_end(&mut answer))
        .await
        .expect("the server kept the connection open")
        .unwrap();
    String::from_utf8(answer).unwrap()
}

#[tokio::test]
async fn a_silent_connection_is_closed() {
    let (addr, _stop, _server) = start().await;
    until_closed(addr, b"").await;
}

#[tokio::test]
async fn an_unfinished_header_is_closed() {
    let (addr, _stop, _server) = start().await;
    let answer = until_closed(addr, b"GET /fast HTTP/1.1\r\nHost: x\r\nX-Slow: ").await;
    assert!(!answer.contains("200 OK"), "{answer}");
}

#[tokio::test]
async fn an_idle_keep_alive_connection_is_closed_after_its_answer() {
    let (addr, _stop, _server) = start().await;
    let answer = until_closed(addr, b"GET /fast HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(
        answer.starts_with("HTTP/1.1 200 OK") && answer.ends_with("fast"),
        "{answer}"
    );
}

#[tokio::test]
async fn a_handler_slower_than_the_header_timeout_still_answers() {
    let (addr, _stop, _server) = start().await;
    let answer = until_closed(addr, b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(answer.ends_with("slow"), "{answer}");
}

#[tokio::test]
async fn shutdown_finishes_the_request_in_progress() {
    let (addr, stop, server) = start().await;
    let request =
        tokio::spawn(
            async move { until_closed(addr, b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n").await },
        );
    tokio::time::sleep(SLOW_HANDLER / 3).await;
    stop.send(()).unwrap();
    let answer = request.await.unwrap();
    assert!(answer.ends_with("slow"), "{answer}");
    timeout(PATIENCE, server)
        .await
        .expect("the server did not stop")
        .unwrap();
    assert!(TcpStream::connect(addr).await.is_err());
}
