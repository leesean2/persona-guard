//! `persona-guard healthcheck`: asks the server in the same container whether it is ready.
//!
//! The image has no shell and no curl (their packages were most of its known vulnerabilities), so
//! the Docker health check runs this binary. It reads `BIND_ADDR`, so a changed port is followed.

use std::{
    io::{Error, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs},
    time::Duration,
};

/// Below the 3 s Docker allows (see the Dockerfile), so the reason is still written to its log.
const TIMEOUT: Duration = Duration::from_secs(2);

/// Where to reach a server that listens on `bind_addr`: "every address" is reached over loopback.
fn target(bind_addr: &str) -> std::io::Result<SocketAddr> {
    let mut addr = bind_addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| Error::other("BIND_ADDR has no address"))?;
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    Ok(addr)
}

/// `Ok` when `GET /ready` answers 200, which includes a database check.
pub fn check(bind_addr: &str) -> std::io::Result<()> {
    let mut conn = TcpStream::connect_timeout(&target(bind_addr)?, TIMEOUT)?;
    conn.set_read_timeout(Some(TIMEOUT))?;
    conn.set_write_timeout(Some(TIMEOUT))?;
    conn.write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut status = [0u8; 12]; // "HTTP/1.1 200"
    conn.read_exact(&mut status)?;
    if status == *b"HTTP/1.1 200" {
        Ok(())
    } else {
        Err(Error::other(format!(
            "not ready: {}",
            String::from_utf8_lossy(&status)
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn unspecified_addresses_become_loopback() {
        let t = |s| target(s).unwrap().to_string();
        assert_eq!(t("0.0.0.0:9090"), "127.0.0.1:9090");
        assert_eq!(t("[::]:8080"), "[::1]:8080");
        assert_eq!(t("10.1.2.3:80"), "10.1.2.3:80");
        assert!(target("8080").is_err());
    }

    #[test]
    fn only_a_200_is_healthy() {
        for (reply, healthy) in [
            ("HTTP/1.1 200 OK\r\n\r\nready", true),
            ("HTTP/1.1 503 Service Unavailable\r\n\r\n", false),
            ("", false),
        ] {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap().to_string();
            let answer = std::thread::spawn(move || {
                let (mut conn, _) = server.accept().unwrap();
                let mut request = [0u8; 256];
                let n = conn.read(&mut request).unwrap();
                assert!(request[..n].starts_with(b"GET /ready HTTP/1.1\r\n"));
                conn.write_all(reply.as_bytes()).unwrap();
            });
            assert_eq!(check(&addr).is_ok(), healthy, "{reply:?}");
            answer.join().unwrap();
        }
    }
}
