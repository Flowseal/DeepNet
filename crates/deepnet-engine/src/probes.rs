use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeKind {
    Dns,
    Tcp,
    Tls,
    Http,
    Quic,
}
#[derive(Clone, Debug)]
pub struct ProbeRequest {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub kind: ProbeKind,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeResult {
    pub kind: ProbeKind,
    pub host: String,
    pub address: Option<SocketAddr>,
    pub success: bool,
    pub elapsed_ms: u128,
    pub bytes_received: usize,
    pub detail: String,
}

/// Only called by an explicit diagnostic action, never by packet analysis.
pub fn run_probe(req: &ProbeRequest, cancel: &Arc<AtomicBool>) -> ProbeResult {
    let start = Instant::now();
    let mut result = ProbeResult {
        kind: req.kind,
        host: req.host.clone(),
        address: None,
        success: false,
        elapsed_ms: 0,
        bytes_received: 0,
        detail: String::new(),
    };
    let outcome = (|| -> Result<String> {
        ensure!(
            !req.host.is_empty()
                && req.host.len() <= 253
                && !req
                    .host
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace()),
            "Invalid hostname"
        );
        ensure!(req.port > 0, "Port must be nonzero");
        if cancel.load(Ordering::Relaxed) {
            bail!("Cancelled");
        }
        let addresses = resolve(req)?;
        ensure!(!addresses.is_empty(), "DNS returned no address");
        if req.kind == ProbeKind::Dns {
            return Ok(addresses
                .iter()
                .map(|a| a.ip().to_string())
                .collect::<Vec<_>>()
                .join(", "));
        }
        let addr = *addresses.first().context("DNS returned no address")?;
        result.address = Some(addr);
        if cancel.load(Ordering::Relaxed) {
            bail!("Cancelled");
        }
        if req.kind == ProbeKind::Quic {
            return quic_probe(req, addr, cancel);
        }
        let connecting = Instant::now();
        let mut connected = None;
        let mut last_error = None;
        for address in addresses {
            if cancel.load(Ordering::Relaxed) {
                bail!("Cancelled");
            }
            let remaining = Duration::from_secs(5).saturating_sub(connecting.elapsed());
            if remaining.is_zero() {
                break;
            }
            result.address = Some(address);
            match TcpStream::connect_timeout(&address, remaining) {
                Ok(socket) => {
                    connected = Some(socket);
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        let mut socket = connected.ok_or_else(|| {
            anyhow::anyhow!(
                "Cannot connect to resolved addresses: {}",
                last_error.map_or_else(|| "TCP connection timed out".into(), |e| e.to_string())
            )
        })?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        if req.kind == ProbeKind::Tcp {
            return Ok("TCP connected".into());
        }
        if req.kind == ProbeKind::Http {
            let request = format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nRange: bytes=0-65535\r\nUser-Agent: DeepNet/0.1\r\n\r\n",
                req.host
            );
            socket.write_all(request.as_bytes())?;
            let mut first = Vec::new();
            let mut chunk = [0; 4096];
            let limit = 128 * 1024;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    bail!("Cancelled");
                }
                if start.elapsed() > Duration::from_secs(15) {
                    break;
                }
                match socket.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        result.bytes_received += n;
                        if first.len() < 4096 {
                            first.extend_from_slice(&chunk[..n.min(4096 - first.len())]);
                        }
                        if result.bytes_received >= limit {
                            break;
                        }
                    }
                    Err(e)
                        if result.bytes_received > 0
                            && [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock]
                                .contains(&e.kind()) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            ensure!(!first.is_empty(), "Server closed before HTTP response");
            return Ok(String::from_utf8_lossy(&first)
                .lines()
                .next()
                .unwrap_or("HTTP response")
                .to_owned());
        }
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Ring matches the provider used by Quinn and does not require a separate native build toolchain.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from(req.host.clone())
            .context("Invalid TLS server name")?;
        let mut client = rustls::ClientConnection::new(Arc::new(config), name)?;
        while client.is_handshaking() {
            if cancel.load(Ordering::Relaxed) {
                bail!("Cancelled");
            }
            client.complete_io(&mut socket)?;
            ensure!(
                start.elapsed() < Duration::from_secs(15),
                "TLS handshake timed out"
            );
        }
        Ok(format!(
            "TLS handshake complete: {:?}",
            client.protocol_version()
        ))
    })();
    result.elapsed_ms = start.elapsed().as_millis();
    match outcome {
        Ok(detail) => {
            result.success = true;
            result.detail = detail;
        }
        Err(error) => result.detail = format!("{error:#}"),
    }
    result
}
fn resolve(req: &ProbeRequest) -> Result<Vec<SocketAddr>> {
    if req.kind != ProbeKind::Dns
        && let Some(ip) = req.ip
    {
        return Ok(vec![SocketAddr::new(ip, req.port)]);
    }
    // getaddrinfo can outlive a cancellation; isolate it and bound the caller's wait.
    let name = req.host.clone();
    let port = req.port;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(
            (name.as_str(), port)
                .to_socket_addrs()
                .map(|it| it.take(16).collect()),
        );
    });
    Ok(rx
        .recv_timeout(Duration::from_secs(5))
        .context("DNS resolution timed out")??)
}
fn quic_tls_config() -> Result<rustls::ClientConfig> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // The diagnostic targets HTTP/3 endpoints. Empty ALPN makes a normal h3
    // server reject the handshake and creates a misleading failure result.
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(config)
}
fn quic_probe(req: &ProbeRequest, addr: SocketAddr, cancel: &Arc<AtomicBool>) -> Result<String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let crypto=quinn::crypto::rustls::QuicClientConfig::try_from(quic_tls_config()?)?;
        let config=quinn::ClientConfig::new(Arc::new(crypto));
        let bind=if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let mut endpoint=quinn::Endpoint::client(bind.parse()?)?;endpoint.set_default_client_config(config);
        let connecting=endpoint.connect(addr,&req.host)?;
        let wait=async { loop { if cancel.load(Ordering::Relaxed) { bail!("Cancelled"); } tokio::time::sleep(Duration::from_millis(50)).await; } };
        let connection=tokio::select! { result=tokio::time::timeout(Duration::from_secs(6),connecting)=>result.context("QUIC handshake timed out")??, result=wait=>return result };
        connection.close(0u32.into(),b"DeepNet diagnostic complete");
        let _=tokio::time::timeout(Duration::from_secs(1),endpoint.wait_idle()).await;
        Ok("QUIC handshake complete with h3 ALPN".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quic_advertises_http3_and_builds_supported_initial_crypto() {
        let config = quic_tls_config().unwrap();
        assert_eq!(config.alpn_protocols, vec![b"h3".to_vec()]);
        assert!(quinn::crypto::rustls::QuicClientConfig::try_from(config).is_ok());
    }
    #[test]
    fn cancelled_probe_sends_nothing() {
        let flag = Arc::new(AtomicBool::new(true));
        let r = run_probe(
            &ProbeRequest {
                host: "example.com".into(),
                port: 443,
                ip: None,
                kind: ProbeKind::Tls,
            },
            &flag,
        );
        assert!(!r.success);
        assert!(r.detail.contains("Cancelled"));
    }
    #[test]
    fn rejects_header_injection() {
        let r = run_probe(
            &ProbeRequest {
                host: "example.com\r\nX: yes".into(),
                port: 80,
                ip: None,
                kind: ProbeKind::Http,
            },
            &Arc::new(AtomicBool::new(false)),
        );
        assert!(!r.success);
    }
    #[test]
    fn tcp_loopback_probe() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let r = run_probe(
            &ProbeRequest {
                host: "localhost".into(),
                port: addr.port(),
                ip: Some(addr.ip()),
                kind: ProbeKind::Tcp,
            },
            &Arc::new(AtomicBool::new(false)),
        );
        assert!(r.success);
    }
    #[test]
    fn domain_only_probe_resolves_and_connects_without_an_ip_override() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let request = ProbeRequest {
            host: "localhost".into(),
            port: addr.port(),
            ip: None,
            kind: ProbeKind::Tcp,
        };
        let r = run_probe(&request, &Arc::new(AtomicBool::new(false)));
        assert!(r.success, "{}", r.detail);
        assert_eq!(r.address, Some(addr));
        let dns = run_probe(
            &ProbeRequest {
                kind: ProbeKind::Dns,
                ..request
            },
            &Arc::new(AtomicBool::new(false)),
        );
        assert!(dns.success, "{}", dns.detail);
        assert!(dns.detail.contains("127.0.0.1"));
    }
}
