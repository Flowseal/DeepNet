//! Explicit, bounded comparative measurements. Outcomes describe differences;
//! endpoint failures alone never establish censorship or identify a DPI device.
use crate::{ProbeKind, ProbeRequest, ProbeResult, run_probe};
use anyhow::{Context, Result, bail, ensure};
use deepnet_core::{Confidence, DpiCategory};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const REPEATS: u8 = 3;
const TRANSFER_LIMIT: usize = 512 * 1024;
const TRANSFER_SECONDS: u64 = 8;

#[derive(Clone, Debug)]
pub struct DiagnosticRequest {
    pub target: ProbeRequest,
    /// Alternate Host/SNI. If control_ip is absent, use the same target IP.
    pub control_host: Option<String>,
    pub control_ip: Option<IpAddr>,
    /// An explicitly selected HTTP(S) object. No redirects, cookies or auth.
    /// Each sample reads at most 512 KiB and lasts at most eight seconds.
    pub transfer_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnosticObservation {
    pub round: u8,
    pub role: String,
    pub result: ProbeResult,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub category: DpiCategory,
    pub confidence: Confidence,
    pub summary: String,
    pub details: String,
    pub observation_indices: Vec<usize>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TransferSample {
    pub round: u8,
    pub role: String,
    pub host: String,
    pub address: Option<SocketAddr>,
    pub status: Option<u16>,
    pub bytes_received: usize,
    pub declared_bytes: Option<u64>,
    pub elapsed_ms: u128,
    pub first_byte_ms: Option<u128>,
    pub body_duration_ms: u128,
    pub completed: bool,
    pub capped: bool,
    pub timed_out: bool,
    pub error: String,
    /// Body bytes received in each one-second interval from request start.
    pub bytes_per_second: Vec<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub target_host: String,
    pub target_ip: Option<IpAddr>,
    pub control_host: Option<String>,
    pub control_ip: Option<IpAddr>,
    pub started_at_unix_ms: u128,
    pub duration_ms: u128,
    pub cancelled: bool,
    pub observations: Vec<DiagnosticObservation>,
    pub transfer_samples: Vec<TransferSample>,
    pub findings: Vec<DiagnosticFinding>,
    pub limitations: Vec<String>,
}

/// Calls only explicitly requested network measurements. Call on a worker;
/// cancellation prevents subsequent attempts and interrupts transfer reads.
pub fn run_diagnostics(req: &DiagnosticRequest, cancel: &Arc<AtomicBool>) -> DiagnosticReport {
    let start = Instant::now();
    let mut report = DiagnosticReport {
        target_host: req.target.host.clone(), target_ip: req.target.ip,
        control_host: req.control_host.clone(), control_ip: req.control_ip,
        started_at_unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis(),
        duration_ms: 0, cancelled: false, observations: Vec::new(),
        transfer_samples: Vec::new(), findings: Vec::new(),
        limitations: vec!["Measurements can be affected by endpoint policy, certificates, congestion, local filters and an active WinDivert application".into()],
    };
    if cancel.load(Ordering::Relaxed) {
        report.cancelled = true;
        return report;
    }
    let valid_host = |host: &str| {
        !host.is_empty()
            && host.len() <= 253
            && host.is_ascii()
            && !host.chars().any(|c| c.is_control() || c.is_whitespace())
    };
    if !valid_host(&req.target.host)
        || req.target.port == 0
        || req
            .control_host
            .as_ref()
            .is_some_and(|host| !host.is_empty() && !valid_host(host))
    {
        report
            .limitations
            .push("Specify a target host and a nonzero port".into());
        return report;
    }
    // Pin one address for comparisons. DNS resolution itself remains a separate
    // observation, and supplied IPs do not get replaced by subsequent lookups.
    if report.target_ip.is_none() || req.target.kind == ProbeKind::Dns {
        let dns = ProbeRequest {
            kind: ProbeKind::Dns,
            ..req.target.clone()
        };
        for round in 1..=REPEATS {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let result = run_probe(&dns, cancel);
            if report.target_ip.is_none() && result.success {
                report.target_ip = result.detail.split(',').find_map(|s| s.trim().parse().ok());
            }
            report.observations.push(DiagnosticObservation {
                round,
                role: "target".into(),
                result,
            });
        }
    }
    if req.target.kind != ProbeKind::Dns && report.target_ip.is_some() {
        let protocols: &[ProbeKind] = match req.target.kind {
            ProbeKind::Tcp => &[ProbeKind::Tcp],
            ProbeKind::Http => &[ProbeKind::Tcp, ProbeKind::Http],
            ProbeKind::Tls | ProbeKind::Quic => &[ProbeKind::Tcp, ProbeKind::Tls, ProbeKind::Quic],
            ProbeKind::Dns => &[],
        };
        for round in 1..=REPEATS {
            for kind in protocols {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let target = ProbeRequest {
                    kind: *kind,
                    ip: report.target_ip,
                    ..req.target.clone()
                };
                let result = run_probe(&target, cancel);
                report.observations.push(DiagnosticObservation {
                    round,
                    role: "target".into(),
                    result,
                });
                if let Some(host) = req.control_host.as_ref().filter(|h| !h.is_empty()) {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let control = ProbeRequest {
                        host: host.clone(),
                        ip: req.control_ip.or(report.target_ip),
                        ..target
                    };
                    let result = run_probe(&control, cancel);
                    report.observations.push(DiagnosticObservation {
                        round,
                        role: "control".into(),
                        result,
                    });
                }
            }
            if let Some(url) = req.transfer_url.as_ref().filter(|u| !u.trim().is_empty()) {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                match TransferTarget::parse(url) {
                    Ok(mut target) if target.host.eq_ignore_ascii_case(&req.target.host) => {
                        target.ip = report.target_ip;
                        report.transfer_samples.push(measure_transfer(&target, round, "target", cancel));
                        if let Some(host) = req.control_host.as_ref().filter(|h| !h.is_empty())
                            && !cancel.load(Ordering::Relaxed) {
                                target.host = host.clone(); target.ip = req.control_ip.or(report.target_ip);
                                report.transfer_samples.push(measure_transfer(&target, round, "control", cancel));
                        }
                    }
                    Ok(_) => report.limitations.push("Transfer URL host must match the target host; no additional destination was contacted".into()),
                    Err(error) => report.limitations.push(format!("Transfer sample skipped: {error:#}")),
                }
            }
        }
    } else if req.target.kind != ProbeKind::Dns {
        report
            .limitations
            .push("No target IP resolved; TCP/TLS/QUIC comparisons were not attempted".into());
    }
    report.cancelled = cancel.load(Ordering::Relaxed);
    report.duration_ms = start.elapsed().as_millis();
    evaluate(&mut report);
    report.limitations.sort();
    report.limitations.dedup();
    report
}

fn evidence(report: &DiagnosticReport, role: &str, kind: ProbeKind) -> Vec<usize> {
    report
        .observations
        .iter()
        .enumerate()
        .filter(|(_, o)| o.role == role && o.result.kind == kind)
        .map(|(i, _)| i)
        .collect()
}
fn all(report: &DiagnosticReport, indices: &[usize], success: bool) -> bool {
    indices.len() == REPEATS as usize
        && indices
            .iter()
            .all(|i| report.observations[*i].result.success == success)
}
fn add(
    report: &mut DiagnosticReport,
    category: DpiCategory,
    summary: &str,
    details: String,
    indices: Vec<usize>,
) {
    report.findings.push(DiagnosticFinding {
        category,
        confidence: Confidence::Observation,
        summary: summary.into(),
        details,
        observation_indices: indices,
    });
}
fn evaluate(report: &mut DiagnosticReport) {
    if report.cancelled {
        report
            .limitations
            .push("Suite cancelled; incomplete repetitions are not classified".into());
        return;
    }
    let tcp = evidence(report, "target", ProbeKind::Tcp);
    let tls = evidence(report, "target", ProbeKind::Tls);
    let quic = evidence(report, "target", ProbeKind::Quic);
    if all(report, &tcp, false) {
        add(report,DpiCategory::IpBlocking,"Target TCP endpoint was unreachable in all attempts",
            "Three TCP attempts failed. This does not distinguish an unavailable service, local filtering, routing loss or IP/port blocking, and does not establish that the whole IP is blocked".into(),tcp.clone());
    }
    if all(report, &tls, true) && all(report, &quic, false) {
        let mut indices = tls.clone();
        indices.extend(&quic);
        add(report,DpiCategory::ProtocolBlocking,"TLS succeeded while QUIC failed repeatedly",
            "The same target IP and port accepted TLS in three attempts while QUIC failed in three. A QUIC-disabled server, unsupported ALPN, UDP path failure or local policy can explain this. Confirm QUIC support and compare a control path before attributing the difference to DPI".into(),indices);
    }
    if all(report, &tcp, true) && all(report, &tls, false) {
        let mut indices = tcp.clone();
        indices.extend(&tls);
        add(report,DpiCategory::DomainBlocking,"TCP connected but TLS did not complete",
            "TCP succeeded in all attempts but certificate-verified TLS failed. Inspect the errors: certificate, hostname, protocol and server configuration failures are not evidence of DPI".into(),indices);
    }
    for kind in [ProbeKind::Tls, ProbeKind::Http, ProbeKind::Quic] {
        let target = evidence(report, "target", kind);
        let control = evidence(report, "control", kind);
        if all(report, &target, false) && all(report, &control, true) {
            let target_addr = report.observations[target[0]].result.address;
            let same = target_addr.is_some()
                && control
                    .iter()
                    .all(|i| report.observations[*i].result.address == target_addr);
            let mut indices = target;
            indices.extend(control);
            add(
                report,
                if same {
                    DpiCategory::DomainBlocking
                } else {
                    DpiCategory::ProtocolBlocking
                },
                if same {
                    "Named control succeeded on the same endpoint"
                } else {
                    "Control endpoint succeeded while target failed"
                },
                if same {
                    format!(
                        "Three {kind:?} attempts for the target name failed while the control name succeeded on the same IP and port. The failure depends on the selected name or server virtual-host policy. Certificate validity and service configuration must be excluded before concluding that SNI/Host filtering occurred"
                    )
                } else {
                    "Control and target used different endpoints. This establishes a reachability difference only; it cannot isolate the hostname or DPI as the cause".into()
                },
                indices,
            );
        }
    }
    let stalled: Vec<_> = report
        .transfer_samples
        .iter()
        .filter(|s| {
            s.role == "target"
                && s.timed_out
                && !s.completed
                && !s.capped
                && (8192..=65536).contains(&s.bytes_received)
                && s.declared_bytes
                    .is_some_and(|n| n > s.bytes_received as u64)
                && s.status.is_some_and(|s| (200..300).contains(&s))
        })
        .collect();
    if stalled.len() == REPEATS as usize {
        let min = stalled.iter().map(|s| s.bytes_received).min().unwrap_or(0);
        let max = stalled.iter().map(|s| s.bytes_received).max().unwrap_or(0);
        if max - min <= 4096 {
            add(
                report,
                DpiCategory::TransferLimit,
                "Known response repeatedly stalled within 8-64 KiB",
                format!(
                    "All three samples timed out after {min}-{max} response body bytes while Content-Length indicated more data. This matches a transfer-limit pattern; server pacing, congestion and local filters remain possible. Packet-level retransmissions and a control path are needed to identify the cause"
                ),
                Vec::new(),
            );
        }
    }
    let target: Vec<_> = report
        .transfer_samples
        .iter()
        .filter(|s| s.role == "target")
        .collect();
    let control: Vec<_> = report
        .transfer_samples
        .iter()
        .filter(|s| s.role == "control")
        .collect();
    if target.len() == 3
        && control.len() == 3
        && target.iter().chain(&control).all(|s| {
            s.body_duration_ms >= 3000
                && s.bytes_received >= 65536
                && s.status.is_some_and(|n| (200..300).contains(&n))
                && s.error.is_empty()
        })
    {
        let rates = |samples: &Vec<&TransferSample>| {
            samples
                .iter()
                .map(|s| s.bytes_received as f64 / (s.body_duration_ms as f64 / 1000.0))
                .collect::<Vec<_>>()
        };
        let tr = rates(&target);
        let cr = rates(&control);
        let mean = |r: &Vec<f64>| r.iter().sum::<f64>() / r.len() as f64;
        let tm = mean(&tr);
        let cm = mean(&cr);
        if tm > 0.0 && cm / tm >= 3.0 && tr.iter().all(|r| (r - tm).abs() / tm < 0.15) {
            add(
                report,
                DpiCategory::Shaping,
                "Target transfer rate was consistently lower than control",
                format!(
                    "Three body transfers averaged {tm:.0} bytes/s for the target versus {cm:.0} bytes/s for the control. This records a reproducible rate difference; server/CDN limits, response size, route and congestion can explain it. Network shaping is not established by this measurement alone"
                ),
                Vec::new(),
            );
        }
    }
}

#[derive(Clone)]
struct TransferTarget {
    host: String,
    port: u16,
    path: String,
    tls: bool,
    ip: Option<IpAddr>,
}
impl TransferTarget {
    fn parse(url: &str) -> Result<Self> {
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            bail!("Use an http:// or https:// transfer URL")
        };
        ensure!(
            url.len() <= 4096 && !url.chars().any(|c| c.is_control() || c.is_whitespace()),
            "Invalid transfer URL"
        );
        ensure!(
            !rest.contains(['@', '#']),
            "Authentication and URL fragments are not supported"
        );
        let boundary = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..boundary];
        let path = if boundary == rest.len() {
            "/".into()
        } else if rest.as_bytes()[boundary] == b'?' {
            format!("/{}", &rest[boundary..])
        } else {
            rest[boundary..].into()
        };
        let (host, port) = if let Some(bracket) = authority.strip_prefix('[') {
            let close = bracket.find(']').context("Unclosed IPv6 address")?;
            let host = bracket[..close].to_string();
            let suffix = &bracket[close + 1..];
            let port = if suffix.is_empty() {
                if tls { 443 } else { 80 }
            } else {
                suffix
                    .strip_prefix(':')
                    .context("Invalid authority")?
                    .parse()?
            };
            (host, port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            ensure!(!host.contains(':'), "Bracket IPv6 addresses");
            (host.to_string(), port.parse()?)
        } else {
            (authority.to_string(), if tls { 443 } else { 80 })
        };
        ensure!(
            !host.is_empty() && host.len() <= 253 && host.is_ascii() && port > 0,
            "Invalid transfer host or port"
        );
        ensure!(
            path.is_ascii(),
            "Encode non-ASCII path characters in the URL"
        );
        Ok(Self {
            host,
            port,
            path,
            tls,
            ip: None,
        })
    }
}

enum Transport {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}
impl Read for Transport {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(b),
            Self::Tls(s) => s.read(b),
        }
    }
}
impl Write for Transport {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(b),
            Self::Tls(s) => s.write(b),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

fn measure_transfer(
    target: &TransferTarget,
    round: u8,
    role: &str,
    cancel: &Arc<AtomicBool>,
) -> TransferSample {
    let start = Instant::now();
    let mut result = TransferSample {
        round,
        role: role.into(),
        host: target.host.clone(),
        ..Default::default()
    };
    let outcome = (|| -> Result<()> {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let ip = target.ip.context("Transfer target has no pinned IP")?;
        let address = SocketAddr::new(ip, target.port);
        result.address = Some(address);
        let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(3))?;
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        socket.set_write_timeout(Some(Duration::from_millis(250)))?;
        let mut stream = if target.tls {
            let roots =
                rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from(target.host.clone())?;
            let mut connection = rustls::ClientConnection::new(Arc::new(config), name)?;
            while connection.is_handshaking() {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
                ensure!(
                    start.elapsed() < Duration::from_secs(TRANSFER_SECONDS),
                    "TLS handshake timed out"
                );
                match connection.complete_io(&mut socket) {
                    Ok(_) => {}
                    Err(e) if transient(&e) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Transport::Tls(Box::new(rustls::StreamOwned::new(connection, socket)))
        } else {
            Transport::Plain(socket)
        };
        let host = if target.host.contains(':') {
            format!("[{}]", target.host)
        } else {
            target.host.clone()
        };
        let host = if target.port == if target.tls { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", target.port)
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-{}\r\nAccept-Encoding: identity\r\nConnection: close\r\nUser-Agent: DeepNet/0.1\r\n\r\n",
            target.path,
            TRANSFER_LIMIT - 1
        );
        let mut written = 0;
        while written < request.len() {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            ensure!(
                start.elapsed() < Duration::from_secs(TRANSFER_SECONDS),
                "Request timed out"
            );
            match stream.write(&request.as_bytes()[written..]) {
                Ok(0) => bail!("Server closed during request"),
                Ok(n) => written += n,
                Err(e) if transient(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let mut bytes = Vec::new();
        let mut headers = None;
        let mut first_body = None;
        let mut last_body = None;
        let mut buffer = [0; 8192];
        loop {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
            if start.elapsed() >= Duration::from_secs(TRANSFER_SECONDS) {
                result.timed_out = true;
                break;
            }
            match stream.read(&mut buffer) {
                Ok(0) => {
                    if let Some(h) = &headers {
                        result.completed =
                            body_progress(h, &bytes)?.1 || h.length.is_none() && !h.chunked;
                    }
                    break;
                }
                Ok(n) => {
                    bytes.extend_from_slice(&buffer[..n]);
                    if headers.is_none() {
                        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                            let h = ResponseHeaders::parse(&bytes[..end])?;
                            result.status = Some(h.status);
                            result.declared_bytes = h.length;
                            bytes.drain(..end + 4);
                            headers = Some(h);
                        } else {
                            ensure!(bytes.len() <= 65536, "HTTP response headers exceed 64 KiB");
                            continue;
                        }
                    }
                    let h = headers.as_ref().unwrap();
                    let (body, complete) = body_progress(h, &bytes)?;
                    let delta = body.saturating_sub(result.bytes_received);
                    result.bytes_received = body.min(TRANSFER_LIMIT);
                    if delta > 0 {
                        let now = start.elapsed().as_millis();
                        result.first_byte_ms.get_or_insert(now);
                        first_body.get_or_insert(now);
                        last_body = Some(now);
                        let bucket = (now / 1000) as usize;
                        result
                            .bytes_per_second
                            .resize(result.bytes_per_second.len().max(bucket + 1), 0);
                        result.bytes_per_second[bucket] += delta;
                    }
                    if body > TRANSFER_LIMIT {
                        result.capped = true;
                        break;
                    }
                    if complete {
                        result.completed = true;
                        break;
                    }
                    if body >= TRANSFER_LIMIT || bytes.len() >= TRANSFER_LIMIT + 65536 {
                        result.capped = true;
                        break;
                    }
                }
                Err(e) if transient(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
        result.body_duration_ms = last_body
            .unwrap_or(0)
            .saturating_sub(first_body.unwrap_or(0));
        ensure!(
            headers.is_some(),
            "Server closed before complete HTTP headers"
        );
        Ok(())
    })();
    result.elapsed_ms = start.elapsed().as_millis();
    if let Err(error) = outcome {
        result.error = format!("{error:#}");
    }
    result
}
fn transient(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    )
}
struct ResponseHeaders {
    status: u16,
    length: Option<u64>,
    chunked: bool,
}
impl ResponseHeaders {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)?;
        let mut lines = text.split("\r\n");
        let first = lines.next().context("No HTTP status")?;
        let mut words = first.split_whitespace();
        ensure!(
            matches!(words.next(), Some("HTTP/1.0" | "HTTP/1.1")),
            "Not an HTTP/1 response"
        );
        let status = words.next().context("Missing response status")?.parse()?;
        ensure!((100..=599).contains(&status), "Invalid HTTP status code");
        let mut length = None;
        let mut chunked = false;
        for line in lines {
            let (k, v) = line
                .split_once(':')
                .context("Invalid HTTP response header")?;
            if k.eq_ignore_ascii_case("content-length") {
                ensure!(length.is_none(), "Duplicate Content-Length");
                length = Some(v.trim().parse()?);
            }
            if k.eq_ignore_ascii_case("transfer-encoding") {
                ensure!(
                    !chunked && v.trim().eq_ignore_ascii_case("chunked"),
                    "Unsupported Transfer-Encoding"
                );
                chunked = true;
            }
        }
        ensure!(!chunked || length.is_none(), "Ambiguous response framing");
        Ok(Self {
            status,
            length,
            chunked,
        })
    }
}
fn body_progress(headers: &ResponseHeaders, bytes: &[u8]) -> Result<(usize, bool)> {
    if !headers.chunked {
        return Ok((
            bytes.len(),
            headers.length.is_some_and(|n| bytes.len() as u64 >= n),
        ));
    }
    let mut pos = 0;
    let mut total = 0;
    loop {
        let Some(n) = bytes[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok((total, false));
        };
        let line = std::str::from_utf8(&bytes[pos..pos + n])?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or(""), 16)?;
        pos += n + 2;
        if size == 0 {
            return Ok((
                total,
                bytes[pos..].starts_with(b"\r\n")
                    || bytes[pos..].windows(4).any(|w| w == b"\r\n\r\n"),
            ));
        }
        let available = bytes.len() - pos;
        total += size.min(available);
        let framed_size = size.checked_add(2).context("HTTP chunk size overflow")?;
        if available < framed_size {
            return Ok((total, false));
        }
        ensure!(
            &bytes[pos + size..pos + size + 2] == b"\r\n",
            "Invalid HTTP chunk ending"
        );
        pos += size + 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn report() -> DiagnosticReport {
        DiagnosticReport {
            target_host: "target.example".into(),
            target_ip: Some("192.0.2.1".parse().unwrap()),
            control_host: Some("control.example".into()),
            control_ip: None,
            started_at_unix_ms: 0,
            duration_ms: 0,
            cancelled: false,
            observations: vec![],
            transfer_samples: vec![],
            findings: vec![],
            limitations: vec![],
        }
    }
    fn observation(kind: ProbeKind, role: &str, success: bool, ip: &str) -> DiagnosticObservation {
        DiagnosticObservation {
            round: 1,
            role: role.into(),
            result: ProbeResult {
                kind,
                host: format!("{role}.example"),
                address: Some(format!("{ip}:443").parse().unwrap()),
                success,
                elapsed_ms: 10,
                bytes_received: 0,
                detail: if success {
                    "OK".into()
                } else {
                    "Certificate error".into()
                },
            },
        }
    }
    #[test]
    fn no_definite_dpi_from_timeout_or_certificate() {
        let mut r = report();
        for _ in 0..3 {
            r.observations
                .push(observation(ProbeKind::Tcp, "target", true, "192.0.2.1"));
            r.observations
                .push(observation(ProbeKind::Tls, "target", false, "192.0.2.1"));
        }
        evaluate(&mut r);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].confidence, Confidence::Observation);
        assert!(r.findings[0].details.contains("certificate"));
    }
    #[test]
    fn different_control_address_cannot_isolate_domain() {
        let mut r = report();
        for _ in 0..3 {
            r.observations
                .push(observation(ProbeKind::Tls, "target", false, "192.0.2.1"));
            r.observations
                .push(observation(ProbeKind::Tls, "control", true, "192.0.2.2"));
        }
        evaluate(&mut r);
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.findings[0].category, DpiCategory::ProtocolBlocking);
        assert!(r.findings[0].details.contains("different endpoints"));
        assert_eq!(r.findings[0].confidence, Confidence::Observation);
    }
    #[test]
    fn completed_sixteen_kib_is_not_transfer_limit() {
        let mut r = report();
        for n in 1..=3 {
            r.transfer_samples.push(TransferSample {
                round: n,
                role: "target".into(),
                status: Some(200),
                bytes_received: 16384,
                declared_bytes: Some(16384),
                completed: true,
                ..Default::default()
            });
        }
        evaluate(&mut r);
        assert!(r.findings.is_empty());
    }
    #[test]
    fn pending_repeated_sixteen_kib_is_observation() {
        let mut r = report();
        for n in 1..=3 {
            r.transfer_samples.push(TransferSample {
                round: n,
                role: "target".into(),
                status: Some(200),
                bytes_received: 16384,
                declared_bytes: Some(100000),
                timed_out: true,
                ..Default::default()
            });
        }
        evaluate(&mut r);
        assert_eq!(r.findings[0].category, DpiCategory::TransferLimit);
        assert_eq!(r.findings[0].confidence, Confidence::Observation);
    }
    #[test]
    fn cancelled_suite_sends_nothing() {
        let r = run_diagnostics(
            &DiagnosticRequest {
                target: ProbeRequest {
                    host: "example.com".into(),
                    port: 443,
                    ip: None,
                    kind: ProbeKind::Tls,
                },
                control_host: None,
                control_ip: None,
                transfer_url: None,
            },
            &Arc::new(AtomicBool::new(true)),
        );
        assert!(r.cancelled && r.observations.is_empty());
    }
    #[test]
    fn url_and_chunk_parser() {
        let t = TransferTarget::parse("https://[::1]:4443/object?q=1").unwrap();
        assert_eq!(t.host, "::1");
        assert_eq!(t.port, 4443);
        assert_eq!(t.path, "/object?q=1");
        assert!(TransferTarget::parse("http://user:pass@example.com/").is_err());
        assert!(TransferTarget::parse("http://example.com/\r\nX:1").is_err());
        let h = ResponseHeaders::parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked").unwrap();
        assert_eq!(
            body_progress(&h, b"4\r\ntest\r\n0\r\n\r\n").unwrap(),
            (4, true)
        );
        assert_eq!(body_progress(&h, b"4\r\nte").unwrap(), (2, false));
    }
    #[test]
    fn loopback_transfer_counts_body_and_finishes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let worker = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut b = [0; 2048];
            let _ = s.read(&mut b);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest")
                .unwrap();
        });
        let target = TransferTarget {
            host: "localhost".into(),
            port,
            path: "/".into(),
            tls: false,
            ip: Some("127.0.0.1".parse().unwrap()),
        };
        let s = measure_transfer(&target, 1, "target", &Arc::new(AtomicBool::new(false)));
        worker.join().unwrap();
        assert!(s.error.is_empty(), "{}", s.error);
        assert_eq!(s.bytes_received, 4);
        assert!(s.completed);
        assert_eq!(s.status, Some(200));
    }
}
