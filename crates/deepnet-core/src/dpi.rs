use crate::{Connection, Packet};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DpiCategory {
    IpBlocking,
    InjectedReset,
    TransferLimit,
    Shaping,
    DomainBlocking,
    DnsTampering,
    HttpInjection,
    ProtocolBlocking,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    Observation,
    Suspected,
    Strong,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiFinding {
    pub connection_id: u64,
    pub category: DpiCategory,
    pub confidence: Confidence,
    pub packet_ids: Vec<u64>,
    pub summary: String,
    pub details: String,
}

fn finding(
    c: &Connection,
    category: DpiCategory,
    confidence: Confidence,
    packets: &[&Packet],
    summary: &str,
    details: String,
) -> DpiFinding {
    DpiFinding {
        connection_id: c.id,
        category,
        confidence,
        packet_ids: packets.iter().map(|p| p.id).collect(),
        summary: summary.into(),
        details,
    }
}
fn outbound(c: &Connection, p: &Packet) -> bool {
    p.src == Some(c.local.ip) && p.src_port == Some(c.local.port)
}

pub fn analyze_connection(c: &Connection, packets: &[&Packet]) -> Vec<DpiFinding> {
    let mut result = Vec::new();
    if packets
        .iter()
        .any(|p| p.transport.fragmented || p.transport.truncated)
    {
        return result;
    }
    let syns = packets
        .iter()
        .copied()
        .filter(|p| p.transport.tcp_flags & 0x12 == 2 && outbound(c, p))
        .collect::<Vec<_>>();
    if syns.len() >= 3
        && c.last_seen - c.started_at >= 3.0
        && !packets.iter().any(|p| p.transport.tcp_flags & 0x12 == 0x12)
        && !packets.iter().any(|p| p.transport.tcp_flags & 4 != 0)
    {
        result.push(finding(c,DpiCategory::IpBlocking,Confidence::Suspected,&syns,"TCP connection received no response","Repeated SYN attempts have no SYN/ACK. A firewall, unreachable host, routing failure or packet loss can produce the same result. Compare another known service and a control path before attributing this to IP blocking.".into()));
    }
    let mut next_data = [None::<&Packet>; 2];
    let mut following = vec![None::<&Packet>; packets.len()];
    for (index, p) in packets.iter().enumerate().rev() {
        let direction = outbound(c, p) as usize;
        following[index] = next_data[direction];
        if p.transport.payload_len > 0 && p.transport.tcp_flags & 4 == 0 {
            next_data[direction] = Some(p);
        }
    }
    let mut previous_packet = [None::<&Packet>; 2];
    for (index, rst) in packets.iter().enumerate() {
        let direction = outbound(c, rst) as usize;
        if rst.transport.tcp_flags & 4 == 0 {
            if rst.transport.seq.is_some() {
                previous_packet[direction] = Some(rst);
            }
            continue;
        }
        let previous = previous_packet[direction];
        let ttl_changed = previous
            .and_then(|p| p.transport.ttl)
            .zip(rst.transport.ttl)
            .is_some_and(|(a, b)| a.abs_diff(b) >= 8);
        let later = following[index];
        let seq_outside = previous
            .and_then(|p| p.transport.seq.map(|seq| (seq, p.transport.payload_len)))
            .zip(rst.transport.seq)
            .is_some_and(|((seq, len), r)| {
                let d = r.wrapping_sub(seq) as i32 as i64;
                d < -65535 || d > len as i64 + 65535
            });
        if (ttl_changed && seq_outside) || later.is_some() {
            let mut evidence = vec![*rst];
            if let Some(p) = previous {
                evidence.push(p);
            }
            if let Some(p) = later {
                evidence.push(p);
            }
            result.push(finding(c,DpiCategory::InjectedReset,if later.is_some()&&ttl_changed{Confidence::Strong}else{Confidence::Suspected},&evidence,"Conflicting TCP reset",format!("Reset differs from the observed flow: TTL change={ttl_changed}, sequence anomaly={seq_outside}, subsequent peer data={}. Middleboxes and endpoint behavior remain alternative explanations.",later.is_some())));
        }
    }
    // Count each TCP sequence interval once; retransmissions do not inflate transfer limits.
    for direction in [true, false] {
        let data = packets
            .iter()
            .copied()
            .filter(|p| {
                outbound(c, p) == direction
                    && p.transport.payload_len > 0
                    && p.transport.seq.is_some()
            })
            .collect::<Vec<_>>();
        if data.is_empty() {
            continue;
        }
        let base = data[0].transport.seq.unwrap();
        let mut ranges = Vec::<(i64, i64)>::new();
        let mut retrans = Vec::new();
        let mut seen_ranges = HashSet::new();
        for p in &data {
            let start = p.transport.seq.unwrap().wrapping_sub(base) as i32 as i64;
            let end = start + p.transport.payload_len as i64;
            if !seen_ranges.insert((start, end)) {
                retrans.push(*p);
            }
            ranges.push((start, end));
        }
        ranges.sort_unstable();
        let mut unique = 0u64;
        let mut last = None::<(i64, i64)>;
        for (start, end) in ranges {
            if let Some((s, e)) = last {
                if start <= e {
                    last = Some((s, e.max(end)));
                } else {
                    unique += (e - s) as u64;
                    last = Some((start, end));
                }
            } else {
                last = Some((start, end));
            }
        }
        if let Some((s, e)) = last {
            unique += (e - s) as u64;
        }
        let no_close = !packets.iter().any(|p| p.transport.tcp_flags & 5 != 0);
        let stalled =
            retrans.len() >= 3 && retrans.last().unwrap().timestamp - retrans[0].timestamp >= 3.0;
        let acknowledged = retrans.last().is_some_and(|last| {
            let end = last
                .transport
                .seq
                .unwrap()
                .wrapping_add(last.transport.payload_len as u32);
            packets.iter().any(|p| {
                outbound(c, p) != direction
                    && p.timestamp >= data[0].timestamp
                    && p.transport
                        .ack
                        .is_some_and(|ack| ack.wrapping_sub(end) as i32 >= 0)
            })
        });
        if (8192..=65536).contains(&unique) && no_close && stalled && !acknowledged {
            result.push(finding(c,DpiCategory::TransferLimit,Confidence::Suspected,&retrans,"Transfer stalled within 8-64 KiB",format!("Unique {} payload: {unique} bytes. Repeated unacknowledged transmission suggests pending transfer, but loss, congestion and receiver behavior must be excluded. Repeat with a larger known response and a control connection.",if direction{"outbound"}else{"inbound"})));
        }
    }
    let mut dns = HashMap::<(u16, Vec<u8>), (&Packet, Vec<u8>)>::new();
    for p in packets.iter().copied().filter(|p| p.protocol == "DNS") {
        let b = p.payload();
        if b.len() < 12 || b[2] & 0x80 == 0 {
            continue;
        }
        let id = u16::from_be_bytes([b[0], b[1]]);
        let question = question_bytes(b);
        if question.is_empty() {
            continue;
        }
        let key = (id, question);
        let mut normalized = b.to_vec();
        normalized[0] = 0;
        normalized[1] = 0;
        if let Some((previous, answer)) = dns.get(&key) {
            if answer != &normalized && p.timestamp - previous.timestamp < 2.0 {
                result.push(finding(c,DpiCategory::DnsTampering,Confidence::Suspected,&[*previous,p],"Conflicting DNS responses","Different replies were observed for one DNS transaction. CDN rotation, retransmission and resolver behavior can also explain differences; compare a trusted control resolver.".into()));
            }
        } else {
            dns.insert(key, (p, normalized));
        }
    }
    for p in packets.iter().copied().filter(|p| p.protocol == "HTTP") {
        let text = String::from_utf8_lossy(p.payload()).to_lowercase();
        if text.starts_with("http/")
            && [
                "access to this resource is blocked",
                "blocked by order",
                "доступ ограничен",
                "единый реестр",
            ]
            .iter()
            .any(|s| text.contains(s))
        {
            result.push(finding(c,DpiCategory::HttpInjection,Confidence::Suspected,&[p],"HTTP response contains a block notice","A recognizable block notice appears in a cleartext HTTP response. Confirm its origin with a control response; the server itself can return such content.".into()));
        }
    }
    // A named request followed by a reset or repeated retransmission is a phase observation,
    // not proof that the name caused it. Only comparative active tests can strengthen it.
    let outgoing = packets
        .iter()
        .copied()
        .filter(|p| outbound(c, p) && p.transport.seq.is_some() && p.transport.payload_len > 0)
        .collect::<Vec<_>>();
    let request = contiguous_prefix(&outgoing, 128 * 1024);
    let named = if let Some(name) = tls_name(&request) {
        Some(("TLS ClientHello", name))
    } else {
        http_host(&request).map(|name| ("HTTP request", name))
    };
    if let Some((phase, name)) = named {
        let response = packets
            .iter()
            .any(|p| !outbound(c, p) && p.transport.payload_len > 0);
        let reset = packets.iter().copied().find(|p| {
            !outbound(c, p)
                && p.transport.tcp_flags & 4 != 0
                && p.timestamp >= outgoing[0].timestamp
        });
        let retransmitted = outgoing.len() >= 3
            && outgoing.last().unwrap().timestamp - outgoing[0].timestamp >= 3.0
            && outgoing
                .iter()
                .map(|p| p.transport.seq)
                .collect::<HashSet<_>>()
                .len()
                < outgoing.len();
        let established = packets.iter().any(|p| p.transport.tcp_flags & 0x12 == 0x12);
        if established && !response && (reset.is_some() || retransmitted) {
            let mut evidence = outgoing.iter().take(6).copied().collect::<Vec<_>>();
            if let Some(r) = reset {
                evidence.push(r);
            }
            result.push(finding(c,DpiCategory::DomainBlocking,Confidence::Observation,&evidence,"Named request did not receive an application response",format!("{phase} for {name} was followed by {}. This records the failure phase only. Compare the same server with a control name, and the same name over another path; server policy and service failures remain possible.",if reset.is_some(){"a peer reset"}else{"repeated transmission"})));
        }
    }
    if c.protocol == "QUIC"
        || c.protocol == "STUN"
        || c.protocol == "WireGuard"
        || c.protocol == "DTLS"
    {
        let attempts = packets
            .iter()
            .copied()
            .filter(|p| outbound(c, p) && p.transport.payload_len > 0)
            .collect::<Vec<_>>();
        let response = packets
            .iter()
            .any(|p| !outbound(c, p) && p.transport.payload_len > 0);
        if attempts.len() >= 3
            && !response
            && attempts.last().unwrap().timestamp - attempts[0].timestamp >= 3.0
        {
            result.push(finding(c,DpiCategory::ProtocolBlocking,Confidence::Observation,&attempts.iter().take(8).copied().collect::<Vec<_>>(),"Repeated UDP protocol requests received no response",format!("{} requests have no observed peer response. This does not distinguish an unavailable service, local filtering, UDP loss or protocol-specific blocking. Compare a working endpoint and TCP/TLS where supported.",c.protocol)));
        }
    }
    // Stable goodput is visible passively, its cause is not. Deliberately keep this an observation.
    let incoming = packets
        .iter()
        .copied()
        .filter(|p| !outbound(c, p) && p.transport.payload_len > 0 && p.transport.seq.is_some())
        .collect::<Vec<_>>();
    if let (Some(first), Some(last)) = (incoming.first(), incoming.last()) {
        let duration = last.timestamp - first.timestamp;
        if (12.0..3600.0).contains(&duration) {
            let mut buckets = HashMap::<u64, u64>::new();
            let mut seen = HashSet::new();
            let mut duplicates = 0;
            for p in &incoming {
                if !seen.insert((p.transport.seq, p.transport.payload_len)) {
                    duplicates += 1;
                    continue;
                }
                let bucket = (p.timestamp - first.timestamp).floor() as u64;
                *buckets.entry(bucket).or_default() += p.transport.payload_len as u64;
            }
            let complete = (1..duration.floor() as u64)
                .map(|i| *buckets.get(&i).unwrap_or(&0) as f64)
                .collect::<Vec<_>>();
            let mean = complete.iter().sum::<f64>() / complete.len().max(1) as f64;
            let variance = complete.iter().map(|n| (n - mean).powi(2)).sum::<f64>()
                / complete.len().max(1) as f64;
            if complete.len() >= 10
                && mean >= 1024.0
                && variance.sqrt() / mean < 0.08
                && duplicates * 20 < incoming.len()
                && !packets.iter().any(|p| p.transport.window == Some(0))
            {
                result.push(finding(c,DpiCategory::Shaping,Confidence::Observation,&incoming.iter().step_by((incoming.len()/8).max(1)).copied().collect::<Vec<_>>(),"Sustained receive rate is nearly constant",format!("Measured goodput is approximately {:.0} bytes/s across {} complete one-second intervals. A server rate limit or application pacing can look identical; controlled parallel measurements are required to identify network shaping.",mean,complete.len())));
            }
        }
    }
    let mut unique = HashSet::new();
    result.retain(|f| unique.insert((f.category as u8, f.packet_ids.clone())));
    result
}
fn contiguous_prefix(packets: &[&Packet], limit: usize) -> Vec<u8> {
    let Some(base) = packets.first().and_then(|p| p.transport.seq) else {
        return Vec::new();
    };
    let mut segments = packets.to_vec();
    segments.sort_by_key(|p| p.transport.seq.unwrap_or(base).wrapping_sub(base) as i32);
    let mut bytes = Vec::new();
    for p in segments {
        let start = p.transport.seq.unwrap().wrapping_sub(base) as i32;
        if start < 0 {
            continue;
        }
        let start = start as usize;
        if start > bytes.len() {
            break;
        }
        let skip = bytes.len() - start;
        let payload = p.payload();
        if skip >= payload.len() {
            continue;
        }
        let extra = &payload[skip..];
        if bytes.len() + extra.len() > limit {
            break;
        }
        bytes.extend(extra);
    }
    bytes
}
fn tls_name(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 9 || bytes[0] != 22 || bytes[1] != 3 || bytes[5] != 1 {
        return None;
    }
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    if record_len < 4 || record_len + 5 > bytes.len() {
        return None;
    }
    let b = &bytes[9..record_len + 5];
    let mut p = 34;
    p += 1 + *b.get(p)? as usize;
    let n = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 2 + n;
    p += 1 + *b.get(p)? as usize;
    let total = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 2;
    let end = p.checked_add(total)?;
    if end > b.len() {
        return None;
    }
    while p + 4 <= end {
        let kind = u16::from_be_bytes([b[p], b[p + 1]]);
        let n = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        p += 4;
        if p + n > end {
            return None;
        }
        if kind == 0 && n >= 5 && b[p + 2] == 0 {
            let len = u16::from_be_bytes([b[p + 3], b[p + 4]]) as usize;
            if len + 5 > n {
                return None;
            }
            return std::str::from_utf8(&b[p + 5..p + 5 + len])
                .ok()
                .map(str::to_string);
        }
        p += n;
    }
    None
}
fn http_host(bytes: &[u8]) -> Option<String> {
    if ![
        b"GET ".as_slice(),
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"CONNECT ",
    ]
    .iter()
    .any(|p| bytes.starts_with(p))
    {
        return None;
    }
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    std::str::from_utf8(&bytes[..end])
        .ok()?
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_owned())
}
fn question_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() < 12 {
        return Vec::new();
    }
    let mut pos = 12;
    for _ in 0..128 {
        let Some(&len) = b.get(pos) else {
            return Vec::new();
        };
        pos += 1;
        if len == 0 {
            if pos + 4 <= b.len() {
                return b[12..pos + 4].to_vec();
            }
            return Vec::new();
        }
        if len & 0xc0 != 0 || len > 63 {
            return Vec::new();
        }
        pos += len as usize;
        if pos > b.len() {
            return Vec::new();
        }
    }
    Vec::new()
}
