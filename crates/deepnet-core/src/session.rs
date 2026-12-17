use crate::{DpiFinding, Packet, ProcessInfo, analyze_connection};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    net::IpAddr,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub struct ProcessKey {
    pub pid: u32,
    pub started_at: u64,
}
impl From<&ProcessInfo> for ProcessKey {
    fn from(p: &ProcessInfo) -> Self {
        Self {
            pid: p.pid,
            started_at: p.started_at,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}
impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{ip}:{}", self.port),
            IpAddr::V6(ip) => write!(f, "[{ip}]:{}", self.port),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    pub id: u64,
    pub process: Option<ProcessInfo>,
    pub local: Endpoint,
    pub remote: Endpoint,
    pub protocol: String,
    pub packet_ids: Vec<u64>,
    pub started_at: f64,
    pub last_seen: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub state: String,
    #[serde(default)]
    pub server_names: Vec<String>,
}
impl Connection {
    pub fn analyze(&self, packets: &crate::PacketBuffer) -> Vec<DpiFinding> {
        let frames = self
            .packet_ids
            .iter()
            .filter_map(|&id| packets.position(id).map(|pos| &packets[pos]))
            .collect::<Vec<_>>();
        analyze_connection(self, &frames)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Session {
    pub packets: crate::PacketBuffer,
    pub connections: Vec<Connection>,
    pub findings: Vec<DpiFinding>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

#[derive(PartialEq, Eq, Hash)]
struct FlowKey {
    a: Endpoint,
    b: Endpoint,
    tcp: bool,
    interface: u32,
}
#[derive(Default)]
struct FlowGeneration {
    owners: HashMap<Option<ProcessKey>, usize>,
    initial_sequence: Option<u32>,
    progressed: bool,
    last_seen: f64,
}
fn update_state(c: &mut Connection, p: &Packet) {
    if p.transport.tcp_flags & 4 != 0 {
        c.state = "Reset".into();
    } else if p.transport.tcp_flags & 1 != 0 {
        c.state = "Closed".into();
    } else if c.state != "Closed" && c.state != "Reset" {
        if p.transport.tcp_flags & 0x12 == 0x12 {
            c.state = "Established".into();
        } else if p.transport.payload_len > 0 {
            c.state = "Active".into();
        }
    }
}
// A normal frame has one owner. Only shared loopback views need a heap allocation.
#[derive(Default)]
enum Owners {
    #[default]
    None,
    One(usize),
    Shared(Vec<usize>),
}
impl Owners {
    fn add(&mut self, index: usize) {
        match self {
            Self::None => *self = Self::One(index),
            Self::One(first) if *first != index => *self = Self::Shared(vec![*first, index]),
            Self::Shared(all) if !all.contains(&index) => all.push(index),
            _ => {}
        }
    }
    fn as_slice(&self) -> &[usize] {
        match self {
            Self::None => &[],
            Self::One(owner) => std::slice::from_ref(owner),
            Self::Shared(all) => all,
        }
    }
}

/// Retains transport generations across live batches. Every packet is indexed once.
#[derive(Default)]
pub struct SessionIndex {
    locals: HashSet<IpAddr>,
    active: HashMap<FlowKey, FlowGeneration>,
    scope_revision: u64,
    owners: Vec<Owners>,
}
impl SessionIndex {
    pub fn new(addresses: &[IpAddr]) -> Self {
        Self {
            locals: addresses.iter().copied().collect(),
            ..Self::default()
        }
    }
    pub fn append(&mut self, session: &mut Session, incoming: Vec<Packet>) {
        let previous_count = session.packets.len();
        session.packets.extend(incoming);
        let packets = &session.packets;
        self.owners.resize_with(packets.len(), Owners::default);
        let locals = &self.locals;
        let connections = &mut session.connections;
        let active = &mut self.active;
        for position in previous_count..packets.len() {
            let p = &packets[position];
            let (Some(src), Some(dst), Some(sp), Some(dp)) = (p.src, p.dst, p.src_port, p.dst_port)
            else {
                continue;
            };
            let s = Endpoint { ip: src, port: sp };
            let d = Endpoint { ip: dst, port: dp };
            let tcp = p.transport.seq.is_some();
            let key = FlowKey {
                a: s.min(d),
                b: s.max(d),
                tcp,
                interface: p.interface_id,
            };
            let loopback = (src.is_loopback() && dst.is_loopback())
                || (locals.contains(&src) && locals.contains(&dst));
            let initial_syn = tcp && p.transport.tcp_flags & 0x12 == 2;
            let owner = p.process.as_ref().map(ProcessKey::from);
            let epoch = active.entry(key).or_default();
            let fresh = epoch.owners.is_empty()
                || p.timestamp - epoch.last_seen > if tcp { 120.0 } else { 30.0 }
                || (initial_syn
                    && (epoch.progressed
                        || epoch
                            .initial_sequence
                            .is_some_and(|seq| Some(seq) != p.transport.seq)));
            if fresh {
                epoch.owners.clear();
                epoch.initial_sequence = None;
                epoch.progressed = false;
            }
            epoch.last_seen = p.timestamp;
            if initial_syn {
                epoch.initial_sequence = p.transport.seq;
            } else if tcp {
                epoch.progressed = true;
            }
            let existing = epoch.owners.get(&owner).copied().or_else(|| {
                if owner.is_some() {
                    epoch.owners.get(&None).copied()
                } else if epoch.owners.len() == 1 {
                    epoch.owners.values().next().copied()
                } else {
                    None
                }
            });
            let index = if let Some(index) = existing {
                if connections[index].process.is_none() && owner.is_some() {
                    epoch.owners.remove(&None);
                    epoch.owners.insert(owner, index);
                    self.scope_revision += 1;
                    if loopback && connections[index].local != s {
                        let c = &mut connections[index];
                        c.local = s;
                        c.remote = d;
                        std::mem::swap(&mut c.bytes_sent, &mut c.bytes_received);
                    }
                }
                index
            } else {
                let outbound = if loopback && owner.is_some() {
                    // IP Helper/ETW annotation checks the source endpoint first for local-local traffic.
                    true
                } else if locals.contains(&src) && !locals.contains(&dst) {
                    true
                } else if (locals.contains(&dst) && !locals.contains(&src))
                    || (tcp && p.transport.tcp_flags & 0x12 == 0x12)
                {
                    false
                } else if initial_syn {
                    true
                } else {
                    sp >= dp
                };
                let index = connections.len();
                connections.push(Connection {
                    id: index as u64 + 1,
                    process: p.process.clone(),
                    local: if outbound { s } else { d },
                    remote: if outbound { d } else { s },
                    protocol: if tcp { "TCP" } else { "UDP" }.into(),
                    packet_ids: Vec::new(),
                    started_at: p.timestamp,
                    last_seen: p.timestamp,
                    bytes_sent: 0,
                    bytes_received: 0,
                    state: if initial_syn { "SYN sent" } else { "Active" }.into(),
                    server_names: Vec::new(),
                });
                epoch.owners.insert(owner, index);
                index
            };
            // Only replay history once, when a new local owner joins the exchange.
            // Thereafter each packet contributes once to each known owner's counters.
            if connections[index].process.is_none() && owner.is_some() {
                connections[index].process = p.process.clone();
            }
            if loopback
                && owner.is_some()
                && let Some(&peer) = epoch
                    .owners
                    .iter()
                    .find_map(|(key, i)| (key.is_some() && *i != index).then_some(i))
                && connections[index].packet_ids.len() < connections[peer].packet_ids.len()
            {
                let mut history = connections[peer].clone();
                if history.local != connections[index].local {
                    std::mem::swap(&mut history.local, &mut history.remote);
                    std::mem::swap(&mut history.bytes_sent, &mut history.bytes_received);
                }
                history.id = connections[index].id;
                history.process = p.process.clone();
                for id in &history.packet_ids {
                    if let Some(pos) = packets.position(*id) {
                        self.owners[pos].add(index);
                    }
                }
                connections[index] = history;
                self.scope_revision += 1;
            }
            let owners = &mut self.owners[position];
            owners.add(index);
            if loopback {
                for (key, &other) in &epoch.owners {
                    if key.is_some() && other != index {
                        owners.add(other);
                    }
                }
            }
            for &i in owners.as_slice() {
                let c = &mut connections[i];
                if !matches!(p.protocol.as_str(), "TCP" | "UDP" | "Unknown") {
                    c.protocol = p.protocol.clone();
                }
                c.packet_ids.push(p.id);
                c.last_seen = c.last_seen.max(p.timestamp);
                if s == c.local {
                    c.bytes_sent += p.transport.payload_len as u64;
                } else {
                    c.bytes_received += p.transport.payload_len as u64;
                }
                update_state(c, p);
                merge_names(&mut c.server_names, &p.server_names);
            }
        }
    }

    /// Build lookup tables without changing the saved generations or ownership.
    pub fn for_stored_session(session: &Session) -> Self {
        let mut index = Self::default();
        index
            .owners
            .resize_with(session.packets.len(), Owners::default);
        for (i, c) in session.connections.iter().enumerate() {
            for id in &c.packet_ids {
                if let Some(pos) = session.packets.position(*id) {
                    index.owners[pos].add(i);
                }
            }
        }
        index
    }

    pub fn owners_at(&self, position: usize) -> &[usize] {
        self.owners.get(position).map_or(&[], Owners::as_slice)
    }
    pub fn scope_revision(&self) -> u64 {
        self.scope_revision
    }
    pub fn update_server_names(&self, session: &mut Session, id: u64, names: Vec<String>) {
        if !names.is_empty()
            && let Some(position) = session.packets.position(id)
            && let Some(packet) = session.packets.get_mut(position)
        {
            merge_names(&mut packet.server_names, &names);
            for &owner in self.owners_at(position) {
                merge_names(&mut session.connections[owner].server_names, &names);
            }
        }
    }
    pub fn update_color(&self, session: &mut Session, id: u64, color: Option<crate::PacketColor>) {
        if let Some(position) = session.packets.position(id)
            && let Some(packet) = session.packets.get_mut(position)
        {
            packet.color = color;
        }
    }
    pub fn update_summary(&self, session: &mut Session, id: u64, protocol: String, info: String) {
        if let Some(position) = session.packets.position(id)
            && let Some(packet) = session.packets.get_mut(position)
        {
            if !matches!(protocol.as_str(), "TCP" | "UDP" | "Unknown") {
                for &owner in self.owners_at(position) {
                    session.connections[owner].protocol.clone_from(&protocol);
                }
            }
            packet.protocol = protocol;
            packet.info = info;
        }
    }
}
impl Session {
    /// Restore derived connection metadata without changing saved connection generations.
    pub fn refresh_server_names(&mut self) {
        for connection in &mut self.connections {
            for &id in &connection.packet_ids {
                if let Some(pos) = self.packets.position(id) {
                    merge_names(
                        &mut connection.server_names,
                        &self.packets[pos].server_names,
                    );
                }
            }
        }
    }
    pub fn from_packets(packets: Vec<Packet>) -> Self {
        Self::with_local_addresses(packets, &[])
    }
    pub fn with_local_addresses(packets: Vec<Packet>, addresses: &[IpAddr]) -> Self {
        let mut session = Self::index_packets(packets, addresses);
        session.reanalyze();
        session
    }
    /// Build connection indexes without scanning unrelated connections for DPI.
    pub fn index_packets(packets: Vec<Packet>, addresses: &[IpAddr]) -> Self {
        let mut session = Self::default();
        SessionIndex::new(addresses).append(&mut session, packets);
        session
    }
    pub fn reanalyze(&mut self) {
        self.findings = self
            .connections
            .iter()
            .flat_map(|c| c.analyze(&self.packets))
            .collect();
    }
    pub fn packet(&self, id: u64) -> Option<&Packet> {
        self.packets.position(id).and_then(|i| self.packets.get(i))
    }
    pub fn connection(&self, id: u64) -> Option<&Connection> {
        self.connections
            .get(id.saturating_sub(1) as usize)
            .filter(|c| c.id == id)
            .or_else(|| self.connections.iter().find(|c| c.id == id))
    }
    pub fn process_groups(&self) -> HashMap<Option<ProcessKey>, HashMap<Endpoint, Vec<u64>>> {
        let mut groups = HashMap::<Option<ProcessKey>, HashMap<Endpoint, Vec<u64>>>::new();
        for c in &self.connections {
            groups
                .entry(c.process.as_ref().map(ProcessKey::from))
                .or_default()
                .entry(c.remote)
                .or_default()
                .push(c.id);
        }
        groups
    }
}

fn merge_names(target: &mut Vec<String>, names: &[String]) {
    for name in names {
        if !name.is_empty() && !target.iter().any(|old| old.eq_ignore_ascii_case(name)) {
            target.push(name.clone());
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamChunk {
    pub packet_id: u64,
    pub outbound: bool,
    pub data: Vec<u8>,
    pub gap_before: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReassembledMessage {
    pub protocol: String,
    pub outbound: bool,
    pub packet_ids: Vec<u64>,
    pub data: Vec<u8>,
}

/// Extract complete framed messages for export. Incomplete TCP messages and gaps are never padded.
pub fn extract_messages(session: &Session, connection_id: u64) -> Vec<ReassembledMessage> {
    let Some(c) = session.connections.iter().find(|c| c.id == connection_id) else {
        return Vec::new();
    };
    let by_id: HashMap<u64, &Packet> = session.packets.iter().map(|p| (p.id, p)).collect();
    let mut result = Vec::new();
    if !c
        .packet_ids
        .iter()
        .filter_map(|id| by_id.get(id))
        .any(|p| p.transport.seq.is_some())
    {
        for id in &c.packet_ids {
            if let Some(p) = by_id.get(id)
                && !p.payload().is_empty()
                && !p.transport.fragmented
                && !p.transport.truncated
            {
                result.push(ReassembledMessage {
                    protocol: p.protocol.clone(),
                    outbound: p.src == Some(c.local.ip) && p.src_port == Some(c.local.port),
                    packet_ids: vec![*id],
                    data: p.payload().to_vec(),
                });
            }
        }
        return result;
    }
    let chunks = follow_stream(session, connection_id);
    for direction in [true, false] {
        let mut bytes = Vec::new();
        let mut sources = Vec::new();
        for chunk in chunks.iter().filter(|c| c.outbound == direction) {
            let unsafe_source = by_id
                .get(&chunk.packet_id)
                .is_none_or(|p| p.transport.fragmented || p.transport.truncated);
            if chunk.gap_before || unsafe_source {
                extract_framed(&bytes, &sources, direction, &mut result);
                bytes.clear();
                sources.clear();
            }
            if unsafe_source {
                continue;
            }
            if bytes.len().saturating_add(chunk.data.len()) > 16 * 1024 * 1024 {
                break;
            }
            let start = bytes.len();
            bytes.extend(&chunk.data);
            sources.push(MessageSource {
                packet_id: chunk.packet_id,
                start,
                end: bytes.len(),
            });
        }
        extract_framed(&bytes, &sources, direction, &mut result);
    }
    result
}
struct MessageSource {
    packet_id: u64,
    start: usize,
    end: usize,
}
fn message_packet_ids(sources: &[MessageSource], start: usize, end: usize) -> Vec<u64> {
    let mut seen = HashSet::new();
    sources
        .iter()
        .filter(|s| s.start < end && s.end > start && seen.insert(s.packet_id))
        .map(|s| s.packet_id)
        .collect()
}
fn extract_framed(
    bytes: &[u8],
    sources: &[MessageSource],
    outbound: bool,
    result: &mut Vec<ReassembledMessage>,
) {
    let mut pos = 0;
    while pos < bytes.len() {
        let b = &bytes[pos..];
        if b.len() >= 5 && b[0] == 22 && b[1] == 3 {
            let mut end = 0;
            let mut handshake = Vec::<u8>::new();
            while end + 5 <= b.len() && b[end] == 22 && b[end + 1] == 3 {
                let n = u16::from_be_bytes([b[end + 3], b[end + 4]]) as usize;
                if n > 18432 || end + 5 + n > b.len() {
                    break;
                }
                handshake.extend(&b[end + 5..end + 5 + n]);
                end += 5 + n;
                if handshake.len() >= 4 {
                    let size = ((handshake[1] as usize) << 16)
                        | ((handshake[2] as usize) << 8)
                        | handshake[3] as usize;
                    if handshake.len() >= size + 4 {
                        if handshake[0] == 1 {
                            result.push(ReassembledMessage {
                                protocol: "TLS ClientHello".into(),
                                outbound,
                                packet_ids: message_packet_ids(sources, pos, pos + end),
                                data: b[..end].to_vec(),
                            });
                        }
                        break;
                    }
                }
            }
            if end == 0 {
                break;
            }
            pos += end;
        } else if [
            b"GET ".as_slice(),
            b"POST ",
            b"HEAD ",
            b"PUT ",
            b"DELETE ",
            b"OPTIONS ",
            b"PATCH ",
            b"CONNECT ",
        ]
        .iter()
        .any(|prefix| b.starts_with(prefix))
        {
            let Some(header_end) = b.windows(4).position(|w| w == b"\r\n\r\n").map(|n| n + 4)
            else {
                break;
            };
            let headers = String::from_utf8_lossy(&b[..header_end]);
            if headers
                .lines()
                .any(|s| s.to_ascii_lowercase().starts_with("transfer-encoding:"))
            {
                break;
            }
            let mut content_length = 0;
            let mut invalid = false;
            for line in headers.lines() {
                if let Some((key, value)) = line.split_once(':')
                    && key.eq_ignore_ascii_case("content-length")
                {
                    match value.trim().parse::<usize>() {
                        Ok(n) => content_length = n,
                        Err(_) => invalid = true,
                    }
                }
            }
            let Some(end) = header_end.checked_add(content_length) else {
                break;
            };
            if invalid || end > b.len() {
                break;
            }
            result.push(ReassembledMessage {
                protocol: "HTTP".into(),
                outbound,
                packet_ids: message_packet_ids(sources, pos, pos + end),
                data: b[..end].to_vec(),
            });
            pos += end;
        } else {
            break;
        }
    }
}

/// TCP segments are ordered by sequence number, with overlaps removed. UDP datagrams stay distinct.
pub fn follow_stream(session: &Session, connection_id: u64) -> Vec<StreamChunk> {
    let Some(c) = session.connections.iter().find(|c| c.id == connection_id) else {
        return Vec::new();
    };
    let ids: HashSet<u64> = c.packet_ids.iter().copied().collect();
    let mut result = Vec::new();
    for outbound in [true, false] {
        let mut packets = session
            .packets
            .iter()
            .filter(|p| {
                ids.contains(&p.id)
                    && p.src.is_some_and(|ip| ip == c.local.ip)
                    && p.src_port == Some(c.local.port)
            })
            .collect::<Vec<_>>();
        if !outbound {
            packets = session
                .packets
                .iter()
                .filter(|p| {
                    ids.contains(&p.id)
                        && !(p.src == Some(c.local.ip) && p.src_port == Some(c.local.port))
                })
                .collect();
        }
        let base = packets.iter().find_map(|p| p.transport.seq);
        if let Some(base) = base {
            packets.sort_by_key(|p| p.transport.seq.unwrap_or(base).wrapping_sub(base) as i32);
        }
        let mut next: Option<i64> = None;
        for p in packets {
            let payload = p.payload();
            if payload.is_empty() {
                continue;
            }
            let Some(seq) = p.transport.seq else {
                result.push(StreamChunk {
                    packet_id: p.id,
                    outbound,
                    data: payload.to_vec(),
                    gap_before: false,
                });
                continue;
            };
            let start = seq.wrapping_sub(base.unwrap_or(seq)) as i32 as i64
                + if p.transport.tcp_flags & 2 != 0 { 1 } else { 0 };
            let end = start + payload.len() as i64;
            let cursor = next.unwrap_or(start);
            if end <= cursor {
                continue;
            }
            let skip = (cursor - start).max(0) as usize;
            result.push(StreamChunk {
                packet_id: p.id,
                outbound,
                data: payload[skip..].to_vec(),
                gap_before: start > cursor,
            });
            next = Some(end);
        }
    }
    result
}
