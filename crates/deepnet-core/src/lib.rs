//! Capture data, connection indexing and evidence-based interference analysis.
mod buffer;
mod capture;
mod decode;
mod dpi;
mod session;
mod store;

pub use buffer::PacketBuffer;
pub use capture::{
    PcapNgStreamDecoder, PcapNgWriter, read_capture, read_capture_bytes, read_capture_live,
    write_capture, write_pcapng_stream,
};
pub use decode::decode_packet;
pub use dpi::{Confidence, DpiCategory, DpiFinding, analyze_connection};
pub use session::{
    Connection, Endpoint, ProcessKey, ReassembledMessage, Session, SessionIndex, StreamChunk,
    extract_messages, follow_stream,
};
pub use store::SessionStore;

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub started_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportMeta {
    pub tcp_flags: u8,
    pub seq: Option<u32>,
    pub ack: Option<u32>,
    pub ttl: Option<u8>,
    pub window: Option<u16>,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub ip_id: Option<u16>,
    pub fragmented: bool,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Packet {
    pub id: u64,
    pub timestamp: f64,
    pub interface_id: u32,
    pub link_type: u32,
    pub data: Vec<u8>,
    /// Original packet length on the wire, before any capture snap length.
    #[serde(default)]
    pub original_len: u32,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: String,
    pub info: String,
    /// Wireshark's evaluated row colors. Derived display metadata, not wire bytes.
    #[serde(default)]
    pub color: Option<PacketColor>,
    #[serde(default)]
    pub server_names: Vec<String>,
    pub process: Option<ProcessInfo>,
    #[serde(default)]
    pub transport: TransportMeta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketColor {
    pub foreground: [u8; 3],
    pub background: [u8; 3],
}

impl Packet {
    pub fn from_bytes(
        id: u64,
        timestamp: f64,
        interface_id: u32,
        link_type: u32,
        data: Vec<u8>,
    ) -> Self {
        let mut packet = Self {
            id,
            timestamp,
            interface_id,
            link_type,
            original_len: data.len().min(u32::MAX as usize) as u32,
            data,
            ..Self::default()
        };
        decode_packet(&mut packet);
        packet
    }

    pub fn payload(&self) -> &[u8] {
        let start = self.transport.payload_offset.min(self.data.len());
        let end = start
            .saturating_add(self.transport.payload_len)
            .min(self.data.len());
        &self.data[start..end]
    }
}
