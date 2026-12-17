//! Bounded protocol-aware file editing. This crate never transmits packets.
mod quic;
mod simple;
mod stun;
mod tls;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolKind {
    TlsClientHello,
    QuicInitial,
    Stun,
    Http,
    DtlsClientHello,
    WireGuard,
    DiscordIpDiscovery,
}

impl ProtocolKind {
    pub const ALL: [Self; 7] = [
        Self::TlsClientHello,
        Self::QuicInitial,
        Self::Stun,
        Self::Http,
        Self::DtlsClientHello,
        Self::WireGuard,
        Self::DiscordIpDiscovery,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::TlsClientHello => "TLS ClientHello",
            Self::QuicInitial => "QUIC Initial",
            Self::Stun => "STUN",
            Self::Http => "HTTP/1 request",
            Self::DtlsClientHello => "DTLS ClientHello",
            Self::WireGuard => "WireGuard handshake",
            Self::DiscordIpDiscovery => "Discord IP discovery",
        }
    }
}

impl std::fmt::Display for ProtocolKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoStatus {
    NotPresent,
    Verified,
    Unverified,
}

#[derive(Debug, Clone)]
pub struct Inspection {
    pub sni: Option<String>,
    pub padding: usize,
    pub extensions: Vec<u16>,
    pub fields: Vec<(String, String)>,
    pub crypto: CryptoStatus,
    pub notes: Vec<String>,
}

impl Default for Inspection {
    fn default() -> Self {
        Self {
            sni: None,
            padding: 0,
            extensions: Vec::new(),
            fields: Vec::new(),
            crypto: CryptoStatus::NotPresent,
            notes: Vec::new(),
        }
    }
}

/// A None option means preserve the original value. Unsupported edits fail.
#[derive(Debug, Clone, Default)]
pub struct EditOptions {
    pub sni: Option<String>,
    pub padding: Option<usize>,
    pub target_size: Option<usize>,
    pub alpn: Option<Vec<String>>,
    pub remove_extensions: Vec<u16>,
    pub extension_order: Option<Vec<u16>>,
    pub http_host: Option<String>,
    pub http_path: Option<String>,
    pub stun_integrity_key: Option<Vec<u8>>,
    /// Validated protocol field names and values, as listed by inspect().
    pub fields: Vec<(String, String)>,
}

impl EditOptions {
    pub(crate) fn tls_edits(&self) -> bool {
        self.sni.is_some()
            || self.alpn.is_some()
            || self.padding.is_some()
            || self.target_size.is_some()
            || !self.remove_extensions.is_empty()
            || self.extension_order.is_some()
    }
    pub(crate) fn is_empty(&self) -> bool {
        !self.tls_edits()
            && self.http_host.is_none()
            && self.http_path.is_none()
            && self.fields.is_empty()
    }
    pub(crate) fn no_tls_fields(&self) -> Result<()> {
        ensure!(
            self.sni.is_none()
                && self.alpn.is_none()
                && self.remove_extensions.is_empty()
                && self.extension_order.is_none(),
            "This protocol has no TLS extensions or SNI"
        );
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct PacketDocument {
    kind: ProtocolKind,
    bytes: Vec<u8>,
    inspection: Inspection,
}

impl PacketDocument {
    pub fn detect(bytes: &[u8]) -> Result<Self> {
        for kind in ProtocolKind::ALL {
            if let Ok(doc) = Self::parse(kind, bytes) {
                return Ok(doc);
            }
        }
        bail!("No complete supported protocol message found")
    }
    pub fn parse(kind: ProtocolKind, bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= 16 * 1024 * 1024,
            "Protocol message exceeds 16 MiB limit"
        );
        let inspection = match kind {
            ProtocolKind::TlsClientHello => tls::inspect_tls(bytes)?,
            ProtocolKind::QuicInitial => quic::inspect(bytes)?,
            ProtocolKind::Stun => stun::inspect(bytes)?,
            ProtocolKind::Http => simple::inspect_http(bytes)?,
            ProtocolKind::DtlsClientHello => tls::inspect_dtls(bytes)?,
            ProtocolKind::WireGuard => simple::inspect_wireguard(bytes)?,
            ProtocolKind::DiscordIpDiscovery => simple::inspect_discord(bytes)?,
        };
        Ok(Self {
            kind,
            bytes: bytes.to_vec(),
            inspection,
        })
    }
    pub fn generate(kind: ProtocolKind) -> Result<Self> {
        let bytes = match kind {
            ProtocolKind::TlsClientHello => tls::generate_tls()?,
            ProtocolKind::QuicInitial => quic::generate(1)?,
            ProtocolKind::Stun => stun::generate(),
            ProtocolKind::Http => {
                b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".to_vec()
            }
            ProtocolKind::DtlsClientHello => tls::generate_dtls()?,
            ProtocolKind::WireGuard => simple::generate_wireguard(),
            ProtocolKind::DiscordIpDiscovery => simple::generate_discord(),
        };
        Self::parse(kind, &bytes)
    }
    /// Reassemble CRYPTO fragments from several client Initial datagrams and
    /// return a new synthetic Initial containing the complete ClientHello.
    /// Non-Initial coalesced packets are not copied into the synthetic result.
    pub fn from_quic_datagrams(datagrams: &[&[u8]]) -> Result<Self> {
        Self::parse(ProtocolKind::QuicInitial, &quic::combine(datagrams)?)
    }
    pub fn kind(&self) -> ProtocolKind {
        self.kind
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
    pub fn inspect(&self) -> Inspection {
        self.inspection.clone()
    }
    pub fn summary(&self) -> String {
        let mut value = format!("{} | {} bytes", self.kind.name(), self.bytes.len());
        if let Some(sni) = &self.inspection.sni {
            value.push_str(&format!(" | {sni}"));
        }
        value
    }
    pub fn edit(&self, options: &EditOptions) -> Result<Self> {
        if options.is_empty() {
            return Ok(self.clone());
        }
        ensure!(
            options.target_size.is_none_or(|s| s <= 16 * 1024 * 1024),
            "Target size exceeds 16 MiB limit"
        );
        let bytes = match self.kind {
            ProtocolKind::TlsClientHello => tls::edit_tls(&self.bytes, options)?,
            ProtocolKind::QuicInitial => quic::edit(&self.bytes, options)?,
            ProtocolKind::Stun => stun::edit(&self.bytes, options)?,
            ProtocolKind::Http => simple::edit_http(&self.bytes, options)?,
            ProtocolKind::DtlsClientHello => tls::edit_dtls(&self.bytes, options)?,
            ProtocolKind::WireGuard => simple::edit_wireguard(&self.bytes, options)?,
            ProtocolKind::DiscordIpDiscovery => simple::edit_discord(&self.bytes, options)?,
        };
        let mut doc = Self::parse(self.kind, &bytes)?;
        if self.kind == ProtocolKind::Stun && options.stun_integrity_key.is_some() {
            doc.inspection = stun::inspect_with_key(&bytes, options.stun_integrity_key.as_deref())?;
        }
        Ok(doc)
    }
    pub fn verify_integrity(&self, key: &[u8]) -> Result<Inspection> {
        ensure!(
            self.kind == ProtocolKind::Stun,
            "External integrity key supported for STUN only"
        );
        stun::inspect_with_key(&self.bytes, Some(key))
    }
}

pub(crate) struct Cursor<'a> {
    pub data: &'a [u8],
    pub pos: usize,
}
impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow::anyhow!("Length overflow"))?;
        ensure!(
            end <= self.data.len(),
            "Truncated message at byte {}: need {n} bytes",
            self.pos
        );
        let result = &self.data[self.pos..end];
        self.pos = end;
        Ok(result)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
    pub fn u24(&mut self) -> Result<usize> {
        let b = self.take(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }
    pub fn left(&self) -> usize {
        self.data.len() - self.pos
    }
    pub fn finish(&self) -> Result<()> {
        ensure!(self.left() == 0, "Unexpected trailing bytes");
        Ok(())
    }
}
pub(crate) fn put16(out: &mut Vec<u8>, n: usize) -> Result<()> {
    ensure!(n <= u16::MAX as usize, "Length exceeds 65535");
    out.extend_from_slice(&(n as u16).to_be_bytes());
    Ok(())
}
pub(crate) fn put24(out: &mut Vec<u8>, n: usize) -> Result<()> {
    ensure!(n < 1 << 24, "Handshake too large");
    out.extend_from_slice(&(n as u32).to_be_bytes()[1..]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_messages_detect_and_roundtrip() {
        for kind in ProtocolKind::ALL {
            let doc = PacketDocument::generate(kind).unwrap();
            assert_eq!(PacketDocument::detect(doc.bytes()).unwrap().kind(), kind);
            assert_eq!(
                doc.edit(&EditOptions::default()).unwrap().bytes(),
                doc.bytes()
            );
        }
    }
    #[test]
    fn truncation_never_panics() {
        for kind in ProtocolKind::ALL {
            let doc = PacketDocument::generate(kind).unwrap();
            for n in 0..doc.bytes().len() {
                assert!(PacketDocument::parse(kind, &doc.bytes()[..n]).is_err());
            }
        }
    }
    #[test]
    fn malformed_input_never_panics() {
        for len in 0..512 {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + len) & 255) as u8).collect();
            for kind in ProtocolKind::ALL {
                let _ = PacketDocument::parse(kind, &data);
            }
        }
    }
}
