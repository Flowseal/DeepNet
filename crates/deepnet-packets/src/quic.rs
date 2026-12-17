//! QUIC client Initial protection (RFC 9001 and RFC 9369).
use crate::{CryptoStatus, Cursor, EditOptions, Inspection, tls::ClientHello};
use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit},
};
use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Result, bail, ensure};
use hkdf::Hkdf;
use sha2::Sha256;

const V2: u32 = 0x6b3343cf;
const SALT1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}
fn expand(secret: &[u8], label: &str, out: &mut [u8]) -> Result<()> {
    let label = format!("tls13 {label}");
    let mut info = (out.len() as u16).to_be_bytes().to_vec();
    info.push(label.len() as u8);
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    Hkdf::<Sha256>::from_prk(secret)
        .map_err(|_| anyhow::anyhow!("HKDF PRK length"))?
        .expand(&info, out)
        .map_err(|_| anyhow::anyhow!("HKDF expansion"))?;
    Ok(())
}
fn keys(version: u32, dcid: &[u8]) -> Result<Keys> {
    ensure!(
        matches!(version, 1 | V2),
        "Only QUIC v1 and v2 are supported"
    );
    let salt = if version == 1 { &SALT1 } else { &SALT2 };
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
    let mut secret = [0; 32];
    expand(&prk, "client in", &mut secret)?;
    let mut keys = Keys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    let prefix = if version == 1 { "quic" } else { "quicv2" };
    expand(&secret, &format!("{prefix} key"), &mut keys.key)?;
    expand(&secret, &format!("{prefix} iv"), &mut keys.iv)?;
    expand(&secret, &format!("{prefix} hp"), &mut keys.hp)?;
    Ok(keys)
}
fn mask(hp: &[u8; 16], sample: &[u8]) -> Result<[u8; 16]> {
    ensure!(
        sample.len() >= 16,
        "QUIC header protection sample truncated"
    );
    let cipher = Aes128::new_from_slice(hp)?;
    let mut block = aes::cipher::Block::<Aes128>::clone_from_slice(&sample[..16]);
    cipher.encrypt_block(&mut block);
    Ok(block.into())
}
fn nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut nonce = *iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= *b;
    }
    nonce
}
fn varint(c: &mut Cursor<'_>) -> Result<u64> {
    let first = c.u8()?;
    let n = 1usize << (first >> 6);
    let mut value = (first & 0x3f) as u64;
    for b in c.take(n - 1)? {
        value = (value << 8) | *b as u64;
    }
    Ok(value)
}
fn put_varint(out: &mut Vec<u8>, n: u64) -> Result<()> {
    let (width, tag) = if n < 64 {
        (1, 0)
    } else if n < 16384 {
        (2, 0x40)
    } else if n < (1 << 30) {
        (4, 0x80)
    } else if n < (1 << 62) {
        (8, 0xc0)
    } else {
        bail!("QUIC varint too large")
    };
    let bytes = n.to_be_bytes();
    let start = out.len();
    out.extend_from_slice(&bytes[8 - width..]);
    out[start] |= tag;
    Ok(())
}
#[derive(Clone)]
enum Frame {
    Raw(Vec<u8>),
    Crypto { offset: usize, data: Vec<u8> },
}
struct Initial {
    version: u32,
    first: u8,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    token: Vec<u8>,
    pn: u64,
    pn_len: usize,
    frames: Vec<Frame>,
    padding: usize,
    suffix: Vec<u8>,
    original_len: usize,
}
impl Initial {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        let first = c.u8()?;
        ensure!(
            first & 0xc0 == 0xc0,
            "Expected QUIC long header with fixed bit"
        );
        let version = u32::from_be_bytes(c.take(4)?.try_into()?);
        ensure!(matches!(version, 1 | V2), "Unsupported QUIC version");
        ensure!(
            if version == 1 {
                first & 0x30 == 0
            } else {
                first & 0x30 == 0x10
            },
            "Expected QUIC Initial packet"
        );
        let n = c.u8()? as usize;
        ensure!(n <= 20, "QUIC DCID exceeds 20 bytes");
        let dcid = c.take(n)?.to_vec();
        let n = c.u8()? as usize;
        ensure!(n <= 20, "QUIC SCID exceeds 20 bytes");
        let scid = c.take(n)?.to_vec();
        let n = varint(&mut c)?;
        ensure!(n <= c.left() as u64, "Truncated QUIC token");
        let token = c.take(n as usize)?.to_vec();
        let n = varint(&mut c)?;
        ensure!(n <= c.left() as u64, "Truncated QUIC protected payload");
        let end = c.pos + n as usize;
        let pn_offset = c.pos;
        ensure!(
            pn_offset + 20 <= end,
            "QUIC packet is too short for header protection"
        );
        let k = keys(version, &dcid)?;
        let m = mask(&k.hp, &bytes[pn_offset + 4..end])?;
        let first = first ^ (m[0] & 0x0f);
        ensure!(
            first & 0x0c == 0,
            "Invalid QUIC reserved bits after header protection"
        );
        let pn_len = (first & 3) as usize + 1;
        let mut aad = bytes[..pn_offset + pn_len].to_vec();
        aad[0] = first;
        let mut pn = 0;
        for i in 0..pn_len {
            aad[pn_offset + i] ^= m[i + 1];
            pn = (pn << 8) | aad[pn_offset + i] as u64;
        }
        let cipher = Aes128Gcm::new_from_slice(&k.key)?;
        let nonce = nonce(&k.iv, pn);
        let plain=cipher.decrypt(Nonce::from_slice(&nonce),Payload{msg:&bytes[pn_offset+pn_len..end],aad:&aad}).map_err(|_|anyhow::anyhow!("QUIC client Initial authentication failed; original DCID or full packet number may be unavailable"))?;
        let (frames, padding) = parse_frames(&plain)?;
        Ok(Self {
            version,
            first,
            dcid,
            scid,
            token,
            pn,
            pn_len,
            frames,
            padding,
            suffix: bytes[end..].to_vec(),
            original_len: bytes.len(),
        })
    }
    fn crypto(&self) -> Result<Vec<u8>> {
        let max = self
            .frames
            .iter()
            .filter_map(|f| {
                if let Frame::Crypto { offset, data } = f {
                    Some(offset + data.len())
                } else {
                    None
                }
            })
            .max()
            .unwrap_or(0);
        ensure!(
            max > 0 && max <= 1024 * 1024,
            "No CRYPTO data or CRYPTO stream exceeds 1 MiB"
        );
        let mut out = vec![0; max];
        let mut present = vec![false; max];
        for f in &self.frames {
            if let Frame::Crypto { offset, data } = f {
                for (i, b) in data.iter().enumerate() {
                    ensure!(
                        !present[offset + i] || out[offset + i] == *b,
                        "Conflicting QUIC CRYPTO fragments"
                    );
                    out[offset + i] = *b;
                    present[offset + i] = true;
                }
            }
        }
        ensure!(
            present.iter().all(|b| *b),
            "Incomplete QUIC CRYPTO stream; capture all ClientHello fragments before editing"
        );
        Ok(out)
    }
    fn hello(&self) -> Result<ClientHello> {
        ClientHello::from_handshake(&self.crypto()?)
    }
    fn inspection(&self) -> Inspection {
        let mut result = match self.hello() {
            Ok(h) => h.inspection(),
            Err(e) => Inspection {
                notes: vec![e.to_string()],
                ..Default::default()
            },
        };
        result.padding = self.padding;
        if result.crypto != CryptoStatus::Unverified {
            result.crypto = CryptoStatus::Verified;
        }
        result.notes.push("QUIC Initial AEAD verified. Initial protection is public and does not authenticate the peer".into());
        result.fields.extend([
            ("version".into(), format!("{:08x}", self.version)),
            ("dcid".into(), hex::encode(&self.dcid)),
            ("scid".into(), hex::encode(&self.scid)),
            ("packet_number".into(), self.pn.to_string()),
            ("token".into(), hex::encode(&self.token)),
        ]);
        if !self.suffix.is_empty() {
            result
                .notes
                .push("Coalesced packets after this Initial are preserved unchanged".into());
        }
        result
    }
    fn plain(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for f in &self.frames {
            match f {
                Frame::Raw(b) => out.extend_from_slice(b),
                Frame::Crypto { offset, data } => {
                    out.push(6);
                    put_varint(&mut out, *offset as u64)?;
                    put_varint(&mut out, data.len() as u64)?;
                    out.extend_from_slice(data);
                }
            }
        }
        out.resize(out.len() + self.padding, 0);
        Ok(out)
    }
    fn encode(&self) -> Result<Vec<u8>> {
        let plain = self.plain()?;
        let mut out = vec![self.first];
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.dcid.len() as u8);
        out.extend_from_slice(&self.dcid);
        out.push(self.scid.len() as u8);
        out.extend_from_slice(&self.scid);
        put_varint(&mut out, self.token.len() as u64)?;
        out.extend_from_slice(&self.token);
        put_varint(&mut out, (self.pn_len + plain.len() + 16) as u64)?;
        let pn_offset = out.len();
        ensure!(
            self.pn < (1u64 << (self.pn_len * 8)),
            "Packet number does not fit its encoded width"
        );
        out.extend_from_slice(&self.pn.to_be_bytes()[8 - self.pn_len..]);
        let k = keys(self.version, &self.dcid)?;
        let cipher = Aes128Gcm::new_from_slice(&k.key)?;
        let nonce = nonce(&k.iv, self.pn);
        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &out,
                },
            )
            .map_err(|_| anyhow::anyhow!("QUIC encryption failed"))?;
        out.extend(encrypted);
        ensure!(
            out.len() >= pn_offset + 20,
            "QUIC Initial too small for header protection"
        );
        let m = mask(&k.hp, &out[pn_offset + 4..])?;
        out[0] ^= m[0] & 0x0f;
        for i in 0..self.pn_len {
            out[pn_offset + i] ^= m[i + 1];
        }
        out.extend_from_slice(&self.suffix);
        Ok(out)
    }
    fn fit(&mut self, target: usize) -> Result<Vec<u8>> {
        ensure!(
            target >= 1200,
            "Client QUIC Initial datagram must be at least 1200 bytes"
        );
        self.padding = 0;
        let base = self.encode()?.len();
        ensure!(target >= base, "Target size below minimum {base}");
        let mut pad = target - base;
        for _ in 0..4 {
            self.padding = pad;
            let b = self.encode()?;
            if b.len() == target {
                return Ok(b);
            }
            if b.len() > target {
                pad = pad
                    .checked_sub(b.len() - target)
                    .ok_or_else(|| anyhow::anyhow!("Cannot fit QUIC target size"))?;
            } else {
                pad += target - b.len();
            }
        }
        bail!("Target size incompatible with QUIC length encoding")
    }
}
fn parse_frames(bytes: &[u8]) -> Result<(Vec<Frame>, usize)> {
    let mut c = Cursor::new(bytes);
    let mut frames = Vec::new();
    let mut padding = 0;
    while c.left() > 0 {
        let start = c.pos;
        let kind = varint(&mut c)?;
        match kind {
            0 => {
                padding += 1;
            }
            1 => frames.push(Frame::Raw(bytes[start..c.pos].to_vec())),
            2 | 3 => {
                varint(&mut c)?;
                varint(&mut c)?;
                let ranges = varint(&mut c)?;
                ensure!(ranges <= 1024, "Too many QUIC ACK ranges");
                varint(&mut c)?;
                for _ in 0..ranges {
                    varint(&mut c)?;
                    varint(&mut c)?;
                }
                if kind == 3 {
                    for _ in 0..3 {
                        varint(&mut c)?;
                    }
                }
                frames.push(Frame::Raw(bytes[start..c.pos].to_vec()));
            }
            6 => {
                let offset = varint(&mut c)?;
                let len = varint(&mut c)?;
                ensure!(
                    offset <= 1024 * 1024 && len <= c.left() as u64 && offset + len <= 1024 * 1024,
                    "QUIC CRYPTO range invalid or exceeds 1 MiB"
                );
                frames.push(Frame::Crypto {
                    offset: offset as usize,
                    data: c.take(len as usize)?.to_vec(),
                });
            }
            0x1c | 0x1d => {
                varint(&mut c)?;
                if kind == 0x1c {
                    varint(&mut c)?;
                }
                let n = varint(&mut c)?;
                ensure!(n <= c.left() as u64, "Truncated CONNECTION_CLOSE reason");
                c.take(n as usize)?;
                frames.push(Frame::Raw(bytes[start..c.pos].to_vec()));
            }
            _ => bail!("Frame type {kind} is not valid for this Initial editor"),
        }
    }
    Ok((frames, padding))
}
pub(crate) fn inspect(bytes: &[u8]) -> Result<Inspection> {
    Ok(Initial::parse(bytes)?.inspection())
}
pub(crate) fn generate(version: u32) -> Result<Vec<u8>> {
    let mut hello = ClientHello::template(false)?;
    hello.ciphers = vec![0x13, 1];
    hello.set_extension(57, vec![0x0f, 0]);
    let mut i = Initial {
        version,
        first: if version == 1 { 0xc1 } else { 0xd1 },
        dcid: (0..8).map(|_| rand::random()).collect(),
        scid: Vec::new(),
        token: Vec::new(),
        pn: 0,
        pn_len: 2,
        frames: vec![Frame::Crypto {
            offset: 0,
            data: hello.handshake()?,
        }],
        padding: 0,
        suffix: Vec::new(),
        original_len: 1200,
    };
    i.fit(1200)
}
pub(crate) fn edit(bytes: &[u8], o: &EditOptions) -> Result<Vec<u8>> {
    let mut i = Initial::parse(bytes)?;
    ensure!(
        o.http_host.is_none() && o.http_path.is_none(),
        "HTTP fields unsupported for QUIC Initial"
    );
    let mut tls_o = o.clone();
    tls_o.padding = None;
    tls_o.target_size = None;
    tls_o.fields.retain(|(k, _)| {
        !matches!(
            k.as_str(),
            "version" | "dcid" | "scid" | "packet_number" | "token"
        )
    });
    let mut hello = i.hello()?;
    hello.apply(&tls_o)?;
    for (k, v) in &o.fields {
        match k.as_str() {
            "version" => {
                let version = u32::from_str_radix(v.trim_start_matches("0x"), 16)?;
                ensure!(matches!(version, 1 | V2), "Only QUIC v1 and v2 supported");
                i.version = version;
                i.first = (i.first & 0xcf) | if version == 1 { 0 } else { 0x10 };
            }
            "dcid" => {
                let b = hex::decode(v)?;
                ensure!(!b.is_empty() && b.len() <= 20, "DCID must be 1-20 bytes");
                i.dcid = b;
            }
            "scid" => {
                let b = hex::decode(v)?;
                ensure!(b.len() <= 20, "SCID must be 0-20 bytes");
                i.scid = b;
                ensure!(
                    !hello
                        .extensions
                        .iter()
                        .any(|e| matches!(e.kind, 41 | 0xfe0d)),
                    "Changing SCID requires changing authenticated transport parameters; remove PSK/ECH first"
                );
                let old = hello
                    .extensions
                    .iter()
                    .find(|e| e.kind == 57)
                    .map_or(&[][..], |e| e.data.as_slice());
                let params = source_connection_id(old, &i.scid)?;
                hello.set_extension(57, params);
            }
            "token" => i.token = hex::decode(v)?,
            "packet_number" => {
                i.pn = v.parse()?;
            }
            // All remaining keys have already been validated and applied by
            // ClientHello::apply above.
            _ => {}
        }
    }
    i.frames.retain(|f| !matches!(f, Frame::Crypto { .. }));
    i.frames.insert(
        0,
        Frame::Crypto {
            offset: 0,
            data: hello.handshake()?,
        },
    );
    if let Some(target) = o.target_size {
        return i.fit(target);
    }
    if let Some(padding) = o.padding {
        i.padding = padding;
        let b = i.encode()?;
        ensure!(
            b.len() >= 1200,
            "Client Initial datagram must remain at least 1200 bytes"
        );
        return Ok(b);
    }
    i.fit(i.original_len.max(1200))
}

fn source_connection_id(old: &[u8], scid: &[u8]) -> Result<Vec<u8>> {
    let mut c = Cursor::new(old);
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while c.left() > 0 {
        let start = c.pos;
        let id = varint(&mut c)?;
        ensure!(seen.insert(id), "Duplicate QUIC transport parameter");
        let len = varint(&mut c)?;
        ensure!(len <= c.left() as u64, "Truncated QUIC transport parameter");
        c.take(len as usize)?;
        if id != 0x0f {
            result.extend_from_slice(&old[start..c.pos]);
        }
    }
    put_varint(&mut result, 0x0f)?;
    put_varint(&mut result, scid.len() as u64)?;
    result.extend_from_slice(scid);
    Ok(result)
}

pub(crate) fn combine(datagrams: &[&[u8]]) -> Result<Vec<u8>> {
    ensure!(
        !datagrams.is_empty() && datagrams.len() <= 4096,
        "Need 1-4096 client Initial datagrams"
    );
    let mut first = Initial::parse(datagrams[0])?;
    for data in &datagrams[1..] {
        let next = Initial::parse(data)?;
        ensure!(
            next.version == first.version && next.dcid == first.dcid && next.scid == first.scid,
            "Initial datagrams belong to different connections"
        );
        first.frames.extend(
            next.frames
                .into_iter()
                .filter(|f| matches!(f, Frame::Crypto { .. })),
        );
    }
    let hello = first.hello()?;
    first.frames.retain(|f| !matches!(f, Frame::Crypto { .. }));
    first.frames.insert(
        0,
        Frame::Crypto {
            offset: 0,
            data: hello.handshake()?,
        },
    );
    first.suffix.clear();
    first.padding = 0;
    let minimum = first.encode()?.len();
    first.fit(minimum.max(1200))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc9001_initial_key_vector() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let k = keys(1, &dcid).unwrap();
        assert_eq!(hex::encode(k.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex::encode(k.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex::encode(k.hp), "9f50449e04a0e810283a1e9933adedd2");
    }
    #[test]
    fn rfc9369_initial_key_and_header_protection_vector() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let k = keys(V2, &dcid).unwrap();
        assert_eq!(hex::encode(k.key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(hex::encode(k.iv), "91f73e2351d8fa91660e909f");
        assert_eq!(hex::encode(k.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
        let sample = hex::decode("ffe67b6abcdb4298b485dd04de806071").unwrap();
        assert_eq!(
            hex::encode(&mask(&k.hp, &sample).unwrap()[..5]),
            "94a0c95e80"
        );
    }
    #[test]
    fn crypto_fragments_reassemble_across_datagrams() {
        let source = generate(1).unwrap();
        let mut a = Initial::parse(&source).unwrap();
        let mut b = Initial::parse(&source).unwrap();
        let crypto = a.crypto().unwrap();
        a.frames = vec![Frame::Crypto {
            offset: 0,
            data: crypto[..80].to_vec(),
        }];
        b.frames = vec![Frame::Crypto {
            offset: 80,
            data: crypto[80..].to_vec(),
        }];
        b.pn = 1;
        let a = a.fit(1200).unwrap();
        let b = b.fit(1200).unwrap();
        assert!(Initial::parse(&a).unwrap().hello().is_err());
        let joined = combine(&[&a, &b]).unwrap();
        assert_eq!(Initial::parse(&joined).unwrap().crypto().unwrap(), crypto);
        assert_eq!(
            inspect(&joined).unwrap().sni.as_deref(),
            Some("example.com")
        );
    }
    #[test]
    fn source_cid_updates_transport_parameter() {
        let b = edit(
            &generate(1).unwrap(),
            &EditOptions {
                fields: vec![("scid".into(), "00112233".into())],
                ..Default::default()
            },
        )
        .unwrap();
        let i = Initial::parse(&b).unwrap();
        assert_eq!(i.scid, hex::decode("00112233").unwrap());
        let h = i.hello().unwrap();
        assert_eq!(
            h.extensions.iter().find(|e| e.kind == 57).unwrap().data,
            hex::decode("0f0400112233").unwrap()
        );
    }
    #[test]
    fn versions_roundtrip() {
        for version in [1, V2] {
            let b = generate(version).unwrap();
            assert_eq!(b.len(), 1200);
            let i = Initial::parse(&b).unwrap();
            assert_eq!(i.version, version);
            assert_eq!(
                i.hello().unwrap().inspection().sni.as_deref(),
                Some("example.com")
            );
        }
    }
    #[test]
    fn sni_size_reprotected() {
        let b = generate(1).unwrap();
        let e = edit(
            &b,
            &EditOptions {
                sni: Some("changed.example.org".into()),
                target_size: Some(1400),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(e.len(), 1400);
        assert_eq!(
            inspect(&e).unwrap().sni.as_deref(),
            Some("changed.example.org")
        );
        let mut broken = e;
        broken[100] ^= 1;
        assert!(inspect(&broken).is_err());
    }
    #[test]
    fn varint_boundaries() {
        for n in [
            0,
            63,
            64,
            16383,
            16384,
            (1 << 30) - 1,
            1 << 30,
            (1 << 62) - 1,
        ] {
            let mut b = Vec::new();
            put_varint(&mut b, n).unwrap();
            assert_eq!(varint(&mut Cursor::new(&b)).unwrap(), n);
        }
    }
}
