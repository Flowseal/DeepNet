use crate::{CryptoStatus, Cursor, EditOptions, Inspection, put16, put24};
use anyhow::{Result, bail, ensure};

#[derive(Debug, Clone)]
pub(crate) struct Extension {
    pub kind: u16,
    pub data: Vec<u8>,
}
#[derive(Debug, Clone)]
pub(crate) struct ClientHello {
    pub version: u16,
    pub random: Vec<u8>,
    pub session: Vec<u8>,
    pub cookie: Option<Vec<u8>>,
    pub ciphers: Vec<u8>,
    pub compression: Vec<u8>,
    pub extensions: Vec<Extension>,
}

impl ClientHello {
    pub(crate) fn parse_body(body: &[u8], dtls: bool) -> Result<Self> {
        let mut c = Cursor::new(body);
        let version = c.u16()?;
        ensure!(
            if dtls {
                matches!(version, 0xfeff | 0xfefd | 0xfefc)
            } else {
                (0x0301..=0x0303).contains(&version)
            },
            "Invalid ClientHello legacy version"
        );
        let random = c.take(32)?.to_vec();
        let n = c.u8()? as usize;
        ensure!(n <= 32, "TLS session id exceeds 32 bytes");
        let session = c.take(n)?.to_vec();
        let cookie = if dtls {
            let n = c.u8()? as usize;
            Some(c.take(n)?.to_vec())
        } else {
            None
        };
        let n = c.u16()? as usize;
        ensure!(n >= 2 && n.is_multiple_of(2), "Invalid cipher suite vector");
        let ciphers = c.take(n)?.to_vec();
        let n = c.u8()? as usize;
        ensure!(n > 0, "Empty compression method vector");
        let compression = c.take(n)?.to_vec();
        let mut extensions = Vec::new();
        if c.left() > 0 {
            let n = c.u16()? as usize;
            let mut ext = Cursor::new(c.take(n)?);
            while ext.left() > 0 {
                let kind = ext.u16()?;
                let n = ext.u16()? as usize;
                let data = ext.take(n)?.to_vec();
                ensure!(
                    !extensions.iter().any(|e: &Extension| e.kind == kind),
                    "Duplicate TLS extension {kind}"
                );
                match kind {
                    0 => {
                        let _ = parse_sni(&data)?;
                    }
                    16 => {
                        let _ = parse_alpn(&data)?;
                    }
                    21 => ensure!(data.iter().all(|b| *b == 0), "TLS padding must be zero"),
                    _ => {}
                }
                extensions.push(Extension { kind, data });
            }
        }
        c.finish()?;
        if let Some(i) = extensions.iter().position(|e| e.kind == 41) {
            ensure!(
                i + 1 == extensions.len(),
                "pre_shared_key must be the last extension"
            );
        }
        Ok(Self {
            version,
            random,
            session,
            cookie,
            ciphers,
            compression,
            extensions,
        })
    }
    pub(crate) fn from_handshake(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        ensure!(c.u8()? == 1, "Expected ClientHello handshake");
        let n = c.u24()?;
        let hello = Self::parse_body(c.take(n)?, false)?;
        c.finish()?;
        Ok(hello)
    }
    pub(crate) fn body(&self) -> Result<Vec<u8>> {
        let mut out = self.version.to_be_bytes().to_vec();
        out.extend_from_slice(&self.random);
        out.push(self.session.len() as u8);
        out.extend_from_slice(&self.session);
        if let Some(cookie) = &self.cookie {
            out.push(cookie.len() as u8);
            out.extend_from_slice(cookie);
        }
        put16(&mut out, self.ciphers.len())?;
        out.extend_from_slice(&self.ciphers);
        out.push(self.compression.len() as u8);
        out.extend_from_slice(&self.compression);
        let mut exts = Vec::new();
        for e in &self.extensions {
            exts.extend_from_slice(&e.kind.to_be_bytes());
            put16(&mut exts, e.data.len())?;
            exts.extend_from_slice(&e.data);
        }
        put16(&mut out, exts.len())?;
        out.extend(exts);
        Ok(out)
    }
    pub(crate) fn handshake(&self) -> Result<Vec<u8>> {
        let b = self.body()?;
        let mut out = vec![1];
        put24(&mut out, b.len())?;
        out.extend(b);
        Ok(out)
    }
    pub(crate) fn inspection(&self) -> Inspection {
        let sni = self
            .extensions
            .iter()
            .find(|e| e.kind == 0)
            .and_then(|e| parse_sni(&e.data).ok())
            .flatten();
        let padding = self
            .extensions
            .iter()
            .find(|e| e.kind == 21)
            .map_or(0, |e| e.data.len());
        let extensions = self.extensions.iter().map(|e| e.kind).collect();
        let mut fields = vec![
            ("legacy_version".into(), format!("{:04x}", self.version)),
            ("random".into(), hex::encode(&self.random)),
            ("session_id".into(), hex::encode(&self.session)),
            (
                "cipher_suites".into(),
                self.ciphers
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
        ];
        if let Some(e) = self.extensions.iter().find(|e| e.kind == 16)
            && let Ok(alpn) = parse_alpn(&e.data)
        {
            fields.push(("alpn".into(), alpn.join(",")));
        }
        let authenticated = self
            .extensions
            .iter()
            .any(|e| matches!(e.kind, 41 | 0xfe0d));
        let mut notes = vec!["A ClientHello template does not retain private key exchange state for a live TLS session".into()];
        if authenticated {
            notes.push("PSK binders or ECH authenticate this ClientHello; protected edits require removing those extensions".into());
        }
        Inspection {
            sni,
            padding,
            extensions,
            fields,
            crypto: if authenticated {
                CryptoStatus::Unverified
            } else {
                CryptoStatus::NotPresent
            },
            notes,
        }
    }
    pub(crate) fn apply(&mut self, o: &EditOptions) -> Result<()> {
        ensure!(
            o.http_host.is_none() && o.http_path.is_none(),
            "HTTP fields cannot be edited in TLS"
        );
        if o.tls_edits() || !o.fields.is_empty() {
            for kind in [41, 0xfe0d] {
                ensure!(
                    !self.extensions.iter().any(|e| e.kind == kind)
                        || o.remove_extensions.contains(&kind),
                    "Remove authenticated extension {kind} before changing ClientHello; its binder cannot be recalculated without secrets"
                );
            }
        }
        self.extensions
            .retain(|e| !o.remove_extensions.contains(&e.kind));
        if o.remove_extensions.contains(&41) {
            self.extensions.retain(|e| e.kind != 42);
        }
        if let Some(name) = &o.sni {
            self.set_extension(0, encode_sni(name)?);
        }
        if let Some(names) = &o.alpn {
            ensure!(!names.is_empty(), "ALPN list cannot be empty");
            let mut b = Vec::new();
            for n in names {
                ensure!(
                    !n.is_empty() && n.len() <= 255 && n.is_ascii(),
                    "Invalid ALPN protocol name"
                );
                b.push(n.len() as u8);
                b.extend_from_slice(n.as_bytes());
            }
            let mut data = Vec::new();
            put16(&mut data, b.len())?;
            data.extend(b);
            self.set_extension(16, data);
        }
        if let Some(n) = o.padding {
            ensure!(n <= 65535, "TLS padding exceeds 65535 bytes");
            self.set_extension(21, vec![0; n]);
        }
        if let Some(order) = &o.extension_order {
            ensure!(
                order.len() == self.extensions.len(),
                "Extension order must contain every extension exactly once"
            );
            let mut sorted = Vec::new();
            for kind in order {
                ensure!(
                    !sorted.iter().any(|e: &Extension| e.kind == *kind),
                    "Duplicate extension in order"
                );
                let e = self
                    .extensions
                    .iter()
                    .find(|e| e.kind == *kind)
                    .ok_or_else(|| anyhow::anyhow!("Unknown extension {kind}"))?;
                sorted.push(e.clone());
            }
            self.extensions = sorted;
        }
        for (name, value) in &o.fields {
            match name.as_str() {
                "random" => {
                    let b = hex::decode(value)?;
                    ensure!(b.len() == 32, "TLS random must be 32 bytes");
                    self.random = b;
                }
                "session_id" => {
                    let b = hex::decode(value)?;
                    ensure!(b.len() <= 32, "TLS session id exceeds 32 bytes");
                    self.session = b;
                }
                "cipher_suites" => {
                    let mut b = Vec::new();
                    for c in value.split(',') {
                        let c = hex::decode(c.trim())?;
                        ensure!(c.len() == 2, "Cipher suite must be four hex digits");
                        b.extend(c);
                    }
                    ensure!(!b.is_empty(), "Cipher suite list is empty");
                    self.ciphers = b;
                }
                _ => bail!("Field {name} is read-only or unknown"),
            }
        }
        if let Some(i) = self.extensions.iter().position(|e| e.kind == 41) {
            ensure!(
                i + 1 == self.extensions.len(),
                "pre_shared_key must be last"
            );
        }
        Ok(())
    }
    pub(crate) fn set_extension(&mut self, kind: u16, data: Vec<u8>) {
        if let Some(e) = self.extensions.iter_mut().find(|e| e.kind == kind) {
            e.data = data;
        } else {
            let pos = self
                .extensions
                .iter()
                .position(|e| e.kind == 41)
                .unwrap_or(self.extensions.len());
            self.extensions.insert(pos, Extension { kind, data });
        }
    }
    pub(crate) fn template(dtls: bool) -> Result<Self> {
        let mut hello = Self {
            version: if dtls { 0xfefd } else { 0x0303 },
            random: (0..32).map(|_| rand::random()).collect(),
            session: Vec::new(),
            cookie: if dtls { Some(Vec::new()) } else { None },
            ciphers: if dtls {
                vec![0xc0, 0x2f]
            } else {
                vec![0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f]
            },
            compression: vec![0],
            extensions: Vec::new(),
        };
        hello.set_extension(0, encode_sni("example.com")?);
        hello.set_extension(10, vec![0, 2, 0, 29]);
        hello.set_extension(13, vec![0, 4, 8, 4, 4, 3]);
        if !dtls {
            hello.set_extension(43, vec![2, 3, 4]);
            let mut key = vec![0, 36, 0, 29, 0, 32];
            key.extend((0..32).map(|_| rand::random::<u8>()));
            hello.set_extension(51, key);
        }
        Ok(hello)
    }
}

fn parse_sni(data: &[u8]) -> Result<Option<String>> {
    let mut c = Cursor::new(data);
    let n = c.u16()? as usize;
    let mut list = Cursor::new(c.take(n)?);
    c.finish()?;
    ensure!(list.left() > 0, "Empty SNI list");
    let mut host = None;
    while list.left() > 0 {
        let kind = list.u8()?;
        let n = list.u16()? as usize;
        let name = list.take(n)?;
        if kind == 0 {
            ensure!(host.is_none(), "Duplicate SNI host name");
            let name = std::str::from_utf8(name)?;
            validate_hostname(name)?;
            host = Some(name.to_string());
        }
    }
    Ok(host)
}
fn validate_hostname(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.len() <= 253 && name.is_ascii() && !name.ends_with('.'),
        "SNI must be a DNS name in ASCII/punycode without a trailing dot"
    );
    ensure!(
        name.split('.').all(|l| !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "Invalid SNI DNS name"
    );
    Ok(())
}
fn encode_sni(name: &str) -> Result<Vec<u8>> {
    validate_hostname(name)?;
    let mut list = vec![0];
    put16(&mut list, name.len())?;
    list.extend_from_slice(name.as_bytes());
    let mut out = Vec::new();
    put16(&mut out, list.len())?;
    out.extend(list);
    Ok(out)
}
fn parse_alpn(data: &[u8]) -> Result<Vec<String>> {
    let mut c = Cursor::new(data);
    let n = c.u16()? as usize;
    let mut list = Cursor::new(c.take(n)?);
    c.finish()?;
    let mut out = Vec::new();
    while list.left() > 0 {
        let n = list.u8()? as usize;
        ensure!(n > 0, "Empty ALPN");
        out.push(std::str::from_utf8(list.take(n)?)?.to_string());
    }
    ensure!(!out.is_empty(), "Empty ALPN list");
    Ok(out)
}

fn parse_records(bytes: &[u8]) -> Result<(u16, ClientHello)> {
    let mut c = Cursor::new(bytes);
    let mut h = Vec::new();
    let mut version = 0;
    while c.left() > 0 {
        ensure!(c.u8()? == 22, "Expected TLS handshake record");
        let v = c.u16()?;
        ensure!((0x0300..=0x0303).contains(&v), "Invalid TLS record version");
        if version == 0 {
            version = v;
        }
        let n = c.u16()? as usize;
        ensure!(n > 0 && n <= 16384, "Invalid TLS handshake record length");
        h.extend_from_slice(c.take(n)?);
    }
    Ok((version, ClientHello::from_handshake(&h)?))
}
fn records(version: u16, hello: &ClientHello) -> Result<Vec<u8>> {
    let h = hello.handshake()?;
    let mut out = Vec::new();
    for b in h.chunks(16384) {
        out.push(22);
        out.extend_from_slice(&version.to_be_bytes());
        put16(&mut out, b.len())?;
        out.extend_from_slice(b);
    }
    Ok(out)
}
pub(crate) fn inspect_tls(bytes: &[u8]) -> Result<Inspection> {
    let (_, h) = parse_records(bytes)?;
    Ok(h.inspection())
}
pub(crate) fn generate_tls() -> Result<Vec<u8>> {
    records(0x0301, &ClientHello::template(false)?)
}
pub(crate) fn edit_tls(bytes: &[u8], o: &EditOptions) -> Result<Vec<u8>> {
    let (v, mut h) = parse_records(bytes)?;
    h.apply(o)?;
    if let Some(target) = o.target_size {
        h.set_extension(21, Vec::new());
        let base = records(v, &h)?.len();
        ensure!(target >= base, "Target size is below minimum {base}");
        let mut n = target - base;
        for _ in 0..4 {
            h.set_extension(21, vec![0; n]);
            let size = records(v, &h)?.len();
            if size == target {
                return records(v, &h);
            }
            if size > target {
                n = n
                    .checked_sub(size - target)
                    .ok_or_else(|| anyhow::anyhow!("Cannot fit target size"))?;
            } else {
                n += target - size;
            }
        }
        bail!("Target size is incompatible with TLS record boundaries");
    }
    records(v, &h)
}

struct Dtls {
    version: u16,
    epoch: u16,
    seq: [u8; 6],
    message_seq: u16,
    hello: ClientHello,
}
fn parse_dtls(bytes: &[u8]) -> Result<Dtls> {
    let mut c = Cursor::new(bytes);
    let mut output = None;
    let mut body = Vec::new();
    let mut seen = Vec::new();
    let mut expected_seq = None;
    while c.left() > 0 {
        ensure!(c.u8()? == 22, "Expected DTLS handshake record");
        let version = c.u16()?;
        ensure!(
            matches!(version, 0xfeff | 0xfefd | 0xfefc),
            "Invalid DTLS version"
        );
        let epoch = c.u16()?;
        ensure!(
            epoch == 0,
            "Encrypted DTLS record cannot be edited without secrets"
        );
        let seq = c.take(6)?.try_into()?;
        let n = c.u16()? as usize;
        let mut rec = Cursor::new(c.take(n)?);
        while rec.left() > 0 {
            ensure!(rec.u8()? == 1, "Expected DTLS ClientHello");
            let len = rec.u24()?;
            ensure!(len <= 1024 * 1024, "DTLS handshake exceeds 1 MiB");
            let msgseq = rec.u16()?;
            let offset = rec.u24()?;
            let fraglen = rec.u24()?;
            ensure!(
                offset.checked_add(fraglen).is_some_and(|v| v <= len),
                "DTLS fragment outside handshake"
            );
            if let Some((l, s)) = expected_seq {
                ensure!(l == len && s == msgseq, "Multiple DTLS messages in input");
            } else {
                expected_seq = Some((len, msgseq));
                body.resize(len, 0);
                seen.resize(len, false);
                output = Some((version, epoch, seq, msgseq));
            }
            let frag = rec.take(fraglen)?;
            for (i, b) in frag.iter().enumerate() {
                ensure!(
                    !seen[offset + i] || body[offset + i] == *b,
                    "Conflicting DTLS fragments"
                );
                body[offset + i] = *b;
                seen[offset + i] = true;
            }
        }
    }
    ensure!(
        !seen.is_empty() && seen.iter().all(|b| *b),
        "Incomplete DTLS ClientHello fragments"
    );
    let (version, epoch, seq, message_seq) =
        output.ok_or_else(|| anyhow::anyhow!("Empty DTLS input"))?;
    Ok(Dtls {
        version,
        epoch,
        seq,
        message_seq,
        hello: ClientHello::parse_body(&body, true)?,
    })
}
fn dtls_records(d: &Dtls) -> Result<Vec<u8>> {
    let b = d.hello.body()?;
    ensure!(b.len() + 12 <= 65535, "DTLS message exceeds record length");
    let mut out = vec![22];
    out.extend_from_slice(&d.version.to_be_bytes());
    out.extend_from_slice(&d.epoch.to_be_bytes());
    out.extend_from_slice(&d.seq);
    put16(&mut out, b.len() + 12)?;
    out.push(1);
    put24(&mut out, b.len())?;
    out.extend_from_slice(&d.message_seq.to_be_bytes());
    put24(&mut out, 0)?;
    put24(&mut out, b.len())?;
    out.extend(b);
    Ok(out)
}
pub(crate) fn inspect_dtls(bytes: &[u8]) -> Result<Inspection> {
    Ok(parse_dtls(bytes)?.hello.inspection())
}
pub(crate) fn generate_dtls() -> Result<Vec<u8>> {
    dtls_records(&Dtls {
        version: 0xfefd,
        epoch: 0,
        seq: [0; 6],
        message_seq: 0,
        hello: ClientHello::template(true)?,
    })
}
pub(crate) fn edit_dtls(bytes: &[u8], o: &EditOptions) -> Result<Vec<u8>> {
    let mut d = parse_dtls(bytes)?;
    d.hello.apply(o)?;
    if let Some(target) = o.target_size {
        d.hello.set_extension(21, Vec::new());
        let base = dtls_records(&d)?.len();
        ensure!(target >= base, "Target size is below minimum {base}");
        d.hello.set_extension(21, vec![0; target - base]);
    }
    dtls_records(&d)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sni_padding_roundtrip() {
        let b = generate_tls().unwrap();
        let e = edit_tls(
            &b,
            &EditOptions {
                sni: Some("test.example.org".into()),
                target_size: Some(1024),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(e.len(), 1024);
        assert_eq!(
            inspect_tls(&e).unwrap().sni.as_deref(),
            Some("test.example.org")
        );
    }
    #[test]
    fn large_tls_handshake_splits_records() {
        let b = edit_tls(
            &generate_tls().unwrap(),
            &EditOptions {
                target_size: Some(40000),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(b.len(), 40000);
        assert_eq!(inspect_tls(&b).unwrap().sni.as_deref(), Some("example.com"));
    }
    #[test]
    fn preserve_unknown_extensions() {
        let (v, mut h) = parse_records(&generate_tls().unwrap()).unwrap();
        h.set_extension(0xaaaa, vec![0xde, 0xad]);
        let b = records(v, &h).unwrap();
        let e = edit_tls(
            &b,
            &EditOptions {
                sni: Some("other.example".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let (_, h) = parse_records(&e).unwrap();
        assert_eq!(
            h.extensions.iter().find(|e| e.kind == 0xaaaa).unwrap().data,
            vec![0xde, 0xad]
        );
    }
    #[test]
    fn psk_mutation_is_rejected() {
        let (v, mut h) = parse_records(&generate_tls().unwrap()).unwrap();
        h.set_extension(41, vec![0; 8]);
        let b = records(v, &h).unwrap();
        assert!(
            edit_tls(
                &b,
                &EditOptions {
                    padding: Some(4),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
    #[test]
    fn dtls_target_and_sni() {
        let b = edit_dtls(
            &generate_dtls().unwrap(),
            &EditOptions {
                sni: Some("dtls.example".into()),
                target_size: Some(512),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(b.len(), 512);
        assert_eq!(
            inspect_dtls(&b).unwrap().sni.as_deref(),
            Some("dtls.example")
        );
    }
}
