use crate::{CryptoStatus, EditOptions, Inspection};
use anyhow::{Result, bail, ensure};
use blake2::{
    Blake2s256, Blake2sMac, Digest,
    digest::{KeyInit, Mac, consts::U16},
};

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn safe_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || b >= 32 && b != 127) && !s.contains(['\r', '\n'])
}
struct Http {
    method: String,
    path: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}
impl Http {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let end = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow::anyhow!("Incomplete HTTP headers"))?;
        ensure!(end < 1024 * 1024, "HTTP headers exceed 1 MiB");
        let h = std::str::from_utf8(&bytes[..end])?;
        let mut lines = h.split("\r\n");
        let request = lines.next().unwrap_or("");
        let parts: Vec<_> = request.split(' ').collect();
        ensure!(
            parts.len() == 3 && token(parts[0]) && matches!(parts[2], "HTTP/1.0" | "HTTP/1.1"),
            "Invalid HTTP/1 request line"
        );
        ensure!(
            !parts[1].is_empty()
                && parts[1].is_ascii()
                && !parts[1].bytes().any(|b| b <= 32 || b == 127),
            "Invalid HTTP request target"
        );
        let mut headers = Vec::new();
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("HTTP header lacks colon"))?;
            ensure!(token(name) && safe_value(value), "Invalid HTTP header");
            headers.push((
                name.to_string(),
                value.trim_matches([' ', '\t']).to_string(),
            ));
        }
        let body = bytes[end + 4..].to_vec();
        let result = Self {
            method: parts[0].into(),
            path: parts[1].into(),
            version: parts[2].into(),
            headers,
            body,
        };
        result.validate_framing()?;
        Ok(result)
    }
    fn values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
    fn validate_framing(&self) -> Result<()> {
        let cl = self.values("Content-Length");
        let te = self.values("Transfer-Encoding");
        ensure!(
            cl.len() <= 1 && te.len() <= 1 && self.values("Host").len() <= 1,
            "Duplicate HTTP framing or Host header"
        );
        ensure!(cl.is_empty() || te.is_empty(), "Ambiguous HTTP framing");
        if let Some(cl) = cl.first() {
            let n: usize = cl.parse()?;
            ensure!(
                n == self.body.len(),
                "HTTP Content-Length does not match body"
            );
        } else if let Some(te) = te.first() {
            ensure!(
                te.eq_ignore_ascii_case("chunked"),
                "Unsupported HTTP Transfer-Encoding"
            );
            validate_chunks(&self.body)?;
        } else {
            ensure!(self.body.is_empty(), "Unframed HTTP request body");
        }
        Ok(())
    }
    fn set(&mut self, name: &str, value: String) {
        if let Some((_, v)) = self
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            *v = value;
        } else {
            self.headers.push((name.into(), value));
        }
    }
    fn bytes(&self) -> Vec<u8> {
        let mut b = format!("{} {} {}\r\n", self.method, self.path, self.version).into_bytes();
        for (n, v) in &self.headers {
            b.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
        }
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(&self.body);
        b
    }
}
fn validate_chunks(bytes: &[u8]) -> Result<()> {
    let mut pos = 0;
    loop {
        let n = bytes[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow::anyhow!("Incomplete chunk size"))?;
        let line = std::str::from_utf8(&bytes[pos..pos + n])?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or(""), 16)?;
        pos += n + 2;
        if size == 0 {
            let tail = &bytes[pos..];
            if tail == b"\r\n" {
                return Ok(());
            }
            ensure!(
                tail.ends_with(b"\r\n\r\n"),
                "Incomplete HTTP chunk trailers"
            );
            for line in std::str::from_utf8(&tail[..tail.len() - 4])?.split("\r\n") {
                let (k, v) = line
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("Malformed trailer"))?;
                ensure!(token(k) && safe_value(v), "Invalid HTTP trailer");
            }
            return Ok(());
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("HTTP chunk overflow"))?;
        ensure!(
            end.checked_add(2).is_some_and(|e| e <= bytes.len()) && bytes[end..end + 2] == *b"\r\n",
            "Truncated HTTP chunk"
        );
        pos = end + 2;
    }
}
pub(crate) fn inspect_http(bytes: &[u8]) -> Result<Inspection> {
    let h = Http::parse(bytes)?;
    Ok(Inspection {
        fields: vec![
            ("method".into(), h.method.clone()),
            ("path".into(), h.path.clone()),
            (
                "host".into(),
                h.values("Host").first().unwrap_or(&"").to_string(),
            ),
            ("version".into(), h.version.clone()),
        ],
        padding: h.values("X-Padding").first().map_or(0, |v| v.len()),
        ..Default::default()
    })
}
pub(crate) fn edit_http(bytes: &[u8], o: &EditOptions) -> Result<Vec<u8>> {
    o.no_tls_fields()?;
    let mut h = Http::parse(bytes)?;
    let mut fields = o.fields.clone();
    if let Some(v) = &o.http_host {
        fields.push(("host".into(), v.clone()));
    }
    if let Some(v) = &o.http_path {
        fields.push(("path".into(), v.clone()));
    }
    for (k, v) in &fields {
        ensure!(safe_value(v), "HTTP field contains control characters");
        match k.as_str() {
            "method" => {
                ensure!(token(v), "Invalid HTTP method");
                h.method = v.clone();
            }
            "path" => {
                ensure!(
                    !v.is_empty() && v.is_ascii() && !v.bytes().any(|b| b <= 32 || b == 127),
                    "Invalid HTTP request target"
                );
                h.path = v.clone();
            }
            "host" => {
                ensure!(
                    !v.is_empty() && v.is_ascii() && !v.contains(' '),
                    "Invalid HTTP Host"
                );
                h.set("Host", v.clone());
            }
            _ if k.starts_with("header:") => {
                let name = &k[7..];
                ensure!(
                    token(name)
                        && !name.eq_ignore_ascii_case("content-length")
                        && !name.eq_ignore_ascii_case("transfer-encoding"),
                    "Framing headers cannot be changed without changing the body"
                );
                h.set(name, v.clone());
            }
            _ => bail!("Field {k} is read-only or unknown"),
        }
    }
    if let Some(n) = o.padding {
        ensure!(n <= 1024 * 1024, "HTTP padding exceeds 1 MiB");
        h.set("X-Padding", "0".repeat(n));
    }
    if let Some(target) = o.target_size {
        h.set("X-Padding", String::new());
        let base = h.bytes().len();
        ensure!(target >= base, "Target size is below minimum {base}");
        h.set("X-Padding", "0".repeat(target - base));
    }
    h.validate_framing()?;
    Ok(h.bytes())
}

pub(crate) fn generate_wireguard() -> Vec<u8> {
    let mut b: Vec<u8> = (0..148).map(|_| rand::random()).collect();
    b[..4].copy_from_slice(&[1, 0, 0, 0]);
    b[132..].fill(0);
    b
}
pub(crate) fn inspect_wireguard(bytes: &[u8]) -> Result<Inspection> {
    ensure!(
        bytes.len() >= 4 && bytes[1..4] == [0, 0, 0],
        "Not a WireGuard handshake"
    );
    let kind = bytes[0];
    ensure!(
        matches!((kind, bytes.len()), (1, 148) | (2, 92) | (3, 64)),
        "Invalid WireGuard handshake type or size"
    );
    let mut fields = vec![("message_type".into(), kind.to_string())];
    if kind == 1 || kind == 2 {
        fields.push((
            "sender_index".into(),
            u32::from_le_bytes(bytes[4..8].try_into()?).to_string(),
        ));
    }
    if kind == 2 || kind == 3 {
        let offset = if kind == 2 { 8 } else { 4 };
        fields.push((
            "receiver_index".into(),
            u32::from_le_bytes(bytes[offset..offset + 4].try_into()?).to_string(),
        ));
    }
    Ok(Inspection{fields,crypto:CryptoStatus::Unverified,notes:vec!["WireGuard handshake has a fixed size; padding and SNI are unavailable".into(),"Noise authentication is not verified. Index edits require receiver_public_key to recalculate MAC1; a nonzero MAC2 also requires cookie_key".into()],..Default::default()})
}
pub(crate) fn edit_wireguard(bytes: &[u8], o: &EditOptions) -> Result<Vec<u8>> {
    let _ = inspect_wireguard(bytes)?;
    o.no_tls_fields()?;
    ensure!(
        o.padding.is_none() && o.target_size.is_none_or(|n| n == bytes.len()),
        "WireGuard handshake size is fixed"
    );
    ensure!(
        o.http_host.is_none() && o.http_path.is_none(),
        "HTTP fields unsupported"
    );
    ensure!(
        bytes[0] != 3,
        "Cookie reply authentication requires session secrets; this message is read-only"
    );
    let mut b = bytes.to_vec();
    let mut public = None;
    let mut cookie = None;
    let mut changed = false;
    for (k, v) in &o.fields {
        match k.as_str() {
            "sender_index" => {
                b[4..8].copy_from_slice(&v.parse::<u32>()?.to_le_bytes());
                changed = true;
            }
            "receiver_index" if bytes[0] == 2 => {
                b[8..12].copy_from_slice(&v.parse::<u32>()?.to_le_bytes());
                changed = true;
            }
            "receiver_public_key" => {
                let key = hex::decode(v)?;
                ensure!(key.len() == 32, "Receiver public key must be 32 bytes");
                public = Some(key);
            }
            "cookie_key" => {
                let key = hex::decode(v)?;
                ensure!(key.len() == 16, "Cookie key must be 16 bytes");
                cookie = Some(key);
            }
            _ => bail!("Field {k} is read-only or unknown"),
        }
    }
    if changed {
        let public = public.ok_or_else(|| {
            anyhow::anyhow!("receiver_public_key is required to recalculate WireGuard MAC1")
        })?;
        let m1 = b.len() - 32;
        let m2 = b.len() - 16;
        ensure!(
            b[m2..].iter().all(|b| *b == 0) || cookie.is_some(),
            "cookie_key is required for this nonzero MAC2"
        );
        let mut hasher = Blake2s256::new();
        hasher.update(b"mac1----");
        hasher.update(public);
        let key = hasher.finalize();
        let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(&key)
            .map_err(|_| anyhow::anyhow!("Invalid MAC1 key"))?;
        Mac::update(&mut mac, &b[..m1]);
        b[m1..m2].copy_from_slice(&mac.finalize().into_bytes());
        if let Some(cookie) = cookie {
            let mut mac = <Blake2sMac<U16> as KeyInit>::new_from_slice(&cookie)
                .map_err(|_| anyhow::anyhow!("Invalid MAC2 key"))?;
            Mac::update(&mut mac, &b[..m2]);
            b[m2..].copy_from_slice(&mac.finalize().into_bytes());
        }
    }
    Ok(b)
}

pub(crate) fn generate_discord() -> Vec<u8> {
    let mut b = vec![0; 74];
    b[0..4].copy_from_slice(&[0, 1, 0, 70]);
    b[4..8].copy_from_slice(&rand::random::<u32>().to_be_bytes());
    b
}
pub(crate) fn inspect_discord(bytes: &[u8]) -> Result<Inspection> {
    ensure!(bytes.len() == 74, "Discord discovery is 74 bytes");
    let kind = u16::from_be_bytes(bytes[..2].try_into()?);
    ensure!(
        matches!(kind, 1 | 2) && bytes[2..4] == [0, 70],
        "Invalid Discord discovery header"
    );
    let address = &bytes[8..72];
    let end = address
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| anyhow::anyhow!("Discord discovery address is not zero-terminated"))?;
    ensure!(
        address[end..].iter().all(|b| *b == 0),
        "Invalid address padding"
    );
    let addr = std::str::from_utf8(&address[..end])?;
    if !addr.is_empty() {
        let _ = addr.parse::<std::net::IpAddr>()?;
    }
    ensure!(
        kind != 2 || !addr.is_empty(),
        "Discovery response address is empty"
    );
    Ok(Inspection {
        fields: vec![
            ("type".into(), kind.to_string()),
            (
                "ssrc".into(),
                u32::from_be_bytes(bytes[4..8].try_into()?).to_string(),
            ),
            ("address".into(), addr.into()),
            (
                "port".into(),
                u16::from_be_bytes(bytes[72..74].try_into()?).to_string(),
            ),
        ],
        notes: vec!["Discord IP discovery has a fixed 74-byte format".into()],
        ..Default::default()
    })
}
pub(crate) fn edit_discord(bytes: &[u8], o: &EditOptions) -> Result<Vec<u8>> {
    let _ = inspect_discord(bytes)?;
    o.no_tls_fields()?;
    ensure!(
        o.padding.is_none() && o.target_size.is_none_or(|n| n == 74),
        "Discord IP discovery size is fixed"
    );
    ensure!(
        o.http_host.is_none() && o.http_path.is_none(),
        "HTTP fields unsupported"
    );
    let mut b = bytes.to_vec();
    for (k, v) in &o.fields {
        match k.as_str() {
            "type" => {
                let kind = v.parse::<u16>()?;
                ensure!(matches!(kind, 1 | 2), "Discovery type must be 1 or 2");
                b[..2].copy_from_slice(&kind.to_be_bytes());
            }
            "ssrc" => b[4..8].copy_from_slice(&v.parse::<u32>()?.to_be_bytes()),
            "port" => b[72..74].copy_from_slice(&v.parse::<u16>()?.to_be_bytes()),
            "address" => {
                if !v.is_empty() {
                    let _ = v.parse::<std::net::IpAddr>()?;
                }
                ensure!(v.len() < 64, "Discovery address too long");
                b[8..72].fill(0);
                b[8..8 + v.len()].copy_from_slice(v.as_bytes());
            }
            _ => bail!("Field {k} is read-only or unknown"),
        }
    }
    let _ = inspect_discord(&b)?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn http_target() {
        let b = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let e = edit_http(
            b,
            &EditOptions {
                http_host: Some("test.example".into()),
                target_size: Some(512),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(e.len(), 512);
        assert!(String::from_utf8(e).unwrap().contains("Host: test.example"));
    }
    #[test]
    fn http_reject_smuggling() {
        assert!(inspect_http(b"POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").is_err());
        assert!(inspect_http(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nx").is_err());
    }
    #[test]
    fn discord_fields_fixed_size() {
        let b = edit_discord(
            &generate_discord(),
            &EditOptions {
                fields: vec![("ssrc".into(), "42".into())],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(b.len(), 74);
        assert_eq!(&b[4..8], &42u32.to_be_bytes());
        assert!(
            edit_discord(
                &b,
                &EditOptions {
                    padding: Some(10),
                    ..Default::default()
                }
            )
            .is_err()
        );
    }
    #[test]
    fn wireguard_requires_mac_key() {
        assert!(
            edit_wireguard(
                &generate_wireguard(),
                &EditOptions {
                    fields: vec![("sender_index".into(), "9".into())],
                    ..Default::default()
                }
            )
            .is_err()
        );
        let b = edit_wireguard(
            &generate_wireguard(),
            &EditOptions {
                fields: vec![
                    ("sender_index".into(), "9".into()),
                    ("receiver_public_key".into(), "11".repeat(32)),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(b.len(), 148);
        assert!(b[116..132].iter().any(|b| *b != 0));
    }
}
