use crate::{CryptoStatus, Cursor, EditOptions, Inspection, put16};
use anyhow::{Result, bail, ensure};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

const MI: u16 = 0x0008;
const MI256: u16 = 0x001c;
const FP: u16 = 0x8028;
const PAD: u16 = 0x0026;
#[derive(Clone)]
struct Attr {
    kind: u16,
    data: Vec<u8>,
    padding: Vec<u8>,
}
struct Stun {
    kind: u16,
    transaction: [u8; 12],
    attrs: Vec<Attr>,
}
impl Stun {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(bytes);
        let kind = c.u16()?;
        ensure!(kind & 0xc000 == 0, "Invalid STUN type bits");
        let n = c.u16()? as usize;
        ensure!(
            n.is_multiple_of(4) && n + 20 == bytes.len(),
            "STUN message length mismatch"
        );
        ensure!(
            c.take(4)? == [0x21, 0x12, 0xa4, 0x42],
            "Invalid STUN magic cookie"
        );
        let transaction = c.take(12)?.try_into()?;
        let mut attrs = Vec::new();
        while c.left() > 0 {
            let kind = c.u16()?;
            let n = c.u16()? as usize;
            let data = c.take(n)?.to_vec();
            let padding = c.take((4 - n % 4) % 4)?.to_vec();
            match kind {
                MI => ensure!(n == 20, "STUN MESSAGE-INTEGRITY must be 20 bytes"),
                MI256 => ensure!(
                    (16..=32).contains(&n) && n.is_multiple_of(4),
                    "Invalid STUN SHA256 integrity size"
                ),
                FP => ensure!(n == 4, "STUN FINGERPRINT must be 4 bytes"),
                _ => {}
            }
            if matches!(kind, MI | MI256 | FP) {
                ensure!(
                    !attrs.iter().any(|a: &Attr| a.kind == kind),
                    "Duplicate STUN integrity attribute"
                );
            }
            attrs.push(Attr {
                kind,
                data,
                padding,
            });
        }
        if let Some(i) = attrs.iter().position(|a| a.kind == FP) {
            ensure!(i + 1 == attrs.len(), "STUN FINGERPRINT must be last");
        }
        let result = Self {
            kind,
            transaction,
            attrs,
        };
        result.verify(bytes, None)?;
        Ok(result)
    }
    fn bytes(&self) -> Result<Vec<u8>> {
        let mut body = Vec::new();
        for a in &self.attrs {
            body.extend_from_slice(&a.kind.to_be_bytes());
            put16(&mut body, a.data.len())?;
            body.extend_from_slice(&a.data);
            body.extend_from_slice(&a.padding);
        }
        let mut b = self.kind.to_be_bytes().to_vec();
        put16(&mut b, body.len())?;
        b.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        b.extend_from_slice(&self.transaction);
        b.extend(body);
        Ok(b)
    }
    fn verify(&self, bytes: &[u8], key: Option<&[u8]>) -> Result<()> {
        let mut offset = 20;
        for a in &self.attrs {
            if a.kind == FP {
                let expected = crc32fast::hash(&bytes[..offset]) ^ 0x5354554e;
                ensure!(
                    a.data == expected.to_be_bytes(),
                    "STUN FINGERPRINT verification failed"
                );
            }
            if matches!(a.kind, MI | MI256)
                && let Some(key) = key
            {
                let mut b = bytes[..offset].to_vec();
                b[2..4].copy_from_slice(&((offset + 4 + a.data.len() - 20) as u16).to_be_bytes());
                let tag = integrity(a.kind, key, &b, a.data.len())?;
                ensure!(tag == a.data, "STUN MESSAGE-INTEGRITY verification failed");
            }
            offset += 4 + a.data.len() + a.padding.len();
        }
        Ok(())
    }
    fn recalculate(&mut self, key: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut bytes = self.bytes()?;
        let mut offset = 20;
        for a in &mut self.attrs {
            if matches!(a.kind, MI | MI256) {
                let key = key.ok_or_else(|| {
                    anyhow::anyhow!(
                        "STUN integrity key required before editing an authenticated message"
                    )
                })?;
                let mut signed = bytes[..offset].to_vec();
                signed[2..4]
                    .copy_from_slice(&((offset + 4 + a.data.len() - 20) as u16).to_be_bytes());
                a.data = integrity(a.kind, key, &signed, a.data.len())?;
                bytes[offset + 4..offset + 4 + a.data.len()].copy_from_slice(&a.data);
            }
            if a.kind == FP {
                a.data = (crc32fast::hash(&bytes[..offset]) ^ 0x5354554e)
                    .to_be_bytes()
                    .to_vec();
                bytes[offset + 4..offset + 8].copy_from_slice(&a.data);
            }
            offset += 4 + a.data.len() + a.padding.len();
        }
        Ok(bytes)
    }
    fn set(&mut self, kind: u16, data: Vec<u8>) {
        let pad = vec![0; (4 - data.len() % 4) % 4];
        if let Some(a) = self.attrs.iter_mut().find(|a| a.kind == kind) {
            a.data = data;
            a.padding = pad;
        } else {
            let pos = self
                .attrs
                .iter()
                .position(|a| matches!(a.kind, MI | MI256 | FP))
                .unwrap_or(self.attrs.len());
            self.attrs.insert(
                pos,
                Attr {
                    kind,
                    data,
                    padding: pad,
                },
            );
        }
    }
}
fn integrity(kind: u16, key: &[u8], bytes: &[u8], len: usize) -> Result<Vec<u8>> {
    if kind == MI {
        let mut mac = Hmac::<Sha1>::new_from_slice(key)?;
        mac.update(bytes);
        Ok(mac.finalize().into_bytes().to_vec())
    } else {
        let mut mac = Hmac::<Sha256>::new_from_slice(key)?;
        mac.update(bytes);
        Ok(mac.finalize().into_bytes()[..len].to_vec())
    }
}
pub(crate) fn inspect(bytes: &[u8]) -> Result<Inspection> {
    inspect_with_key(bytes, None)
}
pub(crate) fn inspect_with_key(bytes: &[u8], key: Option<&[u8]>) -> Result<Inspection> {
    let s = Stun::parse(bytes)?;
    s.verify(bytes, key)?;
    let mut fields = vec![
        ("message_type".into(), format!("{:04x}", s.kind)),
        ("transaction_id".into(), hex::encode(s.transaction)),
    ];
    for a in &s.attrs {
        if !matches!(a.kind, MI | MI256 | FP | PAD) {
            fields.push((format!("attribute:{:04x}", a.kind), hex::encode(&a.data)));
        }
    }
    let auth = s.attrs.iter().any(|a| matches!(a.kind, MI | MI256));
    Ok(Inspection {
        padding: s
            .attrs
            .iter()
            .filter(|a| a.kind == PAD)
            .map(|a| a.data.len())
            .sum(),
        extensions: s.attrs.iter().map(|a| a.kind).collect(),
        fields,
        crypto: if auth {
            if key.is_some() {
                CryptoStatus::Verified
            } else {
                CryptoStatus::Unverified
            }
        } else {
            CryptoStatus::NotPresent
        },
        notes: if auth && key.is_none() {
            vec!["STUN integrity key is required to verify or edit authenticated attributes".into()]
        } else {
            Vec::new()
        },
        ..Default::default()
    })
}
pub(crate) fn generate() -> Vec<u8> {
    let mut s = Stun {
        kind: 1,
        transaction: rand::random(),
        attrs: vec![
            Attr {
                kind: 0x8022,
                data: b"DeepNet".to_vec(),
                padding: vec![0],
            },
            Attr {
                kind: FP,
                data: vec![0; 4],
                padding: Vec::new(),
            },
        ],
    };
    s.recalculate(None).expect("fixed STUN template")
}
pub(crate) fn edit(bytes: &[u8], o: &EditOptions) -> Result<Vec<u8>> {
    o.no_tls_fields()?;
    ensure!(
        o.http_host.is_none() && o.http_path.is_none(),
        "HTTP fields unsupported for STUN"
    );
    let mut s = Stun::parse(bytes)?;
    for (k, v) in &o.fields {
        match k.as_str() {
            "transaction_id" => {
                let b = hex::decode(v)?;
                s.transaction = b
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("STUN transaction id must be 12 bytes"))?;
            }
            "message_type" => {
                let n = u16::from_str_radix(v.trim_start_matches("0x"), 16)?;
                ensure!(n & 0xc000 == 0, "Invalid STUN type bits");
                s.kind = n;
            }
            _ if k.starts_with("attribute:") => {
                let n = u16::from_str_radix(&k[10..], 16)?;
                ensure!(
                    !matches!(n, MI | MI256 | FP | PAD),
                    "Integrity, fingerprint and padding have dedicated controls"
                );
                let data = hex::decode(v)?;
                ensure!(data.len() <= 65535, "STUN attribute too long");
                s.set(n, data);
            }
            _ => bail!("Unknown STUN field {k}"),
        }
    }
    if let Some(n) = o.padding {
        ensure!(n <= 65535, "STUN padding exceeds 65535 bytes");
        s.set(PAD, vec![0; n]);
    }
    if let Some(target) = o.target_size {
        ensure!(
            (20..=65552).contains(&target) && target % 4 == 0,
            "STUN target size must be a multiple of 4 from 20 to 65552"
        );
        s.attrs.retain(|a| a.kind != PAD);
        let base = s.bytes()?.len();
        ensure!(target >= base, "Target size below minimum {base}");
        if target > base {
            ensure!(target - base >= 4, "No room for padding attribute header");
            s.set(PAD, vec![0; target - base - 4]);
        }
    }
    s.recalculate(o.stun_integrity_key.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fingerprint_and_padding() {
        let b = edit(
            &generate(),
            &EditOptions {
                target_size: Some(128),
                fields: vec![("transaction_id".into(), "22".repeat(12))],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(b.len(), 128);
        inspect(&b).unwrap();
        let mut broken = b;
        broken[10] ^= 1;
        assert!(inspect(&broken).is_err());
    }
    #[test]
    fn auth_required_and_recomputed() {
        let mut s = Stun {
            kind: 1,
            transaction: [1; 12],
            attrs: vec![
                Attr {
                    kind: MI,
                    data: vec![0; 20],
                    padding: vec![],
                },
                Attr {
                    kind: FP,
                    data: vec![0; 4],
                    padding: vec![],
                },
            ],
        };
        let b = s.recalculate(Some(b"secret")).unwrap();
        assert!(
            edit(
                &b,
                &EditOptions {
                    padding: Some(8),
                    ..Default::default()
                }
            )
            .is_err()
        );
        let e = edit(
            &b,
            &EditOptions {
                padding: Some(8),
                stun_integrity_key: Some(b"secret".to_vec()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            inspect_with_key(&e, Some(b"secret")).unwrap().crypto,
            CryptoStatus::Verified
        );
        assert!(inspect_with_key(&e, Some(b"wrong")).is_err());
    }
    #[test]
    fn rfc5769_request_vector() {
        let data = hex::decode(concat!(
            "000100582112a442b7e7a701bc34d686fa87dfae",
            "802200105354554e207465737420636c69656e74",
            "002400046e0001ff",
            "80290008932ff9b151263b36",
            "000600096576746a3a68367659202020",
            "000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2",
            "80280004e57a3bcf"
        ))
        .unwrap();
        assert_eq!(
            inspect_with_key(&data, Some(b"VOkJxbRl1RmTxUk/WvJxBt"))
                .unwrap()
                .crypto,
            CryptoStatus::Verified
        );
    }
}
