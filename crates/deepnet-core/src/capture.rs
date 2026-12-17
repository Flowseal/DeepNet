use crate::{Packet, ProcessInfo};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashMap,
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
};

const MAX_BLOCK: usize = 64 * 1024 * 1024;
#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}
impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        match self {
            Self::Little => u16::from_le_bytes(a),
            Self::Big => u16::from_be_bytes(a),
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        match self {
            Self::Little => u32::from_le_bytes(a),
            Self::Big => u32::from_be_bytes(a),
        }
    }
}

pub fn read_capture(path: impl AsRef<Path>) -> Result<Vec<Packet>> {
    read_capture_mode(path, false)
}
/// Read a growing capture. Only an incomplete final record is ignored; malformed complete records still fail.
pub fn read_capture_live(path: impl AsRef<Path>) -> Result<Vec<Packet>> {
    read_capture_mode(path, true)
}
fn read_capture_mode(path: impl AsRef<Path>, live: bool) -> Result<Vec<Packet>> {
    let path = path.as_ref();
    let mut r = BufReader::new(
        File::open(path).with_context(|| format!("Cannot open {}", path.display()))?,
    );
    read_from(&mut r, live)
}
pub fn read_capture_bytes(bytes: &[u8]) -> Result<Vec<Packet>> {
    read_from(std::io::Cursor::new(bytes), false)
}
fn read_from(mut r: impl Read, live: bool) -> Result<Vec<Packet>> {
    let mut magic = [0; 4];
    r.read_exact(&mut magic)
        .context("Capture header is truncated")?;
    match magic {
        [0x0a, 0x0d, 0x0d, 0x0a] => read_pcapng(r, magic, live),
        [0xd4, 0xc3, 0xb2, 0xa1] => read_pcap(r, Endian::Little, false, live),
        [0xa1, 0xb2, 0xc3, 0xd4] => read_pcap(r, Endian::Big, false, live),
        [0x4d, 0x3c, 0xb2, 0xa1] => read_pcap(r, Endian::Little, true, live),
        [0xa1, 0xb2, 0x3c, 0x4d] => read_pcap(r, Endian::Big, true, live),
        _ => bail!("Unsupported capture format; expected pcap or pcapng"),
    }
}

fn next_header(r: &mut impl Read, buf: &mut [u8], live: bool) -> Result<bool> {
    match r.read(&mut buf[..1]) {
        Ok(0) => Ok(false),
        Ok(_) => match r.read_exact(&mut buf[1..]) {
            Ok(()) => Ok(true),
            Err(e) if live && e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(e).context("Truncated capture record"),
        },
        Err(e) => Err(e.into()),
    }
}
fn read_pcap(mut r: impl Read, e: Endian, nanos: bool, live: bool) -> Result<Vec<Packet>> {
    let mut header = [0; 20];
    r.read_exact(&mut header).context("Truncated pcap header")?;
    ensure!(e.u16(&header[..2]) == 2, "Unsupported pcap version");
    let link = e.u32(&header[16..20]) & 0xffff;
    let mut packets = Vec::new();
    let mut rec = [0; 16];
    while next_header(&mut r, &mut rec, live)? {
        let length = e.u32(&rec[8..12]) as usize;
        ensure!(length <= MAX_BLOCK, "Packet exceeds size limit");
        ensure!(
            e.u32(&rec[12..16]) as usize >= length,
            "Captured length exceeds original length"
        );
        let fraction = e.u32(&rec[4..8]);
        ensure!(
            fraction < if nanos { 1_000_000_000 } else { 1_000_000 },
            "Invalid pcap timestamp"
        );
        let ts = e.u32(&rec[..4]) as f64 + fraction as f64 / if nanos { 1e9 } else { 1e6 };
        let mut bytes = vec![0; length];
        match r.read_exact(&mut bytes) {
            Ok(()) => {}
            Err(e) if live && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e).context("Truncated packet"),
        };
        let mut p = Packet::from_bytes(packets.len() as u64 + 1, ts, 0, link, bytes);
        p.original_len = e.u32(&rec[12..16]);
        p.transport.truncated |= p.original_len as usize > length;
        packets.push(p);
    }
    Ok(packets)
}

struct Interface {
    link: u32,
    resolution: f64,
    offset: f64,
}

/// Incremental pcapng decoder. Complete blocks are consumed once; a partial tail stays buffered.
#[derive(Default)]
pub struct PcapNgStreamDecoder {
    pending: Vec<u8>,
    headers: Vec<u8>,
    endian: Option<Endian>,
}
impl PcapNgStreamDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Packet>> {
        self.pending.extend_from_slice(bytes);
        let mut packets = Vec::new();
        let mut offset = 0;
        while self.pending.len() - offset >= 12 {
            let block_bytes = &self.pending[offset..];
            let section = block_bytes[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
            if section {
                self.endian = Some(match &block_bytes[8..12] {
                    [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
                    [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
                    _ => bail!("Invalid live pcapng byte order"),
                });
            }
            let endian = self
                .endian
                .as_ref()
                .context("Live capture needs a section header")?;
            let length = endian.u32(&block_bytes[4..8]) as usize;
            ensure!(
                (12..=MAX_BLOCK).contains(&length) && length.is_multiple_of(4),
                "Invalid live pcapng block length"
            );
            if block_bytes.len() < length {
                break;
            }
            let block_bytes = &block_bytes[..length];
            ensure!(
                endian.u32(&block_bytes[length - 4..]) as usize == length,
                "Mismatched live pcapng block length"
            );
            let kind = endian.u32(block_bytes);
            if section || kind == 1 {
                ensure!(
                    self.headers.len() + length <= MAX_BLOCK,
                    "Too many live capture interfaces"
                );
                self.headers.extend_from_slice(block_bytes);
            } else if matches!(kind, 2 | 3 | 6) {
                let mut record = self.headers.clone();
                record.extend_from_slice(block_bytes);
                packets.extend(read_capture_bytes(&record)?);
            }
            offset += length;
        }
        self.pending.drain(..offset);
        ensure!(
            self.pending.len() <= MAX_BLOCK,
            "Live capture block exceeds limit"
        );
        Ok(packets)
    }
}
fn options(bytes: &[u8], e: Endian) -> Result<Vec<(u16, &[u8])>> {
    let mut pos = 0;
    let mut result = Vec::new();
    while pos + 4 <= bytes.len() {
        let code = e.u16(&bytes[pos..]);
        let len = e.u16(&bytes[pos + 2..]) as usize;
        pos += 4;
        if code == 0 {
            break;
        }
        ensure!(pos + len <= bytes.len(), "Truncated pcapng option");
        result.push((code, &bytes[pos..pos + len]));
        pos = pos.saturating_add((len + 3) & !3);
    }
    Ok(result)
}
fn read_pcapng(mut r: impl Read, first: [u8; 4], live: bool) -> Result<Vec<Packet>> {
    let mut prefix = [0; 8];
    prefix[..4].copy_from_slice(&first);
    r.read_exact(&mut prefix[4..])
        .context("Truncated section header")?;
    let mut e = Endian::Little;
    let mut interfaces = Vec::<Interface>::new();
    let mut packets = Vec::new();
    let mut section_interface_base = 0u32;
    loop {
        let section = prefix[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
        let mut bom = [0; 4];
        if section {
            match r.read_exact(&mut bom) {
                Ok(()) => {}
                Err(e) if live && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e).context("Truncated byte order magic"),
            };
            e = match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
                [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
                _ => bail!("Invalid pcapng byte order"),
            };
        }
        let len = e.u32(&prefix[4..]) as usize;
        ensure!(
            (12..=MAX_BLOCK).contains(&len) && len.is_multiple_of(4),
            "Invalid pcapng block length"
        );
        let mut body = vec![0; len - 8];
        let read_result = if section {
            ensure!(len >= 28, "Short section header");
            body[..4].copy_from_slice(&bom);
            r.read_exact(&mut body[4..])
        } else {
            r.read_exact(&mut body)
        };
        match read_result {
            Ok(()) => {}
            Err(e) if live && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e).context("Truncated pcapng block"),
        };
        ensure!(
            e.u32(&body[body.len() - 4..]) as usize == len,
            "Mismatched pcapng block length"
        );
        let body = &body[..body.len() - 4];
        match e.u32(&prefix[..4]) {
            0x0a0d0d0a => {
                section_interface_base = interfaces.len() as u32;
            }
            1 => {
                ensure!(body.len() >= 8, "Truncated interface block");
                let mut interface = Interface {
                    link: e.u16(body) as u32,
                    resolution: 1e-6,
                    offset: 0.0,
                };
                for (code, v) in options(&body[8..], e)? {
                    if code == 9 && !v.is_empty() {
                        let n = v[0];
                        interface.resolution = if n & 128 == 0 {
                            10f64.powi(-(n as i32))
                        } else {
                            2f64.powi(-((n & 127) as i32))
                        };
                    }
                    if code == 14 && v.len() == 8 {
                        let n = if matches!(e, Endian::Little) {
                            i64::from_le_bytes(v.try_into().unwrap())
                        } else {
                            i64::from_be_bytes(v.try_into().unwrap())
                        };
                        interface.offset = n as f64;
                    }
                }
                interfaces.push(interface);
            }
            6 | 2 => {
                ensure!(body.len() >= 20, "Truncated packet block");
                let old = e.u32(&prefix[..4]) == 2;
                let iid = if old { e.u16(body) as u32 } else { e.u32(body) };
                let global = section_interface_base
                    .checked_add(iid)
                    .context("Interface index overflow")?;
                let iface = interfaces
                    .get(global as usize)
                    .context("Packet references missing interface")?;
                let captured = e.u32(&body[12..16]) as usize;
                ensure!(
                    captured <= MAX_BLOCK && captured <= body.len() - 20,
                    "Truncated pcapng packet"
                );
                ensure!(
                    e.u32(&body[16..20]) as usize >= captured,
                    "Invalid original packet length"
                );
                let ts = ((e.u32(&body[4..8]) as u64) << 32) | e.u32(&body[8..12]) as u64;
                let mut packet = Packet::from_bytes(
                    packets.len() as u64 + 1,
                    ts as f64 * iface.resolution + iface.offset,
                    global,
                    iface.link,
                    body[20..20 + captured].to_vec(),
                );
                packet.original_len = e.u32(&body[16..20]);
                packet.transport.truncated |= packet.original_len as usize > captured;
                let opts = 20 + ((captured + 3) & !3);
                if opts <= body.len() {
                    for (code, v) in options(&body[opts..], e)? {
                        if code == 1
                            && let Some(json) = v.strip_prefix(b"DeepNet process: ")
                        {
                            packet.process = serde_json::from_slice::<ProcessInfo>(json).ok();
                        }
                    }
                }
                packets.push(packet);
            }
            3 => {
                ensure!(body.len() >= 4, "Short simple packet block");
                let iface = interfaces
                    .get(section_interface_base as usize)
                    .context("No interface for simple packet")?;
                let captured = (e.u32(body) as usize).min(body.len() - 4);
                let mut packet = Packet::from_bytes(
                    packets.len() as u64 + 1,
                    0.0,
                    section_interface_base,
                    iface.link,
                    body[4..4 + captured].to_vec(),
                );
                packet.original_len = e.u32(body);
                packet.transport.truncated |= packet.original_len as usize > captured;
                packets.push(packet);
            }
            _ => {}
        }
        if !next_header(&mut r, &mut prefix, live)? {
            break;
        }
    }
    Ok(packets)
}

pub fn write_capture(path: impl AsRef<Path>, packets: &[Packet]) -> Result<()> {
    let path = path.as_ref();
    if path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("pcap"))
    {
        write_pcap(path, packets)
    } else {
        write_pcapng(path, packets)
    }
}
fn write_pcap(path: &Path, packets: &[Packet]) -> Result<()> {
    let link = packets.first().map_or(1, |p| p.link_type);
    ensure!(
        packets.iter().all(|p| p.link_type == link),
        "pcap cannot hold different link types; use pcapng"
    );
    let mut w = BufWriter::new(File::create(path)?);
    w.write_all(&[
        0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0,
    ])?;
    w.write_all(&link.to_le_bytes())?;
    for p in packets {
        ensure!(
            p.timestamp.is_finite() && p.timestamp >= 0.0 && p.timestamp <= u32::MAX as f64,
            "Timestamp cannot be represented in pcap"
        );
        let seconds = p.timestamp.floor() as u32;
        let fraction = ((p.timestamp - seconds as f64) * 1e9) as u32;
        let length = u32::try_from(p.data.len())?;
        for n in [seconds, fraction, length, p.original_len.max(length)] {
            w.write_all(&n.to_le_bytes())?;
        }
        w.write_all(&p.data)?;
    }
    w.flush()?;
    Ok(())
}
fn block(w: &mut impl Write, kind: u32, mut body: Vec<u8>) -> Result<()> {
    body.resize((body.len() + 3) & !3, 0);
    let len = u32::try_from(body.len() + 12)?;
    w.write_all(&kind.to_le_bytes())?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&body)?;
    w.write_all(&len.to_le_bytes())?;
    Ok(())
}
fn option(body: &mut Vec<u8>, kind: u16, bytes: &[u8]) -> Result<()> {
    body.extend(kind.to_le_bytes());
    body.extend(u16::try_from(bytes.len())?.to_le_bytes());
    body.extend(bytes);
    body.resize((body.len() + 3) & !3, 0);
    Ok(())
}
fn write_pcapng(path: &Path, packets: &[Packet]) -> Result<()> {
    let mut w = BufWriter::new(File::create(path)?);
    write_pcapng_stream(&mut w, packets)
}
/// A complete standalone section, also used by file exports.
pub fn write_pcapng_stream(w: impl Write, packets: &[Packet]) -> Result<()> {
    PcapNgWriter::new(w)?.write_packets(packets)
}
/// Keeps interface numbers stable across batches in a persistent dissector pipe.
pub struct PcapNgWriter<W: Write> {
    writer: W,
    interfaces: HashMap<(u32, u32), u32>,
}
impl<W: Write> PcapNgWriter<W> {
    pub fn new(mut w: W) -> Result<Self> {
        let mut body = Vec::new();
        body.extend(0x1a2b3c4du32.to_le_bytes());
        body.extend([1, 0, 0, 0]);
        body.extend((-1i64).to_le_bytes());
        block(&mut w, 0x0a0d0d0a, body)?;
        w.flush()?;
        Ok(Self {
            writer: w,
            interfaces: HashMap::new(),
        })
    }
    pub fn write_packets(&mut self, packets: &[Packet]) -> Result<()> {
        let w = &mut self.writer;
        let ids = &mut self.interfaces;
        for p in packets {
            let next = ids.len() as u32;
            if let std::collections::hash_map::Entry::Vacant(entry) =
                ids.entry((p.interface_id, p.link_type))
            {
                entry.insert(next);
                let mut body = Vec::new();
                body.extend(u16::try_from(p.link_type)?.to_le_bytes());
                body.extend([0, 0]);
                body.extend((MAX_BLOCK as u32).to_le_bytes());
                option(&mut body, 9, &[9])?;
                body.extend([0; 4]);
                block(w, 1, body)?;
            }
        }
        for p in packets {
            ensure!(
                p.timestamp.is_finite()
                    && p.timestamp >= 0.0
                    && p.timestamp * 1e9 <= u64::MAX as f64,
                "Invalid packet timestamp"
            );
            let ts = (p.timestamp * 1e9) as u64;
            let length = u32::try_from(p.data.len())?;
            let mut body = Vec::new();
            for n in [
                ids[&(p.interface_id, p.link_type)],
                (ts >> 32) as u32,
                ts as u32,
                length,
                p.original_len.max(length),
            ] {
                body.extend(n.to_le_bytes());
            }
            body.extend(&p.data);
            body.resize((body.len() + 3) & !3, 0);
            if let Some(process) = &p.process {
                let text = format!("DeepNet process: {}", serde_json::to_string(process)?);
                option(&mut body, 1, text.as_bytes())?;
            }
            body.extend([0; 4]);
            block(w, 6, body)?;
        }
        w.flush()?;
        Ok(())
    }
}
