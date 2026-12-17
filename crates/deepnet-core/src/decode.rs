use crate::{Packet, TransportMeta};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn be16(data: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(p..p + 2)?.try_into().ok()?))
}
fn be32(data: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(p..p + 4)?.try_into().ok()?))
}

pub fn decode_packet(packet: &mut Packet) {
    packet.transport = TransportMeta::default();
    packet.src = None;
    packet.dst = None;
    packet.src_port = None;
    packet.dst_port = None;
    packet.protocol = "Unknown".into();
    packet.info.clear();
    let data = &packet.data;
    let (mut offset, mut ether_type) = match packet.link_type {
        1 if data.len() >= 14 => (14, be16(data, 12).unwrap_or(0)),
        101 | 228 | 229 if !data.is_empty() => (0, if data[0] >> 4 == 6 { 0x86dd } else { 0x0800 }),
        0 | 108 if data.len() >= 5 => (4, if data[4] >> 4 == 6 { 0x86dd } else { 0x0800 }),
        113 if data.len() >= 16 => (16, be16(data, 14).unwrap_or(0)),
        276 if data.len() >= 20 => (20, be16(data, 0).unwrap_or(0)),
        _ => return,
    };
    for _ in 0..4 {
        if matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) && data.len() >= offset + 4 {
            ether_type = be16(data, offset + 2).unwrap_or(0);
            offset += 4;
        } else {
            break;
        }
    }
    let (next, mut transport_offset, end) = match ether_type {
        0x0806 => {
            packet.protocol = "ARP".into();
            return;
        }
        0x0800 if data.len() >= offset + 20 => {
            let ihl = (data[offset] & 15) as usize * 4;
            let total = be16(data, offset + 2).unwrap_or(0) as usize;
            if data[offset] >> 4 != 4 || ihl < 20 || total < ihl || data.len() < offset + ihl {
                return;
            }
            packet.src = Some(IpAddr::V4(Ipv4Addr::new(
                data[offset + 12],
                data[offset + 13],
                data[offset + 14],
                data[offset + 15],
            )));
            packet.dst = Some(IpAddr::V4(Ipv4Addr::new(
                data[offset + 16],
                data[offset + 17],
                data[offset + 18],
                data[offset + 19],
            )));
            packet.transport.ttl = Some(data[offset + 8]);
            packet.transport.ip_id = be16(data, offset + 4);
            let frag = be16(data, offset + 6).unwrap_or(0);
            packet.transport.fragmented = frag & 0x3fff != 0;
            packet.transport.truncated = offset + total > data.len();
            if frag & 0x1fff != 0 {
                packet.protocol = "IPv4 fragment".into();
                return;
            }
            (
                data[offset + 9],
                offset + ihl,
                (offset + total).min(data.len()),
            )
        }
        0x86dd if data.len() >= offset + 40 => {
            if data[offset] >> 4 != 6 {
                return;
            }
            packet.src = Some(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&data[offset + 8..offset + 24]).unwrap(),
            )));
            packet.dst = Some(IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&data[offset + 24..offset + 40]).unwrap(),
            )));
            packet.transport.ttl = Some(data[offset + 7]);
            let end = (offset + 40 + be16(data, offset + 4).unwrap_or(0) as usize).min(data.len());
            packet.transport.truncated =
                offset + 40 + be16(data, offset + 4).unwrap_or(0) as usize > data.len();
            let mut next = data[offset + 6];
            let mut pos = offset + 40;
            for _ in 0..12 {
                if matches!(next, 0 | 43 | 60) && pos + 2 <= end {
                    let len = (data[pos + 1] as usize + 1) * 8;
                    next = data[pos];
                    pos = pos.saturating_add(len);
                } else if next == 44 && pos + 8 <= end {
                    packet.transport.fragmented = true;
                    let frag = be16(data, pos + 2).unwrap_or(0);
                    next = data[pos];
                    pos += 8;
                    if frag & 0xfff8 != 0 {
                        packet.protocol = "IPv6 fragment".into();
                        return;
                    }
                } else if next == 51 && pos + 2 <= end {
                    let len = (data[pos + 1] as usize + 2) * 4;
                    next = data[pos];
                    pos = pos.saturating_add(len);
                } else {
                    break;
                }
            }
            if pos > end {
                return;
            }
            (next, pos, end)
        }
        _ => return,
    };
    match next {
        6 if transport_offset + 20 <= end => {
            packet.protocol = "TCP".into();
            packet.src_port = be16(data, transport_offset);
            packet.dst_port = be16(data, transport_offset + 2);
            packet.transport.seq = be32(data, transport_offset + 4);
            packet.transport.ack = be32(data, transport_offset + 8);
            packet.transport.tcp_flags = data[transport_offset + 13];
            packet.transport.window = be16(data, transport_offset + 14);
            let size = (data[transport_offset + 12] >> 4) as usize * 4;
            if size < 20 || transport_offset + size > end {
                return;
            }
            transport_offset += size;
            let flags = [(2, "SYN"), (16, "ACK"), (1, "FIN"), (4, "RST"), (8, "PSH")]
                .iter()
                .filter_map(|(f, s)| (packet.transport.tcp_flags & f != 0).then_some(*s))
                .collect::<Vec<_>>()
                .join(", ");
            packet.info = format!(
                "{} > {} [{}] Len={}",
                packet.src_port.unwrap_or(0),
                packet.dst_port.unwrap_or(0),
                flags,
                end - transport_offset
            );
        }
        17 if transport_offset + 8 <= end => {
            packet.protocol = "UDP".into();
            packet.src_port = be16(data, transport_offset);
            packet.dst_port = be16(data, transport_offset + 2);
            let udp_len = be16(data, transport_offset + 4).unwrap_or(0) as usize;
            if udp_len < 8 {
                return;
            }
            let actual_end = (transport_offset + udp_len).min(end);
            transport_offset += 8;
            packet.transport.payload_offset = transport_offset;
            packet.transport.payload_len = actual_end.saturating_sub(transport_offset);
            classify_payload(packet);
            return;
        }
        1 => {
            packet.protocol = "ICMP".into();
        }
        58 => {
            packet.protocol = "ICMPv6".into();
        }
        _ => {
            packet.protocol = format!("IP protocol {next}");
        }
    }
    packet.transport.payload_offset = transport_offset;
    packet.transport.payload_len = end.saturating_sub(transport_offset);
    classify_payload(packet);
}

fn classify_payload(packet: &mut Packet) {
    let p = packet.payload();
    let protocol = if p.len() >= 6 && p[0] == 22 && p[1] == 3 && p[5] == 1 {
        Some("TLS")
    } else if [
        b"GET ".as_slice(),
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"HTTP/",
    ]
    .iter()
    .any(|prefix| p.starts_with(prefix))
    {
        Some("HTTP")
    } else if packet.protocol == "UDP"
        && (packet.src_port == Some(53) || packet.dst_port == Some(53))
        && p.len() >= 12
    {
        Some("DNS")
    } else if packet.protocol == "UDP"
        && p.len() >= 20
        && p[0] & 0xc0 == 0
        && p[4..8] == [0x21, 0x12, 0xa4, 0x42]
    {
        Some("STUN")
    } else if packet.protocol == "UDP" && p.len() >= 7 && p[0] & 0xc0 == 0xc0 {
        Some("QUIC")
    } else if packet.protocol == "UDP" && p.len() >= 13 && p[0] == 22 && p[1] == 0xfe {
        Some("DTLS")
    } else if packet.protocol == "UDP"
        && matches!(p.len(), 148 | 92 | 64)
        && p.len() >= 4
        && matches!(p[0], 1..=3)
        && p[1..4] == [0, 0, 0]
    {
        Some("WireGuard")
    } else if packet.protocol == "UDP" && p.len() == 74 && p[..2] == [0, 1] && p[2..4] == [0, 70] {
        Some("Discord IP discovery")
    } else {
        None
    };
    if let Some(name) = protocol {
        packet.protocol = name.into();
    }
    if packet.info.is_empty() {
        packet.info = format!(
            "{} > {} Len={}",
            packet.src_port.unwrap_or(0),
            packet.dst_port.unwrap_or(0),
            packet.transport.payload_len
        );
    }
}
