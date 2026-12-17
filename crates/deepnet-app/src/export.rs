use anyhow::{Result, bail};
use deepnet_core::Packet;

/// Evaluate the accepted filter against the frozen full capture, then intersect the UI scope.
/// Packet numbers are resolved before writing the subset, so frame.number filters stay correct.
pub fn filtered_packets(
    engine: Option<&deepnet_engine::Engine>,
    all: &deepnet_core::PacketBuffer,
    scope: &std::collections::HashSet<u64>,
    opts: &deepnet_engine::AnalysisOptions,
) -> Result<Vec<Packet>> {
    let matches = if opts.display_filter.trim().is_empty() {
        None
    } else {
        let engine = engine.ok_or_else(|| {
            anyhow::anyhow!("Display-filter export requires the Wireshark engine")
        })?;
        let file = tempfile::Builder::new().suffix(".pcapng").tempfile()?;
        all.write_pcapng(file.path())?;
        Some(engine.filtered_ids_with_options(file.path(), opts)?)
    };
    Ok(all
        .iter()
        .enumerate()
        .filter(|(index, packet)| {
            scope.contains(&packet.id)
                && matches
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&(*index as u64 + 1)))
        })
        .map(|(_, packet)| packet.clone())
        .collect())
}

/// A separate synthetic capture, never a rewrite of the original conversation.
#[cfg(test)]
pub fn synthetic(payload: &[u8], udp: bool) -> Result<Vec<Packet>> {
    synthetic_on_port(payload, udp, 443)
}
pub fn for_document(doc: &deepnet_packets::PacketDocument) -> Result<Vec<Packet>> {
    use deepnet_packets::ProtocolKind::*;
    let (udp, port) = match doc.kind() {
        TlsClientHello => (false, 443),
        Http => (false, 80),
        QuicInitial => (true, 443),
        Stun => (true, 3478),
        DtlsClientHello => (true, 4433),
        WireGuard => (true, 51820),
        DiscordIpDiscovery => (true, 50000),
    };
    synthetic_on_port(doc.bytes(), udp, port)
}
pub fn validate_document(
    engine: &deepnet_engine::Engine,
    doc: &deepnet_packets::PacketDocument,
) -> Result<()> {
    use deepnet_packets::ProtocolKind::*;
    let (layer, port, protocol) = match doc.kind() {
        TlsClientHello => ("tcp", 443, "tls"),
        Http => ("tcp", 80, "http"),
        QuicInitial => ("udp", 443, "quic"),
        Stun => ("udp", 3478, "stun"),
        DtlsClientHello => ("udp", 4433, "dtls"),
        WireGuard => ("udp", 51820, "wg"),
        DiscordIpDiscovery => return Ok(()),
    };
    let temp = tempfile::Builder::new().suffix(".pcapng").tempfile()?;
    deepnet_core::write_capture(temp.path(), &for_document(doc)?)?;
    let mut opts = deepnet_engine::AnalysisOptions {
        display_filter: protocol.into(),
        decode_as: vec![format!("{layer}.port=={port},{protocol}")],
        ..Default::default()
    };
    if engine.analyze(temp.path(), &opts)?.is_empty() {
        bail!("Wireshark did not recognize {protocol}");
    }
    opts.display_filter = "_ws.malformed".into();
    if !engine.analyze(temp.path(), &opts)?.is_empty() {
        bail!("Wireshark reported a malformed message");
    }
    Ok(())
}
fn synthetic_on_port(payload: &[u8], udp: bool, port: u16) -> Result<Vec<Packet>> {
    if payload.len() > 8 * 1024 * 1024 {
        bail!("Message exceeds 8 MiB");
    }
    if udp && payload.len() > 65507 {
        bail!("UDP payload exceeds 65507 bytes");
    }
    let chunks: Vec<&[u8]> = if udp {
        vec![payload]
    } else {
        payload.chunks(1400).collect()
    };
    let mut packets = Vec::new();
    let mut seq = 1u32;
    for (i, chunk) in chunks.into_iter().enumerate() {
        let transport_len = if udp { 8 } else { 20 };
        let length = 20 + transport_len + chunk.len();
        let mut data = vec![0u8; length];
        data[0] = 0x45;
        data[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        data[4..6].copy_from_slice(&(i as u16).to_be_bytes());
        data[6] = 0x40;
        data[8] = 64;
        data[9] = if udp { 17 } else { 6 };
        data[12..16].copy_from_slice(&[192, 0, 2, 1]);
        data[16..20].copy_from_slice(&[198, 51, 100, 1]);
        data[20..22].copy_from_slice(&50000u16.to_be_bytes());
        data[22..24].copy_from_slice(&port.to_be_bytes());
        let check_offset;
        if udp {
            data[24..26].copy_from_slice(&((chunk.len() + 8) as u16).to_be_bytes());
            check_offset = 26;
        } else {
            data[24..28].copy_from_slice(&seq.to_be_bytes());
            data[32] = 0x50;
            data[33] = 0x18;
            data[34..36].copy_from_slice(&65535u16.to_be_bytes());
            check_offset = 36;
            seq = seq.wrapping_add(chunk.len() as u32);
        }
        data[20 + transport_len..].copy_from_slice(chunk);
        let ip_sum = checksum(&data[..20]);
        data[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        let mut pseudo = data[12..20].to_vec();
        pseudo.extend_from_slice(&[0, data[9]]);
        pseudo.extend_from_slice(&((length - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&data[20..]);
        let sum = checksum(&pseudo);
        data[check_offset..check_offset + 2]
            .copy_from_slice(&(if sum == 0 { 0xffff } else { sum }).to_be_bytes());
        packets.push(Packet::from_bytes(
            i as u64 + 1,
            i as f64 * 0.001,
            0,
            101,
            data,
        ));
    }
    Ok(packets)
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        sum += ((pair[0] as u32) << 8) | pair.get(1).copied().unwrap_or(0) as u32;
    }
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn export_intersects_display_filter_and_connection_scope_before_renumbering() {
        let engine = deepnet_engine::Engine::discover().unwrap();
        let mut a = synthetic(b"first", true).unwrap().remove(0);
        a.id = 10;
        let mut b = synthetic(b"second", true).unwrap().remove(0);
        b.id = 20;
        let mut c = synthetic(b"third", true).unwrap().remove(0);
        c.id = 30;
        let packets = deepnet_core::Session::index_packets(vec![a, b, c], &[]).packets;
        let scope = std::collections::HashSet::from([20, 30]);
        let opts = deepnet_engine::AnalysisOptions {
            display_filter: "frame.number == 2".into(),
            ..Default::default()
        };
        let selected = filtered_packets(Some(&engine), &packets, &scope, &opts).unwrap();
        assert_eq!(selected.iter().map(|p| p.id).collect::<Vec<_>>(), [20]);
        let output = tempfile::Builder::new()
            .suffix(".pcapng")
            .tempfile()
            .unwrap();
        deepnet_core::write_capture(output.path(), &selected).unwrap();
        assert_eq!(
            deepnet_core::read_capture(output.path()).unwrap()[0].payload(),
            b"second"
        );
        assert!(
            filtered_packets(
                Some(&engine),
                &packets,
                &std::collections::HashSet::from([30]),
                &opts
            )
            .unwrap()
            .is_empty()
        );
    }
    #[test]
    fn persistent_dissector_reassembles_clienthello_across_live_batches() {
        let engine = deepnet_engine::Engine::discover().unwrap();
        let doc = deepnet_packets::PacketDocument::generate(
            deepnet_packets::ProtocolKind::TlsClientHello,
        )
        .unwrap()
        .edit(&deepnet_packets::EditOptions {
            padding: Some(3000),
            ..Default::default()
        })
        .unwrap();
        let mut packets = for_document(&doc).unwrap();
        assert!(packets.len() > 1);
        let stream = deepnet_engine::LiveDissector::start(
            &engine,
            &deepnet_engine::AnalysisOptions {
                display_filter: "tls.handshake.type == 1".into(),
                ..Default::default()
            },
            || {},
        )
        .unwrap();
        stream.push(vec![packets.remove(0)]).unwrap();
        stream.push(packets).unwrap();
        let result = stream
            .events
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert!(
            result.id > 1,
            "Reassembly did not wait for complete ClientHello"
        );
        assert!(result.info.contains("Client Hello"), "{}", result.info);
        assert_eq!(result.server_names, ["example.com"]);
    }
    #[test]
    fn segments_large_tls_and_checksums() {
        let packets = synthetic(&vec![42; 5000], false).unwrap();
        assert_eq!(packets.len(), 4);
        assert_eq!(
            packets.iter().map(|p| p.data.len() - 40).sum::<usize>(),
            5000
        );
        for p in packets {
            assert_eq!(checksum(&p.data[..20]), 0);
        }
        assert!(synthetic(&vec![0; 65508], true).is_err());
    }
    #[test]
    fn exported_protocols_are_recognized_and_session_is_portable() {
        use deepnet_packets::{PacketDocument, ProtocolKind};
        let engine = deepnet_engine::Engine::discover().ok();
        let mut packets = Vec::new();
        for (index, kind) in ProtocolKind::ALL.into_iter().enumerate() {
            let doc = PacketDocument::generate(kind).unwrap();
            if let Some(engine) = &engine {
                validate_document(engine, &doc).unwrap();
            }
            for mut packet in for_document(&doc).unwrap() {
                assert_eq!(checksum(&packet.data[..20]), 0);
                packet.id = packets.len() as u64 + 1;
                packet.timestamp = 1700000000. + index as f64;
                packet.protocol = kind.name().into();
                packet.info = "Synthetic protocol fixture".into();
                packet.process = Some(deepnet_core::ProcessInfo {
                    pid: 4242,
                    name: "synthetic-fixture.exe".into(),
                    path: String::new(),
                    started_at: 1,
                });
                packets.push(packet);
            }
        }
        let session = deepnet_core::Session::from_packets(packets);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("protocols.deepnet");
        deepnet_core::SessionStore::save(&path, &session).unwrap();
        assert_eq!(
            deepnet_core::SessionStore::load(&path)
                .unwrap()
                .packets
                .len(),
            7
        );
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/review");
        std::fs::create_dir_all(&root).unwrap();
        deepnet_core::SessionStore::save(root.join("synthetic.deepnet"), &session).unwrap();
    }
}
