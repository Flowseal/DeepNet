use deepnet_core::*;
use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
};

fn tcp(id: u64, time: f64, reverse: bool, flags: u8, seq: u32, ack: u32, len: usize) -> Packet {
    let mut bytes = vec![0u8; 40 + len];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&((40 + len) as u16).to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 6;
    let (a, b, sp, dp) = if reverse {
        ([203, 0, 113, 1], [192, 0, 2, 1], 443u16, 50100u16)
    } else {
        ([192, 0, 2, 1], [203, 0, 113, 1], 50100, 443)
    };
    bytes[12..16].copy_from_slice(&a);
    bytes[16..20].copy_from_slice(&b);
    bytes[20..22].copy_from_slice(&sp.to_be_bytes());
    bytes[22..24].copy_from_slice(&dp.to_be_bytes());
    bytes[24..28].copy_from_slice(&seq.to_be_bytes());
    bytes[28..32].copy_from_slice(&ack.to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = flags;
    bytes[34..36].copy_from_slice(&65535u16.to_be_bytes());
    bytes[40..].fill(42);
    Packet::from_bytes(id, time, 0, 101, bytes)
}
#[test]
fn pcap_and_pcapng_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let mut p = tcp(1, 123.25, false, 2, 5, 0, 0);
    p.process = Some(ProcessInfo {
        pid: 42,
        name: "browser.exe".into(),
        started_at: 123,
        path: "C:\\browser.exe".into(),
    });
    for extension in ["pcap", "pcapng"] {
        let path = dir.path().join(format!("capture.{extension}"));
        write_capture(&path, &[p.clone()]).unwrap();
        let result = read_capture(&path).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].data, p.data);
        assert!((result[0].timestamp - p.timestamp).abs() < 0.000001);
        assert_eq!(result[0].src, p.src);
        if extension == "pcapng" {
            assert_eq!(result[0].process, p.process);
        }
    }
}
#[test]
fn incremental_pcapng_handles_every_split_and_preserves_wire_metadata() {
    let packets = vec![
        tcp(1, 1., false, 2, 42, 0, 0),
        tcp(2, 1.1, true, 0x12, 77, 43, 32),
    ];
    let mut bytes = Vec::new();
    write_pcapng_stream(&mut bytes, &packets).unwrap();
    for size in [1, 3, 7, 64, 65536] {
        let mut decoder = PcapNgStreamDecoder::default();
        let mut decoded = Vec::new();
        for chunk in bytes.chunks(size) {
            decoded.extend(decoder.push(chunk).unwrap());
        }
        assert_eq!(decoded.len(), packets.len());
        assert_eq!(decoded[1].data, packets[1].data);
        assert_eq!(decoded[1].original_len, packets[1].original_len);
    }
}
#[test]
fn live_index_preserves_generations_and_summaries_across_batches() {
    let mut packets = vec![
        tcp(1, 1., false, 2, 5, 0, 0),
        tcp(2, 1.1, true, 0x12, 6, 6, 0),
        tcp(3, 1.2, false, 0x18, 6, 7, 50),
        tcp(4, 2., false, 2, 100, 0, 0),
    ];
    for p in &mut packets {
        p.process = Some(ProcessInfo {
            pid: 42,
            started_at: 1,
            name: "test".into(),
            path: String::new(),
        });
    }
    let expected = Session::index_packets(packets.clone(), &[]);
    let mut session = Session::default();
    let mut index = SessionIndex::new(&[]);
    for packet in packets {
        index.append(&mut session, vec![packet]);
    }
    assert_eq!(session.connections.len(), expected.connections.len());
    for (a, b) in session.connections.iter().zip(&expected.connections) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.packet_ids, b.packet_ids);
        assert_eq!(a.bytes_sent, b.bytes_sent);
    }
    assert!(session.findings.is_empty());
    index.update_summary(&mut session, 3, "TLSv1.3".into(), "Client Hello".into());
    assert_eq!(session.packet(3).unwrap().protocol, "TLSv1.3");
    assert_eq!(session.connections[0].protocol, "TLSv1.3");
}
#[test]
fn capture_snap_length_and_original_wire_length_survive_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let mut packet = tcp(1, 123.25, false, 2, 5, 0, 0);
    packet.original_len = 80;
    packet.transport.truncated = true;
    for extension in ["pcap", "pcapng"] {
        let source = dir.path().join(format!("source.{extension}"));
        write_capture(&source, &[packet.clone()]).unwrap();
        let first = read_capture(&source).unwrap();
        assert_eq!(first[0].original_len, 80);
        assert!(first[0].transport.truncated);
        let snapshot = dir.path().join(format!("snapshot.{extension}"));
        write_capture(&snapshot, &first).unwrap();
        let second = read_capture(&snapshot).unwrap();
        assert_eq!(second[0].original_len, 80);
        assert_eq!(second[0].data, packet.data);
        assert!(second[0].transport.truncated);
    }
}
#[test]
fn rejects_truncated_and_bogus_lengths() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad.pcapng");
    for bytes in [
        vec![0x0a, 0x0d, 0x0d, 0x0a],
        vec![
            0x0a, 0x0d, 0x0d, 0x0a, 0xff, 0xff, 0xff, 0x7f, 0x4d, 0x3c, 0x2b, 0x1a,
        ],
    ] {
        fs::write(&path, bytes).unwrap();
        assert!(read_capture(&path).is_err());
    }
}
#[test]
fn repeated_destination_has_independent_connections() {
    let packets = vec![
        tcp(1, 0., false, 2, 1, 0, 0),
        tcp(2, 0.1, true, 0x12, 100, 2, 0),
        tcp(3, 1., true, 0x11, 101, 2, 0),
        tcp(4, 2., false, 2, 1000, 0, 0),
    ];
    let session = Session::from_packets(packets);
    assert_eq!(session.connections.len(), 2);
    let groups = session.process_groups();
    assert_eq!(groups[&None].values().next().unwrap().len(), 2);
}
#[test]
fn pid_reuse_is_a_new_owner() {
    let mut a = tcp(1, 0., false, 2, 1, 0, 0);
    let mut b = tcp(2, 1., false, 0x10, 2, 0, 0);
    a.process = Some(ProcessInfo {
        pid: 7,
        name: "a".into(),
        started_at: 1,
        ..Default::default()
    });
    b.process = Some(ProcessInfo {
        pid: 7,
        name: "b".into(),
        started_at: 2,
        ..Default::default()
    });
    let session = Session::from_packets(vec![a, b]);
    assert_eq!(session.connections.len(), 2);
    assert_eq!(session.process_groups().len(), 2);
}
#[test]
fn retransmitted_syns_remain_one_attempt() {
    let session = Session::from_packets(vec![
        tcp(1, 0., false, 2, 1, 0, 0),
        tcp(2, 1., false, 2, 1, 0, 0),
        tcp(3, 4., false, 2, 1, 0, 0),
    ]);
    assert_eq!(session.connections.len(), 1);
    assert_eq!(session.findings.len(), 1);
    assert_eq!(session.findings[0].confidence, Confidence::Suspected);
}
#[test]
fn new_syn_sequence_is_a_separate_failed_connection_attempt() {
    let session = Session::from_packets(vec![
        tcp(1, 0., false, 2, 100, 0, 0),
        tcp(2, 1., false, 2, 100, 0, 0),
        tcp(3, 5., false, 2, 900, 0, 0),
        tcp(4, 6., false, 2, 900, 0, 0),
    ]);
    assert_eq!(session.connections.len(), 2);
    assert_eq!(session.connections[0].packet_ids, vec![1, 2]);
    assert_eq!(session.connections[1].packet_ids, vec![3, 4]);
}
#[test]
fn ordinary_rst_and_complete_16k_are_not_dpi() {
    let packets = vec![
        tcp(1, 0., false, 2, 1, 0, 0),
        tcp(2, 0.1, true, 0x12, 100, 2, 0),
        tcp(3, 0.2, true, 0x18, 101, 2, 16384),
        tcp(4, 0.3, true, 0x11, 16485, 2, 0),
    ];
    let session = Session::from_packets(packets);
    assert!(session.findings.is_empty());
    let session = Session::from_packets(vec![
        tcp(1, 0., false, 2, 1, 0, 0),
        tcp(2, 0.1, true, 0x14, 0, 2, 0),
    ]);
    assert!(session.findings.is_empty());
}
#[test]
fn tcp_reassembly_deduplicates_and_trims_overlap() {
    let session = Session::from_packets(vec![
        tcp(1, 0., false, 0x18, 10, 0, 10),
        tcp(2, 1., false, 0x18, 10, 0, 10),
        tcp(3, 2., false, 0x18, 15, 0, 10),
    ]);
    let chunks = follow_stream(&session, 1);
    assert_eq!(chunks.iter().map(|c| c.data.len()).sum::<usize>(), 15);
}
#[test]
fn acknowledged_retransmits_do_not_become_a_limit() {
    let session = Session::from_packets(vec![
        tcp(1, 0., false, 0x18, 1, 0, 16384),
        tcp(2, 1., false, 0x18, 1, 0, 16384),
        tcp(3, 3., false, 0x18, 1, 0, 16384),
        tcp(4, 6., false, 0x18, 1, 0, 16384),
        tcp(5, 7., true, 0x10, 100, 16385, 0),
    ]);
    assert!(
        !session
            .findings
            .iter()
            .any(|f| f.category == DpiCategory::TransferLimit)
    );
}
#[test]
fn session_is_portable_and_transactional() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("traffic.deepnet");
    let mut p = tcp(1, 1., false, 2, 1, 0, 0);
    p.process = Some(ProcessInfo {
        pid: 5,
        name: "test".into(),
        started_at: 7,
        ..Default::default()
    });
    let mut session =
        Session::with_local_addresses(vec![p], &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
    session
        .metadata
        .insert("probe_log".into(), "test result".into());
    SessionStore::save(&path, &session).unwrap();
    let loaded = SessionStore::load(&path).unwrap();
    assert_eq!(loaded.packets[0].data, session.packets[0].data);
    assert_eq!(
        loaded.connections[0].process,
        session.connections[0].process
    );
    assert_eq!(loaded.metadata["probe_log"], "test result");
    SessionStore::save(&path, &Session::default()).unwrap();
    assert!(SessionStore::load(&path).unwrap().packets.is_empty());
}
#[test]
fn mixed_linktypes_require_pcapng() {
    let dir = tempfile::tempdir().unwrap();
    let a = tcp(1, 0., false, 2, 1, 0, 0);
    let mut b = a.clone();
    b.link_type = 1;
    b.interface_id = 1;
    let pcap = dir.path().join("mix.pcap");
    assert!(write_capture(&pcap, &[a.clone(), b.clone()]).is_err());
    let ng = dir.path().join("mix.pcapng");
    write_capture(&ng, &[a, b]).unwrap();
    let result = read_capture(&ng).unwrap();
    assert_eq!(result[1].link_type, 1);
    assert_ne!(result[0].interface_id, result[1].interface_id);
}
#[test]
fn live_reader_keeps_complete_records_only() {
    let dir = tempfile::tempdir().unwrap();
    for extension in ["pcap", "pcapng"] {
        let path = dir.path().join(format!("live.{extension}"));
        write_capture(
            &path,
            &[tcp(1, 1., false, 2, 1, 0, 0), tcp(2, 2., false, 2, 1, 0, 0)],
        )
        .unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes.truncate(bytes.len() - 5);
        fs::write(&path, bytes).unwrap();
        assert!(read_capture(&path).is_err());
        assert_eq!(read_capture_live(&path).unwrap().len(), 1);
    }
}
#[test]
fn malformed_comment_length_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bad-option.pcapng");
    let mut p = tcp(1, 1., false, 2, 1, 0, 0);
    p.process = Some(ProcessInfo {
        pid: 1,
        name: "x".into(),
        ..Default::default()
    });
    write_capture(&path, &[p]).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    let marker = b"DeepNet process: ";
    let start = bytes
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    bytes[start - 2..start].copy_from_slice(&u16::MAX.to_le_bytes());
    fs::write(&path, bytes).unwrap();
    assert!(read_capture(&path).is_err());
    assert!(read_capture_live(&path).is_err());
}
#[test]
fn ipv6_extension_header_walk_is_bounded() {
    let mut bytes = vec![0u8; 40 + 8 + 20];
    bytes[0] = 0x60;
    bytes[4..6].copy_from_slice(&28u16.to_be_bytes());
    bytes[6] = 0;
    bytes[7] = 64;
    bytes[23] = 1;
    bytes[39] = 2;
    bytes[40] = 6;
    bytes[41] = 0;
    bytes[48..50].copy_from_slice(&50100u16.to_be_bytes());
    bytes[50..52].copy_from_slice(&443u16.to_be_bytes());
    bytes[60] = 0x50;
    bytes[61] = 2;
    let p = Packet::from_bytes(1, 0., 0, 101, bytes.clone());
    assert_eq!(p.src_port, Some(50100));
    assert_eq!(p.transport.tcp_flags, 2);
    bytes[41] = 255;
    let bad = Packet::from_bytes(1, 0., 0, 101, bytes);
    assert_eq!(bad.src_port, None);
}
#[test]
fn tls_message_is_reassembled_from_multiple_tcp_segments() {
    let record = [22, 3, 3, 0, 8, 1, 0, 0, 4, 0, 0, 0, 0];
    let mut a = tcp(1, 0., false, 0x18, 1, 0, 6);
    a.data[40..].copy_from_slice(&record[..6]);
    let mut b = tcp(2, 1., false, 0x18, 7, 0, 7);
    b.data[40..].copy_from_slice(&record[6..]);
    let session = Session::from_packets(vec![a, b]);
    let messages = extract_messages(&session, 1);
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].data, record);
    assert_eq!(messages[0].packet_ids, vec![1, 2]);
}
#[test]
fn keepalive_http_messages_only_reference_contributing_packets() {
    let first = b"GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let second = b"GET /second HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let split = 15;
    let middle = [&first[split..], &second[..split]].concat();
    let payloads = [first[..split].to_vec(), middle, second[split..].to_vec()];
    let mut seq = 1;
    let packets = payloads
        .iter()
        .enumerate()
        .map(|(i, payload)| {
            let mut p = tcp(i as u64 + 1, i as f64, false, 0x18, seq, 0, payload.len());
            p.data[40..].copy_from_slice(payload);
            seq += payload.len() as u32;
            p
        })
        .collect();
    let session = Session::from_packets(packets);
    let messages = extract_messages(&session, 1);
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].packet_ids, vec![1, 2]);
    assert_eq!(messages[1].packet_ids, vec![2, 3]);
    assert_eq!(
        messages
            .iter()
            .find(|m| m.packet_ids.contains(&3))
            .unwrap()
            .data,
        second
    );
}
#[test]
fn tls_multirecord_message_excludes_packets_of_later_messages() {
    let first = [22, 3, 3, 0, 2, 1, 0, 22, 3, 3, 0, 6, 0, 4, 0, 0, 0, 0];
    let second = [22, 3, 3, 0, 8, 1, 0, 0, 4, 0, 0, 0, 0];
    let payloads = [&first[..9], &first[9..], second.as_slice()];
    let mut seq = 1;
    let packets = payloads
        .iter()
        .enumerate()
        .map(|(i, payload)| {
            let mut p = tcp(i as u64 + 1, i as f64, false, 0x18, seq, 0, payload.len());
            p.data[40..].copy_from_slice(payload);
            seq += payload.len() as u32;
            p
        })
        .collect();
    let messages = extract_messages(&Session::from_packets(packets), 1);
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0].data, first);
    assert_eq!(messages[0].packet_ids, vec![1, 2]);
    assert_eq!(messages[1].data, second);
    assert_eq!(messages[1].packet_ids, vec![3]);
}
#[test]
fn incomplete_tls_and_gap_are_not_exported_as_complete() {
    let mut a = tcp(1, 0., false, 0x18, 1, 0, 6);
    a.data[40..].copy_from_slice(&[22, 3, 3, 0, 8, 1]);
    let mut b = tcp(2, 1., false, 0x18, 20, 0, 7);
    b.data[40..].copy_from_slice(&[0; 7]);
    let session = Session::from_packets(vec![a, b]);
    assert!(extract_messages(&session, 1).is_empty());
}
#[test]
fn unsafe_tcp_segments_are_not_used_to_complete_exported_messages() {
    let record = [22, 3, 3, 0, 8, 1, 0, 0, 4, 0, 0, 0, 0];
    for fragmented in [false, true] {
        let mut a = tcp(1, 0., false, 0x18, 1, 0, 6);
        a.data[40..].copy_from_slice(&record[..6]);
        a.transport.fragmented = fragmented;
        a.transport.truncated = !fragmented;
        let mut b = tcp(2, 1., false, 0x18, 7, 0, 7);
        b.data[40..].copy_from_slice(&record[6..]);
        let session = Session::from_packets(vec![a, b]);
        assert!(extract_messages(&session, 1).is_empty());
    }
}
#[test]
fn protocol_failure_is_an_observation() {
    let mut packets = Vec::new();
    for (id, time) in [(1, 0.), (2, 2.), (3, 5.)] {
        let mut p = tcp(id, time, false, 0, 0, 0, 0);
        p.transport.seq = None;
        p.transport.tcp_flags = 0;
        p.protocol = "QUIC".into();
        p.transport.payload_len = 1;
        p.transport.payload_offset = 0;
        packets.push(p);
    }
    let session = Session::from_packets(packets);
    assert!(
        session
            .findings
            .iter()
            .any(|f| f.category == DpiCategory::ProtocolBlocking
                && f.confidence == Confidence::Observation)
    );
    assert!(
        !session
            .findings
            .iter()
            .any(|f| f.confidence == Confidence::Strong)
    );
}
#[test]
fn named_request_then_rst_is_only_a_phase_observation() {
    let request = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    let mut data = tcp(3, 0.2, false, 0x18, 2, 101, request.len());
    data.data[40..].copy_from_slice(request);
    let session = Session::from_packets(vec![
        tcp(1, 0., false, 2, 1, 0, 0),
        tcp(2, 0.1, true, 0x12, 100, 2, 0),
        data,
        tcp(4, 0.3, true, 0x14, 101, 2 + request.len() as u32, 0),
    ]);
    assert!(
        session
            .findings
            .iter()
            .any(|f| f.category == DpiCategory::DomainBlocking
                && f.confidence == Confidence::Observation)
    );
    assert!(
        !session
            .findings
            .iter()
            .any(|f| f.confidence == Confidence::Strong)
    );
}
#[test]
fn constant_rate_is_an_observation_not_proven_shaping() {
    let mut packets = vec![
        tcp(1, 0., false, 2, 1, 0, 0),
        tcp(2, 0.1, true, 0x12, 100, 2, 0),
    ];
    for i in 0..15u64 {
        packets.push(tcp(
            i + 3,
            i as f64 + 1.,
            true,
            0x18,
            101 + i as u32 * 2048,
            2,
            2048,
        ));
    }
    let session = Session::from_packets(packets);
    assert!(
        session
            .findings
            .iter()
            .any(|f| f.category == DpiCategory::Shaping && f.confidence == Confidence::Observation)
    );
}
#[test]
fn malformed_lengths_never_panic_in_decoder_or_analyzer() {
    let source = tcp(1, 0., false, 0x18, 1, 0, 100).data;
    for index in 0..source.len() {
        for value in [0u8, 0xff, 0x80] {
            let mut bytes = source.clone();
            bytes[index] = value;
            let p = Packet::from_bytes(1, 0., 0, 101, bytes);
            let _ = Session::from_packets(vec![p]);
        }
    }
    for length in 0..source.len() {
        let p = Packet::from_bytes(1, 0., 0, 101, source[..length].to_vec());
        let _ = Session::from_packets(vec![p]);
    }
}

fn owned_loopback(mut p: Packet, pid: Option<u32>) -> Packet {
    p.src = Some("127.0.0.1".parse().unwrap());
    p.dst = p.src;
    p.process = pid.map(|pid| ProcessInfo {
        pid,
        name: format!("process-{pid}"),
        started_at: 1,
        ..Default::default()
    });
    p
}
#[test]
fn loopback_process_switches_keep_two_complete_process_views() {
    let packets = vec![
        owned_loopback(tcp(1, 0., false, 2, 1, 0, 0), Some(10)),
        owned_loopback(tcp(2, 0.1, true, 0x12, 100, 2, 0), Some(20)),
        owned_loopback(tcp(3, 0.2, false, 0x18, 2, 101, 10), Some(10)),
        owned_loopback(tcp(4, 0.3, true, 0x18, 101, 12, 20), Some(20)),
    ];
    let expected = Session::index_packets(packets.clone(), &[]);
    let mut session = Session::default();
    let mut index = SessionIndex::new(&[]);
    for packet in packets {
        index.append(&mut session, vec![packet]);
    }
    for (a, b) in session.connections.iter().zip(&expected.connections) {
        assert_eq!(a.packet_ids, b.packet_ids);
        assert_eq!(
            (a.bytes_sent, a.bytes_received),
            (b.bytes_sent, b.bytes_received)
        );
    }
    assert_eq!(session.connections.len(), 2);
    let client = session
        .connections
        .iter()
        .find(|c| c.process.as_ref().unwrap().pid == 10)
        .unwrap();
    let server = session
        .connections
        .iter()
        .find(|c| c.process.as_ref().unwrap().pid == 20)
        .unwrap();
    assert_eq!(client.packet_ids, vec![1, 2, 3, 4]);
    assert_eq!(server.packet_ids, vec![1, 2, 3, 4]);
    assert_eq!(client.local.port, 50100);
    assert_eq!(server.local.port, 443);
    assert_eq!((client.bytes_sent, client.bytes_received), (10, 20));
    assert_eq!((server.bytes_sent, server.bytes_received), (20, 10));
}
#[test]
fn unknown_reply_does_not_split_a_single_known_owner() {
    let mut a = tcp(1, 0., false, 2, 1, 0, 0);
    a.process = Some(ProcessInfo {
        pid: 10,
        started_at: 1,
        ..Default::default()
    });
    let b = tcp(2, 0.1, true, 0x12, 100, 2, 0);
    let session = Session::from_packets(vec![a, b]);
    assert_eq!(session.connections.len(), 1);
    assert_eq!(session.connections[0].packet_ids, vec![1, 2]);
}
#[test]
fn initial_unknown_owner_is_promoted_without_losing_syn() {
    let a = tcp(1, 0., false, 2, 1, 0, 0);
    let mut b = tcp(2, 0.1, true, 0x12, 100, 2, 0);
    b.process = Some(ProcessInfo {
        pid: 10,
        started_at: 1,
        ..Default::default()
    });
    let session = Session::from_packets(vec![a, b]);
    assert_eq!(session.connections.len(), 1);
    assert_eq!(session.connections[0].process.as_ref().unwrap().pid, 10);
    assert_eq!(session.connections[0].packet_ids, vec![1, 2]);
}
#[test]
fn loopback_new_syn_starts_a_generation_for_both_owners() {
    let packets = vec![
        owned_loopback(tcp(1, 0., false, 2, 1, 0, 0), Some(10)),
        owned_loopback(tcp(2, 0.1, true, 0x12, 100, 2, 0), Some(20)),
        owned_loopback(tcp(3, 0.2, false, 0x18, 2, 101, 10), Some(10)),
        owned_loopback(tcp(4, 1., false, 2, 1000, 0, 0), Some(10)),
        owned_loopback(tcp(5, 1.1, true, 0x12, 2000, 1001, 0), Some(20)),
    ];
    let session = Session::from_packets(packets);
    assert_eq!(session.connections.len(), 4);
    assert_eq!(session.connections[0].packet_ids, vec![1, 2, 3]);
    assert_eq!(session.connections[1].packet_ids, vec![1, 2, 3]);
    assert_eq!(session.connections[2].packet_ids, vec![4, 5]);
    assert_eq!(session.connections[3].packet_ids, vec![4, 5]);
}
#[test]
fn ambiguous_unowned_loopback_packet_keeps_unknown_attribution() {
    let packets = vec![
        owned_loopback(tcp(1, 0., false, 2, 1, 0, 0), Some(10)),
        owned_loopback(tcp(2, 0.1, true, 0x12, 100, 2, 0), Some(20)),
        owned_loopback(tcp(3, 0.2, false, 0x10, 2, 101, 0), None),
    ];
    let session = Session::from_packets(packets);
    assert_eq!(session.connections.len(), 3);
    assert_eq!(
        session
            .connections
            .iter()
            .find(|c| c.process.is_none())
            .unwrap()
            .packet_ids,
        vec![3]
    );
    assert!(session.packets[2].process.is_none());
}

#[test]
fn unknown_loopback_is_oriented_to_the_discovered_source_owner() {
    let packets = vec![
        owned_loopback(tcp(1, 0., false, 0x18, 1, 100, 10), None),
        owned_loopback(tcp(2, 0.1, true, 0x18, 100, 11, 20), Some(20)),
    ];
    let session = Session::from_packets(packets);
    assert_eq!(session.connections.len(), 1);
    let c = &session.connections[0];
    assert_eq!(c.local.port, 443);
    assert_eq!((c.bytes_sent, c.bytes_received), (20, 10));
}

#[test]
fn server_names_stay_with_their_connection_generation_and_old_metadata_still_loads() {
    let mut session = Session::default();
    let mut index = deepnet_core::SessionIndex::new(&[]);
    index.append(
        &mut session,
        vec![
            tcp(1, 0., false, 2, 1, 0, 0),
            tcp(2, 1., false, 0x18, 2, 1, 5),
        ],
    );
    index.update_server_names(
        &mut session,
        2,
        vec!["first.example".into(), "FIRST.example".into()],
    );
    index.append(
        &mut session,
        vec![
            tcp(3, 2., false, 2, 200, 0, 0),
            tcp(4, 3., false, 0x18, 201, 1, 5),
        ],
    );
    index.update_server_names(&mut session, 4, vec!["second.example".into()]);
    assert_eq!(session.connections[0].server_names, ["first.example"]);
    assert_eq!(session.connections[1].server_names, ["second.example"]);
    let mut old = serde_json::to_value(&session).unwrap();
    for packet in old["packets"].as_array_mut().unwrap() {
        packet.as_object_mut().unwrap().remove("server_names");
    }
    for connection in old["connections"].as_array_mut().unwrap() {
        connection.as_object_mut().unwrap().remove("server_names");
    }
    let restored: Session = serde_json::from_value(old).unwrap();
    assert!(
        restored
            .connections
            .iter()
            .all(|c| c.server_names.is_empty())
    );
}
