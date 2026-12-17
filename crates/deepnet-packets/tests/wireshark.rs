//! Independent differential check. Uses a local engine, never downloads or
//! transmits traffic. CI without an engine can opt in via DEEPNET_TSHARK.
use deepnet_packets::{EditOptions, PacketDocument, ProtocolKind};
use std::{path::PathBuf, process::Command};

fn checksum(data: &[u8]) -> u16 {
    let mut n: u32 = 0;
    for c in data.chunks(2) {
        n += ((c[0] as u32) << 8) | c.get(1).copied().unwrap_or(0) as u32;
    }
    while n > 65535 {
        n = (n & 65535) + (n >> 16);
    }
    !(n as u16)
}
fn capture(payload: &[u8], tcp: bool, port: u16) -> Vec<u8> {
    let mut transport = Vec::new();
    transport.extend_from_slice(&45000u16.to_be_bytes());
    transport.extend_from_slice(&port.to_be_bytes());
    if tcp {
        transport.extend_from_slice(&1u32.to_be_bytes());
        transport.extend_from_slice(&1u32.to_be_bytes());
        transport.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    } else {
        transport.extend_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
        transport.extend_from_slice(&[0, 0]);
    }
    transport.extend_from_slice(payload);
    let mut pseudo = vec![192, 0, 2, 1, 198, 51, 100, 1, 0, if tcp { 6 } else { 17 }];
    pseudo.extend_from_slice(&(transport.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&transport);
    let sum = checksum(&pseudo);
    let at = if tcp { 16 } else { 6 };
    transport[at..at + 2].copy_from_slice(&sum.to_be_bytes());
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&((20 + transport.len()) as u16).to_be_bytes());
    ip.extend_from_slice(&[
        0,
        1,
        0x40,
        0,
        64,
        if tcp { 6 } else { 17 },
        0,
        0,
        192,
        0,
        2,
        1,
        198,
        51,
        100,
        1,
    ]);
    let sum = checksum(&ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let mut frame = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 8, 0];
    frame.extend(ip);
    frame.extend(transport);
    let mut out = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    out.extend(frame);
    out
}
#[test]
fn generated_and_modified_messages_agree_with_wireshark() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let engine = std::env::var_os("DEEPNET_TSHARK")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("engine/tshark.exe"));
    if !engine.is_file() {
        eprintln!("Local TShark absent; set DEEPNET_TSHARK to enable differential test");
        return;
    }
    let cases = [
        (ProtocolKind::TlsClientHello, true, 443, "tls"),
        (ProtocolKind::QuicInitial, false, 443, "quic"),
        (ProtocolKind::Stun, false, 3478, "stun"),
        (ProtocolKind::Http, true, 80, "http"),
        (ProtocolKind::DtlsClientHello, false, 4433, "dtls"),
        (ProtocolKind::WireGuard, false, 51820, "wg"),
    ];
    for (kind, tcp, port, protocol) in cases {
        let generated = PacketDocument::generate(kind).unwrap();
        let edited = match kind {
            ProtocolKind::TlsClientHello
            | ProtocolKind::QuicInitial
            | ProtocolKind::DtlsClientHello => generated
                .edit(&EditOptions {
                    sni: Some("edited.example.org".into()),
                    target_size: Some(if kind == ProtocolKind::QuicInitial {
                        1400
                    } else {
                        512
                    }),
                    ..Default::default()
                })
                .unwrap(),
            ProtocolKind::Http => generated
                .edit(&EditOptions {
                    http_host: Some("edited.example.org".into()),
                    target_size: Some(512),
                    ..Default::default()
                })
                .unwrap(),
            ProtocolKind::Stun => generated
                .edit(&EditOptions {
                    target_size: Some(128),
                    ..Default::default()
                })
                .unwrap(),
            _ => generated.clone(),
        };
        for doc in [generated, edited] {
            let file = std::env::temp_dir().join(format!(
                "deepnet-packet-test-{}-{}.pcap",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::write(&file, capture(doc.bytes(), tcp, port)).unwrap();
            let mut command = Command::new(&engine);
            command.args(["-n", "-r"]).arg(&file).args([
                "-d",
                &format!(
                    "{}.port=={port},{protocol}",
                    if tcp { "tcp" } else { "udp" }
                ),
                "-T",
                "fields",
                "-e",
                "frame.protocols",
                "-e",
                "_ws.malformed",
            ]);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                command.creation_flags(0x08000000);
            }
            let result = command.output().unwrap();
            let _ = std::fs::remove_file(file);
            assert!(
                result.status.success(),
                "{kind}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            let output = String::from_utf8_lossy(&result.stdout);
            assert!(
                output.split([':', '\t', '\r', '\n']).any(|s| s == protocol),
                "{kind} not dissected: {output}"
            );
            assert!(!output.contains("Malformed"), "{kind} malformed: {output}");
            let malformed = output
                .trim_end_matches(['\r', '\n'])
                .split('\t')
                .nth(1)
                .unwrap_or("");
            assert!(malformed.is_empty(), "{kind} malformed field: {output}");
        }
    }
}
