//! Run with cargo run --release -p deepnet-core --example benchmark -- 1000000.
//! Synthetic metadata only, no network traffic and no capture files.
use deepnet_core::{Packet, ProcessInfo, Session};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Instant,
};

fn main() {
    let count = std::env::args()
        .nth(1)
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(1_000_000);
    let start = Instant::now();
    let mut packets = Vec::with_capacity(count);
    for i in 0..count {
        let flow = (i % 1000) as u16;
        let per_flow = (i / 1000) as u32;
        let mut p = Packet {
            id: i as u64 + 1,
            timestamp: i as f64 / 50000.,
            interface_id: 0,
            link_type: 1,
            data: vec![0; 64],
            src: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            dst: Some(IpAddr::V4(Ipv4Addr::new(
                203,
                0,
                (flow / 256) as u8,
                (flow % 256) as u8,
            ))),
            src_port: Some(40000 + flow),
            dst_port: Some(443),
            protocol: "TCP".into(),
            info: "Synthetic TCP segment".into(),
            process: Some(ProcessInfo {
                pid: 42,
                name: "benchmark.exe".into(),
                path: String::new(),
                started_at: 1,
            }),
            ..Default::default()
        };
        p.transport.seq = Some(per_flow * 10);
        p.transport.tcp_flags = if per_flow == 0 { 2 } else { 0x18 };
        p.transport.payload_offset = 54;
        p.transport.payload_len = if per_flow == 0 { 0 } else { 10 };
        p.transport.window = Some(65535);
        p.transport.ttl = Some(64);
        packets.push(p);
    }
    let generated = start.elapsed();
    let index_start = Instant::now();
    let session = Session::from_packets(packets);
    let indexed = index_start.elapsed();
    let group_start = Instant::now();
    let groups = session.process_groups();
    let grouped = group_start.elapsed();
    println!(
        "packets={} connections={} process_groups={} findings={} generate_ms={} index_and_dpi_ms={} group_ms={}",
        session.packets.len(),
        session.connections.len(),
        groups.len(),
        session.findings.len(),
        generated.as_millis(),
        indexed.as_millis(),
        grouped.as_millis()
    );
    println!(
        "PID={} (inspect WorkingSet64 and PeakWorkingSet64 while running)",
        std::process::id()
    );
    if std::env::var_os("DEEPNET_BENCH_HOLD").is_some() {
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}
