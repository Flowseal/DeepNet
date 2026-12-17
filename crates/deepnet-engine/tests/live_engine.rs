use deepnet_core::read_capture;
use deepnet_engine::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::PathBuf,
    thread,
    time::Duration,
};

fn test_output() -> PathBuf {
    std::env::var_os("DEEPNET_TEST_OUTPUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/engine-tests")
        })
}

#[test]
#[ignore = "Requires pinned Wireshark and Npcap; checks notification-driven live packets before stop"]
fn live_updates_and_persistent_dissection() {
    let engine = Engine::discover().unwrap();
    let interface = engine
        .interfaces()
        .unwrap()
        .into_iter()
        .find(|i| i.id.contains("Loopback"))
        .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let directory = test_output();
    std::fs::create_dir_all(&directory).unwrap();
    let output = directory.join("live-feed.pcapng");
    let mut capture = engine
        .start_capture(&CaptureOptions {
            interfaces: vec![interface.id],
            output: output.clone(),
            capture_filter: format!("udp dst port {port}"),
            ..Default::default()
        })
        .unwrap();
    thread::sleep(Duration::from_millis(600));
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let start = std::time::Instant::now();
    sender
        .send_to(b"live-notification", socket.local_addr().unwrap())
        .unwrap();
    let mut packets = Vec::new();
    while start.elapsed() < Duration::from_secs(2) && packets.is_empty() {
        for event in capture.take_live_events() {
            match event {
                CaptureEvent::Packets(p) => packets.extend(p),
                CaptureEvent::Error(e) => panic!("{e}"),
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !packets.is_empty(),
        "No live packets before stop: {}",
        capture.log()
    );
    println!(
        "First packet notification: {} ms",
        start.elapsed().as_millis()
    );
    assert!(start.elapsed() < Duration::from_millis(1000));
    assert!(capture.is_running());
    let dissector = LiveDissector::start(&engine, &AnalysisOptions::default(), || {}).unwrap();
    dissector.push(packets.clone()).unwrap();
    let summary = dissector
        .events
        .recv_timeout(Duration::from_secs(4))
        .unwrap()
        .unwrap();
    assert_eq!(summary.id, 1);
    assert!(!summary.protocol.is_empty());
    assert!(summary.color.is_some());
    sender
        .send_to(b"second-section", socket.local_addr().unwrap())
        .unwrap();
    thread::sleep(Duration::from_millis(350));
    capture.stop().unwrap();
    let more = capture
        .take_live_events()
        .into_iter()
        .flat_map(|e| match e {
            CaptureEvent::Packets(p) => p,
            CaptureEvent::Error(e) => panic!("{e}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(more.len(), 1);
    assert_eq!(more[0].id, 2);
    dissector.push(more.clone()).unwrap();
    let summary = dissector
        .events
        .recv_timeout(Duration::from_secs(4))
        .unwrap()
        .unwrap();
    assert_eq!(summary.id, 2);
    assert!(summary.color.is_some());
    packets.extend(more);
    assert_eq!(read_capture(&output).unwrap().len(), packets.len());
    let opts = AnalysisOptions {
        display_filter: format!("udp.dstport == {port}"),
        ..Default::default()
    };
    let filtered = LiveDissector::start(&engine, &opts, || {}).unwrap();
    filtered.push(packets).unwrap();
    assert_eq!(
        filtered
            .events
            .recv_timeout(Duration::from_secs(4))
            .unwrap()
            .unwrap()
            .id,
        1
    );
}

#[test]
#[ignore = "Requires local pinned Wireshark, Npcap and controlled loopback traffic"]
fn loopback_capture_filter_detail_follow_and_process() {
    let engine = Engine::discover().expect("prepare the local engine");
    assert!(engine.version.contains(PINNED_VERSION));
    let interfaces = engine.interfaces().unwrap();
    let loopback = interfaces
        .iter()
        .find(|i| i.id.contains("Loopback"))
        .expect("Npcap loopback capture interface");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    udp.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let directory = test_output();
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("controlled-loopback.pcapng");
    let mut capture = engine
        .start_capture(&CaptureOptions {
            interfaces: vec![loopback.id.clone()],
            output: path.clone(),
            capture_filter: format!("tcp port {tcp_port} or udp port {udp_port}"),
            ..Default::default()
        })
        .unwrap();
    println!("Process mode: {}", capture.attribution_status());
    thread::sleep(Duration::from_millis(700));
    assert!(capture.is_running(), "{}", capture.log());
    let server = thread::spawn(move || {
        let (mut stream, _) = tcp.accept().unwrap();
        let mut b = [0; 512];
        let received = stream.read(&mut b).unwrap();
        assert!(received > 0);
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nDEEPNET TEST",
            )
            .unwrap();
        thread::sleep(Duration::from_secs(3));
    });
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--ignored", "--exact", "child_sender", "--nocapture"])
        .env("DEEPNET_TCP_PORT", tcp_port.to_string())
        .env("DEEPNET_UDP_PORT", udp_port.to_string());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let mut child = cmd.spawn().unwrap();
    let child_pid = child.id();
    let mut datagram = [0; 100];
    let (n, _) = udp.recv_from(&mut datagram).unwrap();
    assert_eq!(&datagram[..n], b"DEEPNET UDP TEST");
    assert!(child.wait().unwrap().success());
    server.join().unwrap();
    thread::sleep(Duration::from_secs(1));
    let late = UdpSocket::bind("127.0.0.1:0").unwrap();
    late.send_to(b"DEEPNET FINAL PACKET", format!("127.0.0.1:{udp_port}"))
        .unwrap();
    let (n, _) = udp.recv_from(&mut datagram).unwrap();
    assert_eq!(&datagram[..n], b"DEEPNET FINAL PACKET");
    thread::sleep(Duration::from_millis(50));
    capture.stop().unwrap();
    assert_eq!(capture.exit_status().unwrap(), Some(0));
    assert!(
        !capture.log().contains('\0'),
        "Decoded capture log contains protocol bytes"
    );
    let mut packets = engine.analyze(&path, &AnalysisOptions::default()).unwrap();
    assert!(
        packets
            .iter()
            .any(|p| p.payload() == b"DEEPNET FINAL PACKET")
    );
    assert_eq!(capture.stats().packets_reported, packets.len() as u64);
    assert_eq!(capture.stats().drops.len(), 1);
    assert_eq!(capture.stats().drops[0].dropped, 0);
    capture.process_snapshot().annotate(&mut packets);
    assert!(!packets.is_empty());
    assert!(
        packets
            .iter()
            .any(|p| p.process.as_ref().is_some_and(|p| p.pid == child_pid)),
        "missing child process ownership"
    );
    let udp_id = packets
        .iter()
        .find(|p| p.dst_port == Some(udp_port) && p.payload() == b"DEEPNET UDP TEST")
        .unwrap();
    assert_eq!(udp_id.process.as_ref().unwrap().pid, child_pid);
    let request = packets
        .iter()
        .find(|p| p.payload().starts_with(b"GET /deepnet-test"))
        .unwrap();
    let selected = engine.filtered_ids(&path, "http.request").unwrap();
    assert!(selected.contains(&request.id));
    assert!(engine.validate_filter("tcp.port == 443").is_ok());
    assert!(engine.validate_filter("totally.invalid.field ===").is_err());
    let tree = engine
        .detail(&path, request.id, &AnalysisOptions::default())
        .unwrap();
    assert!(tree.iter().any(|n| n.name == "http"));
    let stream = engine
        .stream_for_packet(&path, request.id, "tcp", &AnalysisOptions::default())
        .unwrap();
    let followed = engine
        .follow(&path, "tcp", stream, &AnalysisOptions::default())
        .unwrap();
    assert!(followed.contains("DEEPNET TEST"));
    let exported = directory.join("http-only.pcapng");
    engine
        .export_filtered(&path, &exported, "http.request")
        .unwrap();
    assert_eq!(read_capture(&exported).unwrap().len(), selected.len());
    let mut rpc = engine.sharkd().unwrap();
    rpc.call("load", serde_json::json!({"file":path.to_string_lossy()}))
        .unwrap();
    let status = rpc.call("status", serde_json::json!({})).unwrap();
    assert!(status["frames"].as_u64().unwrap() > 0);
}

#[test]
#[ignore = "invoked only as a controlled child by loopback capture test"]
fn child_sender() {
    let tcp_port = std::env::var("DEEPNET_TCP_PORT").expect("parent test sets port");
    let udp_port = std::env::var("DEEPNET_UDP_PORT").unwrap();
    let mut tcp = TcpStream::connect(format!("127.0.0.1:{tcp_port}")).unwrap();
    tcp.write_all(b"GET /deepnet-test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.send_to(b"DEEPNET UDP TEST", format!("127.0.0.1:{udp_port}"))
        .unwrap();
    thread::sleep(Duration::from_secs(2));
}
