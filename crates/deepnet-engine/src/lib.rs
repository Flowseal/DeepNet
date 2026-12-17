//! Wireshark process boundary, capture, Windows socket ownership and explicit probes.
mod activity;
mod live;
pub use live::{CaptureEvent, LiveDissector};
mod summary;
pub use summary::PacketSummary;
mod diagnostics;
pub use activity::{AdapterCounters, adapter_counters};
mod probes;
pub use diagnostics::{
    DiagnosticFinding, DiagnosticObservation, DiagnosticReport, DiagnosticRequest, TransferSample,
    run_diagnostics,
};
mod capture_sync;
mod process;
pub use capture_sync::{CaptureStats, InterfaceDrops};
pub use probes::{ProbeKind, ProbeRequest, ProbeResult, run_probe};
pub use process::{ProcessSnapshot, ProcessTracker};

use anyhow::{Context, Result, bail, ensure};
use deepnet_core::{Packet, read_capture};
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub const PINNED_VERSION: &str = "4.6.10";

pub fn local_addresses() -> Vec<std::net::IpAddr> {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};
        let mut table = std::ptr::null_mut();
        if GetUnicastIpAddressTable(AF_UNSPEC, &mut table) != 0 || table.is_null() {
            return Vec::new();
        }
        let mut ips = Vec::new();
        for row in std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        {
            match row.Address.si_family {
                AF_INET => ips.push(
                    std::net::Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())
                        .into(),
                ),
                AF_INET6 => {
                    ips.push(std::net::Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte).into())
                }
                _ => {}
            }
        }
        FreeMibTable(table as *const _);
        ips
    }
    #[cfg(not(windows))]
    Vec::new()
}

#[derive(Clone, Debug)]
pub struct Engine {
    pub directory: PathBuf,
    pub version: String,
}
#[derive(Clone, Debug, Default)]
pub struct AnalysisOptions {
    pub display_filter: String,
    pub tls_keylog: Option<PathBuf>,
    pub decode_as: Vec<String>,
}
#[derive(Clone, Debug)]
pub struct Interface {
    pub id: String,
    pub name: String,
}
#[derive(Clone, Debug)]
pub struct FilterField {
    pub name: String,
    pub display_name: String,
    pub field_type: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProtocolNode {
    pub name: String,
    pub value: String,
    pub offset: Option<usize>,
    pub length: Option<usize>,
    pub children: Vec<ProtocolNode>,
}
#[derive(Clone, Debug, Default)]
pub struct CaptureOptions {
    pub interfaces: Vec<String>,
    pub output: PathBuf,
    pub capture_filter: String,
    pub ring_file_size_kb: Option<u32>,
    pub ring_files: Option<u32>,
}

pub struct CaptureHandle {
    child: Child,
    pub output: PathBuf,
    pub stderr_path: PathBuf,
    tracker: ProcessTracker,
    stopped: bool,
    feed: live::CaptureFeed,
    #[cfg(windows)]
    signal: capture_sync::SignalPipe,
}

fn command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd
}

// Drain both pipes concurrently. A malicious file must not deadlock or allocate unbounded output.
fn run(mut cmd: Command, timeout: Duration) -> Result<Vec<u8>> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("Cannot start Wireshark tool")?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<std::io::Result<Vec<u8>>> {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0; 65536];
            let mut overflow = false;
            loop {
                let n = r.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                if buf.len() + n <= 256 * 1024 * 1024 {
                    buf.extend_from_slice(&chunk[..n]);
                } else {
                    overflow = true;
                }
            }
            if overflow {
                Err(std::io::Error::other("Tool output exceeds 256 MiB"))
            } else {
                Ok(buf)
            }
        })
    }
    let out = drain(stdout);
    let err = drain(stderr);
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Wireshark operation timed out");
        }
        thread::sleep(Duration::from_millis(20));
    };
    let output = out
        .join()
        .map_err(|_| anyhow::anyhow!("Tool output reader failed"))??;
    let error = err
        .join()
        .map_err(|_| anyhow::anyhow!("Tool error reader failed"))??;
    ensure!(
        status.success(),
        "{}",
        String::from_utf8_lossy(&error).trim()
    );
    Ok(output)
}

impl Engine {
    pub fn filter_fields(&self) -> Result<Vec<FilterField>> {
        let mut c = self.cmd("tshark");
        c.args(["-G", "fields"]);
        let bytes = run(c, Duration::from_secs(30))?;
        Ok(String::from_utf8_lossy(&bytes)
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split('\t').collect();
                if fields.first() != Some(&"F") || fields.len() < 4 {
                    return None;
                }
                Some(FilterField {
                    display_name: fields[1].into(),
                    name: fields[2].into(),
                    field_type: fields[3].into(),
                })
            })
            .collect())
    }
    pub fn at(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = directory.as_ref().to_path_buf();
        ensure!(
            directory.join("tshark.exe").exists() || directory.join("tshark").exists(),
            "TShark not found in {}",
            directory.display()
        );
        let mut engine = Self {
            directory,
            version: String::new(),
        };
        let mut c = engine.cmd("tshark");
        c.arg("--version");
        let result = run(c, Duration::from_secs(10))?;
        engine.version = String::from_utf8_lossy(&result)
            .lines()
            .next()
            .unwrap_or("Unknown version")
            .to_owned();
        Ok(engine)
    }
    pub fn discover() -> Result<Self> {
        let mut candidates = Vec::new();
        if let Some(p) = std::env::var_os("DEEPNET_ENGINE_DIR") {
            candidates.push(PathBuf::from(p));
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(p) = exe.parent()
        {
            candidates.extend(p.ancestors().take(7).map(|p| p.join("engine")));
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.extend(cwd.ancestors().take(5).map(|p| p.join("engine")));
        }
        if let Some(p) = std::env::var_os("ProgramFiles") {
            candidates.push(PathBuf::from(p).join("Wireshark"));
        }
        if let Some(paths) = std::env::var_os("PATH") {
            candidates.extend(std::env::split_paths(&paths));
        }
        for path in candidates {
            if let Ok(engine) = Self::at(path) {
                return Ok(engine);
            }
        }
        bail!(
            "Wireshark engine missing. Run scripts/prepare-engine.ps1 or select the directory containing tshark.exe"
        )
    }
    fn cmd(&self, tool: &str) -> Command {
        let p = self.directory.join(if cfg!(windows) {
            format!("{tool}.exe")
        } else {
            tool.to_owned()
        });
        let mut cmd = command(p);
        // Never load the user's plugins or change their Wireshark profile.
        let config = std::env::temp_dir().join("DeepNet-engine-profile");
        let _ = fs::create_dir_all(&config);
        cmd.env("WIRESHARK_CONFIG_DIR", config)
            .env("WIRESHARK_RUN_FROM_BUILD_DIRECTORY", "");
        cmd
    }
    fn read_cmd(&self, path: &Path, opts: &AnalysisOptions) -> Command {
        let mut c = self.cmd("tshark");
        c.arg("-n").arg("-r").arg(path);
        if !opts.display_filter.trim().is_empty() {
            c.arg("-Y").arg(&opts.display_filter);
        }
        if let Some(keylog) = &opts.tls_keylog {
            c.arg("-o")
                .arg(format!("tls.keylog_file:{}", keylog.display()));
        }
        for decode in &opts.decode_as {
            c.arg("-d").arg(decode);
        }
        c
    }
    pub fn interfaces(&self) -> Result<Vec<Interface>> {
        let mut c = self.cmd("dumpcap");
        c.arg("-D");
        let output = run(c, Duration::from_secs(10))?;
        Ok(parse_interfaces(&String::from_utf8_lossy(&output)))
    }
    pub fn validate_filter(&self, filter: &str) -> Result<()> {
        // Compile even when no file or capture interface exists.
        static NEXT_FILTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nonce = NEXT_FILTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = std::env::temp_dir().join(format!(
            "deepnet-filter-{}-{nonce}.pcap",
            std::process::id()
        ));
        let mut header = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        header.extend_from_slice(&[0; 8]);
        header.extend_from_slice(&65535u32.to_le_bytes());
        header.extend_from_slice(&1u32.to_le_bytes());
        fs::write(&tmp, header)?;
        let mut c = self.cmd("tshark");
        c.arg("-n")
            .arg("-r")
            .arg(&tmp)
            .arg("-Y")
            .arg(filter)
            .arg("-T")
            .arg("fields")
            .arg("-e")
            .arg("frame.number");
        let result = run(c, Duration::from_secs(15));
        let _ = fs::remove_file(tmp);
        result.map(|_| ())
    }
    pub fn analyze(&self, path: &Path, opts: &AnalysisOptions) -> Result<Vec<Packet>> {
        let raw = read_capture(path)?;
        let mut c = self.read_cmd(path, opts);
        summary::configure(&mut c);
        let bytes = run(c, Duration::from_secs(120))?;
        let mut rows = HashMap::new();
        summary::read(&bytes[..], |row| {
            rows.insert(row.id, row);
            Ok(())
        })?;
        let mut packets = Vec::with_capacity(rows.len());
        for mut p in raw {
            if let Some(row) = rows.remove(&p.id) {
                p.protocol = row.protocol;
                p.info = row.info;
                p.color = row.color;
                p.server_names = row.server_names;
                packets.push(p);
            }
        }
        Ok(packets)
    }
    pub fn filtered_ids(&self, path: &Path, filter: &str) -> Result<HashSet<u64>> {
        let opts = AnalysisOptions {
            display_filter: filter.into(),
            ..Default::default()
        };
        self.filtered_ids_with_options(path, &opts)
    }
    pub fn filtered_ids_with_options(
        &self,
        path: &Path,
        opts: &AnalysisOptions,
    ) -> Result<HashSet<u64>> {
        let mut c = self.read_cmd(path, opts);
        c.args(["-T", "fields", "-e", "frame.number"]);
        let result = run(c, Duration::from_secs(120))?;
        Ok(String::from_utf8_lossy(&result)
            .lines()
            .filter_map(|s| s.parse().ok())
            .collect())
    }
    pub fn detail(
        &self,
        path: &Path,
        id: u64,
        opts: &AnalysisOptions,
    ) -> Result<Vec<ProtocolNode>> {
        let mut specific = opts.clone();
        specific.display_filter = format!("frame.number == {id}");
        let mut c = self.read_cmd(path, &specific);
        // Preserve the full prefix needed for TCP and TLS, skip unrelated later frames.
        c.args(["-T", "pdml", "-c"]).arg(id.to_string());
        parse_pdml(&run(c, Duration::from_secs(120))?)
    }
    pub fn stream_for_packet(
        &self,
        path: &Path,
        id: u64,
        protocol: &str,
        opts: &AnalysisOptions,
    ) -> Result<u32> {
        let protocol = match protocol {
            "tcp" | "tls" | "http" => "tcp",
            "udp" | "quic" => "udp",
            _ => bail!("Unsupported stream protocol"),
        };
        let mut specific = opts.clone();
        specific.display_filter = format!("frame.number == {id}");
        let mut c = self.read_cmd(path, &specific);
        c.args(["-T", "fields", "-e"])
            .arg(format!("{protocol}.stream"));
        String::from_utf8_lossy(&run(c, Duration::from_secs(60))?)
            .trim()
            .parse()
            .context("No stream for this packet")
    }
    pub fn follow(
        &self,
        path: &Path,
        protocol: &str,
        stream: u32,
        opts: &AnalysisOptions,
    ) -> Result<String> {
        ensure!(
            ["tcp", "udp", "tls", "http", "quic"].contains(&protocol),
            "Unsupported stream protocol"
        );
        let mut opts = opts.clone();
        opts.display_filter.clear();
        let mut c = self.read_cmd(path, &opts);
        c.arg("-q")
            .arg("-z")
            .arg(format!("follow,{protocol},ascii,{stream}"));
        Ok(String::from_utf8_lossy(&run(c, Duration::from_secs(120))?).into_owned())
    }
    pub fn statistics(&self, path: &Path, opts: &AnalysisOptions) -> Result<String> {
        let mut c = self.read_cmd(path, opts);
        c.args([
            "-q",
            "-z",
            "io,phs",
            "-z",
            "conv,tcp",
            "-z",
            "conv,udp",
            "-z",
            "io,stat,1",
        ]);
        Ok(String::from_utf8_lossy(&run(c, Duration::from_secs(120))?).into_owned())
    }
    pub fn export_objects(
        &self,
        path: &Path,
        protocol: &str,
        destination: &Path,
        opts: &AnalysisOptions,
    ) -> Result<()> {
        ensure!(
            ["http", "smb", "tftp", "imf", "dicom"].contains(&protocol),
            "Unsupported export object protocol"
        );
        fs::create_dir_all(destination)?;
        let mut c = self.read_cmd(path, opts);
        c.arg("-q")
            .arg("--export-objects")
            .arg(format!("{protocol},{}", destination.display()));
        run(c, Duration::from_secs(120)).map(|_| ())
    }
    pub fn export_filtered(&self, source: &Path, destination: &Path, filter: &str) -> Result<()> {
        ensure!(source != destination, "Select a different destination file");
        let opts = AnalysisOptions {
            display_filter: filter.into(),
            ..Default::default()
        };
        let mut c = self.read_cmd(source, &opts);
        c.arg("-w").arg(destination);
        if destination.extension().is_some_and(|s| s == "pcap") {
            c.args(["-F", "pcap"]);
        }
        run(c, Duration::from_secs(120)).map(|_| ())
    }
    pub fn start_capture(&self, opts: &CaptureOptions) -> Result<CaptureHandle> {
        ensure!(!opts.interfaces.is_empty(), "Select a capture interface");
        if let Some(parent) = opts.output.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut c = self.cmd("dumpcap");
        for interface in &opts.interfaces {
            c.arg("-i").arg(interface);
        }
        if !opts.capture_filter.trim().is_empty() {
            c.arg("-f").arg(&opts.capture_filter);
        }
        if let Some(size) = opts.ring_file_size_kb {
            c.arg("-b").arg(format!("filesize:{size}"));
        }
        if let Some(files) = opts.ring_files {
            c.arg("-b").arg(format!("files:{files}"));
        }
        c.arg("-w").arg(&opts.output);
        c.args(["--update-interval", "50", "-Z", "none"]);
        #[cfg(windows)]
        let signal = capture_sync::SignalPipe::create()?;
        #[cfg(windows)]
        c.args(["--signal-pipe", &signal.id]);
        let stderr_path = opts.output.with_extension("capture.log");
        let log = File::create(&stderr_path)?;
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = c
            .spawn()
            .context("Cannot start dumpcap; check Npcap installation and capture permissions")?;
        let feed = live::CaptureFeed::start(child.stderr.take().unwrap(), log);
        Ok(CaptureHandle {
            child,
            output: opts.output.clone(),
            stderr_path,
            tracker: ProcessTracker::start(),
            stopped: false,
            feed,
            #[cfg(windows)]
            signal,
        })
    }
    /// Persistent JSON-RPC process for the pinned engine, confined to stdio.
    pub fn sharkd(&self) -> Result<SharkdSession> {
        let mut c = self.cmd("sharkd");
        c.arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = c.spawn().context("Cannot start sharkd")?;
        let input = child.stdin.take().unwrap();
        let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
        let (tx, output) = std::sync::mpsc::sync_channel(1);
        thread::spawn(move || {
            use std::io::BufRead;
            loop {
                let mut line = Vec::new();
                if reader
                    .by_ref()
                    .take(32 * 1024 * 1024)
                    .read_until(b'\n', &mut line)
                    .is_err()
                    || !line.ends_with(b"\n")
                    || tx.send(line).is_err()
                {
                    break;
                }
            }
        });
        Ok(SharkdSession {
            child,
            input,
            output,
            id: 0,
        })
    }
}

impl CaptureHandle {
    pub fn take_live_events(&self) -> Vec<CaptureEvent> {
        self.feed.drain()
    }
    pub fn set_waker(&self, callback: impl Fn() + Send + Sync + 'static) {
        self.feed.set_waker(std::sync::Arc::new(callback));
    }
    pub fn capture_files(&self) -> Vec<PathBuf> {
        let parent = self.output.parent().unwrap_or_else(|| Path::new("."));
        let stem = self
            .output
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy();
        let extension = self.output.extension().unwrap_or_default();
        let mut files: Vec<_> = fs::read_dir(parent)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension() == Some(extension)
                    && p.file_stem().is_some_and(|s| {
                        let s = s.to_string_lossy();
                        s == stem || s.starts_with(&format!("{stem}_"))
                    })
            })
            .collect();
        files.sort_by_key(|p| (fs::metadata(p).and_then(|m| m.modified()).ok(), p.clone()));
        files
    }
    pub fn current_file(&self) -> Option<PathBuf> {
        self.stats()
            .current_file
            .or_else(|| self.capture_files().pop())
    }
    pub fn is_running(&mut self) -> bool {
        self.child.try_wait().ok().flatten().is_none() && !self.stopped
    }
    pub fn annotate_processes(&self, packets: &mut [Packet]) {
        self.tracker.annotate(packets);
    }
    pub fn log(&self) -> String {
        let bytes = fs::read(&self.stderr_path).unwrap_or_default();
        #[cfg(windows)]
        {
            let stats = capture_sync::parse_sync_log(&bytes);
            let mut messages = stats.messages;
            if stats.packets_reported > 0 {
                messages.push(format!("Packets captured: {}", stats.packets_reported));
            }
            for d in stats.drops {
                messages.push(format!("Packets dropped on {}: {}", d.interface, d.dropped));
            }
            messages.join("\n")
        }
        #[cfg(not(windows))]
        String::from_utf8_lossy(&bytes).into_owned()
    }
    pub fn stats(&self) -> CaptureStats {
        capture_sync::parse_sync_log(&fs::read(&self.stderr_path).unwrap_or_default())
    }
    pub fn attribution_status(&self) -> &str {
        &self.tracker.status
    }
    pub fn process_snapshot(&self) -> ProcessSnapshot {
        self.tracker.snapshot()
    }
    pub fn exit_status(&mut self) -> Result<Option<i32>> {
        Ok(self.child.try_wait()?.map(|s| s.code().unwrap_or(-1)))
    }
    pub fn stop(&mut self) -> Result<()> {
        if !self.stopped {
            if self.child.try_wait()?.is_none() {
                #[cfg(windows)]
                let _ = self.signal.request_stop();
                #[cfg(unix)]
                unsafe {
                    unsafe extern "C" {
                        fn kill(pid: i32, signal: i32) -> i32;
                    }
                    kill(self.child.id() as i32, 2);
                }
                let deadline = Instant::now() + Duration::from_secs(5);
                while self.child.try_wait()?.is_none() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(20));
                }
                if self.child.try_wait()?.is_none() {
                    self.child.kill()?;
                    let _ = self.child.wait();
                    self.stopped = true;
                    self.feed.join();
                    self.tracker.stop();
                    bail!(
                        "Capture did not stop within 5 seconds and was terminated. Final buffered packets and drop statistics may be missing"
                    );
                }
            }
            let status = self.child.wait()?;
            self.feed.join();
            self.stopped = true;
            self.tracker.stop();
            ensure!(
                status.success(),
                "Capture exited with {}: {}",
                status,
                self.log()
            );
        }
        Ok(())
    }
}
impl Drop for CaptureHandle {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

// Windows strftime may splice a local-codepage timezone into an otherwise UTF-8
// frame label. Preserve UTF-8 everywhere else (including protocol data).
fn rpc_text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar};
        if let Ok(text) = std::str::from_utf8(bytes) {
            return text.into();
        }
        let mut text = String::with_capacity(bytes.len());
        for chunk in bytes.utf8_chunks() {
            text.push_str(chunk.valid());
            let raw = chunk.invalid();
            if !raw.is_empty() {
                let mut wide = [0u16; 4];
                // SAFETY: an invalid UTF-8 chunk contains at most three bytes.
                let n = unsafe {
                    MultiByteToWideChar(
                        CP_ACP,
                        0,
                        raw.as_ptr(),
                        raw.len() as i32,
                        wide.as_mut_ptr(),
                        wide.len() as i32,
                    )
                };
                if n > 0 {
                    text.push_str(&String::from_utf16_lossy(&wide[..n as usize]));
                } else {
                    text.push(char::REPLACEMENT_CHARACTER);
                }
            }
        }
        text.into()
    }
    #[cfg(not(windows))]
    String::from_utf8_lossy(bytes)
}

pub struct SharkdSession {
    child: Child,
    input: std::process::ChildStdin,
    output: std::sync::mpsc::Receiver<Vec<u8>>,
    id: u64,
}
impl SharkdSession {
    pub fn call(&mut self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        self.id += 1;
        let req = serde_json::json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params});
        serde_json::to_writer(&mut self.input, &req)?;
        self.input.write_all(b"\n")?;
        self.input.flush()?;
        let response = self
            .output
            .recv_timeout(Duration::from_secs(120))
            .context("sharkd response unavailable")?;
        let mut value: serde_json::Value = serde_json::from_str(&rpc_text(&response))?;
        ensure!(
            value["id"].as_u64() == Some(self.id),
            "Unexpected sharkd response"
        );

        if let Some(error) = value.get("error") {
            bail!("{error}");
        }
        Ok(value
            .get_mut("result")
            .map(serde_json::Value::take)
            .unwrap_or(value))
    }

    pub fn detail(&mut self, frame: u64) -> Result<Vec<ProtocolNode>> {
        fn convert(field: &serde_json::Value) -> ProtocolNode {
            // Reassembled or decrypted fields can refer to a different byte source.
            let range = field.get("h").filter(|_| field.get("ds").is_none());
            ProtocolNode {
                name: field["fn"].as_str().unwrap_or_default().into(),
                value: field["l"].as_str().unwrap_or_default().into(),
                offset: range.and_then(|r| r[0].as_u64()).map(|n| n as usize),
                length: range.and_then(|r| r[1].as_u64()).map(|n| n as usize),
                children: field["n"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(convert)
                    .collect(),
            }
        }
        // sharkd only supplies per-field data source indices when bytes are requested.
        let result = self.call(
            "frame",
            serde_json::json!({"frame":frame, "proto":true, "bytes":true}),
        )?;
        let tree = result["tree"].as_array().context("Missing protocol tree")?;
        ensure!(!tree.is_empty(), "Empty protocol tree");
        Ok(tree.iter().map(convert).collect())
    }
}
impl Drop for SharkdSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_interfaces(text: &str) -> Vec<Interface> {
    text.lines()
        .filter_map(|line| {
            let (_, remaining) = line.split_once(". ")?;
            let (id, name) = remaining
                .split_once(" (")
                .map(|(i, n)| (i, n.strip_suffix(')').unwrap_or(n)))
                .unwrap_or((remaining, remaining));
            Some(Interface {
                id: id.into(),
                name: name.into(),
            })
        })
        .collect()
}
fn parse_pdml(bytes: &[u8]) -> Result<Vec<ProtocolNode>> {
    let mut reader = Reader::from_reader(bytes);
    let mut roots = Vec::new();
    let mut stack: Vec<ProtocolNode> = Vec::new();
    fn node(e: &quick_xml::events::BytesStart<'_>) -> Result<ProtocolNode> {
        let mut n = ProtocolNode::default();
        let mut fallback = String::new();
        for attr in e.attributes() {
            let a = attr?;
            let value = a.unescape_value()?.into_owned();
            match a.key.as_ref() {
                b"name" => n.name = value,
                b"showname" => n.value = value,
                b"show" => fallback = value,
                b"pos" => n.offset = value.parse().ok(),
                b"size" => n.length = value.parse().ok(),
                _ => {}
            }
        }
        if n.value.is_empty() {
            n.value = fallback;
        }
        Ok(n)
    }
    fn append(n: ProtocolNode, stack: &mut [ProtocolNode], roots: &mut Vec<ProtocolNode>) {
        if let Some(p) = stack.last_mut() {
            p.children.push(n);
        } else {
            roots.push(n);
        }
    }
    loop {
        match reader.read_event()? {
            Event::Start(e) if matches!(e.name().as_ref(), b"proto" | b"field") => {
                ensure!(stack.len() < 128, "Protocol nesting exceeds 128");
                stack.push(node(&e)?);
            }
            Event::Empty(e) if matches!(e.name().as_ref(), b"proto" | b"field") => {
                append(node(&e)?, &mut stack, &mut roots)
            }
            Event::End(e) if matches!(e.name().as_ref(), b"proto" | b"field") => {
                if let Some(n) = stack.pop() {
                    append(n, &mut stack, &mut roots);
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(stack.is_empty(), "Incomplete PDML");
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interface_names_with_spaces() {
        let i = parse_interfaces(
            "1. \\Device\\NPF_{abc} (Ethernet 2)\n2. \\Device\\NPF_Loopback (Adapter for loopback traffic capture)",
        );
        assert_eq!(i.len(), 2);
        assert_eq!(i[0].name, "Ethernet 2");
    }
    #[test]
    fn interface_names_with_nested_parentheses_keep_capture_id() {
        let i = parse_interfaces("1. \\Device\\NPF_{abc} (vEthernet (WSL (Hyper-V firewall)))");
        assert_eq!(i[0].id, "\\Device\\NPF_{abc}");
        assert_eq!(i[0].name, "vEthernet (WSL (Hyper-V firewall))");
    }
    #[test]
    fn pdml_offsets_and_escaped_labels() {
        let n=parse_pdml(br#"<pdml><packet><proto name="ip" showname="Internet &amp; Protocol" pos="14" size="20"><field name="ip.src" show="1.2.3.4" pos="26" size="4"/></proto></packet></pdml>"#).unwrap();
        assert_eq!(n[0].value, "Internet & Protocol");
        assert_eq!(n[0].children[0].offset, Some(26));
    }
    #[test]
    fn missing_engine_is_error() {
        assert!(Engine::at("Z:/deepnet-nonexistent-engine").is_err());
    }
}
