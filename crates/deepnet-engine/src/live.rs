use super::{AnalysisOptions, Engine, Packet, PacketSummary, summary};
use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStderr, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
};

type Wake = Arc<dyn Fn() + Send + Sync>;
type Waker = Arc<Mutex<Option<Wake>>>;
fn wake(waker: &Waker) {
    if let Some(callback) = waker.lock().unwrap().as_ref() {
        callback();
    }
}
pub enum CaptureEvent {
    Packets(Vec<Packet>),
    Error(String),
}
pub(crate) struct CaptureFeed {
    events: mpsc::Receiver<CaptureEvent>,
    waker: Waker,
    reader: Option<JoinHandle<()>>,
}
struct Tail {
    file: File,
    decoder: deepnet_core::PcapNgStreamDecoder,
}
impl Tail {
    fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            file: File::open(path)?,
            decoder: Default::default(),
        })
    }
    fn read_new(&mut self, next_id: &mut u64) -> Result<Vec<Packet>> {
        let mut packets = Vec::new();
        let mut chunk = [0; 65536];
        loop {
            let n = self.file.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            for mut packet in self.decoder.push(&chunk[..n])? {
                packet.id = *next_id;
                *next_id += 1;
                packets.push(packet);
            }
        }
        Ok(packets)
    }
}
impl CaptureFeed {
    pub(crate) fn start(mut stderr: ChildStderr, mut log: File) -> Self {
        let (tx, events) = mpsc::channel();
        let waker: Waker = Default::default();
        let thread_waker = waker.clone();
        let reader = thread::spawn(move || {
            let mut tail: Option<Tail> = None;
            let mut next_id = 1;
            let send_new = |tail: &mut Option<Tail>, next_id: &mut u64| -> Result<()> {
                if let Some(tail) = tail {
                    let packets = tail.read_new(next_id)?;
                    if !packets.is_empty() {
                        tx.send(CaptureEvent::Packets(packets)).ok();
                        wake(&thread_waker);
                    }
                }
                Ok(())
            };
            let result = (|| -> Result<()> {
                loop {
                    let mut header = [0; 4];
                    match stderr.read_exact(&mut header) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(e.into()),
                    }
                    let size = ((header[1] as usize) << 16)
                        | ((header[2] as usize) << 8)
                        | header[3] as usize;
                    ensure!(size <= 512_000, "Invalid dumpcap notification length");
                    let mut payload = vec![0; size];
                    stderr.read_exact(&mut payload)?;
                    log.write_all(&header)?;
                    log.write_all(&payload)?;
                    log.flush()?;
                    match header[0] {
                        b'F' => {
                            send_new(&mut tail, &mut next_id)?;
                            let path = PathBuf::from(
                                String::from_utf8_lossy(&payload).trim_end_matches('\0'),
                            );
                            tail = Some(Tail::open(&path).with_context(|| {
                                format!("Cannot open live capture {}", path.display())
                            })?);
                        }
                        b'P' => send_new(&mut tail, &mut next_id)?,
                        _ => {}
                    }
                }
                send_new(&mut tail, &mut next_id)
            })();
            if let Err(error) = result {
                tx.send(CaptureEvent::Error(error.to_string())).ok();
            }
            wake(&thread_waker);
        });
        Self {
            events,
            waker,
            reader: Some(reader),
        }
    }
    pub(crate) fn drain(&self) -> Vec<CaptureEvent> {
        self.events.try_iter().collect()
    }
    pub(crate) fn set_waker(&self, callback: Wake) {
        *self.waker.lock().unwrap() = Some(callback);
    }
    pub(crate) fn join(&mut self) {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

enum Input {
    Batch(Vec<Packet>),
    History(deepnet_core::PacketBuffer),
}

/// A persistent dissector. Input sections are appended to stdin; stdout is line-buffered.
/// A display filter, when supplied, produces only matching frame numbers.
pub struct LiveDissector {
    child: Child,
    input: Option<mpsc::Sender<Input>>,
    pub events: mpsc::Receiver<Result<PacketSummary>>,
    writer: Option<JoinHandle<()>>,
    reader: Option<JoinHandle<()>>,
    stopping: Arc<AtomicBool>,
}
impl LiveDissector {
    pub fn start(
        engine: &Engine,
        opts: &AnalysisOptions,
        callback: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self> {
        let mut command = engine.read_cmd(Path::new("-"), opts);
        summary::configure(&mut command);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().context("Cannot start live dissector")?;
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        // Drain diagnostics continuously without retaining an unbounded log.
        let diagnostics = Arc::new(Mutex::new(Vec::new()));
        let error_log = diagnostics.clone();
        let error_reader = thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut chunk = [0; 4096];
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let mut log = error_log.lock().unwrap();
                log.extend_from_slice(&chunk[..n]);
                let excess = log.len().saturating_sub(16384);
                log.drain(..excess);
            }
        });
        let stopping = Arc::new(AtomicBool::new(false));
        let reader_stopping = stopping.clone();
        let (tx, events) = mpsc::channel();
        let (input, batches) = mpsc::channel::<Input>();
        let callback = Arc::new(callback);
        let writer_tx = tx.clone();
        let writer_wake = callback.clone();
        let writer = thread::spawn(move || {
            let mut writer = match deepnet_core::PcapNgWriter::new(stdin) {
                Ok(writer) => writer,
                Err(error) => {
                    writer_tx.send(Err(error)).ok();
                    writer_wake();
                    return;
                }
            };
            for packets in batches {
                let result = match packets {
                    Input::Batch(packets) => writer.write_packets(&packets),
                    Input::History(history) => history.write_from(&mut writer, 0),
                };
                if let Err(error) = result {
                    writer_tx.send(Err(error)).ok();
                    writer_wake();
                    break;
                }
            }
        });
        let reader = thread::spawn(move || {
            let result = summary::read(BufReader::new(stdout), |row| {
                tx.send(Ok(row))
                    .map_err(|_| anyhow::anyhow!("Live summary receiver closed"))?;
                callback();
                Ok(())
            });
            if let Err(error) = result
                && !reader_stopping.load(Ordering::Acquire)
            {
                tx.send(Err(error)).ok();
                callback();
            }
            let _ = error_reader.join();
            if !reader_stopping.load(Ordering::Acquire) {
                let log = diagnostics.lock().unwrap();
                let message = String::from_utf8_lossy(&log);
                tx.send(Err(anyhow::anyhow!(
                    "Live dissector stopped: {}",
                    message.trim()
                )))
                .ok();
                callback();
            }
        });
        Ok(Self {
            child,
            input: Some(input),
            events,
            writer: Some(writer),
            reader: Some(reader),
            stopping,
        })
    }
    pub fn push(&self, packets: Vec<Packet>) -> Result<()> {
        self.send(Input::Batch(packets))
    }
    pub fn push_history(&self, packets: deepnet_core::PacketBuffer) -> Result<()> {
        self.send(Input::History(packets))
    }
    fn send(&self, packets: Input) -> Result<()> {
        self.input
            .as_ref()
            .context("Live dissector closed")?
            .send(packets)
            .context("Live dissector input closed")
    }
}
impl Drop for LiveDissector {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
