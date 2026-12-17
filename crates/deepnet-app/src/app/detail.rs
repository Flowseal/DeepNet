use super::*;
use std::io::BufWriter;

struct Request {
    frame: u64,
    snapshot: Option<PacketBuffer>,
}

type Tree = anyhow::Result<Vec<ProtocolNode>>;

/// One reader per open capture. The UI holds only the latest desired selection
/// while a request is running, so rapid clicks cannot queue extra captures.
pub(super) struct Worker {
    requests: Sender<Request>,
    results: Receiver<Tree>,
    active: Option<u64>,
    live: bool,
}

impl Worker {
    fn start(
        engine: Engine,
        opts: AnalysisOptions,
        source: Option<PathBuf>,
        wake: Option<egui::Context>,
        warm: Option<Request>,
    ) -> Self {
        let live = source.is_none();
        let (requests, rx) = mpsc::channel();
        let (tx, results) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = Reader::new(engine, opts, source);
            if let Some(request) = warm
                && reader.rpc.is_some()
            {
                let _ = reader.prepare(request);
            }
            while let Ok(request) = rx.recv() {
                if tx.send(reader.read(request)).is_err() {
                    break;
                }
                if let Some(ctx) = &wake {
                    ctx.request_repaint();
                }
            }
        });
        Self {
            requests,
            results,
            active: None,
            live,
        }
    }
}

struct Snapshot {
    writer: deepnet_core::PcapNgWriter<BufWriter<std::fs::File>>,
    file: tempfile::TempPath,
    written: usize,
}

impl Snapshot {
    fn new() -> anyhow::Result<Self> {
        let (file, path) = tempfile::Builder::new()
            .suffix(".pcapng")
            .tempfile()?
            .into_parts();
        Ok(Self {
            writer: deepnet_core::PcapNgWriter::new(BufWriter::new(file))?,
            file: path,
            written: 0,
        })
    }
}

struct Reader {
    engine: Engine,
    opts: AnalysisOptions,
    source: Option<PathBuf>,
    rpc: Option<deepnet_engine::SharkdSession>,
    indexed: usize,
    snapshot: Option<Snapshot>,
}

impl Reader {
    fn new(engine: Engine, opts: AnalysisOptions, source: Option<PathBuf>) -> Self {
        // Per-request Decode As and TLS key logs must go through the configured TShark.
        let rpc = if opts.tls_keylog.is_none() && opts.decode_as.is_empty() {
            engine.sharkd().ok()
        } else {
            None
        };
        Self {
            engine,
            opts,
            source,
            rpc,
            indexed: 0,
            snapshot: None,
        }
    }

    fn prepare(&mut self, request: Request) -> anyhow::Result<()> {
        let frame = request.frame;
        if let Some(packets) = request.snapshot {
            if self.snapshot.is_none() {
                self.snapshot = Some(Snapshot::new()?);
            }
            let snapshot = self.snapshot.as_mut().unwrap();
            if frame > snapshot.written as u64 {
                if let Err(error) = packets.write_from(&mut snapshot.writer, snapshot.written) {
                    self.snapshot = None;
                    self.indexed = 0;
                    return Err(error);
                }
                snapshot.written = packets.len();
            }
        }
        let (path, count): (&Path, usize) = match &self.snapshot {
            Some(snapshot) => (&snapshot.file, snapshot.written),
            None => (
                self.source
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("No capture"))?,
                usize::MAX,
            ),
        };
        if frame > self.indexed as u64
            && let Some(rpc) = &mut self.rpc
        {
            if rpc.call("load", serde_json::json!({"file":path})).is_ok() {
                self.indexed = count;
            } else {
                self.rpc = None;
            }
        }
        Ok(())
    }

    fn read(&mut self, request: Request) -> Tree {
        let frame = request.frame;
        self.prepare(request)?;
        if let Some(rpc) = &mut self.rpc {
            if let Ok(tree) = rpc.detail(frame) {
                return Ok(tree);
            }
            self.rpc = None;
        }
        let path = self
            .snapshot
            .as_ref()
            .map(|s| s.file.as_ref())
            .or(self.source.as_deref())
            .ok_or_else(|| anyhow::anyhow!("No capture"))?;
        self.engine.detail(path, frame, &self.opts)
    }
}

impl DeepNet {
    pub(super) fn warm_details(&mut self) {
        if self.session.packets.len() >= 2048
            && self.prefs.keylog.is_empty()
            && self.prefs.decode_as.trim().is_empty()
        {
            self.start_detail_worker(true);
        }
    }

    fn start_detail_worker(&mut self, warm: bool) {
        let Some(engine) = self.engine.as_ref() else {
            return;
        };
        if self.detail_worker.is_some() {
            return;
        }
        let source = if self.capture.is_some() || self.stopped_capture.is_some() {
            None
        } else {
            self.source.clone()
        };
        let request = warm.then(|| Request {
            frame: self.session.packets.len() as u64,
            snapshot: source.is_none().then(|| self.session.packets.clone()),
        });
        self.detail_worker = Some(Worker::start(
            engine.clone(),
            self.opts(),
            source,
            self.wake.clone(),
            request,
        ));
    }

    pub(super) fn request_detail(&mut self, id: u64) {
        let Some(position) = self.session.packets.position(id) else {
            return;
        };
        self.start_detail_worker(false);
        let Some(worker) = &mut self.detail_worker else {
            return;
        };
        self.inspector.loading = true;
        if worker.active.is_none() {
            let request = Request {
                frame: position as u64 + 1,
                snapshot: worker.live.then(|| self.session.packets.clone()),
            };
            if worker.requests.send(request).is_err() {
                self.detail_failed();
            } else {
                worker.active = Some(id);
            }
        }
    }

    fn detail_failed(&mut self) {
        self.detail_worker = None;
        self.inspector.loading = false;
        self.inspector.error = self
            .t("Ошибка разбора пакета", "Packet reader stopped")
            .into();
    }

    pub(super) fn poll_detail(&mut self) {
        let Some(worker) = &mut self.detail_worker else {
            return;
        };
        let result = match worker.results.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => return self.detail_failed(),
        };
        let completed = worker.active.take();
        if self.inspector.loading
            && let Some(id) = self.selected_packet
        {
            if completed != Some(id) {
                self.request_detail(id);
            } else {
                self.inspector.loading = false;
                match result {
                    Ok(tree) => self.detail = tree,
                    Err(error) => self.inspector.error = error.to_string(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(tree: &'a [ProtocolNode], name: &str) -> Option<&'a ProtocolNode> {
        tree.iter().find_map(|node| {
            if node.name == name {
                Some(node)
            } else {
                find(&node.children, name)
            }
        })
    }

    #[test]
    fn incremental_snapshot_preserves_reassembly_and_reuses_loaded_frames() {
        let doc = PacketDocument::generate(ProtocolKind::TlsClientHello)
            .unwrap()
            .edit(&EditOptions {
                padding: Some(3000),
                ..Default::default()
            })
            .unwrap();
        let mut packets = export::for_document(&doc).unwrap();
        let mut session = Session::default();
        let mut index = SessionIndex::default();
        index.append(&mut session, vec![packets.remove(0)]);
        let mut reader = Reader::new(
            Engine::discover().unwrap(),
            AnalysisOptions::default(),
            None,
        );
        let first = reader
            .read(Request {
                frame: 1,
                snapshot: Some(session.packets.clone()),
            })
            .unwrap();
        assert!(find(&first, "tcp.srcport").is_some());
        assert!(reader.rpc.is_some());
        let path = reader.snapshot.as_ref().unwrap().file.to_path_buf();
        index.append(&mut session, packets);
        let last = session.packets.len() as u64;
        let tree = reader
            .read(Request {
                frame: last,
                snapshot: Some(session.packets.clone()),
            })
            .unwrap();
        assert!(reader.rpc.is_some());
        let name = find(&tree, "tls.handshake.extensions_server_name").unwrap();
        assert!(name.value.contains("example.com"));
        assert_eq!(
            name.offset, None,
            "reassembled offsets are not raw frame offsets"
        );
        let first_again = reader
            .read(Request {
                frame: 1,
                snapshot: Some(session.packets.clone()),
            })
            .unwrap();
        assert_eq!(find(&first_again, "tcp.srcport").unwrap().offset, Some(20));
        assert_eq!(reader.indexed, last as usize);
        assert_eq!(
            deepnet_core::read_capture(&path).unwrap().len(),
            last as usize
        );
        drop(reader);
        assert!(!path.exists());
    }

    #[test]
    fn rapid_selection_loads_latest_frame_and_cannot_cross_sessions() {
        let mut app = DeepNet::empty(Preferences::default());
        app.engine = Some(Engine::discover().unwrap());
        let packets = export::synthetic(&[65; 5000], false).unwrap();
        app.session = Session::index_packets(packets, &[]);
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("frames.pcapng");
        app.session.packets.write_pcapng(&source).unwrap();
        app.source = Some(source);
        for id in [1, 2, 4, 3] {
            app.select_packet(id);
        }
        assert_eq!(app.detail_worker.as_ref().unwrap().active, Some(1));
        let start = Instant::now();
        while app.inspector.loading {
            assert!(start.elapsed() < Duration::from_secs(10));
            app.receive();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(app.inspector.error.is_empty(), "{}", app.inspector.error);
        assert!(
            find(&app.detail, "frame.number")
                .unwrap()
                .value
                .ends_with('3')
        );
        app.select_packet(4);
        app.reset_selection();
        assert!(app.detail_worker.is_none());
        assert!(app.detail.is_empty());
        assert!(!app.inspector.loading);
    }

    #[test]
    fn explicit_decode_options_use_tshark_and_keep_original_frame_numbers() {
        let engine = Engine::discover().unwrap();
        let mut reader = Reader::new(
            engine,
            AnalysisOptions {
                decode_as: vec!["tcp.port==443,tls".into()],
                ..Default::default()
            },
            None,
        );
        let p = export::synthetic(&[65; 3200], false).unwrap();
        let session = Session::index_packets(p, &[]);
        let tree = reader
            .read(Request {
                frame: 2,
                snapshot: Some(session.packets),
            })
            .unwrap();
        assert!(reader.rpc.is_none());
        assert!(find(&tree, "frame.number").unwrap().value.ends_with('2'));
    }

    #[test]
    #[ignore = "manual timing on generated traffic"]
    fn large_capture_detail_timings() {
        let template = export::synthetic(&[42; 256], true).unwrap().remove(0);
        let packets = (1..=100_000)
            .map(|id| {
                let mut p = template.clone();
                p.id = id;
                p.timestamp = id as f64 * 0.0001;
                p
            })
            .collect();
        let session = Session::index_packets(packets, &[]);
        let engine = Engine::discover().unwrap();
        let mut reader = Reader::new(engine, AnalysisOptions::default(), None);
        for frame in [100000, 99999, 50000, 1, 100000] {
            let start = Instant::now();
            let tree = reader
                .read(Request {
                    frame,
                    snapshot: Some(session.packets.clone()),
                })
                .unwrap();
            let ms = start.elapsed().as_secs_f64() * 1000.;
            assert!(reader.rpc.is_some());
            assert_eq!(
                find(&tree, "frame.number").unwrap().value,
                format!("Frame Number: {frame}")
            );
            println!("100k frames, frame {frame}, detail ms {ms:.3}");
        }
    }
}
