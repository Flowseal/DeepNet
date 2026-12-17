use crate::{export, i18n::Language};
use deepnet_core::{Packet, PacketBuffer, Session, SessionIndex, SessionStore};
use deepnet_engine::{
    AnalysisOptions, CaptureHandle, CaptureOptions, Engine, Interface, ProbeKind, ProbeRequest,
    ProtocolNode,
};
use deepnet_packets::{EditOptions, PacketDocument, ProtocolKind};
use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    time::{Duration, Instant},
};

mod detail;
mod editor;
mod filters;
mod inspector;
mod live;
#[cfg(test)]
mod regression;
mod rows;
mod settings;
mod theme;
mod ui;
mod views;
use theme::{button, input};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Screen {
    Adapters,
    Workspace,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
    Connections,
    Packets,
    Connection(u64),
}

#[derive(Serialize, Deserialize)]
#[serde(default)]
struct Preferences {
    language: Language,
    engine_path: String,
    capture_filter: String,
    keylog: String,
    decode_as: String,
    ring_mb: u32,
    ring_files: u32,
    dark: Option<bool>,
    zoom: f32,
    filter_history: Vec<String>,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            language: Language::Russian,
            engine_path: String::new(),
            capture_filter: String::new(),
            keylog: String::new(),
            decode_as: String::new(),
            ring_mb: 100,
            ring_files: 10,
            dark: None,
            zoom: 1.0,
            filter_history: Vec::new(),
        }
    }
}

struct FollowOutput {
    text: String,
    filter: String,
}

type Findings = Arc<[deepnet_core::DpiFinding]>;

enum Job {
    Dpi(u64, u64, usize, Findings),
    Engine(anyhow::Result<(Engine, anyhow::Result<Vec<Interface>>)>),
    Activity(anyhow::Result<Vec<deepnet_engine::AdapterCounters>>),
    Loaded(
        u64,
        String,
        anyhow::Result<(PathBuf, Session, Box<SessionIndex>)>,
    ),
    Capture(u64, anyhow::Result<CaptureHandle>),
    Filter(u64, String, anyhow::Result<HashSet<u64>>),
    Text(u64, Tab, anyhow::Result<String>),
    Probe(u64, String),
    Saved(anyhow::Result<String>),
    Fields(anyhow::Result<Vec<deepnet_engine::FilterField>>),
    Follow(u64, u64, anyhow::Result<FollowOutput>),
    LiveFilter(u64, String, anyhow::Result<deepnet_engine::LiveDissector>),
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Packet,
    Dpi,
    Statistics,
    Editor,
    Probes,
}

struct Editor {
    document: Option<PacketDocument>,
    kind: ProtocolKind,
    input: String,
    sni: String,
    alpn: String,
    host: String,
    http_path: String,
    padding: String,
    target: String,
    integrity_key: String,
    error: String,
    field_values: Vec<(String, String, String)>,
    extensions: Vec<(u16, bool)>,
    source_frame_size: Option<usize>,
}
impl Default for Editor {
    fn default() -> Self {
        Self {
            document: None,
            kind: ProtocolKind::TlsClientHello,
            input: String::new(),
            sni: String::new(),
            alpn: String::new(),
            host: String::new(),
            http_path: String::new(),
            padding: String::new(),
            target: String::new(),
            integrity_key: String::new(),
            error: String::new(),
            field_values: Vec::new(),
            extensions: Vec::new(),
            source_frame_size: None,
        }
    }
}
impl Editor {
    fn set(&mut self, doc: PacketDocument) {
        let inspection = doc.inspect();
        self.kind = doc.kind();
        self.sni = inspection.sni.unwrap_or_default();
        self.padding = inspection.padding.to_string();
        self.target.clear();
        self.alpn = inspection
            .fields
            .iter()
            .find(|(k, _)| k == "alpn")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        self.host = inspection
            .fields
            .iter()
            .find(|(k, _)| k == "host")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        self.http_path = inspection
            .fields
            .iter()
            .find(|(k, _)| k == "path")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        self.error.clear();
        self.field_values = inspection
            .fields
            .into_iter()
            .filter(|(k, _)| !matches!(k.as_str(), "alpn" | "host" | "path" | "legacy_version"))
            .map(|(k, v)| (k, v.clone(), v))
            .collect();
        self.extensions = inspection
            .extensions
            .into_iter()
            .map(|id| (id, true))
            .collect();
        self.source_frame_size = None;
        if self.kind == ProtocolKind::WireGuard {
            for key in ["receiver_public_key", "cookie_key"] {
                self.field_values
                    .push((key.into(), String::new(), String::new()));
            }
        }
        self.input = hex::encode(doc.bytes());
        self.document = Some(doc);
    }
}

pub struct DeepNet {
    prefs: Preferences,
    engine: Option<Engine>,
    interfaces: Vec<Interface>,
    screen: Screen,
    inspector_open: bool,
    starting_capture: bool,
    activity_pending: bool,
    last_activity: Instant,
    activity: std::collections::HashMap<String, ui::Activity>,
    adapter_search: String,
    adapter_order: Vec<String>,
    capture_label: String,
    selected_interfaces: Vec<String>,
    session: Session,
    source: Option<PathBuf>,
    capture_path: Option<PathBuf>,
    capture: Option<CaptureHandle>,
    stopped_capture: Option<CaptureHandle>,
    tx: Sender<Job>,
    rx: Receiver<Job>,
    busy: usize,
    cleanup_pending: bool,
    session_generation: u64,
    last_refresh: Instant,
    filter: String,
    applied_filter: String,
    requested_filter: String,
    text_request: u64,
    filter_generation: u64,
    visible_ids: Option<HashSet<u64>>,
    selected_process: Option<String>,
    selected_endpoint: Option<String>,
    selected_connection: Option<u64>,
    selected_packet: Option<u64>,
    detail: Vec<ProtocolNode>,
    detail_worker: Option<detail::Worker>,
    byte_selection: Option<(usize, usize)>,
    inspector: inspector::InspectorState,
    view: View,
    connection_tabs: Vec<u64>,
    connection_click: Option<(u64, f64, egui::Pos2)>,
    dpi_cache: BTreeMap<u64, (usize, Findings)>,
    dpi_pending: Option<u64>,
    dpi_invalidated: bool,
    dpi_last_run: Option<(u64, Instant)>,
    filter_fields: Vec<deepnet_engine::FilterField>,
    filter_popup: bool,
    filter_suggestion: Option<usize>,
    stream_window: bool,
    stream_connection: Option<u64>,
    stream_request: u64,
    stream_text: String,
    stream_filter: Option<String>,
    wake: Option<egui::Context>,
    session_index: Option<deepnet_core::SessionIndex>,
    live_dissector: Option<deepnet_engine::LiveDissector>,
    summary_wake: Arc<AtomicBool>,
    live_filter: Option<deepnet_engine::LiveDissector>,
    tab: Tab,
    text: String,
    error: String,
    notice: String,
    settings: bool,
    settings_draft: Option<settings::SettingsDraft>,
    rail_override: Option<bool>,
    process_search: String,
    packet_search: String,
    follow_protocol: String,
    editor: Editor,
    probe_host: String,
    probe_ip: String,
    probe_port: String,
    probe_log: String,
    probe_cancel: Arc<AtomicBool>,
    probe_running: bool,
    auto_scroll: bool,
    reverse_packets: bool,
    rows: rows::Rows,
}

impl DeepNet {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::install_fonts(&cc.egui_ctx);
        let prefs = cc
            .storage
            .and_then(|s| eframe::get_value(s, "preferences"))
            .unwrap_or_default();
        let mut this = Self::empty(prefs);
        this.wake = Some(cc.egui_ctx.clone());
        this.discover();
        if let Some(path) = std::env::args_os().nth(1) {
            this.open_path(PathBuf::from(path));
        }
        this
    }
    fn empty(prefs: Preferences) -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            prefs,
            engine: None,
            interfaces: Vec::new(),
            screen: Screen::Adapters,
            inspector_open: false,
            starting_capture: false,
            activity_pending: false,
            last_activity: Instant::now() - Duration::from_secs(2),
            activity: std::collections::HashMap::new(),
            adapter_search: String::new(),
            adapter_order: Vec::new(),
            capture_label: String::new(),
            selected_interfaces: Vec::new(),
            session: Session::from_packets(Vec::new()),
            source: None,
            capture_path: None,
            capture: None,
            stopped_capture: None,
            tx,
            rx,
            busy: 0,
            cleanup_pending: false,
            session_generation: 0,
            last_refresh: Instant::now(),
            filter: String::new(),
            applied_filter: String::new(),
            requested_filter: String::new(),
            text_request: 0,
            filter_generation: 0,
            visible_ids: None,
            selected_process: None,
            selected_endpoint: None,
            selected_connection: None,
            selected_packet: None,
            detail: Vec::new(),
            detail_worker: None,
            byte_selection: None,
            inspector: inspector::InspectorState::default(),
            view: View::Connections,
            connection_tabs: Vec::new(),
            connection_click: None,
            dpi_cache: BTreeMap::new(),
            dpi_pending: None,
            dpi_invalidated: false,
            dpi_last_run: None,
            filter_fields: Vec::new(),
            filter_popup: false,
            filter_suggestion: None,
            stream_window: false,
            stream_connection: None,
            stream_request: 0,
            stream_text: String::new(),
            stream_filter: None,
            wake: None,
            session_index: None,
            live_dissector: None,
            summary_wake: Arc::default(),
            live_filter: None,
            tab: Tab::Packet,
            text: String::new(),
            error: String::new(),
            notice: String::new(),
            settings: false,
            settings_draft: None,
            rail_override: None,
            process_search: String::new(),
            packet_search: String::new(),
            follow_protocol: "tcp".into(),
            editor: Editor::default(),
            probe_host: String::new(),
            probe_ip: String::new(),
            probe_port: "443".into(),
            probe_log: String::new(),
            probe_cancel: Arc::new(AtomicBool::new(false)),
            probe_running: false,
            auto_scroll: true,
            reverse_packets: false,
            rows: rows::Rows::default(),
        }
    }
    fn t(&self, ru: &'static str, en: &'static str) -> &'static str {
        self.prefs.language.text(ru, en)
    }
    fn opts(&self) -> AnalysisOptions {
        AnalysisOptions {
            display_filter: String::new(),
            tls_keylog: if self.prefs.keylog.is_empty() {
                None
            } else {
                Some(PathBuf::from(&self.prefs.keylog))
            },
            decode_as: self
                .prefs
                .decode_as
                .lines()
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .collect(),
        }
    }
    fn launch(&mut self, f: impl FnOnce() -> Job + Send + 'static) {
        self.busy += 1;
        let tx = self.tx.clone();
        let wake = self.wake.clone();
        std::thread::spawn(move || {
            let job = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                .unwrap_or_else(|_| Job::Saved(Err(anyhow::anyhow!("Worker failed"))));
            let _ = tx.send(job);
            if let Some(ctx) = wake {
                ctx.request_repaint();
            }
        });
    }
    fn discover(&mut self) {
        let directory = self.prefs.engine_path.clone();
        self.launch(move || {
            Job::Engine((|| {
                let e = if directory.is_empty() {
                    Engine::discover()?
                } else {
                    Engine::at(Path::new(&directory))?
                };
                let interfaces = e.interfaces();
                Ok((e, interfaces))
            })())
        });
    }
    fn open_dialog(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Capture / DeepNet", &["pcap", "pcapng", "cap", "deepnet"])
            .pick_file()
        {
            self.open_path(path);
        }
    }
    fn open_path(&mut self, path: PathBuf) {
        if self.capture.is_some() || self.starting_capture {
            self.error = self
                .t(
                    "Остановите захват перед открытием файла",
                    "Stop capture before opening a file",
                )
                .into();
            return;
        }
        self.probe_cancel.store(true, Ordering::Relaxed);
        self.session_generation += 1;
        self.dpi_pending = None;
        self.filter_generation += 1;
        self.stopped_capture = None;
        let label = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let generation = self.session_generation;
        let engine = self.engine.clone();
        let engine_directory = self.prefs.engine_path.clone();
        let opts = self.opts();
        self.launch(move || {
            let engine = engine.or_else(|| {
                if engine_directory.is_empty() {
                    Engine::discover().ok()
                } else {
                    Engine::at(engine_directory).ok()
                }
            });
            Job::Loaded(
                generation,
                label,
                (|| {
                    anyhow::ensure!(
                        std::fs::metadata(&path)?.len() <= 512 * 1024 * 1024,
                        "Capture exceeds the current 512 MiB import limit. Split it with editcap."
                    );
                    let (mut session, index) =
                        if path.extension().and_then(|x| x.to_str()) == Some("deepnet") {
                            let stored = SessionStore::load(&path)?;
                            let index = SessionIndex::for_stored_session(&stored);
                            (stored, index)
                        } else {
                            let packets = if let Some(engine) = &engine {
                                engine.analyze(&path, &opts)?
                            } else {
                                deepnet_core::read_capture(&path)?
                            };
                            let mut session = Session::default();
                            let mut index = SessionIndex::new(&[]);
                            index.append(&mut session, packets);
                            (session, index)
                        };
                    let source = if path.extension().and_then(|x| x.to_str()) == Some("deepnet") {
                        let source = snapshot_path();
                        session.packets.write_pcapng(&source)?;
                        if (session.packets.iter().any(|p| p.color.is_none())
                            || !session.metadata.contains_key("dissection.sni"))
                            && let Some(engine) = &engine
                        {
                            for (packet, summary) in session
                                .packets
                                .iter_mut()
                                .zip(engine.analyze(&source, &opts)?)
                            {
                                packet.color = summary.color;
                                packet.server_names = summary.server_names;
                            }
                            session.refresh_server_names();
                            session.metadata.insert("dissection.sni".into(), "1".into());
                        }
                        source
                    } else {
                        path
                    };
                    if engine.is_some() {
                        session.metadata.insert("dissection.sni".into(), "1".into());
                    }
                    Ok((source, session, Box::new(index)))
                })(),
            )
        });
    }
    fn receive(&mut self) {
        self.poll_detail();
        while let Ok(job) = self.rx.try_recv() {
            self.busy = self.busy.saturating_sub(1);
            if matches!(
                job,
                Job::Loaded(..)
                    | Job::Text(..)
                    | Job::Follow(..)
                    | Job::Capture(..)
                    | Job::Saved(..)
            ) {
                self.cleanup_pending = true;
            }
            match job {
                Job::Engine(result) => match result {
                    Ok((e, i)) => {
                        if self.filter_fields.is_empty() {
                            let engine = e.clone();
                            self.launch(move || Job::Fields(engine.filter_fields()));
                        }
                        self.engine = Some(e);
                        if self.detail_worker.take().is_some()
                            && let Some(id) = self.selected_packet
                        {
                            self.inspector.clear_packet();
                            self.byte_selection = None;
                            self.detail.clear();
                            self.request_detail(id);
                        }
                        match i {
                            Ok(interfaces) => {
                                self.interfaces = interfaces;
                                self.error.clear();
                            }
                            Err(error) => {
                                self.interfaces.clear();
                                self.error = error.to_string();
                            }
                        }
                        self.selected_interfaces
                            .retain(|id| self.interfaces.iter().any(|i| &i.id == id));
                    }
                    Err(e) => {
                        self.notice = e.to_string();
                    }
                },
                Job::Activity(result) => {
                    self.activity_pending = false;
                    if let Ok(counters) = result {
                        self.update_activity(counters);
                    }
                }
                Job::Loaded(generation, label, result) => {
                    if generation != self.session_generation {
                        continue;
                    }
                    match result {
                        Ok((path, session, index)) => {
                            self.live_dissector = None;
                            self.live_filter = None;
                            self.session_index = Some(*index);
                            self.capture_label = label;
                            self.screen = Screen::Workspace;
                            self.probe_log = session
                                .metadata
                                .get("probe_log")
                                .cloned()
                                .unwrap_or_default();
                            let restored_filter = session
                                .metadata
                                .get("display_filter")
                                .cloned()
                                .unwrap_or_default();
                            self.session = session;
                            self.session.findings.clear();
                            self.source = Some(path);
                            self.capture_path = None;
                            self.reset_selection();
                            self.error.clear();
                            self.visible_ids = None;
                            self.filter = restored_filter;
                            self.applied_filter.clear();
                            self.requested_filter.clear();
                            if !self.filter.is_empty() {
                                self.apply_filter();
                            }
                        }
                        Err(e) => self.error = e.to_string(),
                    }
                }
                Job::Capture(generation, result) => {
                    self.starting_capture = false;
                    if generation != self.session_generation {
                        continue;
                    }
                    match result {
                        Ok(handle) => {
                            self.begin_live(&handle);
                            self.screen = Screen::Workspace;
                            self.stopped_capture = None;
                            self.capture = Some(handle);
                            self.session = Session::from_packets(Vec::new());
                            self.source = self.capture_path.clone();
                            self.reset_selection();
                            self.visible_ids = None;
                            self.applied_filter.clear();
                            self.requested_filter.clear();
                            self.filter.clear();
                            self.error.clear();
                            self.last_refresh = Instant::now() - Duration::from_secs(3);
                        }
                        Err(e) => self.error = e.to_string(),
                    }
                }
                Job::Filter(generation, query, result) => {
                    if generation == self.filter_generation {
                        match result {
                            Ok(ids) => {
                                self.remember_filter(&query);
                                self.rows.filter_changed();
                                self.visible_ids = Some(ids);
                                self.applied_filter = query;
                                self.error.clear();
                            }
                            Err(e) => self.error = e.to_string(),
                        }
                    }
                }
                Job::Dpi(generation, id, count, findings) => {
                    if generation == self.session_generation {
                        self.dpi_pending = None;
                        if !self.dpi_invalidated
                            || self
                                .session
                                .connection(id)
                                .is_some_and(|c| c.packet_ids.len() > count)
                        {
                            self.dpi_cache.insert(id, (count, findings));
                        }
                        if self
                            .selected_connection
                            .is_some_and(|selected| selected != id)
                        {
                            self.current_findings();
                        }
                    }
                }
                Job::Text(request, tab, result) => {
                    if request != self.text_request || tab != self.tab {
                        continue;
                    }
                    match result {
                        Ok(text) => self.text = text,
                        Err(e) => self.error = e.to_string(),
                    }
                }
                Job::Probe(generation, message) => {
                    self.probe_running = false;
                    if generation != self.session_generation {
                        continue;
                    }
                    self.probe_log = message.clone();
                    self.session.metadata.insert("probe_log".into(), message);
                }
                Job::Saved(result) => match result {
                    Ok(message) => self.notice = message,
                    Err(e) => self.error = e.to_string(),
                },
                Job::Fields(result) => {
                    if let Ok(fields) = result {
                        self.filter_fields = fields;
                    }
                }
                Job::Follow(request, generation, result) => {
                    if request == self.stream_request && generation == self.session_generation {
                        match result {
                            Ok(output) => {
                                self.stream_text = output.text;
                                self.stream_filter = Some(output.filter);
                            }
                            Err(error) => {
                                self.stream_text = error.to_string();
                                self.stream_filter = None;
                            }
                        }
                    }
                }
                Job::LiveFilter(generation, query, result) => {
                    if generation != self.filter_generation {
                        continue;
                    }
                    match result {
                        Ok(dissector) => {
                            if let Err(error) = dissector.push_history(self.session.packets.clone())
                            {
                                self.error = error.to_string();
                                continue;
                            }
                            self.live_filter = Some(dissector);
                            self.rows.filter_changed();
                            self.visible_ids = Some(HashSet::new());
                            self.remember_filter(&query);
                            self.applied_filter = query;
                            self.error.clear();
                        }
                        Err(error) => self.error = error.to_string(),
                    }
                }
            }
        }
    }
    fn reset_selection(&mut self) {
        self.detail_worker = None;
        self.connection_tabs.clear();
        self.connection_click = None;
        self.view = View::Connections;
        self.dpi_cache.clear();
        self.dpi_pending = None;
        self.dpi_last_run = None;
        self.stream_window = false;
        self.rows = rows::Rows::default();
        self.inspector_open = false;
        self.text_request += 1;
        self.selected_process = None;
        self.selected_endpoint = None;
        self.selected_connection = None;
        self.selected_packet = None;
        self.detail.clear();
        self.inspector.clear_packet();
        self.text.clear();
        self.byte_selection = None;
    }
    fn start_capture(&mut self) {
        if self.capture.is_some() || self.starting_capture {
            return;
        }
        let Some(engine) = self.engine.clone() else {
            return;
        };
        if self.selected_interfaces.is_empty() {
            return;
        }
        self.capture_label = self
            .selected_interfaces
            .iter()
            .map(|id| self.adapter_name(id))
            .collect::<Vec<_>>()
            .join(", ");
        self.session_generation += 1;
        self.dpi_pending = None;
        self.filter_generation += 1;
        let generation = self.session_generation;
        let dir = std::env::temp_dir().join("DeepNet");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.error = e.to_string();
            return;
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let output = dir.join(format!("capture-{stamp}.pcapng"));
        self.capture_path = Some(output.clone());
        let opts = CaptureOptions {
            interfaces: self.selected_interfaces.clone(),
            output,
            capture_filter: self.prefs.capture_filter.clone(),
            ring_file_size_kb: if self.prefs.ring_mb > 0 {
                Some(self.prefs.ring_mb * 1024)
            } else {
                None
            },
            ring_files: if self.prefs.ring_mb > 0 {
                Some(self.prefs.ring_files.max(2))
            } else {
                None
            },
        };
        self.starting_capture = true;
        self.launch(move || Job::Capture(generation, engine.start_capture(&opts)));
    }
    fn stop_capture(&mut self) {
        if let Some(mut handle) = self.capture.take() {
            // Stop only the capture child owned by this application.
            if let Err(e) = handle.stop() {
                self.error = e.to_string();
            }
            self.session.metadata.insert(
                "capture_statistics".into(),
                serde_json::to_string(&handle.stats()).unwrap_or_default(),
            );
            self.notice = handle.log();
            self.stopped_capture = Some(handle);
            self.poll_live();
        }
    }
    fn apply_filter(&mut self) {
        self.apply_filter_text(self.filter.clone());
    }
    fn apply_filter_text(&mut self, query: String) {
        self.requested_filter = query.clone();
        self.filter_generation += 1;
        if query.trim().is_empty() {
            self.visible_ids = None;
            self.live_filter = None;
            self.applied_filter.clear();
            self.error.clear();
            return;
        }
        if self.capture.is_some() || self.stopped_capture.is_some() {
            self.launch_live_filter(query);
            return;
        }
        let (Some(engine), Some(path)) = (self.engine.clone(), self.source.clone()) else {
            self.error = self
                .t(
                    "Для фильтров нужен движок Wireshark",
                    "Display filters require the Wireshark engine",
                )
                .into();
            return;
        };
        let mut opts = self.opts();
        opts.display_filter = query.clone();
        let generation = self.filter_generation;
        self.launch(move || {
            Job::Filter(
                generation,
                query,
                engine.filtered_ids_with_options(&path, &opts),
            )
        });
    }
    fn select_packet(&mut self, id: u64) {
        self.inspector.clear_packet();
        self.inspector_open = true;
        self.tab = Tab::Packet;
        self.selected_packet = Some(id);
        self.selected_connection = self.packet_connection(id);
        self.current_findings();
        if let Some(connection) = self.selected_connection {
            self.set_connection_target(connection);
        }
        self.byte_selection = None;
        self.detail.clear();
        self.request_detail(id);
    }
    fn save_session(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("DeepNet", &["deepnet"])
            .set_file_name("capture.deepnet")
            .save_file()
        {
            let mut session = self.session.clone();
            session
                .metadata
                .insert("probe_log".into(), self.probe_log.clone());
            session
                .metadata
                .insert("display_filter".into(), self.applied_filter.clone());
            self.launch(move || {
                Job::Saved(SessionStore::save(&path, &session).map(|_| path.display().to_string()))
            });
        }
    }
    fn connection_matches(&self, c: &deepnet_core::Connection) -> bool {
        self.selected_process
            .as_ref()
            .is_none_or(|p| process_key(c.process.as_ref()) == *p)
            && self
                .selected_endpoint
                .as_ref()
                .is_none_or(|e| endpoint(&c.remote.ip.to_string(), c.remote.port) == *e)
    }
}

fn process_key(p: Option<&deepnet_core::ProcessInfo>) -> String {
    p.map(|x| format!("{}:{}", x.pid, x.started_at))
        .unwrap_or_else(|| "unknown".into())
}
fn endpoint(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}
fn address(ip: Option<std::net::IpAddr>, port: Option<u16>) -> String {
    match (ip, port) {
        (Some(ip), Some(port)) => endpoint(&ip.to_string(), port),
        (Some(ip), None) => ip.to_string(),
        _ => String::new(),
    }
}
fn bytes(n: u64) -> String {
    if n >= 1048576 {
        format!("{:.1} MiB", n as f64 / 1048576.)
    } else if n >= 1024 {
        format!("{:.1} KiB", n as f64 / 1024.)
    } else {
        format!("{n} B")
    }
}
fn snapshot_path() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("DeepNet-snapshots-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    dir.join(format!("snapshot-{n}.pcapng"))
}

impl DeepNet {
    fn draw_ui(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("header_v2")
            .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 10)))
            .show(ctx, |ui| self.top_bar(ui));
        egui::TopBottomPanel::bottom("status_v2")
            .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 6)))
            .show(ctx, |ui| {
                if !self.error.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(Color32::from_rgb(215, 83, 73), &self.error);
                        if ui.add(button(self.t("Закрыть", "Dismiss"))).clicked() {
                            self.error.clear();
                        }
                    });
                }
                ui.horizontal(|ui| {
                    if self.busy > 0 && !self.activity_pending {
                        ui.spinner();
                    }
                    ui.label(if self.capture.is_some() {
                        self.t("Захват идет", "Capturing")
                    } else if self.screen == Screen::Adapters {
                        self.t("Готов к захвату", "Ready to capture")
                    } else {
                        self.t("Захват остановлен", "Capture stopped")
                    });
                    if self.screen == Screen::Workspace {
                        ui.separator();
                        ui.label(format!(
                            "{} {}",
                            self.session.packets.len(),
                            self.t("пакетов", "packets")
                        ));
                        ui.label(format!(
                            "{} {}",
                            self.session.connections.len(),
                            self.t("соединений", "connections")
                        ));
                    }
                    if self.screen == Screen::Workspace && !self.notice.is_empty() {
                        ui.separator();
                        ui.add(clipped(ui, &self.notice))
                            .on_hover_text(&self.notice);
                    }
                });
            });
        match self.screen {
            Screen::Adapters => {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new().inner_margin(20))
                    .show(ctx, |ui| self.adapter_page(ui));
            }
            Screen::Workspace => self.workspace(ctx),
        }
        if self.settings {
            self.settings_window(ctx);
        }
        self.follow_window(ctx);
    }
}

impl eframe::App for DeepNet {
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        eframe::set_value(storage, "preferences", &self.prefs);
    }
    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        self.probe_cancel.store(true, Ordering::Relaxed);
        if let Some(mut c) = self.capture.take() {
            let _ = c.stop();
        }
    }
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        #[cfg(debug_assertions)]
        {
            if ctx.input(|i| i.key_pressed(egui::Key::F12)) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            let shot = ctx.input(|i| {
                i.events.iter().find_map(|e| {
                    if let egui::Event::Screenshot { image, .. } = e {
                        Some(image.clone())
                    } else {
                        None
                    }
                })
            });
            if let Some(shot) = shot {
                let path = PathBuf::from("artifacts/review/native.png");
                let _ = std::fs::create_dir_all(path.parent().unwrap());
                let rgba: Vec<u8> = shot.pixels.iter().flat_map(|p| p.to_array()).collect();
                let temporary = path.with_file_name("native-next.png");
                if image::save_buffer(
                    &temporary,
                    &rgba,
                    shot.size[0] as u32,
                    shot.size[1] as u32,
                    image::ColorType::Rgba8,
                )
                .is_ok()
                {
                    let _ = std::fs::rename(temporary, path);
                }
            }
        }
        self.receive();
        ctx.set_zoom_factor(self.prefs.zoom.clamp(0.75, 2.0));
        if self.last_refresh.elapsed() > Duration::from_millis(500) {
            self.last_refresh = Instant::now();
            let exited = self
                .capture
                .as_mut()
                .and_then(|c| c.exit_status().ok().flatten());
            if let Some(code) = exited {
                let log = self.capture.as_ref().map(|c| c.log()).unwrap_or_default();
                self.stop_capture();
                self.error = format!(
                    "dumpcap stopped ({code}). {}",
                    log.chars()
                        .rev()
                        .take(2000)
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect::<String>()
                );
            }
        }
        if self.busy == 0 && self.cleanup_pending {
            self.cleanup_pending = false;
            let directory =
                std::env::temp_dir().join(format!("DeepNet-snapshots-{}", std::process::id()));
            if let Ok(entries) = std::fs::read_dir(directory) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if self.source.as_ref() != Some(&path)
                        && path.extension().is_some_and(|x| x == "pcapng")
                    {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }
        }
        theme::apply(ctx, self.prefs.dark);
        self.poll_activity();
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::O)) {
            self.open_dialog();
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::S)) {
            self.save_session();
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::F)) {
            let id = if self.screen == Screen::Adapters {
                "adapter_search"
            } else {
                "display_filter"
            };
            ctx.memory_mut(|m| m.request_focus(egui::Id::new(id)));
        }
        self.poll_live();
        self.draw_ui(ctx);
        ctx.request_repaint_after(Duration::from_millis(
            if self.capture.is_some() || self.busy > 0 {
                100
            } else {
                500
            },
        ));
    }
}

impl DeepNet {
    fn processes(&mut self, ui: &mut egui::Ui) {
        let prior = (
            self.selected_process.clone(),
            self.selected_endpoint.clone(),
            self.selected_connection,
        );
        ui.horizontal(|ui| {
            ui.heading(self.t("Процессы", "Processes"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if views::close_button(ui, self.t("Свернуть процессы", "Hide processes")).clicked()
                {
                    self.rail_override = Some(false);
                }
            });
        });
        ui.add(
            input(&mut self.process_search, ui.available_width())
                .hint_text(self.prefs.language.text("Имя или PID", "Name or PID")),
        );
        if ui
            .selectable_label(
                self.selected_process.is_none(),
                self.t("Все процессы", "All processes"),
            )
            .clicked()
        {
            self.selected_process = None;
            self.selected_endpoint = None;
            self.selected_connection = None;
        }
        let unknown = self.t("Процесс неизвестен", "Unknown process");
        let groups = self
            .rows
            .process_groups(&self.session, self.session_index.as_ref(), unknown);
        let search = self.process_search.to_lowercase();
        egui::ScrollArea::vertical()
            .id_salt("process_scroll")
            .show(ui, |ui| {
                for (key, (name, endpoints)) in groups {
                    if !search.is_empty() && !name.to_lowercase().contains(&search) {
                        continue;
                    }
                    let selected = self.selected_process.as_ref() == Some(key);
                    let header = egui::CollapsingHeader::new(name)
                        .id_salt(key)
                        .default_open(selected);
                    let result = header.show(ui, |ui| {
                        if ui
                            .selectable_label(
                                selected && self.selected_endpoint.is_none(),
                                self.prefs
                                    .language
                                    .text("Все соединения", "All connections"),
                            )
                            .clicked()
                        {
                            self.selected_process = Some(key.clone());
                            self.selected_endpoint = None;
                            self.selected_connection = None;
                        }
                        // The parent scroll area also contains collapsing process headers.
                        // Reserve space for off-screen rows without laying out their text.
                        ui.spacing_mut().button_padding.y = 5.;
                        let step = ui.spacing().interact_size.y + ui.spacing().item_spacing.y;
                        let top = ui.cursor().top();
                        let start = (((ui.clip_rect().top() - top) / step).floor() as usize)
                            .saturating_sub(1)
                            .min(endpoints.len());
                        let end = (((ui.clip_rect().bottom() - top) / step).ceil() as usize)
                            .saturating_add(1)
                            .clamp(start, endpoints.len());
                        if start > 0 {
                            ui.add_space(start as f32 * step);
                            ui.skip_ahead_auto_ids(start);
                        }
                        for (ep, count) in endpoints.iter().skip(start).take(end - start) {
                            let text = format!("{ep}  ({count})");
                            let mut label = egui::text::LayoutJob::simple(
                                text.clone(),
                                egui::FontId::proportional(14.),
                                ui.visuals().text_color(),
                                f32::INFINITY,
                            );
                            label.wrap.overflow_character = None;
                            label.wrap.max_width = (ui.available_width() - 24.).max(1.);
                            label.wrap.max_rows = 1;
                            let label = ui.fonts_mut(|f| f.layout_job(label));
                            let response = ui
                                .add(egui::Button::selectable(
                                    selected && self.selected_endpoint.as_ref() == Some(ep),
                                    label,
                                ))
                                .on_hover_text(text);
                            #[cfg(test)]
                            ui.ctx().data_mut(|d| {
                                d.insert_temp(
                                    egui::Id::new(("process_endpoint", ep)),
                                    response.rect,
                                )
                            });
                            if response.clicked() {
                                self.selected_process = Some(key.clone());
                                self.selected_endpoint = Some(ep.clone());
                                self.selected_connection = None;
                            }
                        }
                        if end < endpoints.len() {
                            ui.add_space((endpoints.len() - end) as f32 * step);
                            ui.skip_ahead_auto_ids(endpoints.len() - end);
                        }
                    });
                    if result.header_response.clicked() {
                        self.selected_process = Some(key.clone());
                        self.selected_endpoint = None;
                        self.selected_connection = None;
                    }
                }
                if self.session.connections.is_empty() {
                    ui.add_space(16.);
                    ui.weak(self.prefs.language.text(
                        "Откройте захват или начните запись",
                        "Open a capture or start recording",
                    ));
                }
            });
        if prior
            != (
                self.selected_process.clone(),
                self.selected_endpoint.clone(),
                self.selected_connection,
            )
        {
            self.navigate(View::Connections);
            self.text.clear();
            self.text_request += 1;
        }
    }
    fn export_packets(&mut self) {
        if self.requested_filter.trim() != self.applied_filter.trim() {
            self.error = self
                .t(
                    "Сначала примените или исправьте фильтр",
                    "Apply or correct the filter first",
                )
                .into();
            return;
        }
        let scope = self
            .scoped_packet_indices(false)
            .iter()
            .map(|i| self.session.packets[*i].id)
            .collect::<HashSet<_>>();
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("pcapng", &["pcapng"])
            .add_filter("pcap", &["pcap"])
            .set_file_name("packets.pcapng")
            .save_file()
        {
            let packets = self.session.packets.clone();
            let engine = self.engine.clone();
            let mut opts = self.opts();
            opts.display_filter = self.applied_filter.clone();
            self.launch(move || {
                Job::Saved(
                    export::filtered_packets(engine.as_ref(), &packets, &scope, &opts)
                        .and_then(|packets| deepnet_core::write_capture(&path, &packets))
                        .map(|_| path.display().to_string()),
                )
            });
        }
    }
    fn packet_document(&self, packet: &Packet) -> anyhow::Result<PacketDocument> {
        anyhow::ensure!(
            !packet.transport.fragmented && !packet.transport.truncated,
            "A fragmented or truncated packet cannot be exported as a complete message"
        );
        let connection = self
            .packet_connection(packet.id)
            .and_then(|id| self.session.connection(id));
        if let Some(c) = connection {
            for message in deepnet_core::extract_messages(&self.session, c.id) {
                if message.packet_ids.contains(&packet.id)
                    && let Ok(doc) = PacketDocument::detect(&message.data)
                {
                    return Ok(doc);
                }
            }
            if packet.transport.seq.is_none() {
                let datagrams: Vec<&[u8]> = c
                    .packet_ids
                    .iter()
                    .filter_map(|id| self.session.packet(*id))
                    .filter(|p| {
                        p.src == packet.src
                            && p.src_port == packet.src_port
                            && !p.transport.fragmented
                            && !p.transport.truncated
                    })
                    .map(|p| p.payload())
                    .filter(|b| !b.is_empty())
                    .collect();
                if let Ok(doc) = PacketDocument::from_quic_datagrams(&datagrams) {
                    return Ok(doc);
                }
            }
        }
        if packet.transport.seq.is_some() {
            anyhow::bail!("No complete protocol message covers this packet in the captured stream");
        }
        PacketDocument::detect(packet.payload())
    }
    fn load_packet_editor(&mut self, packet: &Packet) {
        match self.packet_document(packet) {
            Ok(doc) => {
                if let Some(sni) = doc.inspect().sni {
                    self.probe_host = sni;
                }
                self.editor.set(doc);
                self.editor.source_frame_size = Some(packet.data.len());
                self.tab = Tab::Editor;
            }
            Err(e) => {
                self.editor.input = hex::encode(packet.payload());
                self.editor.document = None;
                self.editor.error = e.to_string();
                self.tab = Tab::Editor;
            }
        }
    }
    fn save_payload(&mut self, payload: &[u8]) {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Raw payload", &["bin"])
            .set_file_name("payload.bin")
            .save_file()
        {
            match std::fs::write(&path, payload) {
                Ok(()) => self.notice = path.display().to_string(),
                Err(e) => self.error = e.to_string(),
            }
        }
    }
    fn stream_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    self.stream_filter.is_some(),
                    button(self.t("Фильтровать этот поток", "Filter this stream")),
                )
                .on_hover_text(self.t(
                    "Показать только пакеты этого потока",
                    "Show only packets in this stream",
                ))
                .clicked()
            {
                self.filter_followed_stream();
            }
            egui::ComboBox::from_id_salt("follow_protocol")
                .width(100.)
                .selected_text(&self.follow_protocol)
                .show_ui(ui, |ui| {
                    for p in ["tcp", "udp", "tls", "http", "quic"] {
                        ui.selectable_value(&mut self.follow_protocol, p.into(), p);
                    }
                });
            if ui.add(button(self.t("Показать", "Follow"))).clicked() {
                self.fetch_stream();
            }
            if ui
                .add(button(self.t("Сохранить текст", "Save text")))
                .clicked()
            {
                self.save_text();
            }
            ui.menu_button(self.t("Объекты", "Objects"), |ui| {
                for protocol in ["http", "smb", "tftp", "imf", "dicom"] {
                    if ui.button(protocol).clicked() {
                        if let (Some(engine), Some((source, packets)), Some(destination)) = (
                            self.engine.clone(),
                            self.analysis_input(),
                            rfd::FileDialog::new().pick_folder(),
                        ) {
                            let opts = self.opts();
                            let protocol = protocol.to_owned();
                            self.launch(move || {
                                Job::Saved(
                                    (|| {
                                        if let Some(packets) = packets {
                                            packets.write_pcapng(&source)?;
                                        }
                                        engine.export_objects(
                                            &source,
                                            &protocol,
                                            &destination,
                                            &opts,
                                        )
                                    })()
                                    .map(|_| destination.display().to_string()),
                                )
                            });
                        }
                        ui.close();
                    }
                }
            });
        });
        if self.stream_text.is_empty() {
            if let Some(id) = self.stream_connection {
                egui::ScrollArea::both()
                    .id_salt("stream_preview")
                    .show(ui, |ui| {
                        for chunk in deepnet_core::follow_stream(&self.session, id) {
                            if chunk.gap_before {
                                ui.colored_label(
                                    Color32::from_rgb(202, 145, 50),
                                    self.t("Пропуск в захвате", "Capture gap"),
                                );
                            }
                            ui.label(
                                RichText::new(format!(
                                    "#{}  {}  {} B",
                                    chunk.packet_id,
                                    if chunk.outbound { "TX" } else { "RX" },
                                    chunk.data.len()
                                ))
                                .color(if chunk.outbound {
                                    Color32::from_rgb(60, 150, 170)
                                } else {
                                    Color32::from_rgb(130, 155, 90)
                                }),
                            );
                            ui.monospace(String::from_utf8_lossy(&chunk.data));
                        }
                    });
            } else {
                ui.weak(self.t("Выберите соединение", "Select a connection"));
            }
        } else {
            text_area(ui, &mut self.stream_text, "stream_text");
        }
    }
    fn dpi_view(&mut self, ui: &mut egui::Ui) {
        let Some(id) = self.selected_connection else {
            ui.label(self.t(
                "Выберите соединение или пакет",
                "Select a connection or packet",
            ));
            return;
        };
        let findings = self.current_findings();
        ui.horizontal(|ui| {
            ui.heading(format!("DPI #{}", id));
            if ui
                .add(button(self.t("Проверки соединения", "Connection probes")))
                .clicked()
            {
                self.tab = Tab::Probes;
                self.set_connection_target(id);
            }
        });
        if self.dpi_updating(id) {
            ui.spinner();
        } else if findings.is_empty() {
            ui.label(self.t(
                "В выбранном соединении признаков вмешательства не найдено",
                "No interference evidence in this connection",
            ));
        }
        egui::ScrollArea::vertical()
            .id_salt("connection_dpi")
            .show(ui, |ui| {
                for f in findings.iter() {
                    ui.strong(dpi_name(f.category, self.prefs.language));
                    ui.label(confidence_name(f.confidence, self.prefs.language));
                    ui.label(&f.summary);
                    ui.label(&f.details);
                    ui.horizontal_wrapped(|ui| {
                        for &packet in &f.packet_ids {
                            if ui.small_button(format!("#{packet}")).clicked() {
                                self.select_packet(packet);
                            }
                        }
                    });
                    ui.separator();
                }
            });
    }
    fn statistics(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(self.t("Статистика", "Statistics"));
            if ui.button(self.t("Подробно", "Engine statistics")).clicked()
                && let (Some(e), Some((p, packets))) = (self.engine.clone(), self.analysis_input())
            {
                let o = self.opts();
                self.text_request += 1;
                let request = self.text_request;
                self.launch(move || {
                    Job::Text(
                        request,
                        Tab::Statistics,
                        (|| {
                            if let Some(packets) = packets {
                                packets.write_pcapng(&p)?;
                            }
                            e.statistics(&p, &o)
                        })(),
                    )
                });
            }
        });
        let total: u64 = self
            .session
            .packets
            .iter()
            .map(|p| p.data.len() as u64)
            .sum();
        let duration = self
            .session
            .packets
            .first()
            .zip(self.session.packets.last())
            .map(|(a, b)| (b.timestamp - a.timestamp).max(0.))
            .unwrap_or(0.);
        ui.label(format!("{}  /  {:.3} s", bytes(total), duration));
        let mut protocols: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
        for p in self.session.packets.iter() {
            let e = protocols.entry(&p.protocol).or_default();
            e.0 += 1;
            e.1 += p.data.len() as u64;
        }
        egui::Grid::new("protocol_stats")
            .striped(true)
            .min_col_width(100.)
            .show(ui, |ui| {
                ui.strong(self.t("Протокол", "Protocol"));
                ui.strong(self.t("Пакеты", "Packets"));
                ui.strong(self.t("Размер", "Size"));
                ui.end_row();
                for (name, (count, size)) in protocols {
                    ui.label(name);
                    ui.label(count.to_string());
                    ui.label(bytes(size));
                    ui.end_row();
                }
            });
        if duration > 0. {
            ui.add_space(12.);
            ui.label(self.t("Скорость по времени", "Throughput over time"));
            let (rect, _) = ui
                .allocate_exact_size(egui::vec2(ui.available_width(), 120.), egui::Sense::hover());
            let mut buckets = vec![0u64; 60];
            let start = self.session.packets[0].timestamp;
            for p in self.session.packets.iter() {
                let index = (((p.timestamp - start) / duration * 59.).max(0.) as usize).min(59);
                buckets[index] += p.data.len() as u64;
            }
            let max = buckets.iter().copied().max().unwrap_or(1).max(1) as f32;
            let points: Vec<_> = buckets
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    egui::pos2(
                        rect.left() + rect.width() * i as f32 / 59.,
                        rect.bottom() - rect.height() * (*b as f32) / max,
                    )
                })
                .collect();
            ui.painter().line_segment(
                [rect.left_bottom(), rect.right_bottom()],
                egui::Stroke::new(1_f32, ui.visuals().weak_text_color()),
            );
            ui.painter().add(egui::Shape::line(
                points,
                egui::Stroke::new(2_f32, ui.visuals().hyperlink_color),
            ));
        }
        if !self.text.is_empty() {
            ui.separator();
            text_area(ui, &mut self.text, "stats_text");
        }
    }
    fn save_text(&mut self) {
        if let Some(path) = rfd::FileDialog::new()
            .set_file_name("stream.txt")
            .save_file()
            && let Err(e) = std::fs::write(path, &self.stream_text)
        {
            self.error = e.to_string();
        }
    }
    fn edit_document(&mut self) {
        let result: anyhow::Result<PacketDocument> = (|| {
            let parse_num = |s: &str| -> anyhow::Result<Option<usize>> {
                if s.trim().is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(s.trim().parse()?))
                }
            };
            let doc = self
                .editor
                .document
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Select a message"))?;
            let original = doc.inspect();
            let original_field = |name: &str| {
                original
                    .fields
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("")
            };
            let changed = |value: &str, before: &str| {
                if value != before && !value.is_empty() {
                    Some(value.to_owned())
                } else {
                    None
                }
            };
            let kept = self
                .editor
                .extensions
                .iter()
                .filter(|(_, keep)| *keep)
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            let before_kept = original
                .extensions
                .iter()
                .filter(|id| kept.contains(id))
                .copied()
                .collect::<Vec<_>>();
            let options = EditOptions {
                sni: changed(&self.editor.sni, original.sni.as_deref().unwrap_or("")),
                padding: parse_num(&self.editor.padding)?.filter(|n| *n != original.padding),
                target_size: parse_num(&self.editor.target)?.filter(|n| *n != doc.bytes().len()),
                alpn: changed(&self.editor.alpn, original_field("alpn"))
                    .map(|v| v.split(',').map(|s| s.trim().to_owned()).collect()),
                remove_extensions: self
                    .editor
                    .extensions
                    .iter()
                    .filter(|(_, keep)| !*keep)
                    .map(|(id, _)| *id)
                    .collect(),
                extension_order: if kept != before_kept {
                    Some(kept)
                } else {
                    None
                },
                http_host: changed(&self.editor.host, original_field("host")),
                http_path: changed(&self.editor.http_path, original_field("path")),
                stun_integrity_key: if self.editor.integrity_key.is_empty() {
                    None
                } else {
                    Some(hex::decode(&self.editor.integrity_key)?)
                },
                fields: self
                    .editor
                    .field_values
                    .iter()
                    .filter(|(_, value, before)| value != before)
                    .map(|(key, value, _)| (key.clone(), value.clone()))
                    .collect(),
            };
            doc.edit(&options)
        })();
        match result {
            Ok(doc) => {
                let frame = self.editor.source_frame_size;
                self.editor.set(doc);
                self.editor.source_frame_size = frame;
            }
            Err(e) => self.editor.error = e.to_string(),
        }
    }
    fn save_synthetic(&mut self) {
        if let Some(doc) = &self.editor.document {
            self.save_document(doc.clone(), true);
        }
    }
    fn save_document(&mut self, doc: PacketDocument, capture: bool) {
        let dialog = if capture {
            rfd::FileDialog::new()
                .add_filter("Capture", &["pcapng", "pcap"])
                .set_file_name("synthetic.pcapng")
        } else {
            rfd::FileDialog::new()
                .add_filter("Payload", &["bin"])
                .set_file_name("payload.bin")
        };
        if let Some(path) = dialog.save_file() {
            let engine = self.engine.clone();
            self.launch(move || {
                Job::Saved((|| {
                    if let Some(engine) = engine {
                        export::validate_document(&engine, &doc)?;
                    }
                    if capture {
                        deepnet_core::write_capture(&path, &export::for_document(&doc)?)?;
                    } else {
                        std::fs::write(&path, doc.bytes())?;
                    }
                    Ok(path.display().to_string())
                })())
            });
        }
    }
    fn start_probe(&mut self, kinds: Vec<ProbeKind>) {
        let host = if self.probe_host.trim().is_empty() {
            self.probe_ip.trim().to_owned()
        } else {
            self.probe_host.trim().to_owned()
        };
        if host.is_empty() {
            self.error = self
                .t("Укажите домен или IP", "Enter a domain or IP")
                .into();
            return;
        }
        let ip = if self.probe_ip.trim().is_empty() {
            None
        } else {
            match self.probe_ip.trim().parse() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    self.error = self.t("Некорректный IP", "Invalid IP address").into();
                    return;
                }
            }
        };
        let port = match self.probe_port.trim().parse::<u16>() {
            Ok(port) if port > 0 => port,
            _ => {
                self.error = self
                    .t("Укажите порт от 1 до 65535", "Enter a port from 1 to 65535")
                    .into();
                return;
            }
        };
        self.probe_cancel = Arc::new(AtomicBool::new(false));
        self.probe_running = true;
        self.error.clear();
        let cancel = self.probe_cancel.clone();
        let generation = self.session_generation;
        self.launch(move || {
            let mut log = String::new();
            for kind in kinds {
                if cancel.load(Ordering::Relaxed) {
                    log.push_str("Cancelled\n");
                    break;
                }
                let result = deepnet_engine::run_probe(
                    &ProbeRequest {
                        host: host.clone(),
                        port,
                        ip,
                        kind,
                    },
                    &cancel,
                );
                log.push_str(&format!(
                    "{:?}  {}  {} ms  {} B\n{}\n\n",
                    result.kind,
                    if result.success { "OK" } else { "FAILED" },
                    result.elapsed_ms,
                    result.bytes_received,
                    result.address.map(|a| format!("{a}: ")).unwrap_or_default() + &result.detail
                ));
            }
            Job::Probe(generation, log)
        });
    }
}

fn clipped(ui: &egui::Ui, text: impl ToString) -> egui::Label {
    let mut job = egui::text::LayoutJob::simple(
        text.to_string(),
        egui::FontId::proportional(14.),
        ui.visuals().text_color(),
        f32::INFINITY,
    );
    job.wrap.overflow_character = None;
    egui::Label::new(job).truncate()
}
fn text_area(ui: &mut egui::Ui, text: &mut String, id: &str) {
    egui::ScrollArea::both().id_salt(id).show(ui, |ui| {
        ui.add(
            egui::TextEdit::multiline(text)
                .font(egui::TextStyle::Monospace)
                .desired_width(f32::INFINITY)
                .desired_rows(30),
        );
    });
}
fn dpi_name(c: deepnet_core::DpiCategory, l: Language) -> &'static str {
    use deepnet_core::DpiCategory::*;
    match c {
        IpBlocking => l.text("IP или порт", "IP or port"),
        InjectedReset => l.text("Подозрительный сброс", "Suspicious reset"),
        TransferLimit => l.text("Остановка передачи 8-64 КиБ", "Transfer stop at 8-64 KiB"),
        Shaping => l.text("Ограничение скорости", "Rate limiting"),
        DomainBlocking => l.text("Фильтрация домена", "Domain filtering"),
        DnsTampering => l.text("DNS-вмешательство", "DNS tampering"),
        HttpInjection => l.text("HTTP-вмешательство", "HTTP injection"),
        ProtocolBlocking => l.text("Фильтрация протокола", "Protocol filtering"),
    }
}
fn confidence_name(c: deepnet_core::Confidence, l: Language) -> &'static str {
    use deepnet_core::Confidence::*;
    match c {
        Observation => l.text("Наблюдение", "Observation"),
        Suspected => l.text("Предположение", "Suspected"),
        Strong => l.text("Сильные признаки", "Strong evidence"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn initial_screen_requires_explicit_interface_selection() {
        let app = DeepNet::empty(Preferences::default());
        assert_eq!(app.screen, Screen::Adapters);
        assert!(app.selected_interfaces.is_empty());
        assert!(!app.inspector_open);
    }
    #[test]
    fn successful_import_opens_workspace_and_clears_previous_details() {
        let mut app = DeepNet::empty(Preferences::default());
        app.inspector_open = true;
        app.tx
            .send(Job::Loaded(
                0,
                "fixture.pcapng".into(),
                Ok(("fixture.pcapng".into(), Session::default(), Box::default())),
            ))
            .unwrap();
        app.receive();
        assert_eq!(app.screen, Screen::Workspace);
        assert!(!app.inspector_open);
        assert_eq!(app.capture_label, "fixture.pcapng");
    }
    #[test]
    fn failed_capture_keeps_interface_selection_available() {
        let mut app = DeepNet::empty(Preferences::default());
        app.starting_capture = true;
        app.selected_interfaces.push("loopback".into());
        app.tx
            .send(Job::Capture(0, Err(anyhow::anyhow!("Capture unavailable"))))
            .unwrap();
        app.receive();
        assert!(!app.starting_capture);
        assert_eq!(app.screen, Screen::Adapters);
        assert_eq!(app.selected_interfaces, ["loopback"]);
        assert_eq!(app.error, "Capture unavailable");
    }
    #[test]
    fn packet_selection_opens_packet_tab_in_lower_panel() {
        let mut app = DeepNet::empty(Preferences::default());
        app.tab = Tab::Editor;
        app.select_packet(42);
        assert!(app.inspector_open);
        assert!(app.tab == Tab::Packet);
        assert_eq!(app.selected_packet, Some(42));
    }
    #[test]
    fn old_capture_results_cannot_replace_new_session() {
        let mut app = DeepNet::empty(Preferences::default());
        app.session_generation = 2;
        app.source = Some("new.pcapng".into());
        app.tx
            .send(Job::Loaded(
                1,
                "old.pcapng".into(),
                Ok(("old.pcapng".into(), Session::default(), Box::default())),
            ))
            .unwrap();
        app.receive();
        assert_eq!(app.source, Some("new.pcapng".into()));
    }
    #[test]
    fn old_follow_result_is_discarded_after_navigation() {
        let mut app = DeepNet::empty(Preferences::default());
        app.tab = Tab::Statistics;
        app.text_request = 3;
        app.text = "current stream".into();
        app.tx
            .send(Job::Text(2, Tab::Statistics, Ok("previous stream".into())))
            .unwrap();
        app.receive();
        assert_eq!(app.text, "current stream");
    }
    #[test]
    fn truncated_message_cannot_be_exported_as_complete() {
        let app = DeepNet::empty(Preferences::default());
        let doc = PacketDocument::generate(ProtocolKind::TlsClientHello).unwrap();
        let mut packet = export::for_document(&doc).unwrap().remove(0);
        packet.transport.truncated = true;
        assert!(app.packet_document(&packet).is_err());
    }
    #[test]
    fn invalid_probe_port_does_not_leave_probe_running() {
        let mut app = DeepNet::empty(Preferences::default());
        app.probe_host = "localhost".into();
        app.probe_port = "invalid".into();
        app.start_probe(vec![ProbeKind::Tcp]);
        assert!(!app.probe_running);
        assert_eq!(app.busy, 0);
        assert!(!app.error.is_empty());
    }
}
