//! In-process egui interaction tests and a software renderer for review artifacts.
//! No desktop automation, screen capture, or native input is used.
use super::*;
use egui::{Event, Modifiers, PointerButton, Pos2, Rect, Vec2};
use std::collections::HashMap;

struct UiTest {
    ctx: egui::Context,
    time: f64,
    textures: HashMap<egui::TextureId, egui::ColorImage>,
    size: Vec2,
}
impl UiTest {
    fn new() -> Self {
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        Self {
            ctx,
            time: 0.,
            textures: HashMap::new(),
            size: Vec2::new(1466., 900.),
        }
    }
    fn frame(&mut self, app: &mut DeepNet, events: Vec<Event>) -> egui::FullOutput {
        self.time += 0.05;
        self.ctx.set_zoom_factor(app.prefs.zoom);
        let output = self.ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size / app.prefs.zoom)),
                time: Some(self.time),
                events,
                ..Default::default()
            },
            |ctx| {
                theme::apply(ctx, app.prefs.dark);
                app.draw_ui(ctx);
            },
        );
        for (id, delta) in &output.textures_delta.set {
            let egui::ImageData::Color(image) = &delta.image;
            if let Some([x, y]) = delta.pos {
                let target = self.textures.get_mut(id).unwrap();
                for row in 0..image.height() {
                    let start = (y + row) * target.width() + x;
                    target.pixels[start..start + image.width()].copy_from_slice(
                        &image.pixels[row * image.width()..(row + 1) * image.width()],
                    );
                }
            } else {
                self.textures.insert(*id, (**image).clone());
            }
        }
        output
    }
    fn settle(&mut self, app: &mut DeepNet) -> egui::FullOutput {
        for _ in 0..3 {
            self.frame(app, vec![]);
        }
        self.frame(app, vec![])
    }
    fn click(&mut self, app: &mut DeepNet, point: Pos2) -> egui::FullOutput {
        self.frame(
            app,
            vec![
                Event::PointerMoved(point),
                Event::PointerButton {
                    pos: point,
                    button: PointerButton::Primary,
                    pressed: true,
                    modifiers: Modifiers::NONE,
                },
            ],
        );
        self.frame(
            app,
            vec![Event::PointerButton {
                pos: point,
                button: PointerButton::Primary,
                pressed: false,
                modifiers: Modifiers::NONE,
            }],
        )
    }
    fn cell(&self, id: u64, column: usize) -> Rect {
        self.ctx
            .data(|d| d.get_temp(egui::Id::new(("connection_cell", id, column))))
            .unwrap()
    }
    fn save(&mut self, app: &mut DeepNet, path: &Path) {
        let output = self.settle(app);
        let scale = output.pixels_per_point;
        assert!((self.ctx.content_rect().width() * scale - self.size.x).abs() < 1.);
        let primitives = self.ctx.tessellate(output.shapes, scale);
        let bg = self.ctx.style().visuals.panel_fill.to_array();
        let mut canvas =
            image::RgbaImage::from_pixel(self.size.x as u32, self.size.y as u32, image::Rgba(bg));
        for primitive in primitives {
            let egui::epaint::Primitive::Mesh(mesh) = primitive.primitive else {
                continue;
            };
            let texture = &self.textures[&mesh.texture_id];
            let clip = Rect::from_min_max(
                primitive.clip_rect.min * scale,
                primitive.clip_rect.max * scale,
            );
            for triangle in mesh.indices.as_chunks::<3>().0 {
                let v = [
                    mesh.vertices[triangle[0] as usize],
                    mesh.vertices[triangle[1] as usize],
                    mesh.vertices[triangle[2] as usize],
                ];
                let p = [v[0].pos * scale, v[1].pos * scale, v[2].pos * scale];
                let bounds = Rect::from_min_max(p[0].min(p[1]).min(p[2]), p[0].max(p[1]).max(p[2]))
                    .intersect(clip);
                let cross = |a: Vec2, b: Vec2| a.x * b.y - a.y * b.x;
                let area = cross(p[1] - p[0], p[2] - p[0]);
                if area.abs() < 0.00001 {
                    continue;
                }
                for y in bounds.top().floor().max(0.) as u32
                    ..(bounds.bottom().ceil().max(0.) as u32).min(self.size.y as u32)
                {
                    for x in bounds.left().floor().max(0.) as u32
                        ..(bounds.right().ceil().max(0.) as u32).min(self.size.x as u32)
                    {
                        let point = Pos2::new(x as f32 + 0.5, y as f32 + 0.5);
                        let w = [
                            cross(p[1] - point, p[2] - point) / area,
                            cross(p[2] - point, p[0] - point) / area,
                            cross(p[0] - point, p[1] - point) / area,
                        ];
                        if w.iter().any(|a| *a < -0.00001) {
                            continue;
                        }
                        let uv = v[0].uv.to_vec2() * w[0]
                            + v[1].uv.to_vec2() * w[1]
                            + v[2].uv.to_vec2() * w[2];
                        let tx = uv.x * texture.width() as f32 - 0.5;
                        let ty = uv.y * texture.height() as f32 - 0.5;
                        let sample = |x: i32, y: i32| {
                            texture.pixels[y.clamp(0, texture.height() as i32 - 1) as usize
                                * texture.width()
                                + x.clamp(0, texture.width() as i32 - 1) as usize]
                                .to_array()
                        };
                        let sx = tx.floor() as i32;
                        let sy = ty.floor() as i32;
                        let fx = tx - tx.floor();
                        let fy = ty - ty.floor();
                        let samples = [
                            sample(sx, sy),
                            sample(sx + 1, sy),
                            sample(sx, sy + 1),
                            sample(sx + 1, sy + 1),
                        ];
                        let weights = [
                            (1. - fx) * (1. - fy),
                            fx * (1. - fy),
                            (1. - fx) * fy,
                            fx * fy,
                        ];
                        let mut color = [0.; 4];
                        for k in 0..4 {
                            let tex = (0..4)
                                .map(|i| samples[i][k] as f32 * weights[i])
                                .sum::<f32>()
                                / 255.;
                            let vertex = (0..3)
                                .map(|i| v[i].color.to_array()[k] as f32 * w[i])
                                .sum::<f32>();
                            color[k] = vertex * tex;
                        }
                        let target = canvas.get_pixel_mut(x, y);
                        for k in 0..3 {
                            target[k] = (color[k] + target[k] as f32 * (1. - color[3] / 255.))
                                .clamp(0., 255.)
                                .round() as u8;
                        }
                        target[3] = 255;
                    }
                }
            }
        }
        canvas.save(path).unwrap();
    }
}

fn fixture() -> DeepNet {
    let mut packets = Vec::new();
    for (i, kind) in [
        ProtocolKind::TlsClientHello,
        ProtocolKind::QuicInitial,
        ProtocolKind::Stun,
        ProtocolKind::Http,
        ProtocolKind::DtlsClientHello,
    ]
    .into_iter()
    .enumerate()
    {
        let doc = PacketDocument::generate(kind).unwrap();
        let mut packet = export::for_document(&doc).unwrap().remove(0);
        packet.id = i as u64 + 1;
        packet.timestamp = i as f64;
        packet.process = Some(deepnet_core::ProcessInfo {
            pid: 4242,
            name: "synthetic-fixture.exe".into(),
            ..Default::default()
        });
        packets.push(packet);
    }
    let mut app = DeepNet::empty(Preferences::default());
    app.screen = Screen::Workspace;
    app.capture_label = "synthetic.pcapng".into();
    app.session = Session::index_packets(packets, &[]);
    app
}

// Run with cargo test --release -p deepnet-app large_capture_timings -- --ignored --nocapture
#[test]
#[ignore = "manual release timing, no native window or network"]
fn large_capture_timings() {
    let template = export::synthetic(&[0x41; 512], false).unwrap().remove(0);
    for flows in [5000, 1] {
        let mut app = DeepNet::empty(Preferences::default());
        app.screen = Screen::Workspace;
        app.view = View::Packets;
        let mut ui = UiTest::new();
        let mut index = deepnet_core::SessionIndex::new(&[]);
        let batch = |start: usize, n: usize| {
            (start..start + n)
                .map(|i| {
                    let mut p = template.clone();
                    p.id = i as u64 + 1;
                    p.timestamp = i as f64 / 10000.;
                    p.src_port = Some(40000 + (i % flows) as u16);
                    p.transport.seq = Some((i / flows * 512) as u32 + 1);
                    p
                })
                .collect::<Vec<_>>()
        };
        index.append(&mut app.session, batch(0, 100000));
        app.session_index = Some(index);
        ui.settle(&mut app);
        let elapsed = |start: Instant| start.elapsed().as_secs_f64() * 1000.;
        let start = Instant::now();
        let frozen = std::hint::black_box(app.session.packets.clone());
        println!("snapshot ms: {:.3}", elapsed(start));
        drop(frozen);
        let mut selections = Vec::new();
        let mut frames = Vec::new();
        for i in 0..15 {
            app.receive();
            let start = Instant::now();
            app.select_packet(100000 - i);
            selections.push(elapsed(start));
            let start = Instant::now();
            let count = app.session.packets.len();
            app.session_index
                .as_mut()
                .unwrap()
                .append(&mut app.session, batch(count, 64));
            std::hint::black_box(ui.frame(&mut app, vec![]));
            frames.push(elapsed(start));
        }
        let first = selections[0];
        selections.sort_by(f64::total_cmp);
        frames.sort_by(f64::total_cmp);
        println!(
            "{flows} flows, 100k packets, ms: first selection {first:.3}, median selection {:.3}, median incremental frame {:.3}",
            selections[7], frames[7]
        );
    }
}

#[test]
fn expanded_process_only_lays_out_visible_destinations_and_keeps_selection() {
    let mut app = DeepNet::empty(Preferences::default());
    app.screen = Screen::Workspace;
    let template = export::synthetic(b"frame", true).unwrap().remove(0);
    let packets = (1..=5000)
        .map(|id| {
            let mut p = template.clone();
            p.id = id;
            p.dst_port = Some(10000 + id as u16);
            p
        })
        .collect();
    app.session = Session::index_packets(packets, &[]);
    app.session_index = Some(SessionIndex::for_stored_session(&app.session));
    app.selected_process = Some("unknown".into());
    let mut ui = UiTest::new();
    ui.settle(&mut app);
    let row = |ui: &UiTest, ep: &str| {
        ui.ctx
            .data(|d| d.get_temp::<Rect>(egui::Id::new(("process_endpoint", ep))))
    };
    let first = row(&ui, "198.51.100.1:10001").unwrap();
    let second = row(&ui, "198.51.100.1:10002").unwrap();
    assert_eq!(second.top() - first.top(), theme::CONTROL + theme::GAP);
    assert!(row(&ui, "198.51.100.1:15000").is_none());
    ui.click(&mut app, second.center());
    assert_eq!(app.selected_endpoint.as_deref(), Some("198.51.100.1:10002"));
    assert_eq!(app.visible_connection_indices().as_slice(), [1]);
}

#[test]
fn large_dpi_job_is_shared_across_clicks_and_scoped_to_its_session() {
    let mut app = DeepNet::empty(Preferences::default());
    let template = export::synthetic(&[65; 20], false).unwrap().remove(0);
    let packets = (1..=4096)
        .map(|id| {
            let mut p = template.clone();
            p.id = id;
            p.timestamp = id as f64 / 1000.;
            p.transport.seq = Some(id as u32 * 20);
            p
        })
        .collect();
    let mut index = SessionIndex::default();
    index.append(&mut app.session, packets);
    app.session_index = Some(index);
    app.select_packet(4096);
    app.select_packet(200);
    assert_eq!(app.dpi_pending, Some(1));
    assert_eq!(app.busy, 1);
    assert!(app.dpi_updating(1));
    let job = app.rx.recv_timeout(Duration::from_secs(5)).unwrap();
    app.tx.send(job).unwrap();
    app.receive();
    assert_eq!(app.dpi_pending, None);
    assert!(!app.dpi_updating(1));
    let mut packet = template;
    packet.id = 4097;
    app.session_index
        .as_mut()
        .unwrap()
        .append(&mut app.session, vec![packet]);
    app.dpi_last_run = None;
    app.select_packet(4097);
    assert!(app.dpi_updating(1));
    app.session_generation += 1;
    app.reset_selection();
    let job = app.rx.recv_timeout(Duration::from_secs(5)).unwrap();
    app.tx.send(job).unwrap();
    app.receive();
    assert!(app.dpi_cache.is_empty());
}

#[test]
fn double_click_opens_connection_from_every_cell_including_dpi_and_blank_space() {
    for column in 0..9 {
        let mut app = fixture();
        let mut ui = UiTest::new();
        ui.settle(&mut app);
        let rect = ui.cell(1, column);
        let point = if column == 8 {
            egui::pos2(rect.left() + 25., rect.center().y)
        } else {
            rect.center()
        };
        ui.click(&mut app, point);
        ui.click(&mut app, point);
        assert_eq!(app.view, View::Connection(1), "column {column}");
        assert_eq!(app.connection_tabs, [1]);
    }
}

#[test]
fn dpi_results_survive_navigation_and_refresh_only_the_changed_connection() {
    let mut app = fixture();
    app.selected_connection = Some(1);
    app.current_findings();
    app.selected_connection = Some(2);
    app.current_findings();
    app.open_connection(1);
    app.navigate(View::Connections);
    assert_eq!(app.dpi_cache.len(), 2);
    assert!(app.dpi_cache.contains_key(&1));
    assert!(app.dpi_cache.contains_key(&2));
    let packet = app.session.connections[0].packet_ids[0];
    app.session.connections[0].packet_ids.push(packet);
    app.selected_connection = Some(1);
    app.current_findings();
    assert_eq!(app.dpi_cache[&1].0, 2);
    assert_eq!(app.dpi_cache[&2].0, 1);
    app.reset_selection();
    assert!(app.dpi_cache.is_empty());
}

#[test]
fn dpi_buttons_keep_checked_status_visible_on_both_rows() {
    let mut app = fixture();
    let mut ui = UiTest::new();
    ui.settle(&mut app);
    let cell = ui.cell(1, 8);
    ui.click(&mut app, egui::pos2(cell.left() + 25., cell.center().y));
    let cell = ui.cell(2, 8);
    ui.click(&mut app, egui::pos2(cell.left() + 25., cell.center().y));
    assert_eq!(app.dpi_cache.len(), 2);
    let output = ui.settle(&mut app);
    fn texts(shape: &egui::epaint::Shape, output: &mut Vec<String>) {
        match shape {
            egui::epaint::Shape::Text(text) => output.push(text.galley.text().into()),
            egui::epaint::Shape::Vec(children) => {
                for child in children {
                    texts(child, output);
                }
            }
            _ => {}
        }
    }
    let mut labels = Vec::new();
    for shape in &output.shapes {
        texts(&shape.shape, &mut labels);
    }
    assert_eq!(
        labels
            .iter()
            .filter(|s| s.as_str() == "Нет признаков")
            .count(),
        2,
        "{labels:?}"
    );
}

#[test]
fn settings_fit_viewport_at_normal_and_enlarged_sizes_without_width_growth() {
    for (size, zoom) in [
        (Vec2::new(1466., 900.), 1.),
        (Vec2::new(1466., 900.), 1.5),
        (Vec2::new(1466., 900.), 2.),
        (Vec2::new(1000., 650.), 2.),
    ] {
        let mut app = fixture();
        app.prefs.zoom = zoom;
        app.settings = true;
        app.settings_draft = Some(settings::SettingsDraft::new(&app.prefs));
        app.settings_draft.as_mut().unwrap().section = settings::Section::Capture;
        let mut ui = UiTest::new();
        ui.size = size;
        ui.settle(&mut app);
        let bounds = ui
            .ctx
            .data(|d| d.get_temp::<Rect>(egui::Id::new("settings_bounds")))
            .unwrap();
        assert!(
            ui.ctx.content_rect().contains_rect(bounds),
            "{size:?} {zoom}: {bounds:?}"
        );
        for _ in 0..15 {
            ui.frame(&mut app, vec![]);
        }
        let after = ui
            .ctx
            .data(|d| d.get_temp::<Rect>(egui::Id::new("settings_bounds")))
            .unwrap();
        assert!(
            (bounds.width() - after.width()).abs() < 1.,
            "settings grew: {bounds:?} -> {after:?}"
        );
    }
}

#[test]
fn settings_block_clicks_from_opening_the_connection_behind_the_window() {
    let mut app = fixture();
    app.settings = true;
    let mut ui = UiTest::new();
    ui.settle(&mut app);
    let bounds = ui
        .ctx
        .data(|d| d.get_temp::<Rect>(egui::Id::new("settings_bounds")))
        .unwrap();
    let cell = ui.cell(2, 2);
    let point = cell.intersect(bounds).center();
    assert!(bounds.contains(point));
    ui.click(&mut app, point);
    ui.click(&mut app, point);
    assert_eq!(app.view, View::Connections);
    assert!(app.connection_tabs.is_empty());
}

#[test]
fn evaluated_packet_colors_match_wireshark_rule_priority_and_survive_session_save() {
    let mut syn = export::synthetic(b"x", false).unwrap().remove(0);
    syn.data.truncate(40);
    syn.data[2..4].copy_from_slice(&40u16.to_be_bytes());
    syn.data[33] = 2;
    syn = Packet::from_bytes(1, 0., 0, 101, syn.data);
    let mut udp = export::synthetic(b"datagram", true).unwrap().remove(0);
    udp.id = 2;
    let file = tempfile::Builder::new()
        .suffix(".pcapng")
        .tempfile()
        .unwrap();
    deepnet_core::write_capture(file.path(), &[syn, udp]).unwrap();
    let engine = Engine::discover().unwrap();
    let packets = engine
        .analyze(file.path(), &AnalysisOptions::default())
        .unwrap();
    assert_eq!(packets[0].color.unwrap().background, [160, 160, 160]);
    assert_eq!(packets[1].color.unwrap().background, [218, 238, 255]);
    let stream =
        deepnet_engine::LiveDissector::start(&engine, &AnalysisOptions::default(), || {}).unwrap();
    stream.push(packets.clone()).unwrap();
    for packet in &packets {
        let summary = stream
            .events
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(summary.color, packet.color);
    }
    let session = Session::index_packets(packets, &[]);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("colors.deepnet");
    SessionStore::save(&path, &session).unwrap();
    let loaded = SessionStore::load(path).unwrap();
    assert_eq!(loaded.packets[0].color, session.packets[0].color);
}

#[test]
#[ignore = "Renders review artifacts from actual egui meshes without desktop automation"]
fn render_review() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../artifacts/review-v6");
    std::fs::create_dir_all(&root).unwrap();
    let engine = Engine::discover().unwrap();
    let mut app = fixture();
    let capture = tempfile::Builder::new()
        .suffix(".pcapng")
        .tempfile()
        .unwrap();
    app.session.packets.write_pcapng(capture.path()).unwrap();
    for (packet, summary) in app.session.packets.iter_mut().zip(
        engine
            .analyze(capture.path(), &AnalysisOptions::default())
            .unwrap(),
    ) {
        packet.protocol = summary.protocol;
        packet.info = summary.info;
        packet.color = summary.color;
        packet.server_names = summary.server_names;
    }
    app.session.refresh_server_names();
    for (c, state) in app.session.connections.iter_mut().zip([
        "Active",
        "Closed",
        "Reset",
        "SYN sent",
        "Established",
    ]) {
        c.state = state.into();
    }
    for (dark, zoom, suffix) in [(true, 1., "dark"), (false, 1.5, "light-150")] {
        app.prefs.dark = Some(dark);
        app.prefs.zoom = zoom;
        app.view = View::Connections;
        app.settings = false;
        app.inspector_open = false;
        app.selected_connection = Some(1);
        app.current_findings();
        app.selected_connection = Some(3);
        app.current_findings();
        app.selected_connection = None;
        let mut ui = UiTest::new();
        ui.save(&mut app, &root.join(format!("connections-{suffix}.png")));
        app.navigate(View::Packets);
        ui.save(&mut app, &root.join(format!("packets-{suffix}.png")));
        app.selected_packet = Some(1);
        app.selected_connection = Some(1);
        app.detail = engine
            .detail(capture.path(), 1, &AnalysisOptions::default())
            .unwrap();
        app.inspector_open = true;
        app.tab = Tab::Packet;
        if dark {
            ui.save(&mut app, &root.join("inspector-collapsed-dark.png"));
        }
        fn sni_offset(nodes: &[ProtocolNode]) -> Option<usize> {
            nodes.iter().find_map(|node| {
                if node.name.eq("tls.handshake.extensions_server_name") {
                    node.offset
                } else {
                    sni_offset(&node.children)
                }
            })
        }
        std::fs::write(
            root.join("protocol-tree.json"),
            serde_json::to_string_pretty(&app.detail).unwrap(),
        )
        .unwrap();
        app.select_inspector_byte(
            sni_offset(&app.detail).unwrap(),
            app.session.packets[0].data.len(),
        );
        ui.save(&mut app, &root.join(format!("inspector-{suffix}.png")));
        let maximize: Rect = ui
            .ctx
            .data(|d| d.get_temp(egui::Id::new("inspector_maximize")))
            .unwrap();
        ui.click(&mut app, maximize.center());
        ui.save(
            &mut app,
            &root.join(format!("inspector-expanded-{suffix}.png")),
        );
        app.inspector.maximized = false;
        app.inspector_open = false;
    }
    app.prefs.dark = Some(true);
    app.prefs.zoom = 1.;
    app.inspector_open = true;
    app.inspector.maximized = true;
    app.inspector.clear_packet();
    app.select_inspector_byte(66, app.session.packets[0].data.len());
    let mut ui = UiTest::new();
    ui.size = Vec2::new(1000., 650.);
    ui.save(&mut app, &root.join("inspector-narrow-dark.png"));
}

#[test]
fn sni_is_available_for_tls_quic_dtls_and_survives_live_updates_and_save() {
    let app = fixture();
    let file = tempfile::Builder::new()
        .suffix(".pcapng")
        .tempfile()
        .unwrap();
    app.session.packets.write_pcapng(file.path()).unwrap();
    let engine = Engine::discover().unwrap();
    let packets = engine
        .analyze(file.path(), &AnalysisOptions::default())
        .unwrap();
    for (index, packet) in packets.iter().enumerate() {
        assert_eq!(
            packet.server_names,
            if [0, 1, 4].contains(&index) {
                vec!["example.com"]
            } else {
                vec![]
            },
            "packet {index} {}",
            packet.protocol
        );
    }
    let stream =
        deepnet_engine::LiveDissector::start(&engine, &AnalysisOptions::default(), || {}).unwrap();
    let raw = deepnet_core::read_capture(file.path()).unwrap();
    let mut live = Session::default();
    let mut index = deepnet_core::SessionIndex::new(&[]);
    index.append(&mut live, raw.clone());
    stream.push(raw).unwrap();
    for packet in &packets {
        let summary = stream
            .events
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(summary.server_names, packet.server_names);
        index.update_server_names(&mut live, summary.id, summary.server_names);
    }
    let session = Session::index_packets(packets, &[]);
    for (expected, actual) in session.connections.iter().zip(&live.connections) {
        assert_eq!(expected.server_names, actual.server_names);
    }
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("sni.deepnet");
    SessionStore::save(&path, &live).unwrap();
    assert_eq!(
        SessionStore::load(path).unwrap().connections[0].server_names,
        ["example.com"]
    );
}

#[test]
fn inspector_remembers_nested_protocol_fields_when_packet_layout_changes() {
    let mut app = fixture();
    app.view = View::Packets;
    app.select_packet(1);
    let mut ui = UiTest::new();
    let protocol = ProtocolNode {
        name: "tcp".into(),
        value: "TCP, Src Port: 443".into(),
        children: vec![ProtocolNode {
            name: "tcp.flags".into(),
            children: vec![ProtocolNode {
                name: "tcp.flags.syn".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    app.detail = vec![protocol.clone()];
    let row = |ui: &UiTest, id: u64, path: Vec<usize>| -> Option<Rect> {
        ui.ctx
            .data(|d| d.get_temp(egui::Id::new(("packet_field", id, path))))
    };
    ui.settle(&mut app);
    assert!(row(&ui, 1, vec![0, 0]).is_none());
    for (depth, path) in [vec![0], vec![0, 0]].into_iter().enumerate() {
        let rect = row(&ui, 1, path).unwrap();
        assert!(rect.height() <= 20.);
        ui.click(
            &mut app,
            rect.left_center() + egui::vec2(8. + depth as f32 * 15., 0.),
        );
        ui.settle(&mut app);
    }
    assert!(row(&ui, 1, vec![0, 0, 0]).is_some());
    app.select_packet(2);
    app.detail = vec![
        ProtocolNode {
            name: "ip".into(),
            children: vec![ProtocolNode::default()],
            ..Default::default()
        },
        protocol,
    ];
    app.detail[1].value = "TCP, Src Port: 50000".into();
    ui.settle(&mut app);
    assert!(row(&ui, 2, vec![0, 0]).is_none());
    assert!(row(&ui, 2, vec![1, 0, 0]).is_some());
}

#[test]
fn inspector_hex_ascii_and_structure_share_selection_and_copy_only_the_field() {
    let mut app = fixture();
    app.view = View::Packets;
    app.select_packet(1);
    app.detail = vec![ProtocolNode {
        name: "Frame".into(),
        offset: Some(0),
        length: Some(183),
        children: vec![ProtocolNode {
            name: "Handshake".into(),
            offset: Some(40),
            length: Some(140),
            children: vec![ProtocolNode {
                name: "Server name".into(),
                value: "Server name: example.com".into(),
                offset: Some(64),
                length: Some(8),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    }];
    let handshake = app.detail[0].children.remove(0);
    app.detail[0].children = (0..40)
        .map(|i| ProtocolNode {
            name: format!("Metadata {i}"),
            ..Default::default()
        })
        .collect();
    app.detail[0].children.push(handshake);
    let mut ui = UiTest::new();
    ui.settle(&mut app);
    let rect: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new(("packet_byte", true, 66usize))))
        .unwrap();
    ui.click(&mut app, rect.center());
    assert_eq!(app.byte_selection, Some((64, 8)));
    ui.settle(&mut app);
    let field: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new(("packet_field", 1u64, vec![0usize, 40, 0]))))
        .unwrap();
    let viewport: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("structure_viewport")))
        .unwrap();
    assert!(
        field.top() >= viewport.top() && field.bottom() <= viewport.bottom(),
        "{field:?} {viewport:?}"
    );
    ui.click(&mut app, field.center());
    assert_eq!(app.byte_selection, Some((64, 8)));
    let copy: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("copy_packet_field")))
        .unwrap();
    let output = ui.click(&mut app, copy.center());
    assert!(output.platform_output.commands.iter().any(
        |c| matches!(c, egui::OutputCommand::CopyText(text) if text == "Server name: example.com")
    ));
    let maximize: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("inspector_maximize")))
        .unwrap();
    ui.click(&mut app, maximize.center());
    ui.settle(&mut app);
    let field: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new(("packet_field", 1u64, vec![0usize, 40, 0]))))
        .unwrap();
    let viewport: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("structure_viewport")))
        .unwrap();
    assert!(
        field.top() >= viewport.top() && field.bottom() <= viewport.bottom(),
        "expanded: {field:?} {viewport:?}"
    );
    app.detail[0].children.push(ProtocolNode {
        name: "Tail field".into(),
        offset: Some(150),
        length: Some(4),
        ..Default::default()
    });
    app.prefs.zoom = 1.5;
    ui.settle(&mut app);
    app.select_inspector_byte(150, app.session.packets[0].data.len());
    ui.settle(&mut app);
    let byte: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new(("packet_byte", false, 150usize))))
        .unwrap();
    let bytes: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("bytes_viewport")))
        .unwrap();
    assert!(
        byte.top() >= bytes.top() && byte.bottom() <= bytes.bottom(),
        "{byte:?} {bytes:?}"
    );
    app.select_packet(2);
    assert_eq!(app.byte_selection, None);
}

#[test]
fn inspector_can_expand_and_restore_without_losing_the_selected_packet() {
    let mut app = fixture();
    app.view = View::Packets;
    app.select_packet(1);
    app.prefs.zoom = 1.5;
    let mut ui = UiTest::new();
    ui.settle(&mut app);
    let initial: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("inspector_bounds")))
        .unwrap();
    let expand: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("inspector_maximize")))
        .unwrap();
    ui.click(&mut app, expand.center());
    ui.settle(&mut app);
    let expanded: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("inspector_bounds")))
        .unwrap();
    assert!(expanded.height() > initial.height());
    assert!(
        expanded.height() >= 300.,
        "Expanded content too small at 150%: {expanded:?}"
    );
    let restore: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("inspector_maximize")))
        .unwrap();
    ui.click(&mut app, restore.center());
    ui.settle(&mut app);
    let restored: Rect = ui
        .ctx
        .data(|d| d.get_temp(egui::Id::new("inspector_bounds")))
        .unwrap();
    assert!((initial.height() - restored.height()).abs() < 1.);
    assert_eq!(app.selected_packet, Some(1));
}
