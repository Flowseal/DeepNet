use super::*;

impl DeepNet {
    pub(super) fn navigate(&mut self, view: View) {
        self.connection_click = None;
        self.view = view;
        if view != View::Connections {
            self.warm_details();
        }
        self.selected_packet = None;
        self.detail.clear();
        self.inspector.clear_packet();
        self.byte_selection = None;
        self.selected_connection = if let View::Connection(id) = view {
            Some(id)
        } else {
            None
        };
    }
    pub(super) fn open_connection(&mut self, id: u64) {
        if self.session.connection(id).is_none() {
            return;
        }
        if !self.connection_tabs.contains(&id) {
            self.connection_tabs.push(id);
        }
        self.navigate(View::Connection(id));
        self.inspector_open = false;
        self.set_connection_target(id);
    }
    fn close_connection(&mut self, id: u64) {
        let position = self
            .connection_tabs
            .iter()
            .position(|v| *v == id)
            .unwrap_or(0);
        self.connection_tabs.retain(|v| *v != id);
        if self.view == View::Connection(id) {
            let next = self
                .connection_tabs
                .get(position.saturating_sub(1))
                .copied();
            self.navigate(next.map(View::Connection).unwrap_or(View::Connections));
        }
    }
    pub(super) fn set_connection_target(&mut self, id: u64) {
        if let Some(c) = self.session.connection(id) {
            self.probe_ip = c.remote.ip.to_string();
            self.probe_port = c.remote.port.to_string();
            self.probe_host = c.server_names.first().cloned().unwrap_or_default();
        }
    }
    pub(super) fn packet_connection(&self, packet: u64) -> Option<u64> {
        let owner = self
            .session
            .packet(packet)
            .and_then(|p| p.process.as_ref())
            .map(deepnet_core::ProcessKey::from);
        self.packet_owners(packet)
            .min_by_key(|c| {
                (
                    self.view != View::Connection(c.id),
                    owner.is_some()
                        && c.process.as_ref().map(deepnet_core::ProcessKey::from) != owner,
                    c.id,
                )
            })
            .map(|c| c.id)
    }
    pub(super) fn dpi_updating(&self, id: u64) -> bool {
        self.session.connection(id).is_some_and(|connection| {
            self.dpi_cache
                .get(&id)
                .is_none_or(|(count, _)| *count != connection.packet_ids.len())
        })
    }

    pub(super) fn current_findings(&mut self) -> Findings {
        let Some(id) = self.selected_connection else {
            return Findings::default();
        };
        let Some(connection) = self.session.connection(id) else {
            return Findings::default();
        };
        let count = connection.packet_ids.len();
        if let Some((cached_count, findings)) = self.dpi_cache.get(&id)
            && *cached_count == count
        {
            return findings.clone();
        }
        if count <= 2048 {
            let findings: Findings = connection.analyze(&self.session.packets).into();
            self.dpi_cache.insert(id, (count, findings.clone()));
            return findings;
        }
        // Never start a second scan while the first is running. During continuous
        // traffic, coalesce changes and keep the last completed result available.
        let previous = self
            .dpi_cache
            .get(&id)
            .map(|(_, f)| f.clone())
            .unwrap_or_default();
        if self.dpi_pending.is_none() {
            let interval = Duration::from_millis(350);
            if let Some((last, started)) = self.dpi_last_run
                && last == id
                && started.elapsed() < interval
            {
                if let Some(ctx) = &self.wake {
                    ctx.request_repaint_after(interval.saturating_sub(started.elapsed()));
                }
                return previous;
            }
            self.dpi_pending = Some(id);
            self.dpi_invalidated = false;
            self.dpi_last_run = Some((id, Instant::now()));
            let connection = connection.clone();
            let packets = self.session.packets.clone();
            let generation = self.session_generation;
            self.launch(move || {
                Job::Dpi(generation, id, count, connection.analyze(&packets).into())
            });
        }
        previous
    }
    pub(super) fn workspace(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("filter_v3")
            .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 8)))
            .show(ctx, |ui| self.filter_bar(ui));
        let full_inspector = self.inspector_open && self.inspector.maximized;
        self.details_panel(ctx);
        if full_inspector {
            return;
        }
        let rail = self
            .rail_override
            .unwrap_or(ctx.content_rect().width() >= 1000.);
        if rail {
            egui::SidePanel::left("processes_v3")
                .default_width(236.)
                .width_range(210.0..=360.0)
                .frame(
                    egui::Frame::new()
                        .fill(ctx.style().visuals.panel_fill)
                        .inner_margin(12),
                )
                .show(ctx, |ui| self.processes(ui));
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 8)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let pending = self.requested_filter.trim() != self.applied_filter.trim();
                    let visible = if self.view == View::Connections {
                        !self.visible_connection_indices().is_empty()
                    } else {
                        !self.packet_indices().is_empty()
                    };
                    if ui.add_enabled(!pending && visible,
                        button(self.t("Фильтровать видимое", "Filter visible")).min_size(egui::vec2(176., 32.)))
                        .on_hover_text(self.t("Скрыть видимые адреса назначения и порты, сохранив текущий фильтр", "Exclude visible destination addresses and ports while keeping the current filter"))
                        .clicked() { self.filter_visible(); }
                    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 32.), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                egui::ScrollArea::horizontal()
                    .id_salt("workspace_tabs_v3")
                    .max_width(ui.available_width())
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if !rail {
                                if ui.add(button(self.t("Процессы", "Processes"))).clicked()
                                {
                                    self.rail_override = Some(true);
                                }
                                ui.separator();
                            }
                            if ui
                                .selectable_label(
                                    self.view == View::Connections,
                                    self.t("Соединения", "Connections"),
                                )
                                .clicked()
                            {
                                self.navigate(View::Connections);
                            }
                            if ui
                                .selectable_label(
                                    self.view == View::Packets,
                                    self.t("Все пакеты", "All packets"),
                                )
                                .clicked()
                            {
                                self.navigate(View::Packets);
                            }
                            for id in self.connection_tabs.clone() {
                                let active = self.view == View::Connection(id);
                                egui::Frame::new()
                                    .fill(if active {
                                        ui.visuals().selection.bg_fill
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .corner_radius(4)
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .add(button(format!("#{id}")).selected(active))
                                                .clicked()
                                            {
                                                self.navigate(View::Connection(id));
                                                self.set_connection_target(id);
                                            }
                                            if close_button(
                                                ui,
                                                self.t("Закрыть вкладку", "Close tab"),
                                            )
                                            .clicked()
                                            {
                                                self.close_connection(id);
                                            }
                                        });
                                    });
                            }
                        });
                    });
                    });
                });
                });
                ui.add_space(8.);
                egui::ScrollArea::horizontal()
                    .id_salt("workspace_table_horizontal_v3")
                    .show(ui, |ui| {
                        ui.set_min_width(760.);
                        match self.view {
                            View::Connections => self.connections(ui),
                            _ => self.packets(ui),
                        }
                    });
            });
    }
    pub(super) fn connections(&mut self, ui: &mut egui::Ui) {
        let ids = self.visible_connection_indices();
        let mut select = None;
        let mut open = None;
        let mut follow = None;
        let mut filter = None;
        let mut clicked_row = None;
        let row_context = ui.ctx().clone();
        let row_layer = ui.layer_id();
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 24.;
            ui.spacing_mut().button_padding = egui::vec2(8., 2.);
            ui.spacing_mut().item_spacing.y = 4.;
            ui.style_mut().interaction.selectable_labels = false;
            let reset = theme::width_changed(ui, "connection_columns_v5");
            let height = ui.available_height();
            let table = TableBuilder::new(ui)
                .id_salt("connections_table_v5")
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .auto_shrink([false, false])
                .min_scrolled_height(0.)
                .max_scroll_height((height - 36.).max(0.))
                .column(Column::initial(45.).at_least(40.))
                .column(Column::initial(65.).at_least(55.))
                .column(Column::initial(175.).at_least(145.).at_most(500.))
                .column(Column::initial(170.).at_least(100.))
                .column(Column::initial(75.).at_least(65.))
                .column(Column::initial(100.).at_least(85.))
                .column(Column::initial(70.).at_least(65.))
                .column(Column::initial(65.).at_least(60.))
                .column(Column::remainder().at_least(120.));
            if reset {
                table.reset();
            }
            table
                .header(32., |mut header| {
                    for title in [
                        "ID",
                        self.prefs.language.text("Лок. порт", "Local port"),
                        self.prefs.language.text("Назначение", "Destination"),
                        "SNI",
                        self.prefs.language.text("Протокол", "Protocol"),
                        self.prefs.language.text("Состояние", "State"),
                        self.prefs.language.text("Принято", "Received"),
                        self.prefs.language.text("Старт, с", "Start, s"),
                        "DPI",
                    ] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(28., ids.len(), |mut row| {
                        let c = &self.session.connections[ids[row.index()]];
                        row.set_selected(self.selected_connection == Some(c.id));
                        let colors = theme::connection_colors(
                            &row_context.style().visuals,
                            &c.state,
                            self.selected_connection == Some(c.id),
                        );
                        let mut hit_rect = egui::Rect::NOTHING;
                        for (column, value) in [
                            c.id.to_string(),
                            c.local.port.to_string(),
                            c.remote.to_string(),
                            c.server_names.join(", "),
                            c.protocol.clone(),
                            connection_state(&c.state, self.prefs.language).into(),
                            bytes(c.bytes_received),
                            format!(
                                "{:.2}",
                                c.started_at
                                    - self
                                        .session
                                        .packets
                                        .first()
                                        .map_or(c.started_at, |p| p.timestamp)
                            ),
                        ]
                        .into_iter()
                        .enumerate()
                        {
                            row.col(|ui| {
                                hit_rect = hit_rect.union(ui.max_rect().intersect(ui.clip_rect()));
                                theme::paint_cell(ui, colors);
                                #[cfg(test)]
                                ui.ctx().data_mut(|d| {
                                    d.insert_temp(
                                        egui::Id::new(("connection_cell", c.id, column)),
                                        ui.max_rect(),
                                    )
                                });
                                let _ = column;
                                ui.add(clipped(ui, &value)).on_hover_text(&value);
                            });
                        }
                        row.col(|ui| {
                            hit_rect = hit_rect.union(ui.max_rect().intersect(ui.clip_rect()));
                            theme::paint_cell(ui, colors);
                            #[cfg(test)]
                            ui.ctx().data_mut(|d| {
                                d.insert_temp(
                                    egui::Id::new(("connection_cell", c.id, 8usize)),
                                    ui.max_rect(),
                                )
                            });
                            let label = if self.dpi_pending == Some(c.id) {
                                self.prefs.language.text("Проверка", "Checking").to_owned()
                            } else {
                                self.dpi_cache
                                    .get(&c.id)
                                    .map(|(count, f)| {
                                        if *count != c.packet_ids.len() {
                                            return self
                                                .prefs
                                                .language
                                                .text("Обновить", "Refresh")
                                                .to_owned();
                                        }
                                        if f.is_empty() {
                                            self.prefs
                                                .language
                                                .text("Нет признаков", "No evidence")
                                                .to_owned()
                                        } else {
                                            format!("{}", f.len())
                                        }
                                    })
                                    .unwrap_or_else(|| {
                                        self.prefs
                                            .language
                                            .text("Не проверено", "Not checked")
                                            .into()
                                    })
                            };
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(label).color(colors.foreground),
                                    )
                                    .fill(colors.background)
                                    .stroke(egui::Stroke::new(
                                        1_f32,
                                        colors.foreground.gamma_multiply(0.4),
                                    )),
                                )
                                .clicked()
                            {
                                select = Some(c.id);
                                self.tab = Tab::Dpi;
                                self.inspector_open = true;
                            }
                        });
                        let response = row.response();
                        if row_context.rect_contains_pointer(row_layer, hit_rect)
                            && row_context
                                .input(|i| i.pointer.button_clicked(egui::PointerButton::Primary))
                        {
                            let (now, point, double) = row_context.input(|i| {
                                (
                                    i.time,
                                    i.pointer.interact_pos().unwrap(),
                                    i.pointer
                                        .button_double_clicked(egui::PointerButton::Primary),
                                )
                            });
                            clicked_row = Some((c.id, now, point));
                            if double
                                && self.connection_click.is_some_and(|(id, time, pos)| {
                                    id == c.id && now - time <= 0.4 && pos.distance(point) <= 6.
                                })
                            {
                                open = Some(c.id);
                            } else {
                                select = Some(c.id);
                            }
                        }
                        response.context_menu(|ui| {
                            if ui
                                .button(self.prefs.language.text("Открыть вкладку", "Open tab"))
                                .clicked()
                            {
                                open = Some(c.id);
                                ui.close();
                            }
                            if ui
                                .button(
                                    self.prefs.language.text("Отследить поток", "Follow stream"),
                                )
                                .clicked()
                            {
                                follow = Some(c.id);
                                ui.close();
                            }
                            ui.separator();
                            if ui
                                .button(
                                    self.prefs
                                        .language
                                        .text("Копировать назначение", "Copy destination"),
                                )
                                .clicked()
                            {
                                ui.ctx().copy_text(c.remote.to_string());
                                ui.close();
                            }
                            if ui
                                .button(
                                    self.prefs
                                        .language
                                        .text("Копировать соединение", "Copy connection"),
                                )
                                .clicked()
                            {
                                ui.ctx().copy_text(format!(
                                    "#{} {} -> {} {}",
                                    c.id, c.local, c.remote, c.protocol
                                ));
                                ui.close();
                            }
                            if ui
                                .button(
                                    self.prefs
                                        .language
                                        .text("Фильтр по адресам и портам", "Filter endpoints"),
                                )
                                .clicked()
                            {
                                let tcp = c.packet_ids.iter().any(|id| {
                                    self.session
                                        .packet(*id)
                                        .is_some_and(|p| p.transport.seq.is_some())
                                });
                                filter = Some(endpoint_filter(c, tcp));
                                ui.close();
                            }
                        });
                    })
                });
        });
        if row_context.input(|i| i.pointer.button_clicked(egui::PointerButton::Primary)) {
            self.connection_click = clicked_row;
        }
        if let Some(id) = select {
            self.selected_connection = Some(id);
            self.selected_packet = None;
            self.detail.clear();
            self.inspector.clear_packet();
            self.set_connection_target(id);
            self.current_findings();
        }
        if let Some(id) = open {
            self.open_connection(id);
        }
        if let Some(id) = follow {
            self.follow_connection(id);
        }
        if let Some(query) = filter {
            self.filter = query;
            self.apply_filter();
        }
    }
    pub(super) fn packets(&mut self, ui: &mut egui::Ui) {
        let indices = self.packet_indices();
        ui.horizontal(|ui| {
            ui.label(format!(
                "{} {}",
                indices.len(),
                self.t("пакетов", "packets")
            ));
            ui.add(
                input(&mut self.packet_search, 200.)
                    .hint_text(self.prefs.language.text("Поиск в списке", "Find in list")),
            );
            if self.capture.is_some() {
                ui.checkbox(
                    &mut self.auto_scroll,
                    self.prefs
                        .language
                        .text("Следовать за новыми пакетами", "Follow new packets"),
                )
                .on_hover_text(self.t(
                    "Прокручивать список при поступлении пакетов",
                    "Scroll as packets arrive",
                ));
            }
        });
        let mut select = None;
        let mut follow = None;
        let mut filter = None;
        let mut export = None;
        let base = self.session.packets.first().map_or(0., |p| p.timestamp);
        let height = ui.available_height();
        let row_context = ui.ctx().clone();
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 24.;
            ui.spacing_mut().item_spacing.y = 4.;
            ui.style_mut().interaction.selectable_labels = false;
            let reset = theme::width_changed(ui, "packet_columns_v3");
            let table = TableBuilder::new(ui)
                .id_salt("packets_table_v3")
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .auto_shrink([false, false])
                .min_scrolled_height(0.)
                .stick_to_bottom(self.auto_scroll && self.capture.is_some())
                .max_scroll_height((height - 36.).max(0.))
                .column(Column::initial(60.))
                .column(Column::initial(85.))
                .column(Column::initial(155.))
                .column(Column::initial(155.))
                .column(Column::initial(105.))
                .column(Column::initial(65.))
                .column(Column::remainder().at_least(120.));
            if reset {
                table.reset();
            }
            table
                .header(32., |mut header| {
                    header.col(|ui| {
                        if ui.small_button("ID").clicked() {
                            self.reverse_packets = !self.reverse_packets;
                        }
                    });
                    for label in [
                        self.t("Время", "Time"),
                        self.t("Источник", "Source"),
                        self.t("Назначение", "Destination"),
                        self.t("Протокол", "Protocol"),
                        self.t("Кадр, B", "Frame, B"),
                        self.t("Данные", "Info"),
                    ] {
                        header.col(|ui| {
                            ui.strong(label);
                        });
                    }
                })
                .body(|body| {
                    body.rows(26., indices.len(), |mut row| {
                        let position = if self.reverse_packets {
                            indices.len() - 1 - row.index()
                        } else {
                            row.index()
                        };
                        let p = &self.session.packets[indices[position]];
                        let selected = self.selected_packet == Some(p.id);
                        row.set_selected(selected);
                        let style = row_context.style();
                        let colors = theme::packet_colors(&style.visuals, p.color, selected);
                        for value in [
                            p.id.to_string(),
                            format!("{:.6}", p.timestamp - base),
                            address(p.src, p.src_port),
                            address(p.dst, p.dst_port),
                            p.protocol.clone(),
                            p.data.len().to_string(),
                            p.info.clone(),
                        ] {
                            row.col(|ui| {
                                if let Some(colors) = colors {
                                    theme::paint_cell(ui, colors);
                                }
                                ui.add(clipped(ui, &value)).on_hover_text(&value);
                            });
                        }
                        let response = row.response();
                        if response.clicked() {
                            select = Some(p.id);
                        }
                        response.context_menu(|ui| {
                            ui.menu_button(self.t("Копировать", "Copy"), |ui| {
                                for (ru, en, value) in [
                                    (
                                        "Строку",
                                        "Row",
                                        format!(
                                            "{}\t{}\t{}\t{}\t{}",
                                            p.id,
                                            p.protocol,
                                            address(p.src, p.src_port),
                                            address(p.dst, p.dst_port),
                                            p.info
                                        ),
                                    ),
                                    ("Кадр как hex", "Frame as hex", hex::encode(&p.data)),
                                    (
                                        "Payload как hex",
                                        "Payload as hex",
                                        hex::encode(p.payload()),
                                    ),
                                    ("Источник", "Source", address(p.src, p.src_port)),
                                    ("Назначение", "Destination", address(p.dst, p.dst_port)),
                                ] {
                                    if ui.button(self.t(ru, en)).clicked() {
                                        ui.ctx().copy_text(value);
                                        ui.close();
                                    }
                                }
                            });
                            if self.packet_connection(p.id).is_some()
                                && ui
                                    .button(self.t("Отследить поток", "Follow stream"))
                                    .clicked()
                            {
                                follow = Some(p.id);
                                ui.close();
                            }
                            if let Some(ip) = p.src
                                && ui
                                    .button(
                                        self.t(
                                            "Фильтр по адресу источника",
                                            "Filter source address",
                                        ),
                                    )
                                    .clicked()
                            {
                                filter = Some(format!(
                                    "{}.addr == {ip}",
                                    if ip.is_ipv4() { "ip" } else { "ipv6" }
                                ));
                                ui.close();
                            }
                            if ui
                                .button(self.t("Экспорт сообщения", "Export message"))
                                .clicked()
                            {
                                export = Some(p.id);
                                ui.close();
                            }
                        });
                    })
                });
        });
        if let Some(id) = select {
            self.select_packet(id);
        }
        if let Some(packet) = follow
            && let Some(id) = self.packet_connection(packet)
        {
            self.follow_connection(id);
        }
        if let Some(query) = filter {
            self.filter = query;
            self.apply_filter();
        }
        if let Some(id) = export
            && let Some(packet) = self.session.packet(id)
        {
            match self.packet_document(packet) {
                Ok(doc) => self.save_document(doc, false),
                Err(e) => self.error = e.to_string(),
            }
        }
    }
    pub(super) fn analysis_input(&self) -> Option<(PathBuf, Option<PacketBuffer>)> {
        if self.capture.is_some() || self.stopped_capture.is_some() {
            Some((snapshot_path(), Some(self.session.packets.clone())))
        } else {
            self.source.clone().map(|p| (p, None))
        }
    }
    pub(super) fn follow_connection(&mut self, id: u64) {
        self.stream_connection = Some(id);
        self.stream_window = true;
        self.stream_text.clear();
        self.follow_protocol = if self
            .session
            .connections
            .iter()
            .find(|c| c.id == id)
            .is_some_and(|c| {
                c.packet_ids.iter().any(|id| {
                    self.session
                        .packet(*id)
                        .is_some_and(|p| p.transport.seq.is_some())
                })
            }) {
            "tcp"
        } else {
            "udp"
        }
        .into();
        self.fetch_stream();
    }
    pub(super) fn fetch_stream(&mut self) {
        let (Some(engine), Some((path, packets)), Some(id)) = (
            self.engine.clone(),
            self.analysis_input(),
            self.stream_connection,
        ) else {
            return;
        };
        let Some(packet) = self
            .session
            .connections
            .iter()
            .find(|c| c.id == id)
            .and_then(|c| c.packet_ids.first())
            .copied()
        else {
            return;
        };
        let opts = self.opts();
        let protocol = self.follow_protocol.clone();
        self.stream_filter = None;
        self.stream_text.clear();
        self.stream_request += 1;
        let request = self.stream_request;
        let generation = self.session_generation;
        self.launch(move || {
            Job::Follow(
                request,
                generation,
                (|| {
                    if let Some(packets) = packets {
                        packets.write_pcapng(&path)?;
                    }
                    let stream = engine.stream_for_packet(&path, packet, &protocol, &opts)?;
                    let transport = if matches!(protocol.as_str(), "tcp" | "tls" | "http") {
                        "tcp"
                    } else {
                        "udp"
                    };
                    Ok(FollowOutput {
                        filter: format!("{transport}.stream == {stream}"),
                        text: engine
                            .follow(&path, &protocol, stream, &opts)
                            .unwrap_or_else(|error| error.to_string()),
                    })
                })(),
            )
        });
    }
    pub(super) fn filter_followed_stream(&mut self) {
        if let Some(query) = self.stream_filter.clone() {
            self.selected_process = None;
            self.selected_endpoint = None;
            self.packet_search.clear();
            self.navigate(View::Packets);
            self.filter = query;
            self.apply_filter();
            self.stream_window = false;
        }
    }
    pub(super) fn follow_window(&mut self, ctx: &egui::Context) {
        if !self.stream_window {
            return;
        }
        let mut open = true;
        egui::Window::new(format!(
            "{} #{}",
            self.t("Поток соединения", "Connection stream"),
            self.stream_connection.unwrap_or(0)
        ))
        .id(egui::Id::new("follow_window_v3"))
        .open(&mut open)
        .default_size([900., 600.])
        .min_width(400.)
        .show(ctx, |ui| self.stream_view(ui));
        self.stream_window &= open;
    }
}
fn connection_state(state: &str, language: Language) -> &str {
    match state {
        "SYN sent" => language.text("Ожидание", "Connecting"),
        "Established" => language.text("Установлено", "Established"),
        "Active" => language.text("Активно", "Active"),
        "Closed" => language.text("Закрыто", "Closed"),
        "Reset" => language.text("Сброс", "Reset"),
        _ => state,
    }
}
fn endpoint_filter(c: &deepnet_core::Connection, tcp: bool) -> String {
    let ip = if c.local.ip.is_ipv4() { "ip" } else { "ipv6" };
    let transport = if tcp { "tcp" } else { "udp" };
    format!(
        "({ip}.addr == {} && {ip}.addr == {} && {transport}.port == {} && {transport}.port == {})",
        c.local.ip, c.remote.ip, c.local.port, c.remote.port
    )
}
pub(super) fn close_button(ui: &mut egui::Ui, tooltip: &str) -> egui::Response {
    let response = ui.add_sized([32., 32.], button(""));
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), tooltip)
    });
    let center = response.rect.center();
    let stroke = egui::Stroke::new(1.5_f32, ui.visuals().text_color());
    ui.painter().line_segment(
        [center + egui::vec2(-4., -4.), center + egui::vec2(4., 4.)],
        stroke,
    );
    ui.painter().line_segment(
        [center + egui::vec2(-4., 4.), center + egui::vec2(4., -4.)],
        stroke,
    );
    response.on_hover_text(tooltip)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Session {
        let mut packets = Vec::new();
        for kind in [ProtocolKind::TlsClientHello, ProtocolKind::Stun] {
            let doc = PacketDocument::generate(kind).unwrap();
            let mut packet = export::for_document(&doc).unwrap().remove(0);
            packet.id = packets.len() as u64 + 1;
            packets.push(packet);
        }
        Session::index_packets(packets, &[])
    }
    #[test]
    fn connection_tabs_are_independent_deduplicated_and_closable() {
        let mut app = DeepNet::empty(Preferences::default());
        app.session = fixture();
        app.open_connection(1);
        app.open_connection(2);
        app.open_connection(1);
        assert_eq!(app.connection_tabs, [1, 2]);
        assert_eq!(app.view, View::Connection(1));
        assert_eq!(app.packet_indices().len(), 1);
        app.close_connection(1);
        assert_eq!(app.view, View::Connection(2));
        app.close_connection(2);
        assert_eq!(app.view, View::Connections);
    }
    #[test]
    fn follow_filter_uses_engine_stream_number_and_restores_all_packets_scope() {
        let mut app = DeepNet::empty(Preferences::default());
        app.session = fixture();
        app.engine = Some(Engine::discover().unwrap());
        let file = tempfile::Builder::new()
            .suffix(".pcapng")
            .tempfile()
            .unwrap();
        app.session.packets.write_pcapng(file.path()).unwrap();
        app.source = Some(file.path().to_owned());
        app.follow_connection(2);
        let job = app.rx.recv_timeout(Duration::from_secs(8)).unwrap();
        app.tx.send(job).unwrap();
        app.receive();
        assert_eq!(app.stream_filter.as_deref(), Some("udp.stream == 0"));
        app.selected_process = Some("unrelated".into());
        app.packet_search = "unrelated".into();
        app.view = View::Connection(1);
        app.filter_followed_stream();
        assert_eq!(app.view, View::Packets);
        assert!(app.selected_process.is_none());
        assert!(app.packet_search.is_empty());
        assert!(!app.stream_window);
        assert_eq!(app.filter, "udp.stream == 0");
        let job = app.rx.recv_timeout(Duration::from_secs(8)).unwrap();
        app.tx.send(job).unwrap();
        app.receive();
        assert_eq!(app.visible_ids, Some(HashSet::from([2])));
    }
    #[test]
    fn selected_packet_sets_connection_and_dpi_never_uses_capture_wide_findings() {
        let mut app = DeepNet::empty(Preferences::default());
        app.session = fixture();
        app.view = View::Packets;
        app.session.findings.push(deepnet_core::DpiFinding {
            connection_id: 1,
            category: deepnet_core::DpiCategory::InjectedReset,
            confidence: deepnet_core::Confidence::Strong,
            packet_ids: vec![1],
            summary: "unrelated".into(),
            details: String::new(),
        });
        app.select_packet(2);
        assert_eq!(app.selected_connection, Some(2));
        assert!(app.current_findings().is_empty());
        app.select_packet(1);
        assert_eq!(app.selected_connection, Some(1));
        assert!(app.current_findings().iter().all(|f| f.connection_id == 1));
    }
    #[test]
    fn editor_counts_protocol_message_separately_and_noop_keeps_bytes() {
        let mut app = DeepNet::empty(Preferences::default());
        app.session = fixture();
        let packet = app.session.packet(1).unwrap().clone();
        app.load_packet_editor(&packet);
        let original = app.editor.document.as_ref().unwrap().bytes().to_vec();
        assert!(packet.data.len() > original.len());
        assert_eq!(app.editor.source_frame_size, Some(packet.data.len()));
        app.edit_document();
        assert!(app.editor.error.is_empty(), "{}", app.editor.error);
        assert_eq!(app.editor.document.as_ref().unwrap().bytes(), original);
        app.editor.sni = "changed.example".into();
        app.edit_document();
        assert!(app.editor.error.is_empty(), "{}", app.editor.error);
        assert_eq!(
            app.editor
                .document
                .as_ref()
                .unwrap()
                .inspect()
                .sni
                .as_deref(),
            Some("changed.example")
        );
    }
}
