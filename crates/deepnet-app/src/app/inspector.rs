use super::*;

#[derive(Default)]
pub(super) struct InspectorState {
    pub maximized: bool,
    pub loading: bool,
    pub error: String,
    open_fields: std::collections::HashSet<egui::Id>,
    selected_field: Option<Vec<usize>>,
    reveal_field: bool,
    reveal_bytes: bool,
    tree_offset: Option<f32>,
    field_rect: Option<egui::Rect>,
}
impl InspectorState {
    pub fn clear_packet(&mut self) {
        self.loading = false;
        self.error.clear();
        self.selected_field = None;
        self.reveal_field = false;
        self.reveal_bytes = false;
        self.tree_offset = None;
        self.field_rect = None;
    }
}

impl DeepNet {
    pub(super) fn details_panel(&mut self, ctx: &egui::Context) {
        let expanded = self.inspector_open;
        let maximized = self.inspector.maximized;
        let available = ctx.available_rect().height();
        let panel = egui::TopBottomPanel::bottom(if !expanded {
            "details_collapsed_v2"
        } else if self.inspector.maximized {
            "details_maximized_v1"
        } else {
            "details_expanded_v6"
        })
        .resizable(expanded && !self.inspector.maximized)
        .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(12, 8)));
        let panel = if !expanded {
            panel.exact_height(48.)
        } else if self.inspector.maximized {
            panel.exact_height(available)
        } else {
            panel
                .default_height((available - 190.).clamp(220., 420.))
                .height_range(220.0..=(available * 0.8).max(220.))
        };
        panel.show(ctx, |ui| {
            if expanded {
                ui.set_min_height(ui.available_height());
            }
            ui.horizontal(|ui| {
                if !expanded {
                    if ui
                        .add(button(self.t("Раскрыть детали", "Show details")))
                        .clicked()
                    {
                        self.inspector_open = true;
                    }
                    if let Some(id) = self.selected_packet {
                        ui.label(format!("#{id}"));
                    }
                    return;
                }
                let compact = ui.available_width() < 810.;
                if compact {
                    ui.spacing_mut().button_padding.x = 5.;
                    ui.spacing_mut().item_spacing.x = 4.;
                }
                let dpi = if self.tab == Tab::Packet && self.selected_connection.is_some() {
                    let findings = self.current_findings();
                    let updating = self
                        .selected_connection
                        .is_some_and(|id| self.dpi_updating(id));
                    Some(if updating {
                        self.t("DPI: проверка", "DPI: checking").to_owned()
                    } else if findings.is_empty() {
                        self.t("DPI: нет признаков", "DPI: no evidence").to_owned()
                    } else {
                        format!("DPI: {}", findings.len())
                    })
                } else {
                    None
                };
                for (tab, ru, en) in [
                    (Tab::Packet, "Пакет", "Packet"),
                    (Tab::Dpi, "DPI", "DPI"),
                    (Tab::Statistics, "Статистика", "Statistics"),
                    (Tab::Editor, "Редактор", "Editor"),
                    (Tab::Probes, "Проверки", "Probes"),
                ] {
                    let response = ui.selectable_label(self.tab == tab, self.t(ru, en));
                    if tab == Tab::Dpi
                        && let Some(status) = &dpi
                    {
                        response.clone().on_hover_text(status);
                    }
                    if response.clicked() {
                        self.tab = tab;
                        self.text_request += 1;
                        self.text.clear();
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(button(self.t("Свернуть", "Collapse"))).clicked() {
                        self.inspector_open = false;
                    }
                    if maximize_button(ui, self.inspector.maximized, self.prefs.language).clicked()
                    {
                        self.inspector.maximized = !self.inspector.maximized;
                    }
                    if self.tab == Tab::Packet
                        && let Some(packet) = self
                            .selected_packet
                            .and_then(|id| self.session.packets.shared(id))
                    {
                        ui.separator();
                        if ui
                            .add(button(self.t("В редактор", "Edit message")))
                            .clicked()
                        {
                            self.load_packet_editor(&packet);
                        }
                        ui.menu_button(self.t("Экспорт", "Export"), |ui| {
                            if ui
                                .button(self.t("Сообщение .bin", "Message .bin"))
                                .clicked()
                            {
                                match self.packet_document(&packet) {
                                    Ok(doc) => self.save_document(doc, false),
                                    Err(e) => self.error = e.to_string(),
                                }
                                ui.close();
                            }
                            if ui.button(self.t("Кадр .bin", "Frame .bin")).clicked() {
                                self.save_payload(&packet.data);
                                ui.close();
                            }
                        });

                        if ui.available_width() >= 165.
                            && let Some(status) = dpi
                        {
                            if ui.add(button(status)).clicked() {
                                self.tab = Tab::Dpi;
                            }
                            if ui.available_width() >= 150.
                                && let Some(id) = self.selected_connection
                            {
                                ui.label(format!("{} #{id}", self.t("Соединение", "Connection")));
                            }
                        }
                    }
                });
            });
            if !expanded {
                return;
            }
            ui.separator();
            let bounds = ui.available_rect_before_wrap();
            ui.allocate_space(bounds.size());
            let mut content = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt("inspector_content_v4")
                    .max_rect(bounds)
                    .layout(egui::Layout::top_down(egui::Align::Min)),
            );
            content.set_clip_rect(content.clip_rect().intersect(bounds.expand(1.)));
            match self.tab {
                Tab::Packet => self.packet_detail(&mut content),
                Tab::Dpi => self.dpi_view(&mut content),
                Tab::Statistics => {
                    egui::ScrollArea::vertical()
                        .id_salt("statistics_bottom")
                        .show(&mut content, |ui| self.statistics(ui));
                }
                Tab::Editor => self.editor_view(&mut content),
                Tab::Probes => self.probes(&mut content),
            }
            if maximized != self.inspector.maximized {
                self.inspector.reveal_field = self.inspector.selected_field.is_some();
                self.inspector.reveal_bytes = self.byte_selection.is_some();
            }
            #[cfg(test)]
            ctx.data_mut(|d| d.insert_temp(egui::Id::new("inspector_bounds"), bounds));
        });
    }

    pub(super) fn packet_detail(&mut self, ui: &mut egui::Ui) {
        let Some(packet) = self
            .selected_packet
            .and_then(|id| self.session.packets.shared(id))
        else {
            ui.label(self.t("Выберите пакет в таблице", "Select a packet in the table"));
            return;
        };
        let available = ui.available_width();
        if theme::width_changed(ui, "inspector_split_width_v3") {
            ui.ctx().data_mut(|d| {
                d.remove::<egui::containers::panel::PanelState>(egui::Id::new(
                    "protocol_tree_bottom_v3",
                ))
            });
        }
        egui::SidePanel::left("protocol_tree_bottom_v3")
            .resizable(true)
            .default_width((available * 0.47).max(180.))
            .width_range(252.0..=(available - 330.).max(252.))
            .frame(egui::Frame::new().inner_margin(egui::Margin {
                right: 12,
                top: 2,
                ..Default::default()
            }))
            .show_inside(ui, |ui| self.structure(ui, &packet));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().inner_margin(egui::Margin {
                left: 12,
                top: 2,
                ..Default::default()
            }))
            .show_inside(ui, |ui| self.packet_bytes(ui, &packet));
    }

    fn structure(&mut self, ui: &mut egui::Ui, packet: &Packet) {
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let selected = self
                    .inspector
                    .selected_field
                    .as_deref()
                    .and_then(|path| field(&self.detail, path));
                let copy = ui.add_enabled(
                    selected.is_some(),
                    button(self.t("Копировать поле", "Copy field")),
                );
                #[cfg(test)]
                ui.ctx()
                    .data_mut(|d| d.insert_temp(egui::Id::new("copy_packet_field"), copy.rect));
                if copy.clicked()
                    && let Some(selected) = selected
                {
                    ui.ctx().copy_text(node_label(selected));
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let packet_info = format!(
                        "#{}  {}  {} B",
                        packet.id,
                        packet.protocol,
                        packet.data.len()
                    );
                    let mut summary = packet_info.clone();
                    let mut visible = packet_info;
                    if let Some(process) = &packet.process {
                        let named = format!("{visible}   {}", process.name);
                        summary = format!("{named} ({})", process.pid);
                        let font = egui::TextStyle::Body.resolve(ui.style());
                        for text in [&summary, &named] {
                            let width = ui
                                .painter()
                                .layout_no_wrap(
                                    text.clone(),
                                    font.clone(),
                                    ui.visuals().text_color(),
                                )
                                .size()
                                .x;
                            if width <= ui.available_width() {
                                visible.clone_from(text);
                                break;
                            }
                        }
                    }
                    ui.add(
                        egui::Label::new(visible)
                            .truncate()
                            .show_tooltip_when_elided(false),
                    )
                    .on_hover_ui(|ui| {
                        ui.strong(summary);
                        ui.monospace(format!(
                            "{} -> {}",
                            address(packet.src, packet.src_port),
                            address(packet.dst, packet.dst_port)
                        ));
                        if let Some(id) = self.selected_connection {
                            ui.label(format!("{} #{id}", self.t("Соединение", "Connection")));
                        }
                        if let Some(process) = &packet.process
                            && !process.path.is_empty()
                        {
                            ui.label(&process.path);
                        }
                    });
                });
            });
        });
        let mut scroll = egui::ScrollArea::both()
            .id_salt(("tree_bottom_v3", packet.id))
            .min_scrolled_height(0.)
            .animated(false)
            .auto_shrink([false, false]);
        if let Some(offset) = self.inspector.tree_offset.take() {
            scroll = scroll.vertical_scroll_offset(offset);
        }
        self.inspector.field_rect = None;
        let output = scroll.show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            if self.inspector.loading {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(self.t("Разбор пакета", "Dissecting packet"));
                });
            } else if !self.inspector.error.is_empty() {
                ui.label(&self.inspector.error);
                if ui.add(button(self.t("Повторить", "Retry"))).clicked() {
                    self.select_packet(packet.id);
                }
            } else if self.detail.is_empty() {
                ui.monospace(format!(
                    "{}: {}",
                    self.t("Источник", "Source"),
                    address(packet.src, packet.src_port)
                ));
                ui.monospace(format!(
                    "{}: {}",
                    self.t("Назначение", "Destination"),
                    address(packet.dst, packet.dst_port)
                ));
            } else {
                tree_rows(
                    ui,
                    &self.detail,
                    &mut Vec::new(),
                    egui::Id::new("protocols"),
                    (packet, self.prefs.language),
                    &mut self.inspector,
                    &mut self.byte_selection,
                );
            }
        });
        if self.inspector.reveal_field
            && let Some(rect) = self.inspector.field_rect
        {
            if rect.top() >= output.inner_rect.top() && rect.bottom() <= output.inner_rect.bottom()
            {
                self.inspector.reveal_field = false;
            } else {
                self.inspector.tree_offset = Some(
                    (output.state.offset.y + rect.center().y - output.inner_rect.center().y)
                        .max(0.),
                );
                ui.ctx().request_repaint();
            }
        }
        #[cfg(test)]
        ui.ctx()
            .data_mut(|d| d.insert_temp(egui::Id::new("structure_viewport"), output.inner_rect));
    }

    fn packet_bytes(&mut self, ui: &mut egui::Ui, packet: &Packet) {
        ui.horizontal(|ui| {
            ui.strong(self.t("Байты", "Bytes"));
            if let Some((offset, length)) = self.byte_selection {
                ui.monospace(format!("0x{offset:04x} / {length} B"));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.menu_button(self.t("Копировать", "Copy"), |ui| {
                    if ui
                        .add_enabled(
                            self.byte_selection.is_some(),
                            egui::Button::new(self.t("Выделенное как hex", "Selection as hex")),
                        )
                        .clicked()
                    {
                        if let Some((offset, length)) = self.byte_selection {
                            ui.ctx().copy_text(hex::encode(
                                &packet.data[offset.min(packet.data.len())
                                    ..offset.saturating_add(length).min(packet.data.len())],
                            ));
                        }
                        ui.close();
                    }
                    if ui.button(self.t("Кадр как hex", "Frame as hex")).clicked() {
                        ui.ctx().copy_text(hex::encode(&packet.data));
                        ui.close();
                    }
                    if ui
                        .button(self.t("Payload как hex", "Payload as hex"))
                        .clicked()
                    {
                        ui.ctx().copy_text(hex::encode(packet.payload()));
                        ui.close();
                    }
                });
            });
        });
        let columns = bytes_per_row(ui.available_width());
        let mut scroll = egui::ScrollArea::both()
            .id_salt(("hex_bottom_v3", packet.id))
            .min_scrolled_height(0.)
            .animated(false)
            .auto_shrink([false, false]);
        if self.inspector.reveal_bytes
            && let Some((offset, _)) = self.byte_selection
        {
            scroll = scroll.vertical_scroll_offset((offset / columns) as f32 * 22.);
        }
        let mut clicked = None;
        let spacing = ui.spacing().item_spacing.y;
        ui.spacing_mut().item_spacing.y = 0.;
        let output = scroll.show_rows(ui, 22., packet.data.len().div_ceil(columns), |ui, range| {
            ui.spacing_mut().item_spacing = egui::vec2(0., 0.);
            for row in range {
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [58., 22.],
                        egui::Label::new(
                            RichText::new(format!("{:06x}", row * columns))
                                .monospace()
                                .color(ui.visuals().weak_text_color()),
                        ),
                    );
                    let start = row * columns;
                    for ascii in [false, true] {
                        ui.add_space(8.);
                        for n in 0..columns {
                            if n == 8 {
                                ui.add_space(8.);
                            }
                            let index = start + n;
                            let width = if ascii { 9. } else { 22. };
                            let Some(byte) = packet.data.get(index) else {
                                ui.allocate_space(egui::vec2(width, 22.));
                                continue;
                            };
                            let selected = self.byte_selection.is_some_and(|(s, len)| {
                                index >= s && index < s.saturating_add(len)
                            });
                            let value = if ascii {
                                if (32..127).contains(byte) {
                                    (*byte as char).to_string()
                                } else {
                                    ".".into()
                                }
                            } else {
                                format!("{byte:02x}")
                            };
                            let mut text = RichText::new(value).monospace();
                            if selected {
                                text = text
                                    .background_color(ui.visuals().selection.bg_fill)
                                    .color(ui.visuals().selection.stroke.color);
                            }
                            let response = ui.add_sized(
                                [width, 22.],
                                egui::Label::new(text).sense(egui::Sense::click()),
                            );
                            #[cfg(test)]
                            ui.ctx().data_mut(|d| {
                                d.insert_temp(
                                    egui::Id::new(("packet_byte", ascii, index)),
                                    response.rect,
                                )
                            });
                            if response
                                .on_hover_text(format!("0x{index:04x}: {byte:02x} ({byte})"))
                                .clicked()
                            {
                                clicked = Some(index);
                            }
                        }
                    }
                });
            }
        });
        ui.spacing_mut().item_spacing.y = spacing;
        #[cfg(test)]
        ui.ctx()
            .data_mut(|d| d.insert_temp(egui::Id::new("bytes_viewport"), output.inner_rect));
        if let Some((offset, _)) = self.byte_selection {
            let top = (offset / columns) as f32 * 22.;
            if top >= output.state.offset.y - 1.
                && top + 22. <= output.state.offset.y + output.inner_rect.height() + 1.
            {
                self.inspector.reveal_bytes = false;
            }
        }
        if let Some(offset) = clicked {
            self.select_inspector_byte(offset, packet.data.len());
        }
    }

    pub(super) fn select_inspector_byte(&mut self, offset: usize, length: usize) {
        self.byte_selection = Some((offset, 1));
        self.inspector.selected_field = deepest_field(&self.detail, offset);
        if let Some(node) = self
            .inspector
            .selected_field
            .as_deref()
            .and_then(|p| field(&self.detail, p))
        {
            self.byte_selection = node_range(node, length).or(self.byte_selection);
        }
        self.inspector.reveal_field = true;
        self.inspector.reveal_bytes = true;
    }
}

pub(super) fn bytes_per_row(width: f32) -> usize {
    if width >= 600. { 16 } else { 8 }
}
fn node_label(node: &ProtocolNode) -> String {
    if node.value.is_empty() {
        node.name.clone()
    } else {
        node.value.clone()
    }
}
fn node_range(node: &ProtocolNode, frame_len: usize) -> Option<(usize, usize)> {
    let (offset, length) = (node.offset?, node.length?);
    (length > 0 && offset < frame_len).then(|| (offset, length.min(frame_len - offset)))
}
fn field<'a>(tree: &'a [ProtocolNode], path: &[usize]) -> Option<&'a ProtocolNode> {
    let node = tree.get(*path.first()?)?;
    if path.len() == 1 {
        Some(node)
    } else {
        field(&node.children, &path[1..])
    }
}
fn deepest_field(tree: &[ProtocolNode], offset: usize) -> Option<Vec<usize>> {
    let mut best: Option<(Vec<usize>, usize)> = None;
    fn visit(
        tree: &[ProtocolNode],
        offset: usize,
        path: &mut Vec<usize>,
        best: &mut Option<(Vec<usize>, usize)>,
    ) {
        for (index, node) in tree.iter().enumerate() {
            path.push(index);
            if let (Some(start), Some(length)) = (node.offset, node.length)
                && length > 0
                && offset >= start
                && offset < start.saturating_add(length)
                && best.as_ref().is_none_or(|(old_path, old_length)| {
                    path.len() > old_path.len()
                        || (path.len() == old_path.len() && length < *old_length)
                })
            {
                *best = Some((path.clone(), length));
            }
            visit(&node.children, offset, path, best);
            path.pop();
        }
    }
    visit(tree, offset, &mut Vec::new(), &mut best);
    best.map(|(path, _)| path)
}
fn tree_rows(
    ui: &mut egui::Ui,
    nodes: &[ProtocolNode],
    path: &mut Vec<usize>,
    parent: egui::Id,
    (packet, language): (&Packet, Language),
    state: &mut InspectorState,
    selection: &mut Option<(usize, usize)>,
) {
    // Match repeated fields by occurrence within the same protocol, independent of packet values.
    let mut occurrences = std::collections::HashMap::new();
    let font = egui::FontId::monospace(13.);
    let height = ui
        .text_style_height(&egui::TextStyle::Monospace)
        .ceil()
        .max(18.);
    let indent = path.len() as f32 * 15.;
    for (index, node) in nodes.iter().enumerate() {
        path.push(index);
        let selected = state.selected_field.as_ref() == Some(path);
        let branch = !node.children.is_empty();
        let key = if branch {
            let name = if node.name.is_empty() {
                node.value.split([':', ',']).next().unwrap_or_default()
            } else {
                &node.name
            };
            let count = occurrences.entry(name).or_insert(0usize);
            let id = parent.with((name, *count));
            *count += 1;
            if state.reveal_field
                && state
                    .selected_field
                    .as_ref()
                    .is_some_and(|p| p.len() > path.len() && p.starts_with(path))
            {
                state.open_fields.insert(id);
            }
            id
        } else {
            egui::Id::NULL
        };
        let open = branch && state.open_fields.contains(&key);
        let label = node_label(node);
        let color = if selected {
            ui.visuals().selection.stroke.color
        } else {
            ui.visuals().text_color()
        };
        let galley = ui
            .painter()
            .layout_no_wrap(label.clone(), font.clone(), color);
        let width = ui.available_width().max(indent + 22. + galley.size().x);
        let (rect, response) =
            ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());
        let icon = rect.left_center() + egui::vec2(indent + 8., 0.);
        if ui.is_rect_visible(rect) {
            if selected || response.hovered() {
                let fill = if selected {
                    ui.visuals().selection.bg_fill
                } else {
                    ui.visuals().widgets.hovered.bg_fill
                };
                ui.painter().rect_filled(rect, 0., fill);
            }
            if branch {
                let points = if open {
                    [(-4., -2.), (4., -2.), (0., 3.)]
                } else {
                    [(-2., -4.), (3., 0.), (-2., 4.)]
                };
                ui.painter().add(egui::Shape::convex_polygon(
                    points.map(|(x, y)| icon + egui::vec2(x, y)).to_vec(),
                    color,
                    egui::Stroke::NONE,
                ));
            }
            ui.painter()
                .galley(icon + egui::vec2(10., -galley.size().y / 2.), galley, color);
        }
        #[cfg(test)]
        ui.ctx()
            .data_mut(|d| d.insert_temp(egui::Id::new(("packet_field", packet.id, &path)), rect));
        if selected {
            state.field_rect = Some(rect);
        }
        if response.clicked() {
            let arrow = response
                .interact_pointer_pos()
                .is_some_and(|pos| pos.x <= icon.x + 9.);
            if branch && (arrow || response.double_clicked()) {
                if open {
                    state.open_fields.remove(&key);
                } else {
                    state.open_fields.insert(key);
                }
            }
            state.selected_field = Some(path.clone());
            *selection = node_range(node, packet.data.len());
            state.reveal_bytes = true;
            state.reveal_field = false;
        }
        response.on_hover_text(&node.name).context_menu(|ui| {
            if ui
                .button(language.text("Копировать поле", "Copy field"))
                .clicked()
            {
                ui.ctx().copy_text(label);
                ui.close();
            }
        });
        if open {
            tree_rows(
                ui,
                &node.children,
                path,
                key,
                (packet, language),
                state,
                selection,
            );
        }
        path.pop();
    }
}
fn maximize_button(ui: &mut egui::Ui, restore: bool, language: Language) -> egui::Response {
    let label = if restore {
        language.text("Восстановить размер", "Restore size")
    } else {
        language.text("Увеличить панель", "Expand panel")
    };
    let response = ui.add_sized([32., 32.], button(""));
    #[cfg(test)]
    ui.ctx()
        .data_mut(|d| d.insert_temp(egui::Id::new("inspector_maximize"), response.rect));
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
    });
    let rect = egui::Rect::from_center_size(response.rect.center(), egui::vec2(11., 9.));
    let stroke = egui::Stroke::new(1.3_f32, ui.visuals().text_color());
    ui.painter()
        .rect_stroke(rect, 0., stroke, egui::StrokeKind::Inside);
    if restore {
        ui.painter().line_segment(
            [
                rect.left_top() + egui::vec2(2., -2.),
                rect.right_top() + egui::vec2(2., -2.),
            ],
            stroke,
        );
    }
    response.on_hover_text(label)
}
