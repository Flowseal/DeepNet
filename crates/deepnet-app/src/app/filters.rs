use super::*;

impl DeepNet {
    pub(super) fn filter_visible(&mut self) {
        let endpoints = self.visible_remote_endpoints();
        let query = append_exclusions(&self.filter, endpoints);
        if query != self.filter {
            self.filter = query;
            self.filter_popup = false;
            self.apply_filter();
        }
    }
    fn visible_remote_endpoints(&self) -> std::collections::BTreeSet<deepnet_core::Endpoint> {
        if self.view == View::Connections {
            return self
                .visible_connection_indices()
                .iter()
                .map(|i| self.session.connections[*i].remote)
                .collect();
        }
        let visible = self.packet_indices();
        let packets: HashSet<_> = visible
            .iter()
            .map(|i| self.session.packets[*i].id)
            .collect();
        self.session
            .connections
            .iter()
            .filter(|c| match self.view {
                View::Connection(id) => c.id == id,
                _ => self.connection_matches(c),
            })
            .filter(|c| c.packet_ids.iter().any(|id| packets.contains(id)))
            .map(|c| c.remote)
            .collect()
    }
    pub(super) fn remember_filter(&mut self, query: &str) {
        if query.trim().is_empty() {
            return;
        }
        self.prefs.filter_history.retain(|v| v != query);
        self.prefs.filter_history.insert(0, query.into());
        self.prefs.filter_history.truncate(30);
    }
    pub(super) fn filter_bar(&mut self, ui: &mut egui::Ui) {
        let focused = ui
            .ctx()
            .memory(|m| m.has_focus(egui::Id::new("display_filter")));
        let mut complete = None;
        let mut apply = false;
        if focused {
            let suggestions = if self.filter_popup {
                self.filter_suggestions()
            } else {
                Vec::new()
            };
            if self.filter_popup && !suggestions.is_empty() {
                if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown)) {
                    self.filter_suggestion = Some(
                        self.filter_suggestion
                            .map_or(0, |i| (i + 1).min(suggestions.len() - 1)),
                    );
                }
                if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp)) {
                    self.filter_suggestion =
                        Some(self.filter_suggestion.unwrap_or(1).saturating_sub(1));
                }
                if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Tab)) {
                    complete = Some(
                        suggestions[self
                            .filter_suggestion
                            .unwrap_or(0)
                            .min(suggestions.len() - 1)]
                        .clone(),
                    );
                }
            }
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter)) {
                if let Some(index) = self.filter_suggestion.filter(|_| self.filter_popup) {
                    complete = suggestions.get(index).cloned();
                } else {
                    apply = true;
                }
            }
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
                self.filter_popup = false;
            }
        }
        let mut response = None;
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 216.).max(100.);
            let out = input(&mut self.filter, width)
                .id(egui::Id::new("display_filter"))
                .font(egui::TextStyle::Monospace)
                .hint_text(self.prefs.language.text(
                    "Фильтр, например tcp.port == 443",
                    "Filter, for example tcp.port == 443",
                ))
                .show(ui);
            if out.response.changed() {
                self.filter_popup = true;
                self.filter_suggestion = None;
            }
            if out.response.gained_focus() || out.response.clicked() {
                self.filter_popup = true;
            }
            response = Some(out.response);
            if ui
                .add_sized([100., 32.], button(self.t("Применить", "Apply")))
                .clicked()
            {
                apply = true;
            }
            if ui
                .add_sized([100., 32.], button(self.t("Сбросить", "Clear")))
                .clicked()
            {
                self.filter.clear();
                self.apply_filter();
                self.filter_popup = true;
                self.filter_suggestion = None;
                response.as_ref().unwrap().request_focus();
            }
        });
        let response = response.unwrap();
        let popup_id = egui::Id::new("filter_suggestions_v3");
        let pointer_in_popup = ui
            .ctx()
            .data(|d| d.get_temp::<egui::Rect>(popup_id))
            .is_some_and(|rect| {
                ui.input(|i| i.pointer.interact_pos().is_some_and(|p| rect.contains(p)))
            });
        if !response.has_focus() && !pointer_in_popup {
            self.filter_popup = false;
        }
        if self.filter_popup && (response.has_focus() || pointer_in_popup) {
            let values = self.filter_suggestions();
            if !values.is_empty() {
                let area = egui::Area::new(egui::Id::new("filter_suggestions_v3"))
                    .order(egui::Order::Foreground)
                    .fixed_pos(response.rect.left_bottom() + egui::vec2(0., 4.));
                let shown = area.show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_width(response.rect.width().clamp(300., 600.));
                        egui::ScrollArea::vertical()
                            .max_height(240.)
                            .show(ui, |ui| {
                                for (index, value) in values.iter().enumerate() {
                                    let mut label = egui::text::LayoutJob::simple(
                                        value.clone(),
                                        egui::FontId::monospace(13.),
                                        ui.visuals().text_color(),
                                        f32::INFINITY,
                                    );
                                    label.wrap.overflow_character = None;
                                    label.wrap.max_width = (ui.available_width() - 24.).max(0.);
                                    label.wrap.max_rows = 1;
                                    let label = ui.fonts_mut(|fonts| fonts.layout_job(label));
                                    let r = ui.add_sized(
                                        [ui.available_width(), 28.],
                                        egui::Button::selectable(
                                            self.filter_suggestion == Some(index),
                                            label,
                                        )
                                        .right_text("")
                                        .truncate(),
                                    );
                                    if r.clicked() {
                                        complete = Some(value.clone());
                                    }
                                    if self.filter.trim().is_empty() {
                                        r.on_hover_text(value);
                                    } else if let Some(field) =
                                        self.filter_fields.iter().find(|f| f.name == *value)
                                    {
                                        r.on_hover_text(format!(
                                            "{} ({})",
                                            field.display_name, field.field_type
                                        ));
                                    }
                                }
                            });
                    });
                });
                ui.ctx()
                    .data_mut(|d| d.insert_temp(popup_id, shown.response.rect));
                if ui.input(|i| i.pointer.any_pressed())
                    && !shown.response.contains_pointer()
                    && !response.contains_pointer()
                {
                    self.filter_popup = false;
                }
            }
        }
        if let Some(value) = complete {
            if self.filter.trim().is_empty() {
                self.filter = value;
            } else {
                let start = token_start(&self.filter);
                self.filter.replace_range(start.., &value);
            }
            self.filter_popup = false;
            self.filter_suggestion = None;
            response.request_focus();
            if let Some(mut state) = egui::TextEdit::load_state(ui.ctx(), response.id) {
                state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::one(
                        egui::text::CCursor::new(self.filter.chars().count()),
                    )));
                state.store(ui.ctx(), response.id);
            }
        }
        if apply {
            self.apply_filter();
            self.filter_popup = false;
            self.filter_suggestion = None;
        }
    }
    fn filter_suggestions(&self) -> Vec<String> {
        if self.filter.trim().is_empty() {
            return self.prefs.filter_history.clone();
        }
        if self.filter.matches('"').count() % 2 == 1 {
            return Vec::new();
        }
        let start = token_start(&self.filter);
        let prefix = &self.filter[start..];
        if prefix.is_empty() {
            return Vec::new();
        }
        let mut values = self
            .filter_fields
            .iter()
            .filter(|f| f.name.starts_with(prefix) && f.name != prefix)
            .take(10)
            .map(|f| f.name.clone())
            .collect::<Vec<_>>();
        if values.is_empty() {
            values = [
                "tcp",
                "udp",
                "dns",
                "tls",
                "http",
                "quic",
                "ip.addr",
                "ipv6.addr",
                "tcp.port",
                "udp.port",
                "tcp.stream",
                "tcp.flags.reset",
                "tls.handshake.extensions_server_name",
            ]
            .into_iter()
            .filter(|v| v.starts_with(prefix) && *v != prefix)
            .map(str::to_owned)
            .collect();
        }
        values.sort();
        values.dedup();
        values.truncate(10);
        values
    }
}

fn endpoint_exclusion(endpoint: deepnet_core::Endpoint) -> String {
    let family = if endpoint.ip.is_ipv4() { "ip" } else { "ipv6" };
    let ip = endpoint.ip;
    let port = endpoint.port;
    format!(
        "!(({family}.dst == {ip} && (tcp.dstport == {port} || udp.dstport == {port})) || ({family}.src == {ip} && (tcp.srcport == {port} || udp.srcport == {port})))"
    )
}

fn append_exclusions(
    current: &str,
    endpoints: impl IntoIterator<Item = deepnet_core::Endpoint>,
) -> String {
    let mut existing = HashSet::new();
    collect_conjuncts(current, &mut existing, 0);
    let terms = endpoints
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(endpoint_exclusion)
        .filter(|term| !existing.contains(&compact(term)))
        .collect::<Vec<_>>();
    if terms.is_empty() {
        return current.to_owned();
    }
    if current.trim().is_empty() {
        terms.join(" && ")
    } else {
        format!("({current}) && {}", terms.join(" && "))
    }
}

// Recognize exclusions only when they are required AND clauses. An identical
// clause under OR, inside a string, or under another negation does not exclude it.
fn collect_conjuncts(value: &str, output: &mut HashSet<String>, depth: usize) {
    if depth > 64 {
        return;
    }
    let mut value = value.trim();
    loop {
        let bytes = value.as_bytes();
        if bytes.first() != Some(&b'(') || bytes.last() != Some(&b')') {
            break;
        }
        let mut level = 0i32;
        let mut quote = false;
        let mut escaped = false;
        let mut wraps = true;
        for (i, &b) in bytes.iter().enumerate() {
            if quote {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    quote = false;
                }
                continue;
            }
            if b == b'"' {
                quote = true;
            } else if b == b'(' {
                level += 1;
            } else if b == b')' {
                level -= 1;
                if level == 0 && i < bytes.len() - 1 {
                    wraps = false;
                    break;
                }
            }
        }
        if !wraps || level != 0 || quote {
            break;
        }
        value = value[1..value.len() - 1].trim();
    }
    let bytes = value.as_bytes();
    let mut level = 0i32;
    let mut quote = false;
    let mut escaped = false;
    let mut cuts = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quote = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => quote = true,
            b'(' => level += 1,
            b')' => level -= 1,
            _ if level == 0 => {
                let word = |w: &[u8]| {
                    bytes[i..].starts_with(w)
                        && (i == 0 || !ident_byte(bytes[i - 1]))
                        && (i + w.len() == bytes.len() || !ident_byte(bytes[i + w.len()]))
                };
                if bytes[i..].starts_with(b"||") || word(b"or") {
                    return;
                }
                let width = if bytes[i..].starts_with(b"&&") {
                    2
                } else if word(b"and") {
                    3
                } else {
                    0
                };
                if width > 0 {
                    cuts.push((i, width));
                    i += width;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if cuts.is_empty() {
        output.insert(compact(value));
    } else {
        let mut start = 0;
        for (end, width) in cuts {
            collect_conjuncts(&value[start..end], output, depth + 1);
            start = end + width;
        }
        collect_conjuncts(&value[start..], output, depth + 1);
    }
}
fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.')
}
fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect()
}

fn token_start(value: &str) -> usize {
    value
        .char_indices()
        .rev()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '.'))
        .map_or(0, |(i, c)| i + c.len_utf8())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn endpoint(port: u16) -> deepnet_core::Endpoint {
        deepnet_core::Endpoint {
            ip: "198.51.100.1".parse().unwrap(),
            port,
        }
    }
    #[test]
    fn empty_filter_offers_history_and_nonempty_filter_offers_fields() {
        let mut app = DeepNet::empty(Preferences::default());
        app.remember_filter("udp.port == 53");
        app.remember_filter("tcp.port == 443");
        app.filter = "  ".into();
        assert_eq!(
            app.filter_suggestions(),
            ["tcp.port == 443", "udp.port == 53"]
        );
        app.filter = "tcp.po".into();
        assert_eq!(app.filter_suggestions(), ["tcp.port"]);
    }
    #[test]
    fn exclusions_append_without_replacing_user_filter_or_duplicating_terms() {
        let original = "tcp.flags.syn == 1 || udp";
        let a = endpoint(443);
        let b = endpoint(80);
        let first = append_exclusions(original, [a, a]);
        assert!(first.starts_with(&format!("({original}) && ")));
        assert_eq!(first, append_exclusions(&first, [a]));
        let spaced = first.replace(" && ", "  &&  ");
        assert_eq!(spaced, append_exclusions(&spaced, [a]));
        let second = append_exclusions(&first, [a, b]);
        assert_eq!(second, format!("({first}) && {}", endpoint_exclusion(b)));
        assert_eq!(second, append_exclusions(&second, [a, b]));
        let optional = format!("({}) || udp", endpoint_exclusion(a));
        assert_ne!(optional, append_exclusions(&optional, [a]));
        let quoted = format!("http.request.uri == {:?}", endpoint_exclusion(a));
        assert_ne!(quoted, append_exclusions(&quoted, [a]));
        assert!(
            append_exclusions(
                "",
                [deepnet_core::Endpoint {
                    ip: "2001:db8::1".parse().unwrap(),
                    port: 443
                }]
            )
            .contains("ipv6.dst == 2001:db8::1")
        );
    }
    #[test]
    fn exclusions_hide_both_directions_and_keep_other_ports_on_same_ip() {
        fn packet(id: u64, udp: bool, reverse: bool, local_port: u16, remote_port: u16) -> Packet {
            let mut data = export::synthetic(b"test", udp).unwrap().remove(0).data;
            let (src, dst, sp, dp) = if reverse {
                ([198, 51, 100, 1], [192, 0, 2, 1], remote_port, local_port)
            } else {
                ([192, 0, 2, 1], [198, 51, 100, 1], local_port, remote_port)
            };
            data[12..16].copy_from_slice(&src);
            data[16..20].copy_from_slice(&dst);
            data[20..22].copy_from_slice(&sp.to_be_bytes());
            data[22..24].copy_from_slice(&dp.to_be_bytes());
            Packet::from_bytes(id, id as f64, 0, 101, data)
        }
        let packets = [
            packet(1, false, false, 50000, 443),
            packet(2, false, true, 50000, 443),
            packet(3, false, false, 443, 80),
            packet(4, true, true, 50000, 443),
            packet(5, true, false, 443, 80),
        ];
        let temp = tempfile::Builder::new()
            .suffix(".pcapng")
            .tempfile()
            .unwrap();
        deepnet_core::write_capture(temp.path(), &packets).unwrap();
        let engine = Engine::discover().unwrap();
        let query = append_exclusions("tcp || udp", [endpoint(443)]);
        assert_eq!(
            engine.filtered_ids(temp.path(), &query).unwrap(),
            HashSet::from([3, 5])
        );
        let query = append_exclusions(&query, [endpoint(443), endpoint(80)]);
        assert!(engine.filtered_ids(temp.path(), &query).unwrap().is_empty());
    }
    #[test]
    fn visible_exclusions_follow_tab_process_filter_and_search_scope() {
        let mut app = DeepNet::empty(Preferences::default());
        let packets = [ProtocolKind::TlsClientHello, ProtocolKind::Stun]
            .into_iter()
            .enumerate()
            .map(|(i, k)| {
                let mut p = export::for_document(&PacketDocument::generate(k).unwrap())
                    .unwrap()
                    .remove(0);
                p.id = i as u64 + 1;
                p
            })
            .collect();
        app.session = Session::index_packets(packets, &[]);
        app.view = View::Packets;
        assert_eq!(app.visible_remote_endpoints().len(), 2);
        app.visible_ids = Some(HashSet::from([2]));
        app.filter_generation += 1;
        assert_eq!(
            app.visible_remote_endpoints(),
            std::collections::BTreeSet::from([app.session.connections[1].remote])
        );
        app.view = View::Connection(1);
        assert!(app.visible_remote_endpoints().is_empty());
        app.visible_ids = None;
        app.filter_generation += 1;
        assert_eq!(
            app.visible_remote_endpoints(),
            std::collections::BTreeSet::from([app.session.connections[0].remote])
        );
        app.packet_search = "does not exist".into();
        assert!(app.visible_remote_endpoints().is_empty());
        app.view = View::Connections;
        app.selected_endpoint = Some(app.session.connections[1].remote.to_string());
        assert_eq!(
            app.visible_remote_endpoints(),
            std::collections::BTreeSet::from([app.session.connections[1].remote])
        );
    }
    #[test]
    fn completion_preserves_expression_and_history_is_bounded() {
        assert_eq!(
            &"ip.addr == 1.2.3.4 && tcp.po"[token_start("ip.addr == 1.2.3.4 && tcp.po")..],
            "tcp.po"
        );
        let mut app = DeepNet::empty(Preferences::default());
        app.filter = "tcp.po".into();
        assert!(app.filter_suggestions().contains(&"tcp.port".into()));
        for n in 0..40 {
            app.remember_filter(&format!("tcp.port == {n}"));
        }
        app.remember_filter("tcp.port == 39");
        assert_eq!(app.prefs.filter_history.len(), 30);
        assert_eq!(app.prefs.filter_history[0], "tcp.port == 39");
    }
}
