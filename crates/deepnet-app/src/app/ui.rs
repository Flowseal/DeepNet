use super::*;
use std::collections::VecDeque;

pub(super) struct Activity {
    pub counters: deepnet_engine::AdapterCounters,
    sampled: Instant,
    pub receive_rate: f64,
    pub transmit_rate: f64,
    pub history: VecDeque<f32>,
    pub ready: bool,
}

impl DeepNet {
    pub(super) fn adapter_name(&self, id: &str) -> String {
        self.activity
            .get(&id.to_ascii_lowercase())
            .map(|a| a.counters.name.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.interfaces
                    .iter()
                    .find(|i| i.id == id)
                    .map(|i| i.name.clone())
            })
            .unwrap_or_else(|| id.to_owned())
    }
    pub(super) fn update_activity(&mut self, counters: Vec<deepnet_engine::AdapterCounters>) {
        let now = Instant::now();
        for c in counters {
            let key = c.capture_id.to_ascii_lowercase();
            if let Some(a) = self.activity.get_mut(&key) {
                let elapsed = now.duration_since(a.sampled).as_secs_f64().max(0.001);
                a.receive_rate = c.received.saturating_sub(a.counters.received) as f64 / elapsed;
                a.transmit_rate =
                    c.transmitted.saturating_sub(a.counters.transmitted) as f64 / elapsed;
                if a.history.len() == 40 {
                    a.history.pop_front();
                }
                a.history
                    .push_back((a.receive_rate + a.transmit_rate) as f32);
                a.sampled = now;
                a.counters = c;
                a.ready = true;
            } else {
                self.activity.insert(
                    key,
                    Activity {
                        counters: c,
                        sampled: now,
                        receive_rate: 0.,
                        transmit_rate: 0.,
                        history: VecDeque::new(),
                        ready: false,
                    },
                );
            }
        }
    }
    pub(super) fn poll_activity(&mut self) {
        if self.screen == Screen::Adapters
            && !self.activity_pending
            && self.last_activity.elapsed() >= Duration::from_secs(1)
        {
            self.activity_pending = true;
            self.last_activity = Instant::now();
            self.launch(|| Job::Activity(deepnet_engine::adapter_counters()));
        }
    }
    pub(super) fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if self.screen == Screen::Workspace {
                if ui
                    .add_enabled(
                        self.capture.is_none() && !self.starting_capture,
                        button(self.t("Новый захват", "New capture")),
                    )
                    .clicked()
                {
                    self.screen = Screen::Adapters;
                }
                if self.capture.is_some() && ui.add(button(self.t("Остановить", "Stop"))).clicked()
                {
                    self.stop_capture();
                }
                ui.separator();
            }
            if ui
                .add_enabled(
                    self.capture.is_none() && !self.starting_capture,
                    button(self.t("Открыть файл", "Open file")),
                )
                .on_hover_text("Ctrl+O")
                .clicked()
            {
                self.open_dialog();
            }
            if self.screen == Screen::Workspace {
                if ui
                    .add_enabled(
                        !self.session.packets.is_empty(),
                        button(self.t("Сохранить", "Save")),
                    )
                    .on_hover_text("Ctrl+S")
                    .clicked()
                {
                    self.save_session();
                }
                if ui
                    .add_enabled(
                        !self.session.packets.is_empty(),
                        button(self.t("Экспорт", "Export")),
                    )
                    .clicked()
                {
                    self.export_packets();
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_sized([100., 32.], button(self.t("Настройки", "Settings")))
                    .clicked()
                {
                    self.settings = true;
                }
                if self.screen == Screen::Workspace {
                    ui.add(clipped(ui, &self.capture_label))
                        .on_hover_text(&self.capture_label);
                }
            });
        });
    }
    pub(super) fn adapter_page(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt("adapter_page_scroll")
            .show(ui, |ui| {
                let width = ui.available_width().min(1040.);
                ui.add_space(28.);
                ui.horizontal(|ui| {
                    ui.add_space(((ui.available_width() - width) / 2.).max(0.));
                    ui.vertical(|ui| {
                        ui.set_width(width);
                        ui.label(
                            RichText::new(self.t("Выбор адаптера", "Capture interface"))
                                .size(28.)
                                .strong(),
                        );
                        ui.add_space(16.);
                        ui.horizontal(|ui| {
                            ui.add(
                                input(&mut self.adapter_search, (width - 132.).max(220.))
                                    .id(egui::Id::new("adapter_search"))
                                    .hint_text(
                                        self.prefs
                                            .language
                                            .text("Найти адаптер", "Find an interface"),
                                    ),
                            );
                            if ui
                                .add_enabled(
                                    !self.starting_capture,
                                    button(self.t("Обновить", "Refresh"))
                                        .min_size(egui::vec2(124., theme::CONTROL)),
                                )
                                .clicked()
                            {
                                self.discover();
                            }
                        });
                        ui.add_space(8.);
                        if self.engine.is_none() {
                            ui.label(self.t(
                                "Для захвата нужен движок Wireshark и Npcap.",
                                "Capture requires the Wireshark engine and Npcap.",
                            ));
                            if !self.notice.is_empty() {
                                ui.label(&self.notice);
                            }
                            if ui
                                .add(button(self.t("Указать движок", "Set engine folder")))
                                .clicked()
                            {
                                self.settings = true;
                            }
                        }
                        let mut entries: Vec<_> = self
                            .interfaces
                            .iter()
                            .filter(|i| {
                                self.adapter_search.is_empty()
                                    || format!("{} {}", i.name, self.adapter_name(&i.id))
                                        .to_lowercase()
                                        .contains(&self.adapter_search.to_lowercase())
                            })
                            .cloned()
                            .collect();
                        if ui.input(|i| i.pointer.any_down() || i.pointer.any_released())
                            && !self.adapter_order.is_empty()
                        {
                            entries.sort_by_key(|i| {
                                self.adapter_order
                                    .iter()
                                    .position(|id| id == &i.id)
                                    .unwrap_or(usize::MAX)
                            });
                        } else {
                            entries.sort_by(|a, b| {
                                let score = |id: &str| {
                                    self.activity
                                        .get(&id.to_ascii_lowercase())
                                        .map_or(0., |a| a.history.iter().rev().take(5).sum::<f32>())
                                };
                                score(&b.id).total_cmp(&score(&a.id)).then_with(|| {
                                    self.adapter_name(&a.id).cmp(&self.adapter_name(&b.id))
                                })
                            });
                            self.adapter_order = entries.iter().map(|i| i.id.clone()).collect();
                        }
                        egui::ScrollArea::horizontal()
                            .id_salt("adapter_table_horizontal")
                            .show(ui, |ui| {
                                egui::Frame::new()
                                    .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
                                    .inner_margin(8)
                                    .show(ui, |ui| {
                                        ui.set_width((width - 18.).max(850.));
                                        ui.style_mut().interaction.selectable_labels = false;
                                        TableBuilder::new(ui)
                                            .id_salt("adapters_table_v3")
                                            .sense(egui::Sense::click())
                                            .resizable(false)
                                            .striped(false)
                                            .cell_layout(egui::Layout::left_to_right(
                                                egui::Align::Center,
                                            ))
                                            .min_scrolled_height(
                                                (entries.len() as f32 * 64.).clamp(64., 384.),
                                            )
                                            .max_scroll_height(384.)
                                            .column(Column::exact(28.))
                                            .column(Column::remainder().at_least(220.))
                                            .column(Column::exact(110.))
                                            .column(Column::exact(100.))
                                            .column(Column::exact(100.))
                                            .column(Column::exact(144.))
                                            .header(32., |mut h| {
                                                for title in [
                                                    "",
                                                    self.t("Адаптер", "Interface"),
                                                    self.t("Состояние", "Status"),
                                                    self.t("Прием", "Receive"),
                                                    self.t("Отправка", "Send"),
                                                    self.t("Активность", "Activity"),
                                                ] {
                                                    h.col(|ui| {
                                                        ui.label(
                                                            RichText::new(title).small().color(
                                                                ui.visuals().weak_text_color(),
                                                            ),
                                                        );
                                                    });
                                                }
                                            })
                                            .body(|body| {
                                                body.rows(56., entries.len(), |mut row| {
                                                    let i = &entries[row.index()];
                                                    let mut selected =
                                                        self.selected_interfaces.contains(&i.id);
                                                    row.set_selected(selected);
                                                    let mut toggle = false;
                                                    row.col(|ui| {
                                                        if ui.checkbox(&mut selected, "").changed()
                                                        {
                                                            toggle = true;
                                                        }
                                                    });
                                                    row.col(|ui| {
                                                        ui.vertical(|ui| {
                                                            let title = self.adapter_name(&i.id);
                                                            let a = self
                                                                .activity
                                                                .get(&i.id.to_ascii_lowercase());
                                                            ui.add(clipped(ui, &title))
                                                                .on_hover_text(&i.id);
                                                            let description = a
                                                                .map(|a| {
                                                                    a.counters.description.as_str()
                                                                })
                                                                .unwrap_or(i.name.as_str());
                                                            if description != title {
                                                                ui.label(
                                                                    RichText::new(description)
                                                                        .small()
                                                                        .color(
                                                                            ui.visuals()
                                                                                .weak_text_color(),
                                                                        ),
                                                                )
                                                                .on_hover_text(description);
                                                            }
                                                        });
                                                    });
                                                    let a = self
                                                        .activity
                                                        .get(&i.id.to_ascii_lowercase());
                                                    row.col(|ui| {
                                                        let status = a
                                                            .map(|a| {
                                                                if a.counters.connected {
                                                                    self.t("Подключен", "Connected")
                                                                } else {
                                                                    self.t(
                                                                        "Отключен",
                                                                        "Disconnected",
                                                                    )
                                                                }
                                                            })
                                                            .unwrap_or(
                                                                self.t("Нет данных", "Unavailable"),
                                                            );
                                                        ui.label(
                                                            RichText::new(status).small().color(
                                                                if a.is_some_and(|a| {
                                                                    a.counters.connected
                                                                }) {
                                                                    ui.visuals().hyperlink_color
                                                                } else {
                                                                    ui.visuals().weak_text_color()
                                                                },
                                                            ),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        ui.monospace(
                                                            a.filter(|a| a.ready)
                                                                .map(|a| rate(a.receive_rate))
                                                                .unwrap_or_else(|| "-".into()),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        ui.monospace(
                                                            a.filter(|a| a.ready)
                                                                .map(|a| rate(a.transmit_rate))
                                                                .unwrap_or_else(|| "-".into()),
                                                        );
                                                    });
                                                    row.col(|ui| {
                                                        activity_graph(ui, a);
                                                    });
                                                    if row.response().clicked() && !toggle {
                                                        selected = !selected;
                                                        toggle = true;
                                                    }
                                                    if toggle {
                                                        if selected {
                                                            if !self
                                                                .selected_interfaces
                                                                .contains(&i.id)
                                                            {
                                                                self.selected_interfaces
                                                                    .push(i.id.clone());
                                                            }
                                                        } else {
                                                            self.selected_interfaces
                                                                .retain(|id| id != &i.id);
                                                        }
                                                    }
                                                })
                                            });
                                    });
                            });
                        if entries.is_empty() && self.engine.is_some() {
                            ui.add_space(16.);
                            ui.label(self.t(
                                "Адаптеры не найдены. Проверьте Npcap и обновите список.",
                                "No interfaces found. Check Npcap and refresh the list.",
                            ));
                        }
                        ui.add_space(20.);
                        ui.label(self.t("Фильтр захвата", "Capture filter"));
                        ui.horizontal(|ui| {
                            ui.add(
                                input(&mut self.prefs.capture_filter, (width - 190.).max(160.))
                                    .font(egui::TextStyle::Monospace)
                                    .hint_text("tcp or udp"),
                            );
                            let label = if self.starting_capture {
                                self.t("Запуск захвата", "Starting capture")
                            } else {
                                self.t("Начать захват", "Start capture")
                            };
                            if ui
                                .add_enabled(
                                    self.engine.is_some()
                                        && !self.selected_interfaces.is_empty()
                                        && !self.starting_capture,
                                    theme::primary(label)
                                        .min_size(egui::vec2(182., theme::CONTROL)),
                                )
                                .clicked()
                            {
                                self.start_capture();
                            }
                        });
                        ui.add_space(8.);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{}: {}",
                                    self.t("Выбрано", "Selected"),
                                    self.selected_interfaces.len()
                                ))
                                .small()
                                .color(ui.visuals().weak_text_color()),
                            );
                            if self.source.is_some()
                                && ui
                                    .add(button(self.t("Вернуться к захвату", "Return to capture")))
                                    .clicked()
                            {
                                self.screen = Screen::Workspace;
                            }
                        });
                    });
                });
            });
    }
    pub(super) fn probes(&mut self, ui: &mut egui::Ui) {
        ui.columns(2, |cols| {
            egui::ScrollArea::vertical()
                .id_salt("probe_fields_v2")
                .min_scrolled_height(0.)
                .auto_shrink([false, false])
                .show(&mut cols[0], |ui| {
                    ui.spacing_mut().text_edit_width =
                        (ui.available_width() - theme::LABEL - 12.).clamp(120., 480.);
                    egui::Grid::new("probe_target_v2")
                        .num_columns(2)
                        .spacing([12., 8.])
                        .show(ui, |ui| {
                            theme::field(
                                ui,
                                self.prefs.language.text("Домен", "Domain"),
                                &mut self.probe_host,
                            );
                            settings_label(ui, self.t("IP / порт", "IP / port"));
                            let width = ui.spacing().text_edit_width;
                            ui.horizontal(|ui| {
                                ui.add(
                                    input(&mut self.probe_ip, (width - 104.).max(80.)).hint_text(
                                        self.prefs
                                            .language
                                            .text("Авто по домену", "Resolve domain"),
                                    ),
                                );
                                ui.add(
                                    input(&mut self.probe_port, 96.)
                                        .char_limit(5)
                                        .hint_text("443"),
                                );
                            });
                            ui.end_row();
                        });
                    ui.add_space(8.);
                    ui.horizontal_wrapped(|ui| {
                        for (name, kind) in [
                            ("DNS", ProbeKind::Dns),
                            ("TCP", ProbeKind::Tcp),
                            ("TLS", ProbeKind::Tls),
                            ("HTTP", ProbeKind::Http),
                            ("QUIC", ProbeKind::Quic),
                        ] {
                            if ui.add_enabled(!self.probe_running, button(name)).clicked() {
                                self.start_probe(vec![kind]);
                            }
                        }
                        if self.probe_running
                            && ui.add(button(self.t("Отменить", "Cancel"))).clicked()
                        {
                            self.probe_cancel.store(true, Ordering::Relaxed);
                        }
                    });
                    ui.add_space(8.);
                    ui.label(
                        RichText::new(self.t(
                            "Проверки создают соединения с указанным узлом",
                            "Probes create connections to the specified host",
                        ))
                        .small()
                        .color(ui.visuals().weak_text_color()),
                    );
                });
            text_area(&mut cols[1], &mut self.probe_log, "probe_results_v2");
        });
    }
}

pub(super) fn settings_label(ui: &mut egui::Ui, label: &str) {
    ui.allocate_ui_with_layout(
        egui::vec2(theme::LABEL, 32.),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_size(egui::vec2(theme::LABEL, theme::CONTROL));
            ui.label(label);
        },
    );
}

fn rate(n: f64) -> String {
    if n >= 1_000_000. {
        format!("{:.1} MB/s", n / 1_000_000.)
    } else if n >= 1000. {
        format!("{:.1} kB/s", n / 1000.)
    } else {
        format!("{n:.0} B/s")
    }
}
fn activity_graph(ui: &mut egui::Ui, a: Option<&Activity>) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(132., 32.), egui::Sense::hover());
    let stroke = egui::Stroke::new(1_f32, ui.visuals().widgets.noninteractive.bg_stroke.color);
    ui.painter()
        .line_segment([rect.left_bottom(), rect.right_bottom()], stroke);
    if let Some(a) = a {
        let max = a.history.iter().copied().fold(1_f32, f32::max);
        let points: Vec<_> = a
            .history
            .iter()
            .enumerate()
            .map(|(i, n)| {
                egui::pos2(
                    rect.right() - (a.history.len() - 1 - i) as f32 / 39. * rect.width(),
                    rect.bottom() - 2. - n / max * (rect.height() - 4.),
                )
            })
            .collect();
        if points.len() >= 2 {
            ui.painter().add(egui::Shape::line(
                points,
                egui::Stroke::new(1.5_f32, ui.visuals().hyperlink_color),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn counters(received: u64) -> deepnet_engine::AdapterCounters {
        deepnet_engine::AdapterCounters {
            capture_id: "\\Device\\NPF_{ABC}".into(),
            name: "Ethernet".into(),
            description: "Adapter".into(),
            connected: true,
            received,
            transmitted: 0,
        }
    }
    #[test]
    fn activity_uses_counter_deltas_and_handles_resets() {
        let mut app = DeepNet::empty(Preferences::default());
        app.update_activity(vec![counters(100)]);
        let key = "\\device\\npf_{abc}";
        assert!(!app.activity[key].ready);
        app.activity.get_mut(key).unwrap().sampled -= Duration::from_secs(1);
        app.update_activity(vec![counters(1100)]);
        assert!((950.0..=1000.0).contains(&app.activity[key].receive_rate));
        assert!(app.activity[key].ready);
        app.update_activity(vec![counters(10)]);
        assert_eq!(app.activity[key].receive_rate, 0.);
        for n in 10..70 {
            app.update_activity(vec![counters(n)]);
        }
        assert_eq!(app.activity[key].history.len(), 40);
        assert_eq!(app.activity.len(), 1);
    }
}
