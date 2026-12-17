use super::*;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Section {
    Appearance,
    Capture,
    Protocols,
}

pub(super) struct SettingsDraft {
    pub(super) section: Section,
    language: Language,
    dark: Option<bool>,
    zoom: f32,
    engine_path: String,
    capture_filter: String,
    keylog: String,
    decode_as: String,
    ring_mb: String,
    ring_files: String,
    error: String,
}
impl SettingsDraft {
    pub(super) fn new(prefs: &Preferences) -> Self {
        Self {
            section: Section::Appearance,
            language: prefs.language,
            dark: prefs.dark,
            zoom: prefs.zoom,
            engine_path: prefs.engine_path.clone(),
            capture_filter: prefs.capture_filter.clone(),
            keylog: prefs.keylog.clone(),
            decode_as: prefs.decode_as.clone(),
            ring_mb: prefs.ring_mb.to_string(),
            ring_files: prefs.ring_files.to_string(),
            error: String::new(),
        }
    }
    fn apply(&self, prefs: &mut Preferences) -> Result<(), &'static str> {
        let mb = self
            .ring_mb
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| *n <= 2000)
            .ok_or(prefs.language.text(
                "Размер файла: от 0 до 2000 MiB",
                "File size must be from 0 to 2000 MiB",
            ))?;
        let files = if mb == 0 {
            self.ring_files
                .trim()
                .parse::<u32>()
                .unwrap_or(prefs.ring_files)
                .clamp(2, 100)
        } else {
            self.ring_files
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|n| (2..=100).contains(n))
                .ok_or(prefs.language.text(
                    "Файлов в буфере: от 2 до 100",
                    "Ring buffer must contain from 2 to 100 files",
                ))?
        };
        prefs.language = self.language;
        prefs.dark = self.dark;
        prefs.zoom = self.zoom;
        prefs.engine_path = self.engine_path.trim().into();
        prefs.capture_filter = self.capture_filter.clone();
        prefs.keylog = self.keylog.trim().into();
        prefs.decode_as = self.decode_as.clone();
        prefs.ring_mb = mb;
        prefs.ring_files = files;
        Ok(())
    }
}

fn row(ui: &mut egui::Ui, label: &str, content: impl FnOnce(&mut egui::Ui, f32)) {
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(160., 32.),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_min_size(egui::vec2(160., 32.));
                ui.label(label);
            },
        );
        let width = ui.available_width();
        ui.allocate_ui_with_layout(
            egui::vec2(width, 32.),
            egui::Layout::top_down(egui::Align::Min),
            |ui| content(ui, width),
        );
    });
}
fn path(ui: &mut egui::Ui, value: &mut String, width: f32, language: Language, folder: bool) {
    ui.horizontal(|ui| {
        ui.add(input(
            value,
            (width - 92. - ui.spacing().item_spacing.x).max(40.),
        ));
        if ui
            .add_sized([92., 32.], button(language.text("Выбрать", "Browse")))
            .clicked()
        {
            let dialog = rfd::FileDialog::new();
            let chosen = if folder {
                dialog.pick_folder()
            } else {
                dialog.pick_file()
            };
            if let Some(chosen) = chosen {
                *value = chosen.display().to_string();
            }
        }
    });
}

impl DeepNet {
    pub(super) fn settings_window(&mut self, ctx: &egui::Context) {
        let form = self
            .settings_draft
            .get_or_insert_with(|| SettingsDraft::new(&self.prefs));
        let lang = self.prefs.language;
        let mut open = true;
        let mut apply = false;
        let mut cancel = false;
        let maximum_width = (ctx.content_rect().width() - 48.).max(320.);
        let width = maximum_width.min(680.);
        let shown = egui::Window::new(lang.text("Настройки", "Settings"))
            .id(egui::Id::new("settings_v4"))
            .open(&mut open)
            .default_width(680.)
            .min_width(width)
            .max_width(width)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .frame(egui::Frame::window(&ctx.style()).inner_margin(16))
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(16., 12.);
                ui.horizontal(|ui| {
                    for (section, ru, en) in [
                        (Section::Appearance, "Интерфейс", "Appearance"),
                        (Section::Capture, "Захват", "Capture"),
                        (Section::Protocols, "Протоколы", "Protocols"),
                    ] {
                        if ui
                            .add(button(lang.text(ru, en)).selected(form.section == section))
                            .clicked()
                        {
                            form.section = section;
                        }
                    }
                });
                ui.separator();
                let height = (ctx.content_rect().height() - 300.).clamp(40., 220.);
                egui::ScrollArea::vertical()
                    .id_salt("settings_form_v4")
                    .max_height(height)
                    .min_scrolled_height(height)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(12., 8.);
                        match form.section {
                            Section::Appearance => {
                                row(ui, lang.text("Язык", "Language"), |ui, width| {
                                    egui::ComboBox::from_id_salt("settings_language_v4")
                                        .width(width)
                                        .selected_text(if form.language == Language::Russian {
                                            "Русский"
                                        } else {
                                            "English"
                                        })
                                        .show_ui(ui, |ui| {
                                            ui.selectable_value(
                                                &mut form.language,
                                                Language::Russian,
                                                "Русский",
                                            );
                                            ui.selectable_value(
                                                &mut form.language,
                                                Language::English,
                                                "English",
                                            );
                                        });
                                });
                                row(ui, lang.text("Тема", "Theme"), |ui, width| {
                                    egui::ComboBox::from_id_salt("settings_theme_v4")
                                        .width(width)
                                        .selected_text(match form.dark {
                                            None => lang.text("Системная", "System"),
                                            Some(false) => lang.text("Светлая", "Light"),
                                            Some(true) => lang.text("Темная", "Dark"),
                                        })
                                        .show_ui(ui, |ui| {
                                            for (value, ru, en) in [
                                                (None, "Системная", "System"),
                                                (Some(false), "Светлая", "Light"),
                                                (Some(true), "Темная", "Dark"),
                                            ] {
                                                ui.selectable_value(
                                                    &mut form.dark,
                                                    value,
                                                    lang.text(ru, en),
                                                );
                                            }
                                        });
                                });
                                row(ui, lang.text("Масштаб", "Zoom"), |ui, width| {
                                    egui::ComboBox::from_id_salt("settings_zoom_v4")
                                        .width(width)
                                        .selected_text(format!("{:.0}%", form.zoom * 100.))
                                        .show_ui(ui, |ui| {
                                            for zoom in [0.75, 1., 1.25, 1.5, 1.75, 2.] {
                                                ui.selectable_value(
                                                    &mut form.zoom,
                                                    zoom,
                                                    format!("{:.0}%", zoom * 100.),
                                                );
                                            }
                                        });
                                });
                            }
                            Section::Capture => {
                                row(
                                    ui,
                                    lang.text("Папка движка", "Engine folder"),
                                    |ui, width| path(ui, &mut form.engine_path, width, lang, true),
                                );
                                row(
                                    ui,
                                    lang.text("Фильтр захвата", "Capture filter"),
                                    |ui, width| {
                                        ui.add(
                                            input(&mut form.capture_filter, width)
                                                .hint_text("tcp or udp"),
                                        );
                                    },
                                );
                                row(
                                    ui,
                                    lang.text("Размер файла, MiB", "File size, MiB"),
                                    |ui, width| {
                                        ui.add(input(&mut form.ring_mb, width).char_limit(4))
                                            .on_hover_text(lang.text(
                                                "0 отключает кольцевой буфер",
                                                "0 disables the ring buffer",
                                            ));
                                    },
                                );
                                row(
                                    ui,
                                    lang.text("Файлов в буфере", "Files in ring buffer"),
                                    |ui, width| {
                                        ui.add_enabled(
                                            form.ring_mb.trim() != "0",
                                            input(&mut form.ring_files, width).char_limit(3),
                                        );
                                    },
                                );
                                row(ui, lang.text("Драйвер", "Driver"), |ui, width| {
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(width, 32.),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.hyperlink_to("Npcap", "https://npcap.com/#download");
                                        },
                                    );
                                });
                            }
                            Section::Protocols => {
                                row(ui, "TLS key log", |ui, width| {
                                    path(ui, &mut form.keylog, width, lang, false)
                                });
                                row(ui, "Decode As", |ui, width| {
                                    ui.add(
                                        egui::TextEdit::multiline(&mut form.decode_as)
                                            .desired_width((width - 20.).max(40.))
                                            .desired_rows(5)
                                            .font(egui::TextStyle::Monospace)
                                            .margin(10.)
                                            .hint_text("tcp.port==8443,tls"),
                                    );
                                });
                            }
                        }
                    });
                if !form.error.is_empty() {
                    ui.colored_label(ui.visuals().error_fg_color, &form.error);
                }
                ui.separator();
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    apply = ui
                        .add_sized([112., 32.], theme::primary(lang.text("Применить", "Apply")))
                        .clicked();
                    cancel = ui
                        .add_sized([112., 32.], button(lang.text("Отмена", "Cancel")))
                        .clicked();
                });
            });
        #[cfg(test)]
        if let Some(shown) = &shown {
            ctx.data_mut(|d| d.insert_temp(egui::Id::new("settings_bounds"), shown.response.rect));
        }
        let _ = shown;
        if apply {
            match form.apply(&mut self.prefs) {
                Ok(()) => {
                    self.settings = false;
                    self.settings_draft = None;
                    self.discover();
                }
                Err(error) => {
                    form.error = error.into();
                    form.section = Section::Capture;
                }
            }
        } else if cancel || !open {
            self.settings = false;
            self.settings_draft = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings_validate_before_apply_and_keep_live_filter_history() {
        let mut prefs = Preferences::default();
        let mut form = SettingsDraft::new(&prefs);
        form.engine_path = "changed".into();
        form.ring_mb = "bad".into();
        assert!(form.apply(&mut prefs).is_err());
        assert!(prefs.engine_path.is_empty());
        form.ring_mb = "512".into();
        form.ring_files = "12".into();
        prefs.filter_history.push("tcp".into());
        form.apply(&mut prefs).unwrap();
        assert_eq!((prefs.ring_mb, prefs.ring_files), (512, 12));
        assert_eq!(prefs.filter_history, ["tcp"]);
        form.ring_files = "1".into();
        assert!(form.apply(&mut prefs).is_err());
        form.ring_mb = "0".into();
        form.ring_files.clear();
        form.apply(&mut prefs).unwrap();
        assert_eq!(prefs.ring_mb, 0);
    }
}
