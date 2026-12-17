use super::*;

pub(super) fn editable(kind: ProtocolKind, key: &str) -> bool {
    match kind {
        ProtocolKind::TlsClientHello | ProtocolKind::DtlsClientHello => {
            matches!(key, "random" | "session_id" | "cipher_suites")
        }
        ProtocolKind::QuicInitial => matches!(
            key,
            "random"
                | "session_id"
                | "cipher_suites"
                | "version"
                | "dcid"
                | "scid"
                | "packet_number"
                | "token"
        ),
        ProtocolKind::Http => key == "method" || key.starts_with("header:"),
        ProtocolKind::Stun => {
            matches!(key, "message_type" | "transaction_id") || key.starts_with("attribute:")
        }
        ProtocolKind::WireGuard => matches!(
            key,
            "sender_index" | "receiver_index" | "receiver_public_key" | "cookie_key"
        ),
        ProtocolKind::DiscordIpDiscovery => matches!(key, "type" | "ssrc" | "port" | "address"),
    }
}
fn field_label(key: &str, language: Language) -> String {
    match key {
        "random" => "Random (hex)",
        "session_id" => "Session ID (hex)",
        "cipher_suites" => language.text("Наборы шифров (hex)", "Cipher suites (hex)"),
        "version" => language.text("Версия QUIC", "QUIC version"),
        "dcid" => "DCID (hex)",
        "scid" => "SCID (hex)",
        "token" => "Token (hex)",
        "packet_number" => language.text("Номер пакета", "Packet number"),
        "method" => language.text("Метод HTTP", "HTTP method"),
        "message_type" | "type" => language.text("Тип сообщения", "Message type"),
        "transaction_id" => "Transaction ID (hex)",
        "sender_index" => "Sender index",
        "receiver_index" => "Receiver index",
        "receiver_public_key" => language.text("Ключ получателя (hex)", "Receiver key (hex)"),
        "cookie_key" => "Cookie key (hex)",
        "ssrc" => "SSRC",
        "address" => language.text("Адрес", "Address"),
        "port" => language.text("Порт", "Port"),
        _ => return key.to_owned(),
    }
    .into()
}
fn extension_name(id: u16) -> String {
    let name = match id {
        0 => "SNI",
        10 => "Supported groups",
        11 => "EC point formats",
        13 => "Signature algorithms",
        16 => "ALPN",
        21 => "Padding",
        23 => "Extended master secret",
        35 => "Session ticket",
        41 => "Pre-shared key",
        43 => "Supported versions",
        45 => "PSK modes",
        51 => "Key share",
        57 => "QUIC parameters",
        0xfe0d => "ECH",
        _ => "Extension",
    };
    format!("{name} ({id})")
}
impl DeepNet {
    pub(super) fn editor_view(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let previous_kind = self.editor.kind;
            egui::ComboBox::from_id_salt("editor_kind_v3")
                .width(200.)
                .selected_text(self.editor.kind.name())
                .show_ui(ui, |ui| {
                    for kind in ProtocolKind::ALL {
                        ui.selectable_value(&mut self.editor.kind, kind, kind.name());
                    }
                });
            if self.editor.kind != previous_kind {
                match PacketDocument::generate(self.editor.kind) {
                    Ok(doc) => self.editor.set(doc),
                    Err(error) => self.editor.error = error.to_string(),
                }
            }
            if ui.add(button(self.t("Создать", "Generate"))).clicked() {
                match PacketDocument::generate(self.editor.kind) {
                    Ok(doc) => self.editor.set(doc),
                    Err(e) => self.editor.error = e.to_string(),
                }
            }
            if ui
                .add(button(self.t("Открыть .bin", "Open .bin")))
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .add_filter("Payload", &["bin"])
                    .pick_file()
            {
                match std::fs::read(path)
                    .map_err(anyhow::Error::from)
                    .and_then(|b| PacketDocument::detect(&b))
                {
                    Ok(doc) => self.editor.set(doc),
                    Err(e) => self.editor.error = e.to_string(),
                }
            }
            if let Some(doc) = &self.editor.document {
                ui.label(format!(
                    "{}: {} B",
                    self.t("Сообщение", "Message"),
                    doc.bytes().len()
                ));
            }
            ui.add_enabled_ui(self.editor.document.is_some(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(theme::primary(
                            self.t("Применить изменения", "Apply changes"),
                        ))
                        .clicked()
                    {
                        self.edit_document();
                    }
                    if ui
                        .add(button(self.t("Сохранить .bin", "Save .bin")))
                        .clicked()
                        && let Some(doc) = &self.editor.document
                    {
                        self.save_document(doc.clone(), false);
                    }
                    if ui
                        .add(button(self.t("Сохранить pcapng", "Save pcapng")))
                        .clicked()
                    {
                        self.save_synthetic();
                    }
                });
            });
        });
        if let Some(size) = self.editor.source_frame_size {
            ui.label(format!(
                "{}: {size} B. {}",
                self.t("Исходный кадр", "Source frame"),
                self.t(
                    "Редактируется сообщение без сетевых и транспортных заголовков.",
                    "The editor changes the message without network and transport headers."
                )
            ));
        }
        ui.add_space(8.);
        ui.columns(2, |cols| {
            egui::ScrollArea::vertical()
                .id_salt("editor_form_v3")
                .min_scrolled_height(0.)
                .auto_shrink([false, false])
                .show(&mut cols[0], |ui| {
                    ui.spacing_mut().text_edit_width =
                        (ui.available_width() - theme::LABEL - 12.).clamp(100., 480.);
                    if self.editor.document.is_none() {
                        ui.label(self.t(
                            "Создайте сообщение или откройте .bin",
                            "Generate a message or open .bin",
                        ));
                        return;
                    }
                    let kind = self.editor.kind;
                    let language = self.prefs.language;
                    egui::Grid::new("editor_main_fields_v3")
                        .num_columns(2)
                        .spacing([12., 8.])
                        .show(ui, |ui| {
                            if matches!(
                                kind,
                                ProtocolKind::TlsClientHello
                                    | ProtocolKind::DtlsClientHello
                                    | ProtocolKind::QuicInitial
                            ) {
                                theme::field(ui, "SNI", &mut self.editor.sni);
                                theme::field(ui, "ALPN", &mut self.editor.alpn);
                            }
                            if kind == ProtocolKind::Http {
                                theme::field(ui, "Host", &mut self.editor.host);
                                theme::field(ui, "Path", &mut self.editor.http_path);
                            }
                            if !matches!(
                                kind,
                                ProtocolKind::WireGuard | ProtocolKind::DiscordIpDiscovery
                            ) {
                                theme::field(ui, "Padding, B", &mut self.editor.padding);
                                theme::field(
                                    ui,
                                    language.text("Размер сообщения, B", "Message size, B"),
                                    &mut self.editor.target,
                                );
                            }
                            for (key, value, _) in &mut self.editor.field_values {
                                if !editable(kind, key) {
                                    continue;
                                }
                                let label = field_label(key, language);
                                if kind == ProtocolKind::QuicInitial && key == "version" {
                                    super::ui::settings_label(ui, &label);
                                    egui::ComboBox::from_id_salt("quic_version_field")
                                        .width(ui.spacing().text_edit_width)
                                        .selected_text(if value == "6b3343cf" {
                                            "QUIC v2"
                                        } else {
                                            "QUIC v1"
                                        })
                                        .show_ui(ui, |ui| {
                                            ui.selectable_value(
                                                value,
                                                "00000001".into(),
                                                "QUIC v1",
                                            );
                                            ui.selectable_value(
                                                value,
                                                "6b3343cf".into(),
                                                "QUIC v2",
                                            );
                                        });
                                    ui.end_row();
                                } else {
                                    theme::field(ui, &label, value);
                                }
                            }
                            if kind == ProtocolKind::Stun {
                                super::ui::settings_label(
                                    ui,
                                    language.text("Ключ HMAC (hex)", "HMAC key (hex)"),
                                );
                                ui.add(
                                    input(
                                        &mut self.editor.integrity_key,
                                        ui.spacing().text_edit_width,
                                    )
                                    .password(true),
                                );
                                ui.end_row();
                            }
                        });
                    if matches!(
                        kind,
                        ProtocolKind::TlsClientHello
                            | ProtocolKind::DtlsClientHello
                            | ProtocolKind::QuicInitial
                    ) {
                        egui::CollapsingHeader::new(self.t("Расширения TLS", "TLS extensions"))
                            .id_salt("tls_extensions_v3")
                            .show(ui, |ui| {
                                let mut swap = None;
                                let count = self.editor.extensions.len();
                                for (index, (id, enabled)) in
                                    self.editor.extensions.iter_mut().enumerate()
                                {
                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            [(ui.available_width() - 152.).max(100.), 32.],
                                            egui::Checkbox::new(enabled, extension_name(*id)),
                                        );
                                        if ui
                                            .add_enabled(
                                                index > 0,
                                                button(language.text("Выше", "Up")),
                                            )
                                            .clicked()
                                        {
                                            swap = Some((index, index - 1));
                                        }
                                        if ui
                                            .add_enabled(
                                                index + 1 < count,
                                                button(language.text("Ниже", "Down")),
                                            )
                                            .clicked()
                                        {
                                            swap = Some((index, index + 1));
                                        }
                                    });
                                }
                                if let Some((a, b)) = swap {
                                    self.editor.extensions.swap(a, b);
                                }
                            });
                    }
                    if let Some(doc) = &self.editor.document {
                        egui::CollapsingHeader::new(self.t("Проверка структуры", "Validation"))
                            .show(ui, |ui| {
                                let inspection = doc.inspect();
                                ui.label(match inspection.crypto {
                                    deepnet_packets::CryptoStatus::Verified => {
                                        language.text("Целостность проверена", "Integrity verified")
                                    }
                                    deepnet_packets::CryptoStatus::Unverified => language.text(
                                        "Криптографическая целостность не подтверждена",
                                        "Cryptographic integrity is unverified",
                                    ),
                                    deepnet_packets::CryptoStatus::NotPresent => {
                                        language.text("Структура корректна", "Structure is valid")
                                    }
                                });
                                for note in inspection.notes {
                                    ui.label(note);
                                }
                                for (key, value) in inspection
                                    .fields
                                    .into_iter()
                                    .filter(|(k, _)| !editable(kind, k))
                                {
                                    ui.label(format!("{key}: {value}"));
                                }
                            });
                    }
                    if !self.editor.error.is_empty() {
                        ui.colored_label(ui.visuals().error_fg_color, &self.editor.error);
                    }
                });
            cols[1].horizontal(|ui| {
                ui.label(self.t("Байты сообщения (hex)", "Message bytes (hex)"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(button(self.t("Копировать", "Copy"))).clicked() {
                        ui.ctx().copy_text(self.editor.input.clone());
                    }
                });
            });
            egui::ScrollArea::vertical()
                .id_salt("editor_hex_v3")
                .min_scrolled_height(0.)
                .max_height((cols[1].available_height() - 40.).max(0.))
                .show(&mut cols[1], |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut self.editor.input)
                            .font(egui::TextStyle::Monospace)
                            .desired_rows(12)
                            .desired_width(f32::INFINITY)
                            .margin(10.)
                            .char_limit(32 * 1024 * 1024),
                    );
                });
            if cols[1]
                .add(button(self.t("Разобрать hex", "Parse hex")))
                .clicked()
            {
                match hex::decode(
                    self.editor
                        .input
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>(),
                )
                .map_err(anyhow::Error::from)
                .and_then(|b| PacketDocument::parse(self.editor.kind, &b))
                {
                    Ok(doc) => self.editor.set(doc),
                    Err(e) => self.editor.error = e.to_string(),
                }
            }
        });
    }
}
