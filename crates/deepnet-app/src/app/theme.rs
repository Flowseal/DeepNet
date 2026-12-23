use eframe::egui::{self, Color32, RichText};

pub(super) const CONTROL: f32 = 32.;
pub(super) const GAP: f32 = 8.;
pub(super) const LABEL: f32 = 176.;

#[derive(Clone, Copy)]
pub(super) struct RowColors {
    pub background: Color32,
    pub foreground: Color32,
}
pub(super) fn packet_colors(
    visuals: &egui::Visuals,
    color: Option<deepnet_core::PacketColor>,
    selected: bool,
) -> Option<RowColors> {
    if selected {
        return Some(selection_colors(visuals));
    }
    color.map(|c| {
        let mut hue = egui::ecolor::Hsva::from(Color32::from_rgb(
            c.background[0],
            c.background[1],
            c.background[2],
        ));
        // Some analysis rules use a saturated foreground on a neutral background.
        let foreground = egui::ecolor::Hsva::from(Color32::from_rgb(
            c.foreground[0],
            c.foreground[1],
            c.foreground[2],
        ));
        if hue.s < 0.05 && foreground.s > 0.25 {
            hue = foreground;
        }
        let (bg_s, bg_v, fg_s, fg_v) = if visuals.dark_mode {
            ((hue.s * 1.5).min(0.38), 0.20, hue.s.min(0.12), 0.90)
        } else {
            ((hue.s * 0.34).min(0.09), 0.96, hue.s.min(0.30), 0.25)
        };
        RowColors {
            background: egui::ecolor::HsvaGamma {
                h: hue.h,
                s: bg_s,
                v: bg_v,
                a: 1.,
            }
            .into(),
            foreground: egui::ecolor::HsvaGamma {
                h: hue.h,
                s: fg_s,
                v: fg_v,
                a: 1.,
            }
            .into(),
        }
    })
}
fn selection_colors(visuals: &egui::Visuals) -> RowColors {
    RowColors {
        background: visuals.selection.bg_fill,
        foreground: visuals.selection.stroke.color,
    }
}
pub(super) fn connection_colors(visuals: &egui::Visuals, state: &str, selected: bool) -> RowColors {
    if selected {
        return selection_colors(visuals);
    }
    let (bg, fg) = match (visuals.dark_mode, state) {
        (true, "Active" | "Established") => ([25, 49, 43], [184, 230, 210]),
        (true, "SYN sent") => ([60, 47, 24], [241, 216, 157]),
        (true, "Reset") => ([65, 30, 34], [247, 187, 190]),
        (true, _) => ([35, 39, 44], [170, 181, 192]),
        (false, "Active" | "Established") => ([226, 242, 235], [26, 71, 52]),
        (false, "SYN sent") => ([252, 242, 214], [102, 76, 15]),
        (false, "Reset") => ([252, 229, 230], [139, 37, 43]),
        (false, _) => ([237, 239, 242], [81, 91, 103]),
    };
    RowColors {
        background: Color32::from_rgb(bg[0], bg[1], bg[2]),
        foreground: Color32::from_rgb(fg[0], fg[1], fg[2]),
    }
}
pub(super) fn paint_cell(ui: &mut egui::Ui, colors: RowColors) {
    let rect = ui
        .max_rect()
        .expand2(ui.spacing().item_spacing * 0.5)
        .intersect(ui.clip_rect());
    ui.painter().rect_filled(rect, 0., colors.background);
    ui.visuals_mut().override_text_color = Some(colors.foreground);
}

pub(super) fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for (name, path, family) in [
        (
            "Segoe UI",
            "C:/Windows/Fonts/segoeui.ttf",
            egui::FontFamily::Proportional,
        ),
        (
            "Consolas",
            "C:/Windows/Fonts/consola.ttf",
            egui::FontFamily::Monospace,
        ),
    ] {
        if let Ok(data) = std::fs::read(path) {
            fonts
                .font_data
                .insert(name.into(), egui::FontData::from_owned(data).into());
            fonts
                .families
                .entry(family)
                .or_default()
                .insert(0, name.into());
        }
    }
    ctx.set_fonts(fonts);
}
pub(super) fn apply(ctx: &egui::Context, dark: Option<bool>) {
    let dark = dark.unwrap_or(ctx.input(|i| i.raw.system_theme) == Some(egui::Theme::Dark));
    let mut v = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = if dark {
        Color32::from_rgb(24, 27, 31)
    } else {
        Color32::from_rgb(247, 248, 250)
    };
    v.extreme_bg_color = if dark {
        Color32::from_rgb(17, 20, 24)
    } else {
        Color32::WHITE
    };
    v.selection.bg_fill = if dark {
        Color32::from_rgb(32, 66, 61)
    } else {
        Color32::from_rgb(219, 237, 232)
    };
    v.selection.stroke = egui::Stroke::new(
        1_f32,
        if dark {
            Color32::from_rgb(224, 243, 237)
        } else {
            Color32::from_rgb(20, 65, 56)
        },
    );
    v.hyperlink_color = if dark {
        Color32::from_rgb(106, 202, 179)
    } else {
        Color32::from_rgb(20, 108, 87)
    };
    v.override_text_color = Some(if dark {
        Color32::from_rgb(221, 226, 231)
    } else {
        Color32::from_rgb(33, 41, 49)
    });
    v.weak_text_color = Some(if dark {
        Color32::from_rgb(153, 164, 175)
    } else {
        Color32::from_rgb(94, 105, 117)
    });
    let border = if dark {
        Color32::from_rgb(52, 59, 67)
    } else {
        Color32::from_rgb(210, 217, 225)
    };
    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1_f32, border);
    v.widgets.inactive.bg_fill = if dark {
        Color32::from_rgb(35, 40, 46)
    } else {
        Color32::from_rgb(240, 243, 246)
    };
    v.widgets.inactive.weak_bg_fill = v.widgets.inactive.bg_fill;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1_f32, border);
    v.widgets.hovered.bg_fill = if dark {
        Color32::from_rgb(47, 55, 63)
    } else {
        Color32::from_rgb(229, 234, 240)
    };
    v.widgets.hovered.weak_bg_fill = v.widgets.hovered.bg_fill;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1_f32, v.hyperlink_color);
    for w in [
        &mut v.widgets.noninteractive,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.open,
    ] {
        w.expansion = 0.;
        w.corner_radius = egui::CornerRadius::same(4);
    }
    ctx.set_visuals(v);
    ctx.style_mut(|s| {
        s.text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(14.));
        s.text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(14.));
        s.text_styles
            .insert(egui::TextStyle::Small, egui::FontId::proportional(12.));
        s.text_styles
            .insert(egui::TextStyle::Heading, egui::FontId::proportional(20.));
        s.text_styles
            .insert(egui::TextStyle::Monospace, egui::FontId::monospace(13.));
        s.spacing.item_spacing = egui::vec2(GAP, GAP);
        s.spacing.button_padding = egui::vec2(12., 4.);
        s.spacing.interact_size.y = CONTROL;
        s.spacing.text_edit_width = 360.;
        s.spacing.combo_width = 220.;
    });
}
pub(super) fn button(text: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    egui::Button::new(text).min_size(egui::vec2(0., CONTROL))
}
pub(super) fn primary(text: impl Into<String>) -> egui::Button<'static> {
    button(RichText::new(text.into()).color(Color32::WHITE)).fill(Color32::from_rgb(26, 113, 91))
}
pub(super) fn input(text: &mut String, width: f32) -> egui::TextEdit<'_> {
    egui::TextEdit::singleline(text)
        .desired_width((width - 20.).max(20.))
        .min_size(egui::vec2(0., CONTROL))
        .vertical_align(egui::Align::Center)
        .margin(egui::Margin::symmetric(10, 0))
}
pub(super) fn field(ui: &mut egui::Ui, label: &str, value: &mut String) {
    ui.allocate_ui_with_layout(
        egui::vec2(LABEL, CONTROL),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_size(egui::vec2(LABEL, CONTROL));
            ui.label(label);
        },
    );
    ui.add(input(value, ui.spacing().text_edit_width));
    ui.end_row();
}
pub(super) fn width_changed(ui: &egui::Ui, salt: &str) -> bool {
    let id = ui.id().with(salt);
    let width = ui.available_width();
    ui.data_mut(|d| {
        let changed = d
            .get_persisted::<f32>(id)
            .is_none_or(|previous| (previous - width).abs() > 1.);
        d.insert_persisted(id, width);
        changed
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_tints_remain_readable_and_fit_both_themes() {
        fn luminance(c: Color32) -> f32 {
            let linear = |v: u8| {
                let n = v as f32 / 255.;
                if n <= 0.04045 {
                    n / 12.92
                } else {
                    ((n + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * linear(c.r()) + 0.7152 * linear(c.g()) + 0.0722 * linear(c.b())
        }
        for dark in [false, true] {
            let visuals = if dark {
                egui::Visuals::dark()
            } else {
                egui::Visuals::light()
            };
            for h in 0..360 {
                for saturation in [0., 0.15, 0.5, 1.] {
                    let color: Color32 =
                        egui::ecolor::Hsva::new(h as f32 / 360., saturation, 1., 1.).into();
                    let row = packet_colors(
                        &visuals,
                        Some(deepnet_core::PacketColor {
                            background: [color.r(), color.g(), color.b()],
                            foreground: [0, 0, 0],
                        }),
                        false,
                    )
                    .unwrap();
                    let (a, b) = (luminance(row.foreground), luminance(row.background));
                    assert!(
                        (a.max(b) + 0.05) / (a.min(b) + 0.05) >= 4.5,
                        "dark={dark} hue={h} s={saturation}: {:?} {:?} {a} {b}",
                        row.foreground,
                        row.background
                    );
                    assert!(if dark { b < 0.04 } else { b > 0.75 });
                }
            }
            let selected = packet_colors(&visuals, None, true).unwrap();
            assert_eq!(selected.background, visuals.selection.bg_fill);
        }
    }
}
