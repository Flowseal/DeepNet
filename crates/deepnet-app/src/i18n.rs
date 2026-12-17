use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    Russian,
    English,
}

impl Language {
    pub fn text(self, ru: &'static str, en: &'static str) -> &'static str {
        if self == Self::Russian { ru } else { en }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn app_copy_uses_plain_punctuation() {
        for source in [
            include_str!("app.rs"),
            include_str!("app/ui.rs"),
            include_str!("app/theme.rs"),
            include_str!("app/views.rs"),
            include_str!("app/filters.rs"),
            include_str!("app/settings.rs"),
            include_str!("app/editor.rs"),
            include_str!("app/live.rs"),
            include_str!("app/inspector.rs"),
            include_str!("app/detail.rs"),
            include_str!("app/rows.rs"),
            include_str!("i18n.rs"),
        ] {
            for bad in ['\u{2014}', '\u{2013}', '\u{2022}', '\u{00b7}', '\u{2026}'] {
                assert!(!source.contains(bad), "decorative punctuation: {bad}");
            }
        }
    }
}
