//! "Aussehen" (ADR 0017 Nachtrag 6): color presets of BridgeControll's own pages. Only looks - nothing else changes.
//! A preset is a `data-theme` on `<html>`; `ui/app.css` sets the design tokens for it. The choice is kept in
//! `<app folder>/appearance.json`; the page comes with it from the program (no flash of the default colors).

use std::path::Path;

use serde_json::{Value, json};

use crate::config;
use crate::texts;

/// The file in the app folder.
pub const FILE: &str = "appearance.json";
/// The default preset (no `data-theme`).
pub const STANDARD: &str = "standard";
/// Largest file read back.
const MAX_FILE_BYTES: u64 = 4096;

/// One preset: id, name, colors for the preview (background, surface, text, accent).
pub struct Theme {
    /// Its id (`data-theme`).
    pub id: &'static str,
    /// Its name on the settings page (from the text catalog).
    pub name: fn() -> &'static str,
    /// Preview colors: background, surface, text, accent.
    pub preview: [&'static str; 4],
}

/// The presets, in the order they are offered; the first is the default.
pub const THEMES: [Theme; 6] = [
    Theme { id: STANDARD, name: || texts::t("theme.standard"), preview: ["#F7F8FB", "#FFFFFF", "#0E1A33", "#3369FF"] },
    Theme { id: "system", name: || texts::t("theme.system"), preview: ["#F7F8FB", "#172238", "#0E1A33", "#3369FF"] },
    Theme { id: "nacht", name: || texts::t("theme.night"), preview: ["#0E1626", "#172238", "#E8EEF9", "#4C7DFF"] },
    Theme { id: "wald", name: || texts::t("theme.forest"), preview: ["#F4F8F5", "#FFFFFF", "#10261B", "#1F7A50"] },
    Theme { id: "abendrot", name: || texts::t("theme.sunset"), preview: ["#FBF6F3", "#FFFFFF", "#2A1610", "#C2551A"] },
    Theme { id: "violett", name: || texts::t("theme.violet"), preview: ["#F7F6FC", "#FFFFFF", "#1C1433", "#6E44F0"] },
];

/// Whether `id` is a preset.
#[must_use]
pub fn known(id: &str) -> bool {
    THEMES.iter().any(|theme| theme.id == id)
}

/// The chosen preset of `app_dir` (none, unreadable or unknown: [`STANDARD`]).
#[must_use]
pub fn load(app_dir: &Path) -> &'static str {
    let path = app_dir.join(FILE);
    if std::fs::metadata(&path).map_or(true, |meta| meta.len() > MAX_FILE_BYTES) {
        return STANDARD;
    }
    let Ok(value) = std::fs::read(&path)
        .map_err(|_| ())
        .and_then(|bytes| bridge_core::json::parse_strict(&bytes, MAX_FILE_BYTES as usize).map_err(|_| ()))
    else {
        return STANDARD;
    };
    let chosen = value.get("theme").and_then(Value::as_str).unwrap_or_default();
    THEMES.iter().find(|theme| theme.id == chosen).map_or(STANDARD, |theme| theme.id)
}

/// Saves the preset `id` (unknown: refused).
pub fn save(app_dir: &Path, id: &str) -> Result<Value, String> {
    if !known(id) {
        return Err(texts::t("settings.no_theme").into());
    }
    config::write_private(&app_dir.join(FILE), json!({"theme": id}).to_string().as_bytes())?;
    Ok(json!({"ok": true, "theme": id}))
}

/// What the start page and the settings page need: the chosen preset and all presets.
#[must_use]
pub fn view(app_dir: &Path) -> Value {
    let themes: Vec<Value> =
        THEMES.iter().map(|theme| json!({"id": theme.id, "name": (theme.name)(), "preview": theme.preview})).collect();
    json!({"theme": load(app_dir), "themes": themes})
}

/// The start page with the preset on `<html>` (the standard one unchanged).
#[must_use]
pub fn page(html: &[u8], theme: &str) -> Vec<u8> {
    let theme = if known(theme) { theme } else { STANDARD };
    if theme == STANDARD {
        return html.to_vec();
    }
    let text = String::from_utf8_lossy(html);
    text.replacen("<html lang=\"en\">", &format!("<html lang=\"en\" data-theme=\"{theme}\">"), 1).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_are_saved_and_read_back() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        assert_eq!(load(dir.path()), STANDARD, "nothing chosen yet");
        save(dir.path(), "nacht")?;
        assert_eq!(load(dir.path()), "nacht");
        assert_eq!(view(dir.path())["themes"].as_array().map(Vec::len), Some(THEMES.len()));
        let html = b"<!doctype html>\n<html lang=\"en\">\n<head>";
        assert_eq!(page(html, "nacht"), b"<!doctype html>\n<html lang=\"en\" data-theme=\"nacht\">\n<head>".to_vec());
        assert_eq!(page(html, STANDARD), html.to_vec());
        Ok(())
    }

    /// Attack: only ids of the list are saved or put into the page; a broken or huge file means "Standard".
    #[test]
    fn only_known_presets() -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        for bad in ["", "Nacht", "nacht\"><script>", "../x", "dunkel"] {
            assert!(save(dir.path(), bad).is_err(), "{bad:?}");
        }
        let html = b"<html lang=\"en\">";
        assert_eq!(page(html, "x\" onload=\"alert(1)"), html.to_vec());
        std::fs::write(dir.path().join(FILE), b"{\"theme\": \"evil\"}").map_err(|e| e.to_string())?;
        assert_eq!(load(dir.path()), STANDARD);
        std::fs::write(dir.path().join(FILE), b"kaputt").map_err(|e| e.to_string())?;
        assert_eq!(load(dir.path()), STANDARD);
        std::fs::write(dir.path().join(FILE), vec![b' '; 5000]).map_err(|e| e.to_string())?;
        assert_eq!(load(dir.path()), STANDARD);
        Ok(())
    }
}
