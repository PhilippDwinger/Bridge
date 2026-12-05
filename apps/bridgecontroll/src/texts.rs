//! The visible texts of BridgeControll (docs/03 §7a, ADR 0034): one catalog, `texts/en.json`, built into the program.
//! Rust takes them with [`t`] and [`fill`], the two HTML pages with `{{key}}` markers ([`html`]), the screens get the
//! same catalog as `/ui/texts.js` (`t('key', {name: value})` in `app.js`). Keys are always written out in full, so the
//! catalog test can find every one of them.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The catalog as built in (a flat JSON object `key → text`).
pub const CATALOG: &str = include_str!("../texts/en.json");

/// The catalog for the screens: `/ui/texts.js`.
pub const SCRIPT: &str = concat!("window.BridgeTexts = Object.freeze(", include_str!("../texts/en.json"), ");\n");

/// Longest key.
pub const MAX_KEY: usize = 80;
/// Longest text.
pub const MAX_TEXT: usize = 2000;

fn catalog() -> &'static HashMap<String, String> {
    // Parsed once and never changed afterwards: a constant of the program (like the erasure tables of the core), not
    // state. A damaged catalog is empty - every text shows its key, and the catalog test fails.
    static PARSED: OnceLock<HashMap<String, String>> = OnceLock::new();
    PARSED.get_or_init(|| serde_json::from_str(CATALOG).unwrap_or_default())
}

/// The text of `key` - the key itself if the catalog lacks it.
#[must_use]
pub fn t(key: &'static str) -> &'static str {
    catalog().get(key).map_or(key, String::as_str)
}

/// The text of `key` with its placeholders `{name}` filled in, in one pass (a value is never read as a placeholder).
/// Unknown placeholders stay as they are.
#[must_use]
pub fn fill(key: &'static str, values: &[(&str, &str)]) -> String {
    substitute(t(key), |name| values.iter().find(|(known, _)| *known == name).map(|(_, value)| (*value).to_owned()))
}

/// `text` with `{name}` (`name`: `a-z` and `_`, 1-32 characters) replaced by `value(name)` where it has one.
fn substitute(text: &str, value: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let name_len = after.bytes().take_while(|b| b.is_ascii_lowercase() || *b == b'_').count();
        let closed = name_len > 0 && name_len <= 32 && after.as_bytes().get(name_len) == Some(&b'}');
        match (closed, closed.then(|| value(&after[..name_len])).flatten()) {
            (true, Some(value)) => {
                out.push_str(&value);
                rest = &after[name_len + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// An HTML page with its `{{key}}` markers replaced by the texts (escaped as HTML text).
#[must_use]
pub fn html(page: &[u8]) -> Vec<u8> {
    let page = String::from_utf8_lossy(page);
    let mut out = String::with_capacity(page.len());
    let mut rest: &str = &page;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        match after.find("}}").map(|close| &after[..close]).filter(|key| valid_key(key)) {
            Some(key) => {
                let text = catalog().get(key).map_or(key, String::as_str);
                out.push_str(&escape(text));
                rest = &after[key.len() + 2..];
            }
            None => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out.into_bytes()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A key: `a-z`, `0-9`, `.`, `_`, `-`, 1-[`MAX_KEY`] characters, starting with a letter.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY
        && key.as_bytes()[0].is_ascii_lowercase()
        && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    #[test]
    fn placeholders_are_filled_once_and_as_text() {
        let f = |name: &str| match name {
            "name" => Some("{port}<b>".to_owned()),
            "port" => Some("8443".to_owned()),
            _ => None,
        };
        assert_eq!(substitute("Hi {name} on {port}", f), "Hi {port}<b> on 8443", "a value is not read again");
        assert_eq!(substitute("{unknown} {} {Name} {name", f), "{unknown} {} {Name} {name");
        assert_eq!(substitute("{{port}}", f), "{8443}");
        assert_eq!(substitute("ü {port}", f), "ü 8443");
        assert_eq!(fill("no.such.key", &[]), "no.such.key", "a missing key shows itself");
        assert_eq!(html(b"<p>{{no.such.key}} {{Bad Key}} {{x</p>"), b"<p>no.such.key {{Bad Key}} {{x</p>");
        assert_eq!(escape("<a href=\"x\">&</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;");
    }

    #[test]
    fn keys_are_checked() {
        for good in ["a", "common.cancel", "wizard.step3.title", "a-b_c.9"] {
            assert!(valid_key(good), "{good}");
        }
        for bad in ["", "A", "1a", ".a", "a b", "a/b", "ä", &"a".repeat(81)] {
            assert!(!valid_key(bad), "{bad}");
        }
    }

    /// Every key the program uses (`t("…")`, `fill("…"` in Rust, also after a line break, `t('…'` in the screens,
    /// text markers in the pages).
    fn used_keys() -> BTreeSet<String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut used = BTreeSet::new();
        let mut scan = |dir: &str, extension: &str, starts: &[&str], quote: &str, end: char| {
            let Ok(entries) = std::fs::read_dir(root.join(dir)) else { return };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some(extension) || path.ends_with("texts.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                for start in starts {
                    for (at, _) in text.match_indices(start) {
                        let before = text[..at].chars().next_back();
                        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                            continue; // part of a longer name (`.t(`, `alert(`)
                        }
                        let Some(rest) = text[at + start.len()..].trim_start().strip_prefix(quote) else { continue };
                        if let Some(key) = rest.split(end).next().filter(|key| valid_key(key)) {
                            used.insert(key.to_owned());
                        }
                    }
                }
            }
        };
        scan("src", "rs", &["t(", "fill("], "\"", '"');
        scan("src", "rs", &["{{"], "", '}');
        scan("ui", "js", &["t("], "'", '\'');
        scan("ui", "html", &["{{"], "", '}');
        used
    }

    #[test]
    fn the_catalog_has_every_used_key_and_nothing_else() -> Result<(), String> {
        let entries: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(CATALOG).map_err(|error| format!("texts/en.json: {error}"))?;
        let mut problems = Vec::new();
        for (key, value) in &entries {
            let Some(text) = value.as_str() else {
                problems.push(format!("{key}: not a text"));
                continue;
            };
            if !valid_key(key) {
                problems.push(format!("{key}: bad key"));
            }
            if text.is_empty() || text.chars().count() > MAX_TEXT || text.trim() != text {
                problems.push(format!("{key}: empty, too long or spaces at the ends"));
            }
            if text.chars().any(|c| "äöüÄÖÜß„".contains(c)) {
                problems.push(format!("{key}: German? {text}"));
            }
            let words = text.split(|c: char| !c.is_alphabetic()).collect::<Vec<_>>();
            for german in ["und", "nicht", "der", "das", "ist", "mit", "wird", "kein", "keine", "noch", "bitte"] {
                if words.contains(&german) {
                    problems.push(format!("{key}: German word '{german}'? {text}"));
                }
            }
        }
        let used = used_keys();
        for key in &used {
            if !entries.contains_key(key) {
                problems.push(format!("{key}: used but not in texts/en.json"));
            }
        }
        for key in entries.keys() {
            if !used.contains(key) {
                problems.push(format!("{key}: in texts/en.json but never used"));
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        assert_eq!(catalog().len(), entries.len(), "the built-in catalog parses");
        assert!(SCRIPT.starts_with("window.BridgeTexts = Object.freeze({") && SCRIPT.ends_with("}\n);\n"));
        Ok(())
    }
}
