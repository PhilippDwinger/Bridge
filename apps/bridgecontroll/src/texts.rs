//! The visible texts of BridgeControll (docs/03 §7a, ADR 0034): one catalog, `texts/en.json`, built into the program.
//! Rust takes them with [`t`] and [`fill`], the two HTML pages with `{{key}}` markers ([`html`]), the screens get the
//! same catalog as `/ui/texts.js` (`t('key', {name: value})` in `app.js`). Keys are always written out in full, so the
//! catalog test can find every one of them. The template pages have their own catalog (`templates/texts/en.json`,
//! docs/13 §2), see [`crate::templates`]; the same test checks it. The mechanics are `bridge_core::text`.

use std::sync::OnceLock;

use bridge_core::text::Catalog;

/// The catalog as built in (a flat JSON object `key → text`).
pub const CATALOG: &str = include_str!("../texts/en.json");

/// The catalog for the screens: `/ui/texts.js`.
pub const SCRIPT: &str = concat!("window.BridgeTexts = Object.freeze(", include_str!("../texts/en.json"), ");\n");

fn catalog() -> &'static Catalog {
    // Read once and never changed afterwards: a constant of the program (like the erasure tables of the core), not
    // state. A damaged catalog is empty - every text shows its key, and the catalog test fails.
    static PARSED: OnceLock<Catalog> = OnceLock::new();
    PARSED.get_or_init(|| Catalog::parse(CATALOG).unwrap_or_default())
}

/// The text of `key` - the key itself if the catalog lacks it.
#[must_use]
pub fn t(key: &'static str) -> &'static str {
    catalog().text(key)
}

/// The text of `key` with its placeholders `{name}` filled in, in one pass (a value is never read as a placeholder).
/// Unknown placeholders stay as they are.
#[must_use]
pub fn fill(key: &'static str, values: &[(&str, &str)]) -> String {
    catalog().fill(key, values)
}

/// An HTML page with its `{{key}}` markers replaced by the texts (escaped as HTML text).
#[must_use]
pub fn html(page: &[u8]) -> Vec<u8> {
    catalog().fill_page(&String::from_utf8_lossy(page)).into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_core::text::{keys_used, lint, markers};
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    #[test]
    fn missing_texts_show_their_key() {
        assert_eq!(fill("no.such.key", &[]), "no.such.key");
        assert_eq!(html(b"<p>{{no.such.key}} {{Bad Key}} {{x</p>"), b"<p>no.such.key {{Bad Key}} {{x</p>");
    }

    /// The files with `extension` in `dir` and its folders (two levels; folders named `texts` skipped).
    fn files(dir: &Path, extension: &str, depth: usize, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if depth > 0 && !path.ends_with("texts") {
                    files(&path, extension, depth - 1, out);
                }
            } else if path.extension().and_then(|e| e.to_str()) == Some(extension) && !path.ends_with("texts.rs") {
                out.push(path);
            }
        }
    }

    /// The sources with `extension` below `dir` (of this crate), read.
    fn sources(dir: &str, extension: &str) -> Vec<String> {
        let mut found = Vec::new();
        files(&Path::new(env!("CARGO_MANIFEST_DIR")).join(dir), extension, 2, &mut found);
        found.iter().map(|path| std::fs::read_to_string(path).unwrap_or_default()).collect()
    }

    /// Every key the program uses (`t("…")`, `fill("…"` in Rust, also after a line break, `t('…'` and `sys('…'` in
    /// the screens, text markers in the pages).
    fn used_keys() -> BTreeSet<String> {
        let mut used = BTreeSet::new();
        for source in sources("src", "rs") {
            used.extend(keys_used(&source, "t(", '"'));
            used.extend(keys_used(&source, "fill(", '"'));
            used.extend(markers(&source));
        }
        for source in sources("ui", "js") {
            used.extend(keys_used(&source, "t(", '\''));
            // Texts of the system layer: the screens pass only the key (docs/14 §5.7).
            used.extend(keys_used(&source, "sys(", '\''));
        }
        for source in sources("ui", "html") {
            used.extend(markers(&source));
        }
        used
    }

    #[test]
    fn the_catalog_has_every_used_key_and_nothing_else() {
        let problems = lint(CATALOG, &used_keys());
        assert!(problems.is_empty(), "texts/en.json:\n{}", problems.join("\n"));
        assert!(!catalog().is_empty(), "the built-in catalog reads");
        assert!(SCRIPT.starts_with("window.BridgeTexts = Object.freeze({") && SCRIPT.ends_with("}\n);\n"));
    }

    #[test]
    fn the_page_catalog_has_every_used_key_and_nothing_else() {
        let mut used = BTreeSet::new();
        for source in sources("templates", "js") {
            used.extend(keys_used(&source, "t(", '\''));
            // `{{` in the scripts of the pages would not be filled - only index.html is.
            assert!(markers(&source).is_empty(), "text markers in a page script: {:?}", markers(&source));
        }
        for source in sources("templates", "html") {
            used.extend(markers(&source));
        }
        let problems = lint(crate::templates::PAGE_TEXTS, &used);
        assert!(problems.is_empty(), "templates/texts/en.json:\n{}", problems.join("\n"));
    }
}
