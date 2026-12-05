//! The visible texts of the node (docs/03 §7a, ADR 0034): one catalog, `texts/en.json`, built in - the public pages
//! ([`crate::public`]), Bridge Login in the frame (`login.js`, which gets the `login.*` texts put in front of it,
//! [`login_script`]), the messages of the administration, and those of the program's modules BridgeControll uses
//! as they are (`bin/bridge-node`: `apps`, `names`, `backup`; that is why [`t`] and [`fill`] are public - one program,
//! one catalog). The mechanics are `bridge_core::text`; keys are written out in full, so the catalog test finds every
//! one of them.

use std::sync::OnceLock;

use bridge_core::text::Catalog;

/// The catalog as built in (a flat JSON object `key → text`).
const CATALOG: &str = include_str!("../texts/en.json");

/// The frame's login script (docs/11 §9.4) without its texts.
const LOGIN_JS: &str = include_str!("login.js");

/// The texts of the login script: the keys with this prefix.
const LOGIN_PREFIX: &str = "login.";

/// The move page's script (docs/11 §21) without its texts.
const MOVE_JS: &str = include_str!("move.js");

/// The texts of the move script.
const MOVE_PREFIX: &str = "move.";

fn catalog() -> &'static Catalog {
    // Read once and never changed afterwards: a constant of the program, not state. A damaged catalog is empty -
    // every text shows its key, and the catalog test fails.
    static PARSED: OnceLock<Catalog> = OnceLock::new();
    PARSED.get_or_init(|| Catalog::parse(CATALOG).unwrap_or_default())
}

/// The text of `key` - the key itself if the catalog lacks it.
#[must_use]
pub fn t(key: &'static str) -> &'static str {
    catalog().text(key)
}

/// The text of `key` with its placeholders `{name}` filled in, in one pass (a value is never read as a placeholder).
#[must_use]
pub fn fill(key: &'static str, values: &[(&str, &str)]) -> String {
    catalog().fill(key, values)
}

/// `/login.js`: `window.BRIDGE_TEXTS` - the `login.*` texts, frozen - then the script (one file: no second request,
/// the frame's CSP stays as it is).
pub(crate) fn login_script() -> &'static str {
    static SCRIPT: OnceLock<String> = OnceLock::new();
    SCRIPT.get_or_init(|| with_texts(LOGIN_PREFIX, LOGIN_JS))
}

/// `/move.js` (docs/11 §21): the `move.*` texts, then the script - like [`login_script`].
pub(crate) fn move_script() -> &'static str {
    static SCRIPT: OnceLock<String> = OnceLock::new();
    SCRIPT.get_or_init(|| with_texts(MOVE_PREFIX, MOVE_JS))
}

/// `window.BRIDGE_TEXTS` with the texts whose keys start with `prefix`, frozen, then `script`.
fn with_texts(prefix: &str, script: &str) -> String {
    let all: serde_json::Map<String, serde_json::Value> = serde_json::from_str(CATALOG).unwrap_or_default();
    let texts: serde_json::Map<String, serde_json::Value> =
        all.into_iter().filter(|(key, _)| key.starts_with(prefix)).collect();
    format!("window.BRIDGE_TEXTS = Object.freeze({});\n{script}", serde_json::Value::Object(texts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_core::text::{keys_used, lint};
    use std::collections::BTreeSet;
    use std::path::Path;

    /// The sources with `extension` in `dir` and its folders (two levels), read - this file left out.
    fn sources(dir: &Path, extension: &str, depth: usize, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if depth > 0 {
                    sources(&path, extension, depth - 1, out);
                }
            } else if path.extension().and_then(|e| e.to_str()) == Some(extension) && !path.ends_with("texts.rs") {
                out.push(std::fs::read_to_string(&path).unwrap_or_default());
            }
        }
    }

    /// Every key the node uses: `t("…")`, `fill("…"` and `html_text("…")` (escaped for a page, [`crate::public`]) in Rust,
    /// here and in the program (`bin/bridge-node`, ADR 0034 Teil 44), `t("…")` in `login.js`.
    fn used_keys() -> BTreeSet<String> {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let (src, program) = (manifest.join("src"), manifest.join("../../bin/bridge-node/src"));
        assert!(program.is_dir(), "the program's sources are part of the check: {}", program.display());
        let (mut rust, mut script) = (Vec::new(), Vec::new());
        sources(&src, "rs", 2, &mut rust);
        sources(&program, "rs", 2, &mut rust);
        sources(&src, "js", 0, &mut script);
        let mut used = BTreeSet::new();
        for source in &rust {
            used.extend(keys_used(source, "t(", '"'));
            used.extend(keys_used(source, "fill(", '"'));
            used.extend(keys_used(source, "html_text(", '"'));
        }
        for source in &script {
            used.extend(keys_used(source, "t(", '"'));
        }
        used
    }

    #[test]
    fn the_catalog_has_every_used_key_and_nothing_else() {
        let problems = lint(CATALOG, &used_keys());
        assert!(problems.is_empty(), "texts/en.json:\n{}", problems.join("\n"));
        assert!(!catalog().is_empty(), "the built-in catalog reads");
    }

    /// The login script carries exactly the `login.*` texts - nothing of the rest of the catalog - in front of the
    /// unchanged script.
    #[test]
    fn the_login_script_gets_its_texts() -> Result<(), String> {
        let script = login_script();
        let (head, rest) = script.split_once('\n').ok_or("no first line")?;
        assert_eq!(rest, LOGIN_JS);
        let json = head
            .strip_prefix("window.BRIDGE_TEXTS = Object.freeze(")
            .and_then(|json| json.strip_suffix(");"))
            .ok_or("first line")?;
        let texts: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        assert!(texts.len() > 40 && texts.keys().all(|key| key.starts_with(LOGIN_PREFIX)), "{texts:?}");
        assert_eq!(texts["login.log_in"], "Log in");
        Ok(())
    }

    /// The move script likewise carries exactly the `move.*` texts.
    #[test]
    fn the_move_script_gets_its_texts() -> Result<(), String> {
        let (head, rest) = move_script().split_once('\n').ok_or("no first line")?;
        assert_eq!(rest, MOVE_JS);
        let json = head
            .strip_prefix("window.BRIDGE_TEXTS = Object.freeze(")
            .and_then(|json| json.strip_suffix(");"))
            .ok_or("first line")?;
        let texts: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(json).map_err(|e| e.to_string())?;
        assert!(texts.len() > 8 && texts.keys().all(|key| key.starts_with(MOVE_PREFIX)), "{texts:?}");
        Ok(())
    }
}
