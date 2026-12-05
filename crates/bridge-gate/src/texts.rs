//! The visible texts of the gate (docs/03 §7a, ADR 0034): its catalog `texts/en.json`, built in - the small pages of
//! [`crate::proxy`]. The gate depends on no Bridge crate (ADR 0025), so this is a small copy of `bridge_core::text`:
//! read once, never changed afterwards; a key the catalog lacks shows itself. Log lines and console messages are
//! English in the code.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The catalog as built in (a flat JSON object `key → text`).
const CATALOG: &str = include_str!("../texts/en.json");

/// Most texts of the gate's catalog.
const MAX_ENTRIES: usize = 200;

fn catalog() -> &'static HashMap<String, String> {
    // A constant of the program, not state. A damaged catalog is empty - every text shows its key, the test fails.
    static PARSED: OnceLock<HashMap<String, String>> = OnceLock::new();
    PARSED.get_or_init(|| {
        serde_json::from_str::<HashMap<String, String>>(CATALOG)
            .ok()
            .filter(|texts| texts.len() <= MAX_ENTRIES)
            .unwrap_or_default()
    })
}

/// The text of `key` - the key itself if the catalog lacks it.
pub(crate) fn t(key: &'static str) -> &'static str {
    catalog().get(key).map_or(key, String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The keys after `t("` in the gate's sources (not as the end of a longer name).
    fn used_keys() -> BTreeSet<String> {
        let mut used = BTreeSet::new();
        for source in [include_str!("proxy.rs"), include_str!("lib.rs"), include_str!("route.rs")] {
            for (at, _) in source.match_indices("t(\"") {
                if source[..at].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                    continue;
                }
                if let Some(key) = source[at + 3..].split('"').next() {
                    used.insert(key.to_owned());
                }
            }
        }
        used
    }

    /// Every used key is in the catalog, every text is used, keys are well-formed, texts English and trimmed.
    #[test]
    fn the_catalog_has_every_used_key_and_nothing_else() {
        let entries: serde_json::Map<String, serde_json::Value> = serde_json::from_str(CATALOG).unwrap_or_default();
        assert_eq!(catalog().len(), entries.len(), "the catalog reads");
        let used = used_keys();
        let mut problems = Vec::new();
        for (key, value) in &entries {
            let text = value.as_str().unwrap_or_default();
            if !key.starts_with("gate.") || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_') {
                problems.push(format!("{key}: bad key"));
            }
            if text.is_empty() || text.trim() != text || text.chars().any(|c| "äöüÄÖÜß„".contains(c)) {
                problems.push(format!("{key}: empty, untrimmed or German: {text}"));
            }
            if !used.contains(key) {
                problems.push(format!("{key}: never used"));
            }
        }
        problems.extend(used.iter().filter(|key| !entries.contains_key(*key)).map(|key| format!("{key}: missing")));
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        assert_eq!(t("no.such.key"), "no.such.key");
    }
}
