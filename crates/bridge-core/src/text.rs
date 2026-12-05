//! Text catalogs (ADR 0034): every visible text of a program in one flat JSON object `key → text`, built into the
//! program and read once; placeholders `{name}` are filled in one pass. Also the checks every program's catalog test
//! runs ([`keys_used`], [`markers`], [`lint`]) - one set of rules for all catalogs.

use std::collections::{BTreeSet, HashMap};

/// Longest key.
pub const MAX_KEY: usize = 80;
/// Longest text (characters).
pub const MAX_TEXT: usize = 2000;
/// Most entries of a catalog.
pub const MAX_ENTRIES: usize = 4000;
/// Longest placeholder name.
const MAX_NAME: usize = 32;

/// Characters that mark a German text (the catalogs are English, ADR 0034).
const GERMAN_LETTERS: &str = "äöüÄÖÜß„";
/// Words that mark a German text.
const GERMAN_WORDS: [&str; 11] = ["und", "nicht", "der", "das", "ist", "mit", "wird", "kein", "keine", "noch", "bitte"];

/// A catalog: texts by key. Read once from the built-in JSON, never changed afterwards.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    texts: HashMap<String, String>,
}

impl Catalog {
    /// Reads a catalog; `None` unless it is a flat JSON object of at most [`MAX_ENTRIES`] valid keys ([`valid_key`])
    /// with texts of 1-[`MAX_TEXT`] characters.
    #[must_use]
    pub fn parse(json: &str) -> Option<Self> {
        let entries: serde_json::Map<String, serde_json::Value> = serde_json::from_str(json).ok()?;
        if entries.len() > MAX_ENTRIES {
            return None;
        }
        let mut texts = HashMap::with_capacity(entries.len());
        for (key, value) in entries {
            let text = value.as_str()?;
            if !valid_key(&key) || text.is_empty() || text.chars().count() > MAX_TEXT {
                return None;
            }
            texts.insert(key, text.to_owned());
        }
        Some(Self { texts })
    }

    /// The text of `key`, if the catalog has it.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.texts.get(key).map(String::as_str)
    }

    /// The text of `key` - the key itself if the catalog lacks it (a missing text shows, it never breaks a page).
    #[must_use]
    pub fn text<'a>(&'a self, key: &'a str) -> &'a str {
        self.get(key).unwrap_or(key)
    }

    /// The text of `key` with its placeholders filled ([`fill`]).
    #[must_use]
    pub fn fill(&self, key: &str, values: &[(&str, &str)]) -> String {
        fill(self.text(key), values)
    }

    /// An HTML page with its `{{key}}` markers replaced by the texts, escaped as HTML text; a key the catalog lacks
    /// shows itself, anything that is no marker of a valid key stays as it is.
    #[must_use]
    pub fn fill_page(&self, page: &str) -> String {
        let mut out = String::with_capacity(page.len());
        let mut rest = page;
        while let Some(open) = rest.find("{{") {
            out.push_str(&rest[..open]);
            let after = &rest[open + 2..];
            match after.find("}}").map(|close| &after[..close]).filter(|key| valid_key(key)) {
                Some(key) => {
                    out.push_str(&escape_html(self.text(key)));
                    rest = &after[key.len() + 2..];
                }
                None => {
                    out.push_str("{{");
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// Number of texts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.texts.len()
    }

    /// Whether the catalog has no texts (a damaged one is read as empty).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.texts.is_empty()
    }
}

/// A key: `a-z`, `0-9`, `.`, `_`, `-`, 1-[`MAX_KEY`] characters, starting with a letter.
#[must_use]
pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY
        && key.as_bytes()[0].is_ascii_lowercase()
        && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

/// `text` with `{name}` (`name`: `a-z` and `_`, 1-32 characters) replaced by its value, in one pass: a value is never
/// read as a placeholder. Unknown placeholders stay as they are.
#[must_use]
pub fn fill(text: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let name_len = after.bytes().take_while(|b| b.is_ascii_lowercase() || *b == b'_').count();
        let closed = name_len > 0 && name_len <= MAX_NAME && after.as_bytes().get(name_len) == Some(&b'}');
        let value = closed.then(|| values.iter().find(|(name, _)| *name == &after[..name_len])).flatten();
        match value {
            Some((_, value)) => {
                out.push_str(value);
                rest = &after[name_len + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// HTML-escapes a text (also double quotes, so it is safe in attributes).
#[must_use]
pub fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// For the catalog tests: the keys `source` uses after `call` (`t(`, `fill(` - not as the end of a longer name such as
/// `.t(` or `alert(`), spaces or line breaks, then `quote` … `quote`.
#[must_use]
pub fn keys_used(source: &str, call: &str, quote: char) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for (at, _) in source.match_indices(call) {
        let before = source[..at].chars().next_back();
        if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
            continue;
        }
        let Some(rest) = source[at + call.len()..].trim_start().strip_prefix(quote) else { continue };
        if let Some(key) = rest.split(quote).next().filter(|key| valid_key(key)) {
            keys.insert(key.to_owned());
        }
    }
    keys
}

/// For the catalog tests: the keys of the `{{key}}` markers in `source`.
#[must_use]
pub fn markers(source: &str) -> BTreeSet<String> {
    source
        .match_indices("{{")
        .filter_map(|(at, _)| source[at + 2..].split("}}").next().filter(|key| valid_key(key)))
        .map(str::to_owned)
        .collect()
}

/// For the catalog tests: what is wrong with a catalog - not a flat object of texts, a bad key, an empty, overlong or
/// untrimmed text, a German one, a key that is `used` but missing, a key that is never used. Empty: all good.
#[must_use]
pub fn lint(json: &str, used: &BTreeSet<String>) -> Vec<String> {
    let entries: serde_json::Map<String, serde_json::Value> = match serde_json::from_str(json) {
        Ok(entries) => entries,
        Err(error) => return vec![format!("not a JSON object: {error}")],
    };
    let mut problems = Vec::new();
    if entries.len() > MAX_ENTRIES {
        problems.push(format!("more than {MAX_ENTRIES} texts"));
    }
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
        if text.chars().any(|c| GERMAN_LETTERS.contains(c)) {
            problems.push(format!("{key}: German? {text}"));
        }
        let words: Vec<&str> = text.split(|c: char| !c.is_alphabetic()).collect();
        for german in GERMAN_WORDS {
            if words.contains(&german) {
                problems.push(format!("{key}: German word '{german}'? {text}"));
            }
        }
        if !used.contains(key) {
            problems.push(format!("{key}: in the catalog but never used"));
        }
    }
    for key in used {
        if !entries.contains_key(key) {
            problems.push(format!("{key}: used but not in the catalog"));
        }
    }
    if problems.is_empty() && Catalog::parse(json).is_none() {
        problems.push("the catalog does not read".to_owned());
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_and_placeholders() {
        let catalog = Catalog::parse(r#"{"a.b": "Hello {name}, {name}!", "c": "x"}"#).unwrap_or_default();
        assert_eq!(catalog.len(), 2);
        assert_eq!(catalog.fill("a.b", &[("name", "Ann")]), "Hello Ann, Ann!");
        assert_eq!(catalog.text("missing.key"), "missing.key", "a missing text shows its key");
        assert_eq!(fill("{a} {b}", &[("a", "1")]), "1 {b}");
        assert_eq!(fill("ü {a}", &[("a", "2")]), "ü 2");
        assert_eq!(fill("{{a}}", &[("a", "3")]), "{3}");
        assert_eq!(
            Catalog::parse(r#"{"t": "go"}"#).unwrap_or_default().fill_page("<p>{{t}} {{no.key}} {{Bad}} {{x</p>"),
            "<p>go no.key {{Bad}} {{x</p>"
        );
    }

    /// Attack: a value with placeholders or HTML in it is put in as it is, never read again - and a page marker's
    /// text is escaped.
    #[test]
    fn values_are_never_read_again() {
        assert_eq!(fill("{a} {b}", &[("a", "{b}"), ("b", "<i>")]), "{b} <i>");
        assert_eq!(fill(&format!("{{{}}}", "a".repeat(33)), &[]), format!("{{{}}}", "a".repeat(33)));
        let catalog = Catalog::parse(r#"{"x": "<script>\"&"}"#).unwrap_or_default();
        assert_eq!(catalog.fill_page("{{x}}"), "&lt;script&gt;&quot;&amp;");
    }

    /// Attack: a broken or oversized catalog is refused as a whole (it is read as empty - every text shows its key).
    #[test]
    fn bad_catalogs_are_refused() {
        let many: serde_json::Map<String, serde_json::Value> =
            (0..=MAX_ENTRIES).map(|n| (format!("k{n}"), serde_json::Value::from("x"))).collect();
        for bad in [
            String::new(),
            "[]".to_owned(),
            r#"{"a": 1}"#.to_owned(),
            r#"{"a": {"b": "c"}}"#.to_owned(),
            r#"{"A": "x"}"#.to_owned(),
            r#"{"a b": "x"}"#.to_owned(),
            r#"{"a": ""}"#.to_owned(),
            format!(r#"{{"a": "{}"}}"#, "x".repeat(MAX_TEXT + 1)),
            format!(r#"{{"{}": "x"}}"#, "a".repeat(MAX_KEY + 1)),
            serde_json::Value::Object(many).to_string(),
        ] {
            assert!(Catalog::parse(&bad).is_none(), "{}", &bad[..bad.len().min(40)]);
        }
        for good in ["a", "common.cancel", "wizard.step3.title", "a-b_c.9"] {
            assert!(valid_key(good), "{good}");
        }
        for bad in ["", "A", "1a", ".a", "a b", "a/b", "ä", &"a".repeat(81)] {
            assert!(!valid_key(bad), "{bad}");
        }
    }

    #[test]
    fn keys_are_found_and_checked() {
        let source = "t(\"a.one\") x.t(\"no\") alert(\"no\") fill(\n  \"b.two\", &[]) t('c.three') t(\"Bad Key\")";
        assert_eq!(keys_used(source, "t(", '"'), BTreeSet::from(["a.one".to_owned()]));
        assert_eq!(keys_used(source, "fill(", '"'), BTreeSet::from(["b.two".to_owned()]));
        assert_eq!(keys_used(source, "t(", '\''), BTreeSet::from(["c.three".to_owned()]));
        assert_eq!(markers("<p>{{x.y}} {{Bad}}</p>"), BTreeSet::from(["x.y".to_owned()]));
        let used = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
        assert!(lint(r#"{"a": "One", "b": "Two"}"#, &used).is_empty());
        let problems = lint(r#"{"a": "Das ist gut", "c": " x", "D": "y"}"#, &used).join("\n");
        for expected in [
            "a: German word",
            "c: empty, too long or spaces",
            "D: bad key",
            "b: used but not",
            "c: in the catalog but never",
        ] {
            assert!(problems.contains(expected), "{expected}: {problems}");
        }
        assert_eq!(lint("[]", &used).len(), 1);
    }
}
