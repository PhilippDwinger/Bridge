//! `design.json` (docs/14 §4.2): what a package says about itself. Strict JSON (`bridge_core::json`), at most
//! [`MAX_BYTES`], every field checked, unknown fields refused. Names and texts are only ever shown as text.

use bridge_core::json::parse_strict;
use serde_json::{Map, Value};
use thiserror::Error;

/// Largest `design.json`.
pub const MAX_BYTES: usize = 16 * 1024;
/// The format of the package itself.
pub const FORMAT: u64 = 1;
/// Length of an id.
const ID_LEN: std::ops::RangeInclusive<usize> = 2..=32;
/// Longest name, author and description (characters).
const MAX_NAME: usize = 40;
const MAX_AUTHOR: usize = 60;
const MAX_DESCRIPTION: usize = 300;
/// Largest part of a version (`a.b.c`) and of an interface version (`major.minor`).
const MAX_VERSION_PART: u32 = 99_999;
const MAX_INTERFACE_PART: u16 = 999;
/// Longest field name repeated in an error.
const MAX_NAME_IN_ERROR: usize = 40;

/// The fields of `design.json` that are required.
const FIELDS: [&str; 11] = [
    "format",
    "id",
    "name",
    "version",
    "author",
    "description",
    "interface",
    "targets",
    "base",
    "color_scheme",
    "preview",
];
/// The fields of `design.json` that may be missing.
const OPTIONAL: [&str; 1] = ["family"];

/// Why a `design.json` is refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ManifestError {
    /// Not strict JSON, too large, or not an object.
    #[error("design.json: {0}")]
    Json(String),
    /// A field the format does not know (fail closed).
    #[error("design.json: unknown field {0:?}")]
    UnknownField(String),
    /// A required field is missing.
    #[error("design.json: field {0:?} is missing")]
    Missing(&'static str),
    /// A field breaks its rule.
    #[error("design.json: field {0:?} is not valid")]
    Invalid(&'static str),
}

/// A version `a.b.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// An interface version `major.minor` (docs/14 §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interface {
    /// Another major version than Bridge's: the package is not loaded.
    pub major: u16,
    /// New pages, fields, actions and blocks raise the minor version.
    pub minor: u16,
}

impl std::fmt::Display for Interface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Where a package may act (docs/14 §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    /// BridgeControll's own pages.
    Controll,
    /// The frame of the Bridge-Browser (stage 7).
    Browser,
    /// Websites made from templates (stage 7).
    Templates,
}

impl Target {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "controll" => Some(Self::Controll),
            "browser" => Some(Self::Browser),
            "templates" => Some(Self::Templates),
            _ => None,
        }
    }
}

/// What lies below the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// The standard CSS loads first, the package on top (colour and font packages).
    Standard,
    /// The package brings everything itself.
    None,
}

/// The colour scheme of the browser's own parts (form controls, scroll bars).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorScheme {
    /// Light.
    Light,
    /// Dark.
    Dark,
    /// Light or dark, as Windows says.
    Auto,
}

impl ColorScheme {
    /// The value of the CSS property `color-scheme`.
    #[must_use]
    pub fn css(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
            Self::Auto => "light dark",
        }
    }
}

/// Four colours (`#RRGGBB`) for the card in the choice of designs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// Background.
    pub bg: String,
    /// Surface of cards.
    pub surface: String,
    /// Main text.
    pub text: String,
    /// Accent.
    pub accent: String,
}

/// A checked `design.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// `a-z0-9-`, 2-32 characters, starts with a letter.
    pub id: String,
    /// Shown as text, 1-40 characters.
    pub name: String,
    /// `a.b.c`.
    pub version: Version,
    /// Only shown, never trusted (docs/14 §8.3).
    pub author: String,
    /// 0-300 characters.
    pub description: String,
    /// The interface the package was built against.
    pub interface: Interface,
    /// Where it acts (at least one, each once).
    pub targets: Vec<Target>,
    /// What lies below it.
    pub base: Base,
    /// The browser's colour scheme.
    pub color_scheme: ColorScheme,
    /// The preview colours.
    pub preview: Preview,
    /// The family it belongs to (docs/14 §4.2): the choice of designs shows a family as one card that opens a list of
    /// its members. Rules like an id; the families of the built-in packages are reserved ([`crate::FAMILIES`]).
    pub family: Option<String>,
}

impl Manifest {
    /// Reads and checks a `design.json`.
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        let value = parse_strict(bytes, MAX_BYTES).map_err(|error| ManifestError::Json(error.to_string()))?;
        let Value::Object(object) = value else {
            return Err(ManifestError::Json("not an object".into()));
        };
        if let Some(unknown) =
            object.keys().find(|key| !FIELDS.contains(&key.as_str()) && !OPTIONAL.contains(&key.as_str()))
        {
            return Err(ManifestError::UnknownField(unknown.chars().take(MAX_NAME_IN_ERROR).collect()));
        }
        if field(&object, "format")?.as_u64() != Some(FORMAT) {
            return Err(ManifestError::Invalid("format"));
        }
        let id = text(&object, "id")?;
        if !id_ok(id) {
            return Err(ManifestError::Invalid("id"));
        }
        Ok(Self {
            id: id.to_owned(),
            name: shown(&object, "name", 1, MAX_NAME)?,
            version: parse_version(text(&object, "version")?).ok_or(ManifestError::Invalid("version"))?,
            author: shown(&object, "author", 0, MAX_AUTHOR)?,
            description: shown(&object, "description", 0, MAX_DESCRIPTION)?,
            interface: parse_interface(text(&object, "interface")?).ok_or(ManifestError::Invalid("interface"))?,
            targets: targets(field(&object, "targets")?)?,
            base: match text(&object, "base")? {
                "standard" => Base::Standard,
                "none" => Base::None,
                _ => return Err(ManifestError::Invalid("base")),
            },
            color_scheme: match text(&object, "color_scheme")? {
                "light" => ColorScheme::Light,
                "dark" => ColorScheme::Dark,
                "auto" => ColorScheme::Auto,
                _ => return Err(ManifestError::Invalid("color_scheme")),
            },
            preview: preview(field(&object, "preview")?)?,
            family: match object.get("family") {
                None => None,
                Some(value) => Some(
                    value
                        .as_str()
                        .filter(|family| id_ok(family))
                        .map(str::to_owned)
                        .ok_or(ManifestError::Invalid("family"))?,
                ),
            },
        })
    }

    /// Whether Bridge can load it: the same major interface version (docs/14 §4.2).
    #[must_use]
    pub fn compatible(&self, bridge: Interface) -> bool {
        self.interface.major == bridge.major
    }

    /// Whether it acts on `target`.
    #[must_use]
    pub fn targets(&self, target: Target) -> bool {
        self.targets.contains(&target)
    }
}

/// Whether `id` is a valid package id: `a-z0-9-`, 2-32 characters, starts with a letter.
#[must_use]
pub fn id_ok(id: &str) -> bool {
    ID_LEN.contains(&id.len())
        && id.bytes().next().is_some_and(|first| first.is_ascii_lowercase())
        && id.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn field<'a>(object: &'a Map<String, Value>, name: &'static str) -> Result<&'a Value, ManifestError> {
    object.get(name).ok_or(ManifestError::Missing(name))
}

fn text<'a>(object: &'a Map<String, Value>, name: &'static str) -> Result<&'a str, ManifestError> {
    field(object, name)?.as_str().ok_or(ManifestError::Invalid(name))
}

/// A text that is shown: `min..=max` characters, no control characters, not only blanks (if required).
fn shown(object: &Map<String, Value>, name: &'static str, min: usize, max: usize) -> Result<String, ManifestError> {
    let value = text(object, name)?;
    let count = value.chars().count();
    let blank = value.trim().is_empty();
    if count < min || count > max || value.chars().any(char::is_control) || (min > 0 && blank) {
        return Err(ManifestError::Invalid(name));
    }
    Ok(value.to_owned())
}

/// A decimal number without sign or leading zero, at most `max`.
fn number(part: &str, max: u32) -> Option<u32> {
    if part.is_empty() || part.len() > 5 || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if part.len() > 1 && part.starts_with('0') {
        return None;
    }
    part.parse::<u32>().ok().filter(|value| *value <= max)
}

fn parse_version(text: &str) -> Option<Version> {
    let mut parts = text.split('.');
    let version = Version(
        number(parts.next()?, MAX_VERSION_PART)?,
        number(parts.next()?, MAX_VERSION_PART)?,
        number(parts.next()?, MAX_VERSION_PART)?,
    );
    parts.next().is_none().then_some(version)
}

fn parse_interface(text: &str) -> Option<Interface> {
    let (major, minor) = text.split_once('.')?;
    let max = u32::from(MAX_INTERFACE_PART);
    let major = u16::try_from(number(major, max)?).ok()?;
    let minor = u16::try_from(number(minor, max)?).ok()?;
    Some(Interface { major, minor })
}

fn targets(value: &Value) -> Result<Vec<Target>, ManifestError> {
    let invalid = || ManifestError::Invalid("targets");
    let list = value.as_array().ok_or_else(invalid)?;
    if list.is_empty() || list.len() > 3 {
        return Err(invalid());
    }
    let mut targets = Vec::with_capacity(list.len());
    for item in list {
        let target = item.as_str().and_then(Target::parse).ok_or_else(invalid)?;
        if targets.contains(&target) {
            return Err(invalid());
        }
        targets.push(target);
    }
    Ok(targets)
}

/// Whether `text` is a colour `#RRGGBB`.
#[must_use]
pub fn color_ok(text: &str) -> bool {
    text.len() == 7 && text.starts_with('#') && text.bytes().skip(1).all(|byte| byte.is_ascii_hexdigit())
}

fn preview(value: &Value) -> Result<Preview, ManifestError> {
    let invalid = || ManifestError::Invalid("preview");
    let object = value.as_object().ok_or_else(invalid)?;
    if object.len() != 4 {
        return Err(invalid());
    }
    let color = |name: &str| {
        object.get(name).and_then(Value::as_str).filter(|text| color_ok(text)).map(str::to_owned).ok_or_else(invalid)
    };
    Ok(Preview { bg: color("bg")?, surface: color("surface")?, text: color("text")?, accent: color("accent")? })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn good() -> Value {
        json!({
            "format": 1,
            "id": "grove",
            "name": "Grove",
            "version": "1.0.0",
            "author": "Paddy",
            "description": "Amber on aubergine. Warm, calm, a little jazz.",
            "interface": "1.0",
            "targets": ["controll", "templates"],
            "base": "standard",
            "color_scheme": "dark",
            "preview": { "bg": "#1C1420", "surface": "#241A27", "text": "#EFE6D6", "accent": "#e3a15a" }
        })
    }

    fn parse(value: &Value) -> Result<Manifest, ManifestError> {
        Manifest::parse(value.to_string().as_bytes())
    }

    fn with(name: &str, value: Value) -> Value {
        let mut manifest = good();
        manifest[name] = value;
        manifest
    }

    #[test]
    fn a_good_manifest_reads() -> Result<(), ManifestError> {
        let manifest = parse(&good())?;
        assert_eq!(manifest.id, "grove");
        assert_eq!(manifest.version, Version(1, 0, 0));
        assert_eq!(manifest.version.to_string(), "1.0.0");
        assert_eq!(manifest.interface, Interface { major: 1, minor: 0 });
        assert_eq!(manifest.targets, vec![Target::Controll, Target::Templates]);
        assert!(manifest.targets(Target::Controll) && !manifest.targets(Target::Browser));
        assert_eq!((manifest.base, manifest.color_scheme), (Base::Standard, ColorScheme::Dark));
        assert_eq!(manifest.preview.accent, "#e3a15a");
        assert!(manifest.compatible(crate::INTERFACE));
        assert!(parse(&with("author", json!("")))?.author.is_empty(), "author may be empty");
        assert_eq!(parse(&with("color_scheme", json!("auto")))?.color_scheme.css(), "light dark");
        assert_eq!(manifest.family, None, "family may be missing");
        assert_eq!(parse(&with("family", json!("grove")))?.family.as_deref(), Some("grove"));
        Ok(())
    }

    #[test]
    fn another_major_interface_reads_but_is_not_compatible() -> Result<(), ManifestError> {
        let manifest = parse(&with("interface", json!("2.0")))?;
        assert!(!manifest.compatible(crate::INTERFACE));
        assert!(parse(&with("interface", json!("1.7")))?.compatible(crate::INTERFACE), "newer minor: still loads");
        Ok(())
    }

    /// Attack: every field broken in the ways a hostile package would try - each one refused, never a panic.
    #[test]
    fn every_broken_field_is_refused() {
        let cases: Vec<(&str, Value)> = vec![
            ("format", json!(2)),
            ("format", json!("1")),
            ("id", json!("Grove")),
            ("id", json!("g")),
            ("id", json!("1grove")),
            ("id", json!("-grove")),
            ("id", json!("../x")),
            ("id", json!("grove theme")),
            ("id", json!("a".repeat(33))),
            ("id", json!("grövé")),
            ("name", json!("")),
            ("name", json!("   ")),
            ("name", json!("x".repeat(41))),
            ("name", json!("Grove\u{0000}")),
            ("name", json!("Line\nbreak")),
            ("name", json!(5)),
            ("author", json!("a".repeat(61))),
            ("description", json!("d".repeat(301))),
            ("version", json!("1.0")),
            ("version", json!("1.0.0.0")),
            ("version", json!("01.0.0")),
            ("version", json!("1.0.-1")),
            ("version", json!("1.0.x")),
            ("version", json!("100000.0.0")),
            ("version", json!(" 1.0.0")),
            ("interface", json!("1")),
            ("interface", json!("1.0.0")),
            ("interface", json!("1000.0")),
            ("interface", json!("v1.0")),
            ("targets", json!([])),
            ("targets", json!(["controll", "controll"])),
            ("targets", json!(["everything"])),
            ("targets", json!(["controll", "browser", "templates", "controll"])),
            ("targets", json!("controll")),
            ("base", json!("grove")),
            ("base", json!(null)),
            ("color_scheme", json!("light dark")),
            ("preview", json!({ "bg": "#FFF", "surface": "#FFFFFF", "text": "#000000", "accent": "#123456" })),
            ("preview", json!({ "bg": "red", "surface": "#FFFFFF", "text": "#000000", "accent": "#123456" })),
            ("preview", json!({ "bg": "#12345G", "surface": "#FFFFFF", "text": "#000000", "accent": "#123456" })),
            ("preview", json!({ "bg": "#123456", "surface": "#FFFFFF", "text": "#000000" })),
            (
                "preview",
                json!({ "bg": "#123456", "surface": "#FFFFFF", "text": "#000000", "accent": "#123456", "x": "#000000" }),
            ),
            ("preview", json!(["#123456"])),
            ("family", json!("Grove")),
            ("family", json!("../grove")),
            ("family", json!("g")),
            ("family", json!("a".repeat(33))),
            ("family", json!(null)),
            ("family", json!(["grove"])),
        ];
        for (name, value) in cases {
            let bad = with(name, value.clone());
            assert!(parse(&bad).is_err(), "{name} = {value}");
        }
    }

    #[test]
    fn unknown_missing_and_malformed_are_refused() {
        let mut extra = good();
        extra["script"] = json!("alert(1)");
        assert_eq!(parse(&extra), Err(ManifestError::UnknownField("script".into())));
        let mut long = good();
        long["k".repeat(500)] = json!(1);
        assert!(matches!(parse(&long), Err(ManifestError::UnknownField(name)) if name.len() == MAX_NAME_IN_ERROR));
        for name in FIELDS {
            let mut missing = good();
            if let Some(object) = missing.as_object_mut() {
                object.remove(name);
            }
            assert_eq!(parse(&missing), Err(ManifestError::Missing(name)), "{name}");
        }
        for bad in [&b"[]"[..], b"null", b"{", b"", b"{\"id\":\"a\",\"id\":\"b\"}"] {
            assert!(matches!(Manifest::parse(bad), Err(ManifestError::Json(_))), "{:?}", String::from_utf8_lossy(bad));
        }
        let mut huge = good();
        huge["description"] = json!("d".repeat(MAX_BYTES));
        assert!(matches!(parse(&huge), Err(ManifestError::Json(_))), "size checked before parsing");
        assert!(matches!(Manifest::parse(&[b'['; 200]), Err(ManifestError::Json(_))), "nesting");
    }
}
