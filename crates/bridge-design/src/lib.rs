//! Design packages (docs/14, ADR 0035): everything one sees in Bridge can change - nothing that happens. A package
//! brings only data (`design.json`, CSS, declarative layouts, images, fonts, texts), never code.
//!
//! This compartment holds the package format and its checks as pure functions: no I/O, no clock, no randomness
//! (like the core). Stage 2 of Teil 46 starts it with `design.json` ([`manifest`]), stage 5 adds the first checks of
//! CSS, SVG and WebP ([`check`], stricter than needed); the reader of whole packages, the tokenizer, the layout
//! checks, the rewriting and the interface tables follow in stages 3 and 4 (docs/14 §15).
//!
//! Zero Trust (Z3, Z5): every field is checked, unknown fields are refused (fail closed), every input has a limit.

#![forbid(unsafe_code)]

pub mod check;
pub mod manifest;

pub use manifest::{Base, ColorScheme, Interface, Manifest, ManifestError, Preview, Target, Version};

/// The interface version of this Bridge (docs/14 §5.6): a package built for another major version is not loaded.
pub const INTERFACE: Interface = Interface { major: 1, minor: 0 };

/// The ids of the built-in packages (docs/14 §4.3) - reserved, no imported package may use them. `grove` stays
/// reserved for the family name; its nine styles are `grove-<preset>` (stage 6).
pub const BUILT_IN: [&str; 17] = [
    "standard",
    "signature",
    "system",
    "nacht",
    "wald",
    "abendrot",
    "violett",
    "grove",
    "grove-lichtung",
    "grove-morgentau",
    "grove-herbstlaub",
    "grove-jazzkeller",
    "grove-moos",
    "grove-mondfrost",
    "grove-abendrot",
    "grove-tagebuch",
    "grove-ruhe",
];

/// The families of the built-in packages (docs/14 §4.2) - reserved: an imported package that names one is refused,
/// so it cannot slip into the list of a built-in family.
pub const FAMILIES: [&str; 1] = ["grove"];

/// The built-in package that is always there and always the way back.
pub const STANDARD: &str = "standard";

/// Whether `id` is reserved for Bridge: a built-in id or anything that starts with `bridge` (docs/14 §4.2).
#[must_use]
pub fn reserved(id: &str) -> bool {
    BUILT_IN.contains(&id) || id.starts_with("bridge")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_ids_are_reserved_and_valid() {
        for id in BUILT_IN {
            assert!(reserved(id), "{id}");
            assert!(manifest::id_ok(id), "{id}");
        }
        assert!(reserved("bridge") && reserved("bridge-dark") && reserved("bridgex"));
        assert!(!reserved("grove2") && !reserved("my-design"));
        assert!(BUILT_IN.contains(&STANDARD));
        for family in FAMILIES {
            assert!(manifest::id_ok(family) && reserved(family), "{family}");
        }
    }
}
