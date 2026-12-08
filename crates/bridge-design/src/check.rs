//! The first checks of package files (docs/14 §8.2): CSS, SVG, WebP and WOFF2. Stage 5 needs them for the built-in package
//! Bridge Signature (no package is trusted, not even a built-in one); stage 4 replaces the CSS and SVG check with the
//! tokenizer, the element tree and the rewritten output. Until then they are **stricter** than §8.2: whatever they
//! cannot read with certainty is refused (fail closed) - a backslash, an unknown at-rule, an unknown SVG element.

/// Largest CSS file of a package.
pub const MAX_CSS_BYTES: usize = 256 * 1024;
/// Largest SVG file of a package.
pub const MAX_SVG_BYTES: usize = 256 * 1024;
/// Largest picture (WebP) of a package.
pub const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;
/// Largest side of a picture in pixels.
pub const MAX_SIDE: u32 = 4096;
/// Largest font (WOFF2) of a package (docs/14 §11).
pub const MAX_FONT_BYTES: usize = 1024 * 1024;
/// Most tables in a font (real fonts have about 10 to 30).
const MAX_FONT_TABLES: u16 = 64;

/// What is wrong with a file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CheckError(pub &'static str);

/// At-rules a package may use (docs/14 §8.2).
const AT_RULES: [&str; 8] =
    ["media", "supports", "layer", "keyframes", "font-face", "container", "property", "starting-style"];
/// Functions that load something other than `url()` - refused until stage 4 rewrites them.
const LOADING: [&str; 6] = ["src(", "image-set(", "image(", "cross-fade(", "element(", "paint("];
/// Never in a package's CSS (lower case, comments removed).
const CSS_NEVER: [&str; 9] =
    ["expression(", "behavior", "-moz-binding", "javascript:", "data:", "http:", "https:", "bridge system", "</"];

/// Checks the CSS of a package: `files` are the paths of the package's own files that `url()` may name.
///
/// # Errors
/// The first rule the text breaks.
pub fn css(text: &str, files: &[&str]) -> Result<(), CheckError> {
    if text.len() > MAX_CSS_BYTES {
        return Err(CheckError("CSS file too large"));
    }
    if text.chars().any(|c| c == '\\' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))) {
        return Err(CheckError("CSS: no escapes or control characters"));
    }
    let code = without_comments(text)?.to_ascii_lowercase();
    if let Some(never) = CSS_NEVER.iter().find(|never| code.contains(**never)) {
        return Err(CheckError(match *never {
            "bridge system" => "CSS: the fonts \"Bridge System\" are reserved",
            "</" => "CSS: no markup",
            _ => "CSS: no scripts, outside addresses or data: URLs",
        }));
    }
    // `--bridge-…` are Standard's palette tokens (a package may set them), but nobody registers them anew;
    // `--sys-…` belong to Bridge alone.
    if code.contains("--sys-") || code.contains("@property --bridge-") {
        return Err(CheckError("CSS: --sys- variables and @property for --bridge- are reserved"));
    }
    for (at, _) in code.match_indices('@') {
        let name: String = code[at + 1..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
        if !AT_RULES.contains(&name.as_str()) {
            return Err(CheckError("CSS: at-rule not allowed"));
        }
    }
    // Also with a vendor prefix (`-webkit-image-set(`): stricter than needed, never too lax.
    if LOADING.iter().any(|function| code.contains(function)) {
        return Err(CheckError("CSS: only url() may load a file"));
    }
    for (at, _) in code.match_indices("attr(") {
        let inner = code[at + 5..].split(')').next().unwrap_or_default().trim();
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(CheckError("CSS: attr() only with a plain attribute name"));
        }
    }
    for (at, _) in code.match_indices("url(") {
        let declaration = code[..at].rsplit(['{', ';']).next().unwrap_or_default().trim_start();
        if declaration.starts_with("cursor") {
            return Err(CheckError("CSS: no url() in cursor"));
        }
        let inner = code[at + 4..].split(')').next().unwrap_or_default().trim();
        let target = inner.trim_matches(|c| c == '"' || c == '\'');
        if !files.contains(&target) {
            return Err(CheckError("CSS: url() names a file the package does not have"));
        }
    }
    Ok(())
}

fn without_comments(text: &str) -> Result<String, CheckError> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let end = rest[start + 2..].find("*/").ok_or(CheckError("CSS: comment not closed"))?;
        out.push(' ');
        rest = &rest[start + 2 + end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// SVG elements a package may use (lower case).
const SVG_ELEMENTS: [&str; 34] = [
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "title",
    "desc",
    "path",
    "circle",
    "ellipse",
    "rect",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "lineargradient",
    "radialgradient",
    "stop",
    "pattern",
    "mask",
    "clippath",
    "filter",
    "feblend",
    "fecolormatrix",
    "fecomposite",
    "fedropshadow",
    "feflood",
    "fegaussianblur",
    "femerge",
    "femergenode",
    "feoffset",
    "feturbulence",
    "femorphology",
];
/// The only outside addresses an SVG may contain: its XML namespaces.
const SVG_NAMESPACES: [&str; 2] = ["\"http://www.w3.org/2000/svg\"", "\"http://www.w3.org/1999/xlink\""];

/// Checks an SVG of a package: only drawing, nothing that runs, loads or links (docs/14 §8.2).
///
/// # Errors
/// The first rule the file breaks.
pub fn svg(bytes: &[u8]) -> Result<(), CheckError> {
    if bytes.len() > MAX_SVG_BYTES {
        return Err(CheckError("SVG file too large"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| CheckError("SVG: not UTF-8"))?;
    if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return Err(CheckError("SVG: control characters"));
    }
    let lower = text.to_ascii_lowercase();
    if !lower.trim_start().starts_with("<svg") || lower.contains("<!") || lower.contains("<?") {
        return Err(CheckError("SVG: must start with <svg>, no doctype, entities or processing instructions"));
    }
    for (at, _) in lower.match_indices('<') {
        let rest = lower[at + 1..].strip_prefix('/').unwrap_or(&lower[at + 1..]);
        let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        if !SVG_ELEMENTS.contains(&name.as_str()) {
            return Err(CheckError("SVG: element not allowed"));
        }
    }
    let mut outside = lower.clone();
    for namespace in SVG_NAMESPACES {
        outside = outside.replace(namespace, "\"\"");
    }
    if ["javascript:", "data:", "http:", "https:", "//", "style=", "&#"].iter().any(|never| outside.contains(never)) {
        return Err(CheckError("SVG: no scripts, styles, outside addresses or character references"));
    }
    for (at, _) in outside.match_indices('&') {
        let entity = &outside[at..];
        if !["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"].iter().any(|known| entity.starts_with(known)) {
            return Err(CheckError("SVG: unknown entity"));
        }
    }
    for (at, _) in outside.match_indices("on") {
        let before = outside[..at].chars().next_back();
        let after: String = outside[at + 2..].chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        let tail = outside[at + 2 + after.len()..].trim_start();
        if before.is_some_and(char::is_whitespace) && !after.is_empty() && tail.starts_with('=') {
            return Err(CheckError("SVG: no event attributes"));
        }
    }
    for (at, _) in outside.match_indices("href") {
        let value = outside[at + 4..].trim_start().strip_prefix('=').map(str::trim_start);
        if value.is_some_and(|value| !(value.starts_with("\"#") || value.starts_with("'#"))) {
            return Err(CheckError("SVG: links only to #id inside the file"));
        }
    }
    for (at, _) in outside.match_indices("url(") {
        if !outside[at + 4..].trim_start().trim_start_matches(['"', '\'']).starts_with('#') {
            return Err(CheckError("SVG: url() only to #id inside the file"));
        }
    }
    Ok(())
}

/// Checks a WebP picture: its signature, size and sides; returns width and height.
///
/// # Errors
/// Not a WebP this check can read, too large, or a side over [`MAX_SIDE`].
pub fn webp(bytes: &[u8]) -> Result<(u32, u32), CheckError> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(CheckError("picture too large"));
    }
    if bytes.len() < 30 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(CheckError("not a WebP picture"));
    }
    let u24 = |at: usize| u32::from(bytes[at]) | (u32::from(bytes[at + 1]) << 8) | (u32::from(bytes[at + 2]) << 16);
    let u16le = |at: usize| u32::from(bytes[at]) | (u32::from(bytes[at + 1]) << 8);
    let (width, height) = match &bytes[12..16] {
        b"VP8X" => (1 + u24(24), 1 + u24(27)),
        b"VP8 " if bytes[23..26] == [0x9d, 0x01, 0x2a] => (u16le(26) & 0x3fff, u16le(28) & 0x3fff),
        b"VP8L" if bytes[20] == 0x2f => {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            (1 + (bits & 0x3fff), 1 + ((bits >> 14) & 0x3fff))
        }
        _ => return Err(CheckError("not a WebP picture")),
    };
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
        return Err(CheckError("picture sides out of range"));
    }
    Ok((width, height))
}

/// Checks the header of a font (WOFF2, docs/14 §8.2): the signature `wOF2`, a TrueType or CFF flavour, the length it
/// states equals the real one, a sane number of tables, the reserved field zero. The glyphs themselves are checked by
/// the browser's own font sanitizer when it loads the font.
///
/// # Errors
/// Not a WOFF2 font this check can read, or too large.
pub fn woff2(bytes: &[u8]) -> Result<(), CheckError> {
    if bytes.len() > MAX_FONT_BYTES {
        return Err(CheckError("font too large"));
    }
    if bytes.len() < 48 || &bytes[0..4] != b"wOF2" {
        return Err(CheckError("not a WOFF2 font"));
    }
    let u32be = |at: usize| u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let u16be = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let flavor_ok = matches!(&bytes[4..8], [0, 1, 0, 0] | b"OTTO");
    let length_ok = usize::try_from(u32be(8)).is_ok_and(|length| length == bytes.len());
    let tables = u16be(12);
    if !flavor_ok || !length_ok || tables == 0 || tables > MAX_FONT_TABLES || u16be(14) != 0 {
        return Err(CheckError("not a WOFF2 font"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILES: [&str; 2] = ["images/bg.svg", "images/texture.svg"];

    /// A WOFF2 header of `length` bytes (the rest zero).
    fn font(length: usize) -> Vec<u8> {
        let mut bytes = b"wOF2\x00\x01\x00\x00".to_vec();
        bytes.extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_be_bytes());
        bytes.extend_from_slice(&[0, 12, 0, 0]);
        bytes.resize(length, 0);
        bytes
    }

    #[test]
    fn a_woff2_header_passes() -> Result<(), CheckError> {
        woff2(&font(200))?;
        let mut cff = font(200);
        cff[4..8].copy_from_slice(b"OTTO");
        woff2(&cff)
    }

    /// Attack: anything that only claims to be a font - another format, a lying length, a broken header.
    #[test]
    fn woff2_lies_are_refused() {
        let mut other_flavor = font(200);
        other_flavor[4..8].copy_from_slice(b"true");
        let mut longer = font(200);
        longer.push(0);
        let mut no_tables = font(200);
        no_tables[12..14].copy_from_slice(&[0, 0]);
        let mut many_tables = font(200);
        many_tables[12..14].copy_from_slice(&[0xff, 0xff]);
        let mut reserved = font(200);
        reserved[15] = 1;
        for bad in [other_flavor, longer, no_tables, many_tables, reserved, b"wOFF".to_vec(), Vec::new(), font(40)] {
            assert!(woff2(&bad).is_err(), "{:?}", &bad[..bad.len().min(16)]);
        }
        assert!(woff2(&font(MAX_FONT_BYTES + 1)).is_err(), "too large");
        assert!(woff2(b"\x89PNG\r\n\x1a\n").is_err());
    }

    #[test]
    fn plain_css_passes() -> Result<(), CheckError> {
        css(
            "/* a comment with url(http://x) and @import */\n:root { --sig-blau: #3369FF; }\n\
             body::before { background: url(\"images/bg.svg\") center / cover, url(images/texture.svg); }\n\
             @media (min-width: 600px) { .a:hover { transform: rotate(-1deg); } }\n\
             @keyframes sig-float { to { transform: translate(1px, 2px); } }\n\
             [data-tip]::after { content: attr(data-tip); }\n\
             :root { --bridge-blue-600: #9E4314; }",
            &FILES,
        )
    }

    #[test]
    fn css_attacks_are_refused() {
        for bad in [
            "@import url(\"images/bg.svg\");",
            "@namespace x url(images/bg.svg);",
            "@page { margin: 0 }",
            "a { background: url(https://evil.example/x.png) }",
            "a { background: url(//evil.example/x.png) }",
            "a { background: url(\"data:image/svg+xml,<svg/>\") }",
            "a { background: url(images/missing.svg) }",
            "a { background: url(../../ui/app.js) }",
            "a { background: u\\72l(https://evil.example) }",
            "a { background: image-set(\"images/bg.svg\" 1x) }",
            "a { background: -webkit-image-set(\"x\" 1x) }",
            "a { cursor: url(images/bg.svg), auto }",
            "a { width: expression(alert(1)) }",
            "a { behavior: url(images/bg.svg) }",
            "a { -moz-binding: url(images/bg.svg) }",
            "a { font-family: \"Bridge System Sans\" }",
            "@property --bridge-blue-600 { syntax: '<color>'; inherits: true; initial-value: red; }",
            "a { --sys-x: 1 }",
            "a { content: attr(data-x url) }",
            "a { color: red } /* not closed",
            "</style><script>alert(1)</script>",
            "a { color: red }\u{0}",
        ] {
            assert!(css(bad, &FILES).is_err(), "{bad}");
        }
        assert!(css(&"a{}".repeat(MAX_CSS_BYTES), &FILES).is_err(), "too large");
    }

    #[test]
    fn plain_svg_passes() -> Result<(), CheckError> {
        svg(br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><defs><pattern id="g" width="36" height="36"><circle cx="18" cy="18" r="1.6" fill="#3369FF"/></pattern><radialGradient id="glow"><stop offset="0" stop-color="#3369FF"/></radialGradient><filter id="n"><feTurbulence baseFrequency=".9"/></filter></defs><g class="halo" stroke="none"><path d="M5 12h14"/></g><rect width="1" height="1" fill="url(#g)"/><use href="#g"/><text x="1">4 &amp; 5</text></svg>"##)
    }

    #[test]
    fn svg_attacks_are_refused() {
        for bad in [
            &b"<svg><script>alert(1)</script></svg>"[..],
            b"<svg><foreignObject><div>x</div></foreignObject></svg>",
            b"<svg><image href=\"https://evil.example/x.png\"/></svg>",
            b"<svg><a href=\"javascript:alert(1)\"><path d=\"M0 0\"/></a></svg>",
            b"<svg><style>path{fill:red}</style></svg>",
            b"<svg><path d=\"M0 0\" style=\"fill:red\"/></svg>",
            b"<svg onload=\"alert(1)\"></svg>",
            b"<svg><path d=\"M0 0\" onclick ='alert(1)'/></svg>",
            b"<svg><animate attributeName=\"x\"/></svg>",
            b"<svg><set attributeName=\"x\" to=\"1\"/></svg>",
            b"<svg><use href=\"https://evil.example/s.svg#a\"/></svg>",
            b"<svg><use xlink:href=\"other.svg#a\"/></svg>",
            b"<svg><rect fill=\"url(https://evil.example/#a)\"/></svg>",
            b"<svg><filter><feImage href=\"#a\"/></filter></svg>",
            b"<!DOCTYPE svg [<!ENTITY x \"y\">]><svg>&x;</svg>",
            b"<?xml-stylesheet href=\"x.css\"?><svg></svg>",
            b"<svg><text>&#x6a;avascript</text></svg>",
            b"<svg><text>&x;</text></svg>",
            b"<html><svg></svg></html>",
            b"<svg>\xff</svg>",
        ] {
            assert!(svg(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let mut big = b"<svg>".to_vec();
        big.resize(MAX_SVG_BYTES + 1, b' ');
        assert!(svg(&big).is_err(), "too large");
    }

    #[test]
    fn webp_headers() {
        let mut lossless = b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f".to_vec();
        // 640 x 400: width-1 = 639, height-1 = 399 in 14 bits each.
        let bits: u32 = 639 | (399 << 14);
        lossless.extend_from_slice(&bits.to_le_bytes());
        lossless.resize(40, 0);
        assert_eq!(webp(&lossless), Ok((640, 400)));
        let mut extended = b"RIFF\0\0\0\0WEBPVP8X\0\0\0\0\0\0\0\0".to_vec();
        extended.extend_from_slice(&[0xff, 0x0f, 0x00, 0x00, 0x10, 0x00]); // 4096 x 4097
        extended.resize(40, 0);
        assert!(webp(&extended).is_err(), "a side over the limit");
        assert!(webp(b"RIFF\0\0\0\0WAVEfmt ").is_err());
        assert!(webp(b"\x89PNG\r\n\x1a\n").is_err());
        assert!(webp(&[]).is_err());
    }
}
