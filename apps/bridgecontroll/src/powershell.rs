//! Running Windows PowerShell with a fixed script (start menu, notifications - ADR 0041): the script goes as
//! `-EncodedCommand` (UTF-16LE, Base64), so nothing of it is parsed by a command line; every value in it is a
//! single-quoted PowerShell string made by [`quote`].
//!
//! PowerShell ends a single-quoted string at `'` and also at the typographic single quotes `‘ ’ ‚ ‛` (U+2018 to
//! U+201B); inside the string each of them is written twice. Doubling only `'` let a value with `’` end the string
//! early and run the rest as commands.

use base64::Engine as _;

/// The characters PowerShell takes as a single quote.
pub const SINGLE_QUOTES: [char; 5] = ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'];

/// `text` as a single-quoted PowerShell string: every single quote of any kind doubled. `None` for control characters
/// (a line break would be no danger inside the string, but no value here needs one).
#[must_use]
pub fn quote(text: &str) -> Option<String> {
    if text.chars().any(char::is_control) {
        return None;
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for c in text.chars() {
        out.push(c);
        if SINGLE_QUOTES.contains(&c) {
            out.push(c);
        }
    }
    out.push('\'');
    Some(out)
}

/// The script as PowerShell's `-EncodedCommand` (UTF-16LE, Base64).
#[must_use]
pub fn encoded(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Runs Windows PowerShell with an encoded script, without a window and without input.
pub fn run(encoded: &str) -> std::io::Result<std::process::Output> {
    let mut command = std::process::Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded])
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.output()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values that would end a string that doubles only `'`.
    const TRICKY: [&str; 6] = [
        "O'Neil",
        "x\u{2019}; Write-Output INJECTED; \u{2019}y",
        "\u{2018}\u{2018}\u{201A}\u{201B}'",
        "$(Write-Output INJECTED) `n \"q\" & | ;",
        "\u{2019}",
        "",
    ];

    #[test]
    fn every_single_quote_is_doubled() {
        assert_eq!(quote("O'Neil").as_deref(), Some("'O''Neil'"));
        assert_eq!(quote("a\u{2019}b").as_deref(), Some("'a\u{2019}\u{2019}b'"));
        assert_eq!(quote("").as_deref(), Some("''"));
        assert_eq!(quote("\u{201C}double\u{201D}").as_deref(), Some("'\u{201C}double\u{201D}'"), "double quotes stay");
        for bad in ["a\nb", "a\rb", "a\u{0}b", "a\u{1b}b"] {
            assert_eq!(quote(bad), None, "{bad:?}");
        }
        for text in TRICKY {
            let quoted = quote(text).unwrap_or_default();
            let inner = &quoted[1..quoted.len() - 1];
            // Inside, every run of single quotes (of any kind) has an even length.
            let mut run = 0;
            for c in inner.chars().chain(std::iter::once('x')) {
                if SINGLE_QUOTES.contains(&c) {
                    run += 1;
                } else {
                    assert_eq!(run % 2, 0, "{text:?} -> {quoted:?}");
                    run = 0;
                }
            }
        }
    }

    #[test]
    fn encoded_is_utf16_base64() {
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded("ü'x")).unwrap_or_default();
        assert_eq!(decoded, vec![0xFC, 0, b'\'', 0, b'x', 0]);
    }

    /// ATTACK (counter-check with the real PowerShell): each tricky value comes back as it was - nothing of it runs.
    #[cfg(windows)]
    #[test]
    fn powershell_gives_back_what_was_quoted() -> Result<(), String> {
        let mut script = String::from("[Console]::OutputEncoding = [Text.Encoding]::UTF8\n");
        for text in TRICKY {
            script.push_str(&format!("Write-Output ('<' + {} + '>')\n", quote(text).ok_or("quote")?));
        }
        let output = run(&encoded(&script)).map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = stdout.lines().map(|line| line.trim_start_matches('\u{feff}')).collect();
        let expected: Vec<String> = TRICKY.iter().map(|text| format!("<{text}>")).collect();
        assert_eq!(lines, expected, "stderr: {}", String::from_utf8_lossy(&output.stderr));
        Ok(())
    }
}
