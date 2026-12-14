//! The GitHub workflows stay valid YAML: GitHub rejects a broken file without running a single job, and only after the
//! push. Without a YAML parser in the workspace this checks the mistake that happened (a plain value with `: ` inside
//! or a `:` at its end, e.g. `run: cargo test sdk_vectors::`) and tabs; values in `|`/`>` blocks are free text.

use std::path::Path;

/// The problems in one workflow file, as `line: text`.
fn problems(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut block: Option<usize> = None; // indentation of the key that opened a `|`/`>` block
    for (number, line) in text.lines().enumerate().map(|(i, l)| (i + 1, l)) {
        if line.contains('\t') {
            found.push(format!("{number}: tab"));
        }
        let content = line.trim_start();
        let indent = line.len() - content.len();
        if let Some(key_indent) = block {
            if content.is_empty() || indent > key_indent {
                continue;
            }
            block = None;
        }
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        let item = content.strip_prefix("- ").unwrap_or(content);
        let Some((_, value)) = item.split_once(": ") else { continue };
        let value = value.trim();
        if value.starts_with('|') || value.starts_with('>') {
            block = Some(indent);
            continue;
        }
        if value.starts_with(['"', '\'', '[', '{']) || value.starts_with("${{") {
            continue;
        }
        let value = value.split(" #").next().unwrap_or(value).trim_end();
        if value.contains(": ") || value.ends_with(':') {
            found.push(format!("{number}: plain value with ':' - quote it: {content}"));
        }
    }
    found
}

#[test]
fn workflows_have_no_plain_values_github_would_reject() -> Result<(), String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|ext| ext == "yml" || ext == "yaml") {
            let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let found = problems(&text);
            if !found.is_empty() {
                return Err(format!("{}:\n{}", path.display(), found.join("\n")));
            }
            checked += 1;
        }
    }
    if checked < 2 {
        return Err(format!("expected ci.yml and release.yml, checked {checked}"));
    }
    Ok(())
}

/// The check finds the real mistake and leaves valid workflow lines alone.
#[test]
fn the_workflow_check_catches_a_trailing_colon() {
    assert_eq!(problems("      - name: Vectors\n        run: cargo test sdk_vectors::\n").len(), 1);
    assert_eq!(problems("  run: echo a: b\n").len(), 1);
    assert_eq!(problems("on:\n  push:\n\tbranches: [a]\n").len(), 1);
    let fine = "jobs:\n  check:\n    name: fmt, clippy (${{ matrix.os }})\n    steps:\n      - uses: actions/checkout@v5\n\
                \x20     - run: |\n          echo \"::error title=Test::${line}\"\n          a: b\n\
                \x20     - if: runner.os == 'Linux'\n        run: \"cargo test a::\"\n        url: https://example.org/x\n";
    assert_eq!(problems(fine), Vec::<String>::new());
}
