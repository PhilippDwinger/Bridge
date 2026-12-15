//! The tray icon (docs/11 §26, ADR 0043): a hidden Windows PowerShell shows `NotifyIcon` with "Open BridgeControll",
//! "Standard design" and "Quit". A click writes one word as a line to the script's standard output - only this app
//! reads it (no port, no file, no key). When the app closes the script's input (quit, crash), the icon goes.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncRead, BufReader};

use crate::{App, now_ms, powershell, texts};

/// A line from the icon is at most this long (longer ones are passed over).
pub const MAX_LINE: usize = 64;
/// "Open" and "Standard design" at most once in this time.
pub const OPEN_GAP: Duration = Duration::from_secs(2);
/// The icon's process is started again at most this often per program start.
pub const MAX_RESTARTS: u32 = 5;
/// Windows takes at most 63 characters as the tooltip (`NotifyIcon.Text`).
pub const MAX_TOOLTIP: usize = 63;

/// What a click on the icon asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Open the dashboard in the browser (logged in).
    Open,
    /// Back to the standard design, then open.
    Standard,
    /// End BridgeControll.
    Quit,
}

/// A line from the icon as a command: exactly one of the three words (the line end and spaces around do not count).
#[must_use]
pub fn parse(line: &[u8]) -> Option<Command> {
    if line.len() > MAX_LINE {
        return None;
    }
    match std::str::from_utf8(line).ok()?.trim() {
        "open" => Some(Command::Open),
        "standard" => Some(Command::Standard),
        "quit" => Some(Command::Quit),
        _ => None,
    }
}

/// The texts of the icon (from the catalogue - the icon belongs to the system, not to the design).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Labels {
    /// Shown when the mouse rests on the icon (at most [`MAX_TOOLTIP`] characters).
    pub tooltip: String,
    /// "Open BridgeControll".
    pub open: String,
    /// "Standard design".
    pub standard: String,
    /// "Quit".
    pub quit: String,
}

impl Labels {
    /// The labels; `port` (a second BridgeControll with its own folder) goes into the tooltip.
    #[must_use]
    pub fn new(port: Option<u16>) -> Self {
        let tooltip = match port {
            Some(port) => texts::fill("tray.tooltip_port", &[("port", &port.to_string())]),
            None => texts::t("tray.tooltip").to_owned(),
        };
        Self {
            tooltip: tooltip.chars().take(MAX_TOOLTIP).collect(),
            open: texts::t("tray.open").to_owned(),
            standard: texts::t("tray.standard").to_owned(),
            quit: texts::t("tray.quit").to_owned(),
        }
    }
}

/// A shown icon: its clicks, and what keeps it (dropped, the icon goes).
pub struct Shown {
    /// The clicks, one word a line.
    pub clicks: Box<dyn AsyncRead + Send + Unpin>,
    /// Dropping it removes the icon (the process: input closed, ended).
    pub keep: Box<dyn Send>,
}

/// Shows the icon and opens the browser (tests put a stand-in here).
pub trait Tray: Send + Sync + std::fmt::Debug {
    /// Shows the icon with `icon` (an `.ico` file) and `labels`.
    fn show(&self, icon: &Path, labels: &Labels) -> std::io::Result<Shown>;
    /// Opens `link` (a login link of this app) in the browser.
    fn open(&self, app_dir: &Path, link: &str) -> Result<(), String>;
}

/// A tray, shared.
pub type SharedTray = Arc<dyn Tray>;

/// The icon through Windows PowerShell; on other systems none.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemTray;

impl Tray for SystemTray {
    fn show(&self, icon: &Path, labels: &Labels) -> std::io::Result<Shown> {
        if !cfg!(windows) {
            return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "tray icon: Windows only"));
        }
        let script = windows_script(icon, labels).map_err(std::io::Error::other)?;
        let mut child = spawn_script(&script)?;
        let clicks = child.stdout.take().ok_or_else(|| std::io::Error::other("tray icon: no output"))?;
        Ok(Shown { clicks: Box::new(clicks), keep: Box::new(child) })
    }

    fn open(&self, app_dir: &Path, link: &str) -> Result<(), String> {
        crate::open_login(app_dir, link)
    }
}

/// Starts the script in a hidden PowerShell (single-threaded apartment for Windows Forms) with input and output as
/// pipes; the process is ended when the handle is dropped.
fn spawn_script(script: &str) -> std::io::Result<tokio::process::Child> {
    let mut command = tokio::process::Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-Sta", "-ExecutionPolicy", "Bypass", "-EncodedCommand"])
        .arg(powershell::encoded(script))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn()
}

/// The PowerShell script of the icon. Every value is a single-quoted string ([`powershell::quote`]); a click writes
/// one word; the script ends when its input closes (checked every 500 ms).
pub fn windows_script(icon: &Path, labels: &Labels) -> Result<String, String> {
    let quote = |text: &str| powershell::quote(text).ok_or_else(|| format!("not for PowerShell: {text:?}"));
    let icon = quote(&icon.to_string_lossy())?;
    let (tooltip, open, standard, quit) =
        (quote(&labels.tooltip)?, quote(&labels.open)?, quote(&labels.standard)?, quote(&labels.quit)?);
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n\
         Add-Type -AssemblyName System.Windows.Forms\n\
         Add-Type -AssemblyName System.Drawing\n\
         function Send-Word([string]$word) {{ [Console]::Out.WriteLine($word); [Console]::Out.Flush() }}\n\
         $icon = New-Object System.Windows.Forms.NotifyIcon\n\
         $file = {icon}\n\
         if (Test-Path -LiteralPath $file -PathType Leaf) {{ $icon.Icon = New-Object System.Drawing.Icon($file) }} \
         else {{ $icon.Icon = [System.Drawing.SystemIcons]::Application }}\n\
         $icon.Text = {tooltip}\n\
         $menu = New-Object System.Windows.Forms.ContextMenuStrip\n\
         $menu.Items.Add({open}).add_Click({{ Send-Word 'open' }})\n\
         $menu.Items.Add({standard}).add_Click({{ Send-Word 'standard' }})\n\
         [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))\n\
         $menu.Items.Add({quit}).add_Click({{ $icon.Visible = $false; Send-Word 'quit'; \
         [System.Windows.Forms.Application]::Exit() }})\n\
         $icon.ContextMenuStrip = $menu\n\
         $icon.add_MouseClick({{ param($source, $click) \
         if ($click.Button -eq [System.Windows.Forms.MouseButtons]::Left) {{ Send-Word 'open' }} }})\n\
         $stdin = [Console]::OpenStandardInput()\n\
         $reading = $stdin.BeginRead((New-Object byte[] 1), 0, 1, $null, $null)\n\
         $timer = New-Object System.Windows.Forms.Timer\n\
         $timer.Interval = 500\n\
         $timer.add_Tick({{ if ($reading.IsCompleted) {{ $timer.Stop(); $icon.Visible = $false; \
         [System.Windows.Forms.Application]::Exit() }} }})\n\
         $timer.Start()\n\
         $icon.Visible = $true\n\
         [System.Windows.Forms.Application]::Run()\n\
         $icon.Visible = $false\n\
         $icon.Dispose()\n"
    ))
}

/// The next line without its end; `None` at the end of the stream. A line longer than [`MAX_LINE`] comes back
/// empty (passed over), however long it is - only [`MAX_LINE`] + 1 bytes are kept.
pub async fn next_line<R: AsyncBufRead + Unpin>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let mut too_long = false;
    let mut any = false;
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return Ok(any.then(|| if too_long { Vec::new() } else { line }));
        }
        any = true;
        let (take, end) = match buffer.iter().position(|byte| *byte == b'\n') {
            Some(at) => (at, at + 1),
            None => (buffer.len(), buffer.len()),
        };
        if !too_long {
            let room = (MAX_LINE + 1).saturating_sub(line.len());
            line.extend_from_slice(&buffer[..take.min(room)]);
            too_long = line.len() > MAX_LINE;
        }
        let done = end > take;
        reader.consume(end);
        if done {
            return Ok(Some(if too_long { Vec::new() } else { line }));
        }
    }
}

/// Shows the icon for as long as the app runs: the clicks are carried out; a process that ends by itself is started
/// again after [`crate::Options::tray_restart`], at most [`MAX_RESTARTS`] times.
pub async fn run(app: Arc<App>) {
    let Some(tray) = app.options.tray.clone() else { return };
    let icon = app.options.app_dir.join(crate::startmenu::ICON_FILE_WINDOWS);
    let written = icon.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if !written.is_file() {
            if let Err(error) = std::fs::write(&written, crate::startmenu::ICON_ICO) {
                tracing::warn!(%error, "tray icon: icon file");
            }
        }
    })
    .await;
    let labels = Labels::new(app.options.custom_app_dir.then_some(app.port));
    let mut last_open = None;
    for round in 0..=MAX_RESTARTS {
        if round > 0 {
            tokio::time::sleep(app.options.tray_restart).await;
        }
        match tray.show(&icon, &labels) {
            Ok(shown) => {
                if carry_out(&app, &tray, shown, &mut last_open).await {
                    return;
                }
                tracing::warn!(round, "tray icon: the process ended");
            }
            Err(error) => tracing::warn!(%error, round, "tray icon"),
        }
    }
    tracing::warn!("tray icon: given up");
}

/// Reads the clicks of one shown icon until its stream ends; `true` once "Quit" came.
async fn carry_out(app: &Arc<App>, tray: &SharedTray, shown: Shown, last_open: &mut Option<Instant>) -> bool {
    let Shown { clicks, keep } = shown;
    let mut reader = BufReader::new(clicks);
    loop {
        let line = match next_line(&mut reader).await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(%error, "tray icon: reading");
                break;
            }
        };
        let Some(command) = parse(&line) else { continue };
        if command == Command::Quit {
            tracing::info!("tray icon: quit");
            drop(keep);
            app.request_quit();
            return true;
        }
        if last_open.is_some_and(|at| at.elapsed() < OPEN_GAP) {
            continue;
        }
        *last_open = Some(Instant::now());
        if command == Command::Standard {
            let _ = app.designs.standard(crate::designs::Reason::Menu, now_ms());
        }
        let link = format!("http://127.0.0.1:{}/login/{}", app.port, app.auth.new_login_code(now_ms()));
        let (tray, app_dir): (SharedTray, PathBuf) = (Arc::clone(tray), app.options.app_dir.clone());
        let opened = tokio::task::spawn_blocking(move || tray.open(&app_dir, &link)).await;
        match opened {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "tray icon: browser"),
            Err(error) => tracing::warn!(%error, "tray icon: browser"),
        }
    }
    drop(keep);
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels() -> Labels {
        Labels {
            tooltip: "BridgeControll".into(),
            open: "Open BridgeControll".into(),
            standard: "Standard design".into(),
            quit: "Quit".into(),
        }
    }

    #[test]
    fn only_the_three_words_are_commands() {
        assert_eq!(parse(b"open"), Some(Command::Open));
        assert_eq!(parse(b" open\r"), Some(Command::Open));
        assert_eq!(parse(b"standard"), Some(Command::Standard));
        assert_eq!(parse(b"quit"), Some(Command::Quit));
        // ATTACK / noise: other words, case, more on the line, not UTF-8, too long.
        for line in [&b"Open"[..], b"", b"open now", b"quit;", b"open\0", b"\xff\xfe", b"standard design"] {
            assert_eq!(parse(line), None, "{line:?}");
        }
        let long = format!("{}open", " ".repeat(MAX_LINE));
        assert_eq!(parse(long.as_bytes()), None);
    }

    /// ATTACK: endless lines do not grow the memory and do not hide a command at their end.
    #[tokio::test]
    async fn long_lines_are_passed_over() -> Result<(), String> {
        let text = format!("open\n{}quit\nstandard\npartial", "x".repeat(100_000));
        let mut reader = BufReader::with_capacity(16, text.as_bytes());
        let mut lines = Vec::new();
        while let Some(line) = next_line(&mut reader).await.map_err(|e| e.to_string())? {
            assert!(line.len() <= MAX_LINE);
            lines.push(line);
        }
        assert_eq!(lines, vec![b"open".to_vec(), Vec::new(), b"standard".to_vec(), b"partial".to_vec()]);
        let commands: Vec<Command> = lines.iter().filter_map(|line| parse(line)).collect();
        assert_eq!(commands, vec![Command::Open, Command::Standard], "the long line's `quit` is not taken");
        let mut empty = BufReader::new(&b""[..]);
        assert_eq!(next_line(&mut empty).await.map_err(|e| e.to_string())?, None);
        Ok(())
    }

    /// ATTACK: labels and path with quotes of every kind stay strings; control characters are refused.
    #[test]
    fn the_script_quotes_every_value() -> Result<(), String> {
        let tricky = "x\u{2019}; Write-Output INJECTED; \u{2019}y";
        let mut bad = labels();
        bad.open = tricky.into();
        let script = windows_script(Path::new("C:\\a'b\\i.ico"), &bad)?;
        assert!(script.contains("'x\u{2019}\u{2019}; Write-Output INJECTED; \u{2019}\u{2019}y'"), "{script}");
        assert!(script.contains("'C:\\a''b\\i.ico'"));
        bad.quit = "a\nb".into();
        assert!(windows_script(Path::new("i.ico"), &bad).is_err());
        let long = Labels::new(None);
        assert!(long.tooltip.chars().count() <= MAX_TOOLTIP && !long.tooltip.is_empty());
        Ok(())
    }

    /// The real script on Windows: PowerShell parses it without errors.
    #[cfg(windows)]
    #[test]
    fn powershell_parses_the_script() -> Result<(), String> {
        let script = windows_script(Path::new("C:\\x\u{2019}y\\i.ico"), &labels())?;
        let lines: Vec<String> = script.lines().map(powershell::quote).collect::<Option<_>>().ok_or("quote")?;
        let check = format!(
            "$s = @({}) -join \"`n\"\n$errors = $null\n\
             [void][System.Management.Automation.PSParser]::Tokenize($s, [ref]$errors)\n\
             Write-Output ('errors=' + $errors.Count)\n",
            lines.join(", ")
        );
        let output = powershell::run(&powershell::encoded(&check)).map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("errors=0"), "{stdout} {}", String::from_utf8_lossy(&output.stderr));
        Ok(())
    }

    /// By hand (shows a real icon): the script runs, and it ends soon after its input closes.
    #[cfg(windows)]
    #[ignore = "shows a real tray icon"]
    #[tokio::test]
    async fn the_real_icon_goes_when_the_input_closes() -> Result<(), String> {
        let script = windows_script(Path::new("C:\\does-not-exist.ico"), &labels())?;
        let mut child = spawn_script(&script).map_err(|e| e.to_string())?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(child.try_wait().map_err(|e| e.to_string())?.is_none(), "the script runs");
        drop(child.stdin.take());
        let ended = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
        assert!(matches!(&ended, Ok(Ok(status)) if status.success()), "{ended:?}");
        Ok(())
    }
}
