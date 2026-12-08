//! Design packages in BridgeControll (docs/14, ADR 0035) - stage 2: the built-in packages, the choice of design and
//! motion, the countdown "Keep this design?" (the server counts along) and the ways back to Standard (hotkey, start
//! menu / `--standard`, automatic fallback). Replaces the colour presets of ADR 0017 Nachtrag 6 (their ids stay).
//!
//! - Every package is checked when it is loaded (`bridge_design`); one that fails is not offered (log), a saved
//!   choice that no longer loads falls back to Standard (with a notice).
//! - The page loads `/designs/look.css`: the cascade layers `bridge-lock, standard, design` (docs/14 §5.2), Bridge's
//!   safeguards (`/ui/lock.css`) in the first layer, the standard CSS, the package's files under
//!   `/designs/<id>/<hash>/…` in the last one. Exact paths only - no file system behind the URLs.
//! - `<app folder>/appearance.json` (≤ 4 KiB): `{"design", "motion", "pending"?}`; the old `{"theme"}` is read.
//!   Broken, too large or unknown → Standard and Auto.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use bridge_design::{INTERFACE, Manifest, STANDARD, Target, check};
use bytes::Bytes;
use serde_json::{Value, json};

use crate::config;
use crate::http::Answer;
use crate::texts;

/// The file in the app folder.
pub const FILE: &str = "appearance.json";
/// Largest file read back.
const MAX_FILE_BYTES: u64 = 4096;
/// How long "Keep this design?" counts down on the page.
pub const KEEP_MS: i64 = 15_000;
/// The server goes back this much later on its own - also when the page is broken, hidden or closed.
pub const GRACE_MS: i64 = 5_000;
/// Content type of the design files.
const CSS: &str = "text/css; charset=utf-8";

/// The motion setting (docs/14 §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Motion {
    /// Follows Windows "Show animations" (`prefers-reduced-motion`): off → Off, on → Full. The default.
    Auto,
    /// Everything the design has.
    Full,
    /// A request to the design: nothing continuous, no background animation.
    Subtle,
    /// No animation, no transition - forced by `bridge-lock`.
    Off,
}

impl Motion {
    /// From its name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "full" => Some(Self::Full),
            "subtle" => Some(Self::Subtle),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Its name (also the value of `data-motion` until the page's script has resolved `auto`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Full => "full",
            Self::Subtle => "subtle",
            Self::Off => "off",
        }
    }
}

/// Why Bridge went back to Standard on its own or by a way out (docs/14 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// `Ctrl+Alt+Shift+S` on the page.
    Hotkey,
    /// The start menu entry "BridgeControll (standard design)" reached the running app.
    Menu,
    /// The app started with `--standard`.
    Flag,
    /// The visibility check of the system layer failed: a design hid a safety dialog.
    Hidden,
}

impl Reason {
    /// The reasons a page may give (`POST /api/designs/standard`).
    #[must_use]
    pub fn from_page(text: &str) -> Option<Self> {
        match text {
            "hotkey" => Some(Self::Hotkey),
            "hidden" => Some(Self::Hidden),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Hotkey => "hotkey",
            Self::Menu => "start menu",
            Self::Flag => "--standard",
            Self::Hidden => "safety dialog hidden",
        }
    }

    fn notice(self) -> String {
        match self {
            Self::Hidden => texts::t("design.notice_hidden").to_owned(),
            Self::Hotkey | Self::Menu | Self::Flag => texts::t("design.notice_standard").to_owned(),
        }
    }
}

/// A further file of a package: its path in the package and its bytes.
type File = (&'static str, &'static [u8]);

/// A built-in package (docs/14 §4.3): its files are part of the program and pass the same checks as any package.
struct BuiltIn {
    id: &'static str,
    /// Its visible name from the catalog (the same text as its `design.json` says - a test keeps them equal).
    name: fn() -> &'static str,
    manifest: &'static [u8],
    tokens: Option<&'static [u8]>,
    style: Option<&'static [u8]>,
    /// The pictures its CSS names (served at their path, nothing else of the folder).
    files: &'static [File],
    /// Files it shares with the other members of its family (in the program only once): pictures, icons, fonts.
    shared: &'static [File],
}

macro_rules! built_in {
    ($id:literal, $name:expr) => {
        BuiltIn {
            id: $id,
            name: $name,
            manifest: include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/", $id, "/design.json")),
            tokens: None,
            style: None,
            files: &[],
            shared: &[],
        }
    };
    ($id:literal, $name:expr, tokens) => {
        BuiltIn {
            tokens: Some(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/", $id, "/tokens.css"))),
            ..built_in!($id, $name)
        }
    };
    ($id:literal, $name:expr, tokens, style, [$($file:literal),* $(,)?]) => {
        BuiltIn {
            style: Some(include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/", $id, "/style.css"))),
            files: &[$(($file, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/", $id, "/", $file)) as &[u8])),*],
            ..built_in!($id, $name, tokens)
        }
    };
}

/// A style of the Grove family (docs/14 §4.3, stage 6): its folder `grove-<preset>/` brings `design.json`,
/// `tokens.css` and its recoloured pictures; style.css, icons and fonts are shared (folder `grove/`).
macro_rules! grove {
    ($preset:literal, $name:expr) => {
        BuiltIn {
            id: concat!("grove-", $preset),
            name: $name,
            manifest: include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/grove-", $preset, "/design.json")),
            tokens: Some(include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/designs/grove-",
                $preset,
                "/tokens.css"
            ))),
            style: Some(GROVE_STYLE),
            files: &[
                (
                    "images/sign.svg",
                    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/grove-", $preset, "/images/sign.svg")),
                ),
                (
                    "images/scene.svg",
                    include_bytes!(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/designs/grove-",
                        $preset,
                        "/images/scene.svg"
                    )),
                ),
                (
                    "images/particles.svg",
                    include_bytes!(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/designs/grove-",
                        $preset,
                        "/images/particles.svg"
                    )),
                ),
            ],
            shared: &GROVE_SHARED,
        }
    };
}

/// A file of the shared Grove folder.
macro_rules! grove_file {
    ($($path:literal),* $(,)?) => {
        [$(($path, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/grove/", $path)) as &[u8])),*]
    };
}

/// The style of all Grove styles (the presets differ by their tokens and `:root[data-design]`).
static GROVE_STYLE: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/designs/grove/style.css"));

/// What the Grove styles share - once in the program, served under each style's own URL.
static GROVE_SHARED: [File; 40] = grove_file![
    "images/grain.svg",
    "icons/plus.svg",
    "icons/link.svg",
    "icons/arrow.svg",
    "icons/back.svg",
    "icons/check.svg",
    "icons/check3.svg",
    "icons/warn.svg",
    "icons/info.svg",
    "icons/copy.svg",
    "icons/x.svg",
    "icons/err.svg",
    "icons/screen.svg",
    "icons/globe.svg",
    "icons/search.svg",
    "icons/lock.svg",
    "icons/unlock.svg",
    "icons/flag.svg",
    "icons/external.svg",
    "icons/chevron.svg",
    "fonts/fraunces-400.woff2",
    "fonts/fraunces-600.woff2",
    "fonts/instrument-sans-400.woff2",
    "fonts/instrument-sans-600.woff2",
    "fonts/lora-400.woff2",
    "fonts/lora-600.woff2",
    "fonts/nunito-sans-400.woff2",
    "fonts/nunito-sans-600.woff2",
    "fonts/playfair-display-400.woff2",
    "fonts/playfair-display-600.woff2",
    "fonts/abril-fatface-400.woff2",
    "fonts/dm-sans-400.woff2",
    "fonts/dm-sans-600.woff2",
    "fonts/work-sans-400.woff2",
    "fonts/work-sans-600.woff2",
    "fonts/cormorant-garamond-400.woff2",
    "fonts/cormorant-garamond-600.woff2",
    "fonts/inter-400.woff2",
    "fonts/inter-600.woff2",
    "fonts/dm-serif-display-400.woff2",
];

/// The built-in packages in the order they are offered; Standard first.
static BUILT_IN: [BuiltIn; 16] = [
    built_in!("standard", || texts::t("theme.standard")),
    // Bridge Signature (stage 5): icons, logos and illustrations of its folder come with stage 3 (slots, layouts).
    built_in!(
        "signature",
        || texts::t("theme.signature"),
        tokens,
        style,
        [
            "images/bg-home.svg",
            "images/bg-wizard.svg",
            "images/bg-network.svg",
            "images/bg-settings.svg",
            "images/bg-browser.svg",
            "images/texture.svg",
            "preview.webp",
        ]
    ),
    built_in!("system", || texts::t("theme.system"), tokens),
    built_in!("nacht", || texts::t("theme.night"), tokens),
    built_in!("wald", || texts::t("theme.forest"), tokens),
    built_in!("abendrot", || texts::t("theme.sunset"), tokens),
    built_in!("violett", || texts::t("theme.violet"), tokens),
    // Grove (stage 6): the nine Laub presets of Paddy's Grove, offered as one family.
    grove!("lichtung", || texts::t("theme.grove_lichtung")),
    grove!("morgentau", || texts::t("theme.grove_morgentau")),
    grove!("herbstlaub", || texts::t("theme.grove_herbstlaub")),
    grove!("jazzkeller", || texts::t("theme.grove_jazzkeller")),
    grove!("moos", || texts::t("theme.grove_moos")),
    grove!("mondfrost", || texts::t("theme.grove_mondfrost")),
    grove!("abendrot", || texts::t("theme.grove_abendrot")),
    grove!("tagebuch", || texts::t("theme.grove_tagebuch")),
    grove!("ruhe", || texts::t("theme.grove_ruhe")),
];

/// The visible name of a built-in family (docs/14 §4.2); another family shows its id.
fn family_name(family: &str) -> Option<&'static str> {
    (family == "grove").then(|| texts::t("theme.family_grove"))
}

/// The content type of a further file, by its ending (the same endings the check accepts).
fn content_type(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, kind)| kind) {
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        _ => "image/webp",
    }
}

/// A checked, loaded package.
pub struct Design {
    /// Its checked `design.json`.
    pub manifest: Manifest,
    name: &'static str,
    tokens: Option<&'static [u8]>,
    style: Option<&'static [u8]>,
    files: &'static [File],
    shared: &'static [File],
    /// Hash of the checked files (in the URLs: a changed package gets new ones).
    hash: String,
}

impl Design {
    fn load(built_in: &BuiltIn) -> Result<Self, String> {
        let manifest = Manifest::parse(built_in.manifest).map_err(|error| error.to_string())?;
        if manifest.id != built_in.id {
            return Err(format!("design.json says id {:?}", manifest.id));
        }
        if !manifest.compatible(INTERFACE) {
            return Err(format!("interface {} (Bridge: {INTERFACE})", manifest.interface));
        }
        if !manifest.targets(Target::Controll) {
            return Err("not made for BridgeControll".into());
        }
        // Every file passes the checks of docs/14 §8.2 - a built-in package is not trusted either.
        let all = || built_in.files.iter().chain(built_in.shared);
        let names: Vec<&str> = all().map(|(path, _)| *path).collect();
        let text =
            |bytes: &[u8]| std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| "CSS: not UTF-8".to_owned());
        if let Some(tokens) = built_in.tokens {
            check::css(&text(tokens)?, &[]).map_err(|error| format!("tokens.css: {error}"))?;
        }
        if let Some(style) = built_in.style {
            check::css(&text(style)?, &names).map_err(|error| format!("style.css: {error}"))?;
        }
        for (path, bytes) in all() {
            let checked = match path.rsplit_once('.').map(|(_, kind)| kind) {
                Some("svg") => check::svg(bytes),
                Some("webp") => check::webp(bytes).map(|_| ()),
                Some("woff2") => check::woff2(bytes),
                _ => Err(check::CheckError("file type not allowed")),
            };
            checked.map_err(|error| format!("{path}: {error}"))?;
        }
        let mut parts =
            vec![built_in.manifest, built_in.tokens.unwrap_or_default(), built_in.style.unwrap_or_default()];
        for (path, bytes) in all() {
            parts.extend([path.as_bytes(), bytes]);
        }
        let digest = bridge_core::crypto::sha256_parts(&parts);
        let hash = digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect();
        Ok(Self {
            manifest,
            name: (built_in.name)(),
            tokens: built_in.tokens,
            style: built_in.style,
            files: built_in.files,
            shared: built_in.shared,
            hash,
        })
    }

    /// Its id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.manifest.id
    }

    /// Where its files are served.
    fn base(&self) -> String {
        format!("/designs/{}/{}", self.manifest.id, self.hash)
    }

    /// The loader (`/designs/look.css`): layers first, then the imports (only `@layer` may stand before `@import`),
    /// then the colour scheme outside every layer (a package cannot change it).
    fn loader(&self) -> String {
        let mut css =
            String::from("@layer bridge-lock, standard, design;\n@import url(\"/ui/lock.css\") layer(bridge-lock);\n");
        if self.manifest.base == bridge_design::Base::Standard {
            for file in ["/design/tokens.css", "/design/components.css", "/ui/app.css"] {
                css.push_str(&format!("@import url(\"{file}\") layer(standard);\n"));
            }
        }
        if self.tokens.is_some() {
            css.push_str(&format!("@import url(\"{}/tokens.css\") layer(design);\n", self.base()));
        }
        if self.style.is_some() {
            css.push_str(&format!("@import url(\"{}/style.css\") layer(design);\n", self.base()));
        }
        css.push_str(&format!(":root {{ color-scheme: {}; }}\n", self.manifest.color_scheme.css()));
        css
    }

    fn view(&self) -> Value {
        let preview = &self.manifest.preview;
        json!({
            "id": self.manifest.id,
            "name": self.name,
            "description": self.manifest.description,
            "version": self.manifest.version.to_string(),
            "built_in": true,
            "preview": [preview.bg, preview.surface, preview.text, preview.accent],
            "family": self.manifest.family,
            "family_name": self.manifest.family.as_deref().map(|family| family_name(family).unwrap_or(family)),
        })
    }
}

/// A countdown "Keep this design?" that is running.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    /// The design before the change (it comes back without "Keep").
    previous: String,
    /// When the server goes back on its own (ms since 1970).
    until: i64,
}

struct State {
    design: String,
    motion: Motion,
    pending: Option<Pending>,
    /// Counts every change - open pages compare it (`GET /api/designs/state`).
    epoch: u64,
    /// The newest notice of the system layer: (epoch it belongs to, text).
    notice: Option<(u64, String)>,
}

impl State {
    fn changed(&mut self, notice: Option<String>) {
        self.epoch += 1;
        if let Some(text) = notice {
            self.notice = Some((self.epoch, text));
        }
    }
}

/// What `appearance.json` holds.
#[derive(Debug, Default, PartialEq, Eq)]
struct Saved {
    design: Option<String>,
    motion: Option<Motion>,
    pending: Option<Pending>,
    /// The old format `{"theme"}` (rewritten).
    old: bool,
}

/// The designs of the running app.
pub struct Designs {
    list: Vec<Design>,
    app_dir: PathBuf,
    state: Mutex<State>,
}

impl Designs {
    /// Loads the built-in packages and the saved choice. A countdown that was still running (the app ended before
    /// "Keep") is over: the previous design comes back. `standard`: start with Standard (`--standard`).
    #[must_use]
    pub fn load(app_dir: &Path, standard: bool) -> Self {
        let list: Vec<Design> = BUILT_IN
            .iter()
            .filter_map(|built_in| {
                Design::load(built_in)
                    .map_err(|error| tracing::error!(design = built_in.id, %error, "design: built-in package refused"))
                    .ok()
            })
            .collect();
        let saved = read(app_dir);
        let mut state = State {
            design: STANDARD.to_owned(),
            motion: saved.motion.unwrap_or(Motion::Auto),
            pending: None,
            epoch: 1,
            notice: None,
        };
        let known = |id: &str| list.iter().any(|design| design.id() == id);
        let mut dirty = saved.old;
        match (&saved.design, &saved.pending) {
            (_, Some(pending)) => {
                let back = if known(&pending.previous) { pending.previous.as_str() } else { STANDARD };
                tracing::info!(design = back, "design: the app ended during \"Keep this design?\" - back");
                state.design = back.to_owned();
                let name = list.iter().find(|design| design.id() == back).map_or("", |design| design.name);
                state.notice = Some((state.epoch, texts::fill("design.notice_restart", &[("name", name)])));
                dirty = true;
            }
            (Some(id), None) if known(id) => state.design.clone_from(id),
            (Some(id), None) => {
                tracing::warn!(design = %id.chars().take(40).collect::<String>(), "design: not available - Standard");
                state.notice = Some((state.epoch, texts::t("design.notice_missing").to_owned()));
                dirty = true;
            }
            (None, None) => {}
        }
        if standard && state.design != STANDARD {
            tracing::info!(reason = Reason::Flag.as_str(), "design: back to Standard");
            state.design = STANDARD.to_owned();
            state.notice = Some((state.epoch, Reason::Flag.notice()));
            dirty = true;
        }
        let designs = Self { list, app_dir: app_dir.to_owned(), state: Mutex::new(state) };
        if dirty {
            designs.save(&designs.lock());
        }
        designs
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn find(&self, id: &str) -> Option<&Design> {
        self.list.iter().find(|design| design.id() == id)
    }

    /// The active design (Standard if the list lacks it - it never does, a test checks every built-in package).
    fn active(&self, state: &State) -> Option<&Design> {
        self.find(&state.design).or_else(|| self.find(STANDARD))
    }

    fn save(&self, state: &State) {
        let mut value = json!({"design": state.design, "motion": state.motion.as_str()});
        if let Some(pending) = &state.pending {
            value["pending"] = json!({"previous": pending.previous, "until": pending.until});
        }
        if let Err(error) = config::write_private(&self.app_dir.join(FILE), value.to_string().as_bytes()) {
            tracing::warn!(%error, "design: settings not saved");
        }
    }

    /// The id of the active design.
    #[must_use]
    pub fn current(&self) -> String {
        self.lock().design.clone()
    }

    /// The motion setting.
    #[must_use]
    pub fn motion(&self) -> Motion {
        self.lock().motion
    }

    /// Everything the settings page needs.
    #[must_use]
    pub fn view(&self, now: i64) -> Value {
        let mut value = self.state_view(now);
        value["designs"] = Value::Array(self.list.iter().map(Design::view).collect());
        value
    }

    /// The small state that open pages ask for every 2 s: design, motion, epoch, countdown, newest notice.
    #[must_use]
    pub fn state_view(&self, now: i64) -> Value {
        let state = self.lock();
        let pending = state.pending.as_ref().map(|pending| {
            let previous = self.find(&pending.previous).map_or(STANDARD, |design| design.name);
            json!({"previous": pending.previous, "previous_name": previous,
                   "left_ms": (pending.until - GRACE_MS - now).clamp(0, KEEP_MS)})
        });
        let notice = state.notice.as_ref().map(|(epoch, text)| json!({"epoch": epoch, "text": text}));
        json!({
            "design": state.design,
            "motion": state.motion.as_str(),
            "epoch": state.epoch,
            "pending": pending,
            "notice": notice,
        })
    }

    /// Switches to `id`. Another design than Standard starts the countdown (docs/14 §7 no. 5): without "Keep" the
    /// design before comes back. Back to Standard needs no countdown.
    pub fn use_design(&self, id: &str, now: i64) -> Result<Value, String> {
        let design = self.find(id).ok_or(texts::t("design.unknown"))?;
        let mut state = self.lock();
        if state.design != design.id() {
            let previous = state.pending.take().map_or_else(|| state.design.clone(), |pending| pending.previous);
            if design.id() == STANDARD || previous == design.id() {
                tracing::info!(design = design.id(), "design: switched");
            } else {
                tracing::info!(design = design.id(), previous = %previous, "design: switched - waiting for \"Keep\"");
                state.pending = Some(Pending { previous, until: now + KEEP_MS + GRACE_MS });
            }
            state.design = design.id().to_owned();
            state.changed(None);
            self.save(&state);
        }
        drop(state);
        Ok(self.state_view(now))
    }

    /// "Keep": the countdown ends, the design stays.
    pub fn keep(&self, now: i64) -> Result<Value, String> {
        let mut state = self.lock();
        if state.pending.take().is_none() {
            return Err(texts::t("design.nothing_to_keep").into());
        }
        tracing::info!(design = %state.design, "design: kept");
        state.changed(None);
        self.save(&state);
        drop(state);
        Ok(self.state_view(now))
    }

    /// "Go back" or the page's countdown ran out: the design before comes back (nothing happens without a countdown).
    #[must_use]
    pub fn revert(&self, now: i64) -> Value {
        self.go_back(false);
        self.state_view(now)
    }

    /// The server's own count: a countdown past its time goes back (also with the page closed).
    pub fn tick(&self, now: i64) {
        let due = self.lock().pending.as_ref().is_some_and(|pending| now >= pending.until);
        if due {
            self.go_back(true);
        }
    }

    fn go_back(&self, by_server: bool) {
        let mut state = self.lock();
        let Some(pending) = state.pending.take() else { return };
        let back = if self.find(&pending.previous).is_some() { pending.previous } else { STANDARD.to_owned() };
        tracing::info!(design = %back, by_server, "design: not kept - back");
        let name = self.find(&back).map_or("", |design| design.name);
        state.design = back;
        state.changed(Some(texts::fill("design.notice_not_kept", &[("name", name)])));
        self.save(&state);
    }

    /// A way back to Standard (docs/14 §7): at once, no countdown, with a notice of the system layer.
    #[must_use]
    pub fn standard(&self, reason: Reason, now: i64) -> Value {
        let mut state = self.lock();
        tracing::info!(reason = reason.as_str(), from = %state.design, "design: back to Standard");
        state.design = STANDARD.to_owned();
        state.pending = None;
        state.changed(Some(reason.notice()));
        self.save(&state);
        drop(state);
        self.state_view(now)
    }

    /// Saves the motion setting.
    pub fn set_motion(&self, motion: &str, now: i64) -> Result<Value, String> {
        let motion = Motion::parse(motion).ok_or(texts::t("design.bad_motion"))?;
        let mut state = self.lock();
        if state.motion != motion {
            state.motion = motion;
            state.changed(None);
            self.save(&state);
        }
        drop(state);
        Ok(self.state_view(now))
    }

    /// The start page with the active design and motion on `<html>` (no flash of other colours).
    #[must_use]
    pub fn page(&self, html: &[u8]) -> Vec<u8> {
        let state = self.lock();
        let id = self.active(&state).map_or(STANDARD, Design::id);
        // Both values come from fixed lists (ids are checked: a-z 0-9 -), nothing else gets into the page.
        let tag = format!("<html lang=\"en\" data-design=\"{id}\" data-motion=\"{}\">", state.motion.as_str());
        String::from_utf8_lossy(html).replacen("<html lang=\"en\">", &tag, 1).into_bytes()
    }

    /// A design file (`GET /designs/…`, with session): the loader of the active design or a file of a loaded
    /// package at exactly its path. Anything else: `None` (404).
    #[must_use]
    pub fn serve(&self, path: &str) -> Option<Answer> {
        let css = |text: String| Answer {
            status: 200,
            content_type: CSS,
            body: Bytes::from(text),
            headers: Vec::new(),
            cacheable: false,
            page: false,
        };
        if path == "/designs/look.css" {
            let state = self.lock();
            return self.active(&state).map(|design| css(design.loader()));
        }
        let rest = path.strip_prefix("/designs/")?;
        let mut parts = rest.splitn(3, '/');
        let (id, hash, file) = (parts.next()?, parts.next()?, parts.next()?);
        let design = self.find(id).filter(|design| design.hash == hash)?;
        match file {
            "tokens.css" => design.tokens.map(|tokens| css(String::from_utf8_lossy(tokens).into_owned())),
            "style.css" => design.style.map(|style| css(String::from_utf8_lossy(style).into_owned())),
            _ => {
                let (_, bytes) = design.files.iter().chain(design.shared).find(|(name, _)| *name == file)?;
                // The hash is part of the path: the file never changes under it.
                Some(Answer {
                    status: 200,
                    content_type: content_type(file),
                    body: Bytes::from_static(bytes),
                    headers: Vec::new(),
                    cacheable: true,
                    page: false,
                })
            }
        }
    }
}

/// Reads `appearance.json`; anything broken counts as nothing saved.
fn read(app_dir: &Path) -> Saved {
    let path = app_dir.join(FILE);
    if std::fs::metadata(&path).map_or(true, |meta| meta.len() > MAX_FILE_BYTES) {
        return Saved::default();
    }
    let Ok(value) = std::fs::read(&path)
        .map_err(|_| ())
        .and_then(|bytes| bridge_core::json::parse_strict(&bytes, MAX_FILE_BYTES as usize).map_err(|_| ()))
    else {
        return Saved::default();
    };
    let id = |value: Option<&Value>| {
        value.and_then(Value::as_str).filter(|id| bridge_design::manifest::id_ok(id)).map(str::to_owned)
    };
    let pending = value.get("pending").and_then(|pending| {
        Some(Pending { previous: id(pending.get("previous"))?, until: pending.get("until")?.as_i64()? })
    });
    let design = id(value.get("design"));
    let old = design.is_none() && value.get("theme").is_some();
    Saved {
        design: design.or_else(|| id(value.get("theme"))),
        motion: value.get("motion").and_then(Value::as_str).and_then(Motion::parse),
        pending,
        old,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> Result<tempfile::TempDir, String> {
        tempfile::tempdir().map_err(|e| e.to_string())
    }

    /// Every built-in package passes the checks, says the same id and name as the program, and has a loader.
    #[test]
    fn every_built_in_package_loads() -> Result<(), String> {
        for built_in in &BUILT_IN {
            let design = Design::load(built_in)?;
            assert_eq!(design.manifest.name, (built_in.name)(), "{}: name of design.json = catalog", built_in.id);
            assert!(bridge_design::reserved(built_in.id), "{}", built_in.id);
            let loader = design.loader();
            assert!(loader.starts_with("@layer bridge-lock, standard, design;\n"), "{loader}");
            assert!(loader.contains("@import url(\"/ui/lock.css\") layer(bridge-lock);"));
            // Only @layer statements may stand before @import - everything else comes after the last one.
            let last_import = loader.rfind("@import").unwrap_or_default();
            assert!(!loader[..last_import].contains('{'), "{loader}");
            // A token file only sets variables, inside :root or @media - no url(), no @import, no selectors.
            if let Some(tokens) = built_in.tokens {
                let text = String::from_utf8_lossy(tokens);
                for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
                    let ok = line.starts_with("--")
                        || line.starts_with("/*")
                        || line == "}"
                        || line == ":root {"
                        || line.starts_with("@media (prefers-color-scheme: dark) {");
                    assert!(ok && !line.contains("url(") && !line.contains("!important"), "{}: {line}", built_in.id);
                }
            }
        }
        assert_eq!(BUILT_IN[0].id, STANDARD);
        // The Grove styles are one family; nothing else belongs to it.
        for built_in in &BUILT_IN {
            let family = Design::load(built_in)?.manifest.family;
            let grove = built_in.id.starts_with("grove-");
            assert_eq!(family.as_deref(), grove.then_some("grove"), "{}", built_in.id);
            assert!(!grove || (built_in.name)().starts_with("Grove "), "{}", built_in.id);
        }
        assert_eq!(family_name("grove"), Some("Grove"));
        assert_eq!(family_name("other"), None);
        Ok(())
    }

    #[test]
    fn a_design_is_chosen_kept_and_survives_a_restart() -> Result<(), String> {
        let dir = dir()?;
        let designs = Designs::load(dir.path(), false);
        assert_eq!((designs.current(), designs.motion()), (STANDARD.to_owned(), Motion::Auto), "defaults");
        designs.use_design("nacht", 1_000)?;
        let state = designs.state_view(1_000);
        assert_eq!(state["design"], "nacht");
        assert_eq!(state["pending"]["previous"], STANDARD);
        assert_eq!(state["pending"]["left_ms"], KEEP_MS);
        designs.keep(2_000)?;
        assert!(designs.state_view(2_000)["pending"].is_null());
        assert!(designs.keep(3_000).is_err(), "nothing to keep");
        designs.set_motion("subtle", 3_000)?;
        let again = Designs::load(dir.path(), false);
        assert_eq!((again.current(), again.motion()), ("nacht".to_owned(), Motion::Subtle));
        assert!(again.state_view(0)["notice"].is_null(), "no notice after a normal start");
        Ok(())
    }

    /// Way out no. 5: without "Keep" the server goes back on its own (the page may be gone), also after a restart.
    #[test]
    fn without_keep_the_design_before_comes_back() -> Result<(), String> {
        let dir = dir()?;
        let designs = Designs::load(dir.path(), false);
        designs.use_design("wald", 0)?;
        designs.keep(1)?;
        designs.use_design("violett", 10_000)?;
        // Switching again during the countdown keeps the design from before the first switch.
        designs.use_design("abendrot", 11_000)?;
        assert_eq!(designs.state_view(11_000)["pending"]["previous"], "wald");
        designs.tick(11_000 + KEEP_MS);
        assert_eq!(designs.current(), "abendrot", "the page still counts");
        designs.tick(11_000 + KEEP_MS + GRACE_MS);
        let state = designs.state_view(40_000);
        assert_eq!(state["design"], "wald");
        assert!(state["pending"].is_null());
        assert!(state["notice"]["text"].as_str().is_some_and(|text| text.contains("Forest")), "{state}");
        // "Go back" on the page does the same at once.
        designs.use_design("nacht", 50_000)?;
        assert_eq!(designs.revert(50_001)["design"], "wald");
        // A restart during the countdown starts with the design before.
        designs.use_design("nacht", 60_000)?;
        let restarted = Designs::load(dir.path(), false);
        assert_eq!(restarted.current(), "wald");
        assert!(restarted.state_view(0)["notice"]["text"].is_string());
        assert_eq!(Designs::load(dir.path(), false).current(), "wald", "and that was saved");
        Ok(())
    }

    #[test]
    fn standard_needs_no_countdown_and_every_way_back_works() -> Result<(), String> {
        let dir = dir()?;
        let designs = Designs::load(dir.path(), false);
        designs.use_design("nacht", 0)?;
        designs.use_design(STANDARD, 1)?;
        assert!(designs.state_view(1)["pending"].is_null(), "back to Standard: no countdown");
        designs.use_design("nacht", 2)?;
        let epoch = designs.state_view(2)["epoch"].as_u64();
        let state = designs.standard(Reason::Hotkey, 3);
        assert_eq!(state["design"], STANDARD);
        assert!(state["pending"].is_null() && state["epoch"].as_u64() > epoch);
        assert_eq!(state["notice"]["epoch"], state["epoch"]);
        designs.use_design("wald", 4)?;
        designs.keep(5)?;
        // --standard at the start.
        let flagged = Designs::load(dir.path(), true);
        assert_eq!(flagged.current(), STANDARD);
        assert_eq!(Designs::load(dir.path(), false).current(), STANDARD, "saved");
        Ok(())
    }

    /// Attack: only loaded ids are used, only exact paths are served, a broken or foreign settings file means
    /// Standard - nothing from the file gets into the page.
    #[test]
    fn only_known_designs_and_exact_paths() -> Result<(), String> {
        let dir = dir()?;
        let designs = Designs::load(dir.path(), false);
        for bad in ["", "Nacht", "nacht\"><script>", "../x", "grove", "Signature", "dunkel"] {
            assert!(designs.use_design(bad, 0).is_err(), "{bad:?}");
        }
        for bad in ["fast", "", "OFF", "none"] {
            assert!(designs.set_motion(bad, 0).is_err(), "{bad:?}");
        }
        assert!(designs.serve("/designs/look.css").is_some());
        let nacht = designs.find("nacht").ok_or("no night")?;
        assert!(designs.serve(&format!("{}/tokens.css", nacht.base())).is_some());
        let signature = designs.find("signature").ok_or("no signature")?;
        assert!(designs.serve(&format!("{}/style.css", signature.base())).is_some());
        let picture = designs.serve(&format!("{}/images/bg-home.svg", signature.base())).ok_or("no picture")?;
        assert_eq!((picture.content_type, picture.cacheable), ("image/svg+xml", true));
        let preview = designs.serve(&format!("{}/preview.webp", signature.base())).ok_or("no preview")?;
        assert_eq!(preview.content_type, "image/webp");
        // Grove: the shared files under each style's own path, fonts as WOFF2, its own pictures recoloured.
        let moss = designs.find("grove-moos").ok_or("no Grove Moss")?;
        let clearing = designs.find("grove-lichtung").ok_or("no Grove Clearing")?;
        let font = designs.serve(&format!("{}/fonts/lora-400.woff2", moss.base())).ok_or("no font")?;
        assert_eq!((font.content_type, font.cacheable), ("font/woff2", true));
        assert!(font.body.starts_with(b"wOF2"));
        let icon = designs.serve(&format!("{}/icons/plus.svg", moss.base())).ok_or("no icon")?;
        assert_eq!(icon.content_type, "image/svg+xml");
        let scene = |design: &Design| designs.serve(&format!("{}/images/scene.svg", design.base())).map(|a| a.body);
        assert_ne!(scene(moss), scene(clearing), "each style has its own colours");
        assert_ne!(moss.hash, clearing.hash);
        for bad in [
            format!("/designs/nacht/{}/tokens.css/x", nacht.hash),
            "/designs/nacht/0000000000000000/tokens.css".to_owned(),
            format!("/designs/nacht/{}/design.json", nacht.hash),
            format!("/designs/standard/{}/tokens.css", designs.find(STANDARD).map_or("", |d| d.hash.as_str())),
            format!("/designs/nacht/{}/../../ui/app.js", nacht.hash),
            "/designs/".to_owned(),
            // Bridge Signature: only the files its CSS names - not its folder.
            format!("{}/design.json", signature.base()),
            format!("{}/icons/arrow.svg", signature.base()),
            format!("{}/images/../style.css", signature.base()),
            format!("{}/images/bg-home.svg/", signature.base()),
            format!("{}/IMAGES/bg-home.svg", signature.base()),
            format!("{}/style.css", nacht.base()),
            "/designs/look.css/".to_owned(),
            // Grove: nothing of its folders beyond the listed files, nothing of another style's files elsewhere.
            format!("{}/fonts/", moss.base()),
            format!("{}/FONTS.md", moss.base()),
            format!("{}/make_grove.py", moss.base()),
            format!("{}/fonts/lora-400.woff2", nacht.base()),
            format!("{}/images/grain.svg", signature.base()),
            format!("/designs/grove/{}/style.css", moss.hash),
        ] {
            assert!(designs.serve(&bad).is_none(), "{bad}");
        }
        let html = b"<!doctype html>\n<html lang=\"en\">\n<head>";
        let page = String::from_utf8_lossy(&designs.page(html)).into_owned();
        assert!(page.contains("<html lang=\"en\" data-design=\"standard\" data-motion=\"auto\">"), "{page}");
        for bad in [
            &br#"{"design": "evil\"><script>", "motion": "full"}"#[..],
            br#"{"design": "grove"}"#,
            b"kaputt",
            br#"{"design": 5, "motion": "warp"}"#,
        ] {
            std::fs::write(dir.path().join(FILE), bad).map_err(|e| e.to_string())?;
            let loaded = Designs::load(dir.path(), false);
            assert_eq!(loaded.current(), STANDARD, "{}", String::from_utf8_lossy(bad));
            assert!(!String::from_utf8_lossy(&loaded.page(html)).contains("script"));
        }
        std::fs::write(dir.path().join(FILE), vec![b' '; 5000]).map_err(|e| e.to_string())?;
        assert_eq!(Designs::load(dir.path(), false).current(), STANDARD);
        Ok(())
    }

    /// The format of ADR 0017 Nachtrag 6 is read (and rewritten).
    #[test]
    fn the_old_theme_file_is_read() -> Result<(), String> {
        let dir = dir()?;
        std::fs::write(dir.path().join(FILE), br#"{"theme":"violett"}"#).map_err(|e| e.to_string())?;
        let designs = Designs::load(dir.path(), false);
        assert_eq!((designs.current(), designs.motion()), ("violett".to_owned(), Motion::Auto));
        let saved = std::fs::read_to_string(dir.path().join(FILE)).map_err(|e| e.to_string())?;
        assert!(saved.contains("\"design\":\"violett\"") && saved.contains("\"motion\":\"auto\""), "{saved}");
        assert!(designs.state_view(0)["notice"].is_null());
        Ok(())
    }
}
