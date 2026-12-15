# 14 – Design-Pakete: Bridge sieht aus, wie man will (Teil 46)

Stand 08.12.2026 – **Spezifikation (Etappe 1), noch nicht gebaut.** Paddy (06.12.): „Designs ändern nicht nur ein
bisschen Farbe, sondern alles: Logos, Icons, Struktur der Oberflächen. Alle Funktionen bleiben, nur das Aussehen ist
ganz anders.“ Design-Pakete kann man selbst machen und importieren; ein fremdes Paket ist auf eigene Gefahr; man kommt
**immer** direkt zum Standard zurück. Eingebaut sind zwei Bridge-Pakete: **Standard** (schlicht und schnell) und
**Bridge Signature** (gleicher Stil mit Animationen, Hintergründen, Details). **Grove** wird das erste fremde Design –
nur Look und Gefühl, keine Grove-Tools. Entscheidung: ADR 0035. Fahrplan: `Bridge_Claude/PLAN_TEIL46.md` (Etappen 1–8,
§15).

## 1. Ziel und Grundregel
- **Ein Design-Paket darf alles verändern, was man sieht – aber nichts, was passiert.**
- Daraus folgt: **kein JavaScript in Design-Paketen, nie.** Mit JS könnte ein fremdes Design die 24 Wörter mitlesen
  oder in fremdem Namen Knöpfe drücken. Ohne JS kann es höchstens hässlich sein oder Knöpfe falsch beschriften – und
  für alles Gefährliche fragt Bridge selbst nach (§6).
- **Der Standard ist selbst nur ein Design-Paket** (eingebaut, nicht löschbar). Damit ist bewiesen, dass nichts fest
  verdrahtet ist: Jedes Paket kann dieselben Dinge ändern wie der Standard.
- Es gibt eine **System-Schicht**, an die kein Design herankommt (§6), und **mehrere Notausgänge** zurück zum Standard,
  die kein Design blockieren kann (§7).
- Alles, was der Nutzer sieht, ist Englisch (Text-Katalog, ADR 0034). Ein Paket kann Texte überschreiben – außer denen
  der System-Schicht.

## 2. Ist-Stand von BridgeControll (geprüft 08.12.2026)
### 2.1 Wie heute gerendert wird
- BridgeControll v2 ist ein Rust-Programm mit eigenem Web-Server auf `127.0.0.1:7380` (ADR 0017); die Oberfläche
  öffnet sich im **normalen Browser** des PCs (kein eigenes Fenster, kein Tray, unter Windows ohne Konsole). Ein
  zweiter Start beweist dem laufenden Programm den Start-Schlüssel (`POST /api/launch`, MAC) und öffnet nur den
  Browser mit einem neuen Anmelde-Link.
- Alle Dateien der Oberfläche sind **ins Programm eingebaut** (`src/assets.rs`, genaue Pfade, kein Dateisystem hinter
  den URLs). Zur Laufzeit wird keine Datei gelesen.
- `ui/index.html` ist leer; **alles baut `ui/app.js`** (2.737 Zeilen) mit einer kleinen Hilfe `h(tag, attrs, …)` als
  DOM. Daten landen nur als Text (`textContent`), nie als HTML. Seiten (Hash-Routen): `#/` (N01 „Your networks“),
  `#/beitreten` (dasselbe + Beitritts-Dialog), `#/neu` (Assistent, 4 Schritte), `#/einstellungen`, `#/netz/<id>`
  (Dashboard Owner bzw. Mitglied), `#/browser[/<knoten>[/<adresse>]]` (Bridge-Browser). Dazu rund 28 Dialoge
  (`confirmDialog`, `formDialog`, eigene) und Toasts. `ui/login.html` ist die Seite „Not logged in“.
- Texte: ein Katalog `texts/en.json` (≈ 1.100 Schlüssel), als `/ui/texts.js` eingefroren an die Seite; `t('key')`.
- CSP: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; frame-src 'none'`
  (die Seite `/` darf nur die Leser der eigenen Knoten rahmen), `frame-ancestors 'none'`. **Keine Inline-Styles, nichts
  von außen.** Werte, die per Skript gesetzt werden (Vorschau-Farben), gehen über `element.style` (erlaubt).
- UI-Rauchtest `tests/ui/smoke.py` (Playwright) mit Bildschirmfotos.

### 2.2 Aussehen heute
- `design/tokens.css` (Farben, Schriften, Abstände, Tempo als CSS-Variablen, `@font-face`) und
  `design/components.css` (Bausteine `b-…`, UI-Kit K01–K63) – **gehören dem Design-Claude**, Bridge ändert sie nicht
  (nur `design/FRAGEN.md`). `ui/app.css` (Seiten-Layouts `bc-…`) gehört Bridge.
- **Aussehen-Einstellung** (ADR 0017 Nachtrag 6, `src/appearance.rs`): 6 Farb-Vorlagen als `<html data-theme="…">`
  (IDs `standard`, `system`, `nacht`, `wald`, `abendrot`, `violett`), die Werte stehen in `ui/app.css`; gespeichert in
  `<App-Ordner>/appearance.json` (`{"theme": …}`, ≤ 4 KiB). Die Seite kommt mit dem Attribut aus dem Programm.

### 2.3 Fundliste: feste Werte, Logos, Icons, Schriften
| Was | Wo | Bemerkung |
|---|---|---|
| Feste Farben | `ui/app.css`: 114 Hex-Werte (fast alle in den Vorlagen „Nacht“/„Wie Windows“ für Bausteine mit festen hellen Farben); `design/components.css`: 19 Hex + 21 `rgba()` (u. a. blaue Schatten `rgba(51,105,255,…)`, Schalter-Spur, Segment-Hintergrund) | `components.css` darf Bridge nicht ändern → Ersatz über Tokens in `app.css` (§5.1) |
| Vorschau-Farben der Vorlagen | `src/appearance.rs` (`THEMES`) | kommen künftig aus `design.json` (§4.2) |
| Logos | `ui/logo/bridge4-wortmarke.svg`, `bridge4-bildmarke.svg`, `bridge4-app-icon.svg` (Tab-Icon); in `app.js` an 4 Stellen als feste Pfade (Startseite, Fuß, „nicht angemeldet“, leerer Zustand), in `index.html`/`login.html` als Tab-Icon | werden „Logo-Plätze“ (§5.3) |
| Programm-Icon | `ui/logo/bridgecontroll4.ico` (Exe, Startmenü) | **nicht** veränderbar: Windows-Ebene, Erkennungszeichen |
| Icons | 19 Linien-Icons im Objekt `ICONS` in `app.js` (24er-Raster, `currentColor`; `screen` und `search` ungenutzt) + 3 gefüllte (`filledIcon`: `play`, `stop`, `more`) | werden „Icon-Plätze“ (§5.3) |
| QR-Codes | Einladung (SVG vom Server) | Bridge-Baustein mit festen Farben (muss scannbar bleiben) |
| Schriften | Sora, IBM Plex Sans, IBM Plex Mono (WOFF2, OFL) in `design/fonts/` | Standard-Paket |
| Struktur | komplett in `app.js` (`startPage`, `dashboard`, `ownerView`, `memberView`, `wizardStep1–4`, `settingsScreen`, `browserScreen` …) | braucht eine Schnittstelle + Layouts (§5.6) |
| Gefährliches | gemischt im normalen Code: `confirmDialog`, `deleteDialog` (Name eintippen), Siegeln, Sperren, Anmelde-Knoten wechseln, Wiederherstellen (24 Wörter), Assistent Schritt 2 (24 Wörter) | muss in die System-Schicht (§6) |
| Routen | deutsch in der Adresszeile (`#/neu`, `#/einstellungen`, `#/netz/…`, `#/beitreten`) | Etappe 3: englische Routen, alte gehen weiter |

### 2.4 Folgerungen
1. Struktur steckt im Code → Bridge braucht je Seite eine **feste Schnittstelle** (Daten, Aktionen, Bausteine), und
   der heutige Look wird zu **Standard-Layouts** (Etappe 3, der größte Teil).
2. `design/` bleibt beim Design-Claude: Das Standard-Paket **verweist** auf diese Dateien unverändert; feste Werte in
   `components.css` werden in `app.css` über neue Tokens ersetzt (wie heute schon bei „Nacht“).
3. Zum ersten Mal liest BridgeControll zur Laufzeit Dateien (Pakete). Regel: nur beim Laden, voll geprüft, danach aus
   dem Speicher ausgeliefert – nie direkt von der Platte (§9).
4. Die System-Schicht wird aus dem normalen Code herausgezogen und abgekapselt (§6).
5. Das Tastenkürzel erreicht die Seite nicht, solange der Fokus in einer fremden Seite im Bridge-Browser liegt
   (`iframe`) – dafür gibt es die anderen Notausgänge (§7).

## 3. Wo Designs wirken
| Ort | Wer wählt | Teil des Pakets | Bemerkung |
|---|---|---|---|
| BridgeControll (alle Seiten) | der Nutzer, nur für sich | `controll` | Hauptziel; dazu gehört auch der Rahmen des Bridge-Browsers in BridgeControll (Adresszeile, Treffer, Rahmen um die Seite) |
| eigener Bridge-Browser (Phase 10, zum Herunterladen) | der Nutzer, nur für sich | `browser` | reserviert; Seiteninhalte bleiben unberührt |
| Websites aus Vorlagen | der **Owner** der Website | `templates` | Besucher sehen **immer** das Design des Owners (Paddy 08.12.: Besucher tauschen nicht); ersetzt Hell/Dunkel/Bunt (docs/13 §3) |
| fremde Apps/Websites | niemand | – | der Browser baut keine fremden Seiten um |
| Konsole `bridge` | später, nur Farben | – | kein Umbau |

## 4. Das Paket
### 4.1 Datei und Ordner
Datei `<id>-<version>.bridgedesign` = ZIP (nur „stored“ oder „deflate“). Inhalt (alle Pfade klein, §8.2):
```
design.json            Angaben zum Paket (§4.2) – Pflicht
signature.json         Signatur des Autors (optional, §8.3)
tokens.css             Variablen: Farben, Schriften, Abstände, Radien, Bewegung (§5.1)
style.css              weiteres CSS (§5.2)
layouts/<seite>.html   deklarative Vorlagen je Seite, ohne Skript (§5.6)
icons/<name>.svg       Icons für die Icon-Plätze (§5.3)
logos/<platz>.svg|png|webp   Logos für die Logo-Plätze (§5.3)
images/…               Bilder, Szenen, Texturen (SVG, PNG, WebP)
fonts/….woff2          Schriften
texts/en.json          Text-Überschreibungen (§5.7)
templates/…            Teil für Vorlagen-Websites (§10)
licenses/….txt         Lizenztexte (z. B. SIL Open Font License) – Pflicht, wenn Schriften dabei sind
preview.webp|png       Vorschaubild für die Auswahl (optional)
```
Alles andere wird abgelehnt (kein `.js`, `.html` außerhalb von `layouts/`, `.zip`, ausführbare Dateien …).

### 4.2 `design.json`
```json
{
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
  "preview": { "bg": "#1C1420", "surface": "#241A27", "text": "#EFE6D6", "accent": "#E3A15A" }
}
```
| Feld | Regel |
|---|---|
| `format` | `1` (Format des Pakets selbst) |
| `id` | `a-z0-9-`, 2–32 Zeichen, beginnt mit Buchstaben. Reserviert: die IDs der eingebauten Pakete (§4.3) und alles, was mit `bridge` beginnt |
| `name` | 1–40 Zeichen, nur Text (wird als Text gezeigt) |
| `version` | `a.b.c` |
| `author` | 0–60 Zeichen, nur Anzeige – **ungeprüft**; geprüft ist nur der Schlüssel der Signatur (§8.3) |
| `description` | 0–300 Zeichen |
| `interface` | Schnittstellen-Version `Haupt.Neben`, gegen die das Paket gebaut ist (§5.6). Andere Hauptversion als Bridge → Paket wird nicht geladen (Standard + Hinweis) |
| `targets` | Teilmenge von `controll`, `browser`, `templates`; mindestens eins |
| `base` | `standard`: das Standard-CSS lädt zuerst, das Paket darüber (für reine Farb-/Schrift-Pakete). `none`: das Paket bringt alles selbst mit (für Designs wie Grove, die mit dem Standard nichts teilen) |
| `color_scheme` | `light`, `dark` oder `auto` (folgt Windows hell/dunkel) – für Formular-Elemente und Bildlaufleisten des Browsers; Bridge setzt `color-scheme` selbst (außerhalb der Ebenen) |
| `preview` | 4 Farben (`#RRGGBB`) für die Karte in der Auswahl |
| `family` | **optional**: Familie, zu der das Paket gehört (Regeln wie `id`). Die Auswahl zeigt eine Familie als **eine** Karte; ein Klick öffnet ein Fenster mit allen ihren Stilen (Vorschau, Name, Beschreibung), die Wahl dort geht wie jede andere über „Keep this design?“. Reserviert: die Familien der eingebauten Pakete (`grove`) – ein importiertes Paket, das eine davon nennt, wird abgelehnt (sonst schliche es sich in deren Liste) |

Unbekannte Felder → abgelehnt (fail closed, wie überall in Bridge). `family` ist das einzige Feld, das fehlen darf.

### 4.3 Eingebaute Pakete
Liegen im Repo unter `apps/bridgecontroll/designs/<id>/` (**nicht** in `design/`) und sind ins Programm eingebaut. Sie
durchlaufen in einem Test dieselbe Prüfung wie importierte Pakete.
| ID | Name (sichtbar) | Inhalt |
|---|---|---|
| `standard` | Standard | **schlicht und schnell**: verweist auf `design/tokens.css`, `design/components.css`, `ui/app.css`, die Bridge-4-Logos, die 22 Icons (19 Linien + 3 gefüllte) und die Standard-Layouts (Etappe 3); keine Hintergründe, keine Animations-Bausteine, nur die kurzen Übergänge von heute – nicht löschbar, Voreinstellung |
| `signature` | Bridge Signature | **gleicher Bridge-Stil, mit allem, was nur gut aussieht** (Paddy 08.12.): mehr Animationen, Hintergründe, Details. `base: standard`, eigenes `frame`-Layout und Layouts, `style.css`, Bilder, Icons, nutzt die Animations-Bausteine (§5.6a). Die Assets entstehen in einem eigenen Design-Chat und kommen als ZIP nach `Bridge_Claude\design\bridge-signature\`; Liste der Icons und Bilder: `ICONS.md` dort. Etappe 5 |
| `system` | Like Windows | nur `tokens.css` (hell/dunkel nach Windows), `base: standard` |
| `nacht` | Night | nur `tokens.css`, `base: standard` |
| `wald` | Forest | nur `tokens.css`, `base: standard` |
| `abendrot` | Sunset | nur `tokens.css`, `base: standard` |
| `violett` | Violet | nur `tokens.css`, `base: standard` |
| `grove-lichtung`, `grove-morgentau`, `grove-herbstlaub`, `grove-jazzkeller`, `grove-moos`, `grove-mondfrost`, `grove-abendrot`, `grove-tagebuch`, `grove-ruhe` | Grove Clearing, Morning Dew, Autumn Leaves, Jazz Cellar, Moss, Moonfrost, Afterglow, Diary, Calm | **Familie `grove`** (Etappe 6): die 9 Laub-Presets aus Paddys Grove, `base: standard` (Grove ändert nur den Look, die Funktionen bleiben). Je Stil `design.json`, `tokens.css` und die für ihn eingefärbten Bilder (`images/scene.svg`, `sign.svg`, `particles.svg`) in `designs/grove-<preset>/`; gemeinsam in `designs/grove/`: `style.css`, Icons, Schriften, Filmkorn. Die ID `grove` bleibt als Familienname reserviert |

Die IDs der heutigen Vorlagen bleiben (sie stehen schon in `appearance.json`, ADR 0034: Daten bleiben); neue IDs sind
englisch. Paddy 08.12.: die Farb-Vorlagen bleiben als eingebaute Pakete; es gibt **zwei Bridge-Pakete** – Standard
(schlicht, schnell) und Bridge Signature (dasselbe mit allem Schönen obendrauf).

**Kein Sonderrecht für eingebaute Pakete**: Auch Standard und Signature haben kein JavaScript und durchlaufen dieselbe
Prüfung. Was Signature an Bausteinen braucht, baut Bridge in die Schnittstelle – dann kann es jedes Paket nutzen.
Sonst wäre der Beweis „Standard ist nur ein Paket“ hinfällig.

## 5. Was ein Paket ändern kann
### 5.1 Tokens
- Die Variablen-Namen von `design/tokens.css` sind die Schnittstelle (`--bg`, `--surface`, `--line`, `--text`,
  `--text-2`, `--muted`, `--accent`, `--accent-text`, `--on-accent`, `--ok`/`--ok-bg`, `--warn`/`--warn-bg`,
  `--err`/`--err-bg`, `--neutral-bg`, `--track`, `--field-bg`, `--ink`, `--dur-1…4`, `--ease-…`, `--font-display`,
  `--font-body`, `--font-mono`, `--fs-…`, `--r-…`, `--space-…`, `--shadow-logo`, `--focus-ring`).
- **Etappe 2** ergänzt Tokens für die festen Werte aus §2.3 (z. B. `--control-track`, `--control-border`, `--seg-bg`,
  `--placeholder`, `--shimmer`, `--backdrop`, `--accent-shadow`) – in `ui/app.css`, das nach `components.css` lädt und
  die betroffenen Bausteine auf die Tokens umstellt. Danach braucht eine dunkle Vorlage nur noch Tokens. Der
  Design-Claude ist informiert (`design/FRAGEN.md`).
- `tokens.css` eines Pakets darf **nur** Variablen setzen (Regeln mit eigenen Eigenschaften `--…`), `@font-face`,
  `@media`, `@supports`, `@property`. Alles andere gehört nach `style.css`.

### 5.2 CSS und Ebenen
- `style.css` darf alles, was die Prüfung erlaubt (§8.2): Selektoren auf alle Bausteine und Layouts, Animationen,
  Hintergründe, Pseudo-Elemente.
- Bridge lädt das Paket-CSS **immer** über eine eigene Lade-Datei, mit festen **Kaskaden-Ebenen**:
  ```css
  @layer bridge-lock, standard, design;
  @import url("/design/tokens.css") layer(standard);        /* nur bei base: standard */
  @import url("/design/components.css") layer(standard);
  @import url("/ui/app.css") layer(standard);
  @import url("/designs/<id>/<hash>/tokens.css") layer(design);
  @import url("/designs/<id>/<hash>/style.css") layer(design);
  ```
  Ein importiertes Stylesheet kann seine Ebene nicht verlassen. Damit gilt: Paket schlägt Standard; **Bridges eigene
  Sicherungen schlagen das Paket** – normale Regeln von Bridge stehen außerhalb jeder Ebene (gewinnen gegen jede
  Ebene), `!important`-Regeln von Bridge in `bridge-lock` (der ersten Ebene – bei `!important` gewinnt die erste).
- Seiten, die ein Paket nicht kennt (§5.6 Rückfall), zeigt Bridge mit ausgeschaltetem Paket-CSS.

### 5.3 Logos und Icons
- **Logo-Plätze**: `wordmark` (Startseite), `mark` (kleines Zeichen: Fuß, leerer Zustand), `favicon` (Tab). Datei
  `logos/<platz>.svg` (oder `.png`/`.webp`); fehlt sie, gilt das Standard-Logo. In der System-Schicht steht immer das
  echte Bridge-Logo. Das Programm-Icon (Exe, Startmenü, später Tray) bleibt immer Bridge.
  **Bis Etappe 3** tauscht ein Paket ein Logo per CSS: `img.bc-wordmark`, `.start__mark`, `.bc-login__mark` mit
  `content: url(images/…)` (nur eigene, geprüfte Bilder).
- **Icon-Plätze**: die Namen aus `ICONS`/`filledIcon` (`plus`, `link`, `arrow`, `back`, `check`, `check3`, `warn`,
  `info`, `copy`, `x`, `err`, `screen`, `globe`, `search`, `lock`, `unlock`, `flag`, `external`, `chevron`, `play`, `stop`,
  `more`); neue Bausteine bringen neue Namen mit (Liste in der Schnittstelle).
  Datei `icons/<name>.svg`; fehlt sie, gilt das Standard-Icon.
- Bridge setzt Logos und Icons als **gesäubertes Inline-SVG** ein (aus dem geprüften, neu geschriebenen Baum, §8.2) –
  so wirken `currentColor` und Paket-CSS (z. B. Grove-Zeichen, die sich mit der Palette einfärben).
- **Bis Etappe 3** (Icon-Plätze) trägt jedes Icon von `icon()` seinen Namen als `data-icon="<name>"`. Ein Paket ersetzt
  es per CSS als **Maske**: `svg[data-icon="plus"] { mask-image: url(icons/plus.svg); background-color: currentColor }`
  und blendet die Linien des Standard-Icons aus (`svg[data-icon] > * { visibility: hidden }`). Die Farbe bleibt die
  Textfarbe; das Icon-SVG wird nie in die Seite eingesetzt, nur als Bild geladen (wie jedes Paket-Bild geprüft).

### 5.4 Schriften und Bilder
- Schriften nur als WOFF2 aus dem Paket (`fonts/`), eingebunden mit `@font-face` und `url(fonts/…)` (ausgeliefert als
  `font/woff2`, nur unter den gelisteten Pfaden). **Nichts von
  außen**: Grove holt Fraunces und Instrument Sans heute von Google Fonts – im Paket liegen sie als WOFF2 (z. B. aus
  `@fontsource`) mit der Lizenz in `licenses/`.
- Schrift-Namen, die mit `Bridge System` beginnen, sind für die System-Schicht reserviert (§6.2).
- Bilder (SVG, PNG, WebP) aus `images/`, über `url(images/…)` im CSS oder `<img src="images/…">` im Layout. Keine
  `data:`-Adressen (die CSP erlaubt sie nicht): Texturen wie Groves Filmkorn kommen als Datei ins Paket.

### 5.5 Bewegung
- Neue Einstellung **„Motion: Auto / Full / Subtle / Off“** (Seite Settings, Etappe 2). Voreinstellung **Auto**
  (Paddy 08.12.): Bridge folgt der Windows-Einstellung „Animationen anzeigen“ (im Browser `prefers-reduced-motion`) –
  aus → **Off**, an → **Full**. Ändert man sie in Windows, folgt Bridge sofort, ohne Neuladen. Wer bei ausgeschalteten
  Windows-Animationen trotzdem etwas Bewegung will, wählt **Subtle** ausdrücklich; eine ausdrückliche Wahl gilt immer.
  (Paddy: „Off bzw. Subtle“ – Auto nimmt Off, weil nur Off von Bridge erzwungen wird; Subtle bleibt eine Wahl.)
- Bridge setzt `<html data-motion="full|subtle|off">` – immer den **wirksamen** Wert, Pakete fragen nur diesen ab. Bis
  Bridges Skript läuft, steht bei Auto `auto` dort; `bridge-lock` behandelt `auto` unter
  `@media (prefers-reduced-motion: reduce)` wie Off, es blitzt also keine Animation auf.
- **Off wird erzwungen**: In `bridge-lock` stehen `animation: none !important; transition: none !important` für alles –
  ein Paket kann das nicht aufheben.
- **Subtle** ist eine Bitte an das Paket (keine Hintergrund-Animationen, nichts Dauerndes) – wie Groves
  `data-bewegung="dezent"`. Signature (Etappe 5) und Grove (Etappe 6) halten sich daran.
- **Pause, wenn nicht sichtbar** (Paddy 08.12.): Ist das Fenster oder der Tab nicht sichtbar (minimiert, ganz verdeckt,
  anderer Tab – `visibilitychange`), setzt Bridge `<html data-paused>`; `bridge-lock` hält dann jede Animation an
  (`animation-play-state: paused !important`), Bridges Bewegungs-Wächter auch die, die er selbst gesteuert hat. Wieder
  sichtbar → alles läuft dort weiter, wo es stand.
- **Höchstens so viele Animationen zugleich** (Paddy 08.12.: Bridge soll bei Freunden auch auf schwachen PCs flüssig
  laufen): Der Bewegungs-Wächter (`ui/motion.js`, Bridge-Code) zählt die laufenden CSS-Animationen der Seite – höchstens
  **24** zugleich, auf **schwachen PCs 12**. Schwach heißt: der Browser meldet ≤ 4 Prozessor-Kerne
  (`navigator.hardwareConcurrency`) oder ≤ 4 GB Arbeitsspeicher (`navigator.deviceMemory`); Bridge setzt dann
  `<html data-weak>`, damit ein Paket Teures (Unschärfe-Filter, große Schatten) weglassen kann. Jede Animation über dem
  Limit: eine **endliche** springt sofort ans Ende (der Inhalt ist da, nur ohne Bewegung), eine **endlose** (Deko) wird
  angehalten und läuft weiter, sobald wieder Platz ist (die älteste Wartende zuerst). Nicht gezählt und nie angehalten:
  Bridges Lade-Anzeigen (`b-spin`, `b-ring`, `b-pill__spin`, Bogen-Loader, Trittsteine, Lade-Balken) – sie zeigen, dass
  gearbeitet wird – und Übergänge (`transition`, kurz und vom Nutzer ausgelöst). Das Limit gilt für alles, also auch
  für die Animations-Bausteine (§5.6a) jedes Pakets.
- `design/components.css` hat eine eigene Regel für `prefers-reduced-motion` (Dauer fast null, `!important` in der Ebene
  `standard`); sie schlägt jede ausdrückliche Wahl „Full“/„Subtle“, solange Windows-Animationen aus sind. Bridges
  Regel in `bridge-lock` ersetzt sie; der Design-Claude ist gefragt, sie zu entfernen (`design/FRAGEN.md`). Bis dahin
  wirkt Full/Subtle bei ausgeschalteten Windows-Animationen nur eingeschränkt.

### 5.6 Layouts: Struktur ändern ohne JavaScript
**Schnittstelle.** Bridge beschreibt je Seite fest, welche **Daten**, **Aktionen** und **Bausteine** es gibt. Die
Beschreibung steht einmal im Code (Abteil `bridge-design`, §12) und wird als Tabelle in dieser Doku erzeugt und per Test
abgeglichen (S5 – eine Wahrheit). Version `Haupt.Neben`: neue Seiten, Felder oder Aktionen erhöhen die
Nebenversion; was wegfällt oder sich ändert, die Hauptversion.

**Seiten (Schnittstelle 1.0, Etappe 3):**
| Seite | Route | Was |
|---|---|---|
| `frame` | jede | Rahmen um alle Seiten (Kopf, Navigation, Fuß). Standard: keiner. Ein Paket kann z. B. eine Seitenleiste bauen |
| `home` | `#/` (+ Beitreten) | „Your networks“ |
| `wizard` | `#/neu` | neues Netz, Schritte 1, 3, 4 – **Schritt 2 (24 Wörter) ist System** |
| `network-owner` | `#/netz/<id>` | Dashboard des Owners |
| `network-member` | `#/netz/<id>` | Ansicht eines Mitglieds |
| `settings` | `#/einstellungen` | Einstellungen (Aussehen, Start, Updates, Über) |
| `browser` | `#/browser…` | Rahmen des Bridge-Browsers; die fremde Seite selbst und das Schloss bleiben unberührt |

**Seiten-Kennung** (gibt es schon ab Etappe 5): Bridge setzt `body[data-page]` auf den Namen der Seite aus der Tabelle
(`home`, `wizard`, `network-owner`, `network-member`, `settings`, `browser`) – das Dashboard erst, wenn es weiß, ob
Owner oder Mitglied. So kann das CSS eines Pakets je Seite einen eigenen Hintergrund setzen, auch ohne Layout.

Dialoge (Formulare, Protokoll, Speicher …) sind in Schnittstelle 1.0 **Bausteine**: per CSS gestaltbar, Texte
überschreibbar, aber ohne eigenes Layout. Bestätigungen gefährlicher Aktionen gehören zur System-Schicht.

**Vorlagen-Sprache** (HTML ohne Skript; Bridges eigenes JS rendert und verdrahtet):
| Attribut / Element | Bedeutung |
|---|---|
| `data-each="nodes"` | Element je Eintrag einer Liste der Seite wiederholen (höchstens 4 ineinander) |
| `data-if="node.running"` / `data-unless="…"` | nur zeigen, wenn ein **Ja/Nein-Feld** zutrifft (keine Ausdrücke) |
| `data-text="node.name"` | Feld als Text einsetzen (immer `textContent`) |
| `data-t="home.new_network"` | Text aus dem Katalog (mit den Überschreibungen des Pakets) |
| `data-state="node.state"` | setzt das Attribut `data-state` auf einen Wert aus einer festen Liste (für CSS) |
| `<button data-action="node.start">` | Aktion; das Ziel (hier der Knoten) kommt aus dem nächsten `data-each` |
| `<a data-route="network">` / `href="#/…"` | Link auf eine Route der Liste (mit Werten aus dem Eintrag) |
| `<bc-block name="node-row">` | einen **Bridge-Baustein** platzieren (Bridge rendert ihn mit Standard-Markup und -Klassen; das Paket gestaltet ihn per CSS) |
| `<bc-icon name="plus">`, `<bc-logo name="mark">` | Icon- bzw. Logo-Platz |
| `<bc-anim name="ambient" count="24">` | einen **Animations-Baustein** platzieren (§5.6a) |

Erlaubt: Seiten neu aufteilen, Navigation umbauen (Seitenleiste statt Kopf), Dinge weglassen, umgruppieren, eigene
Startseite, eigene Bilder und Dekoration. Nicht möglich: eigene Bedienelemente mit Logik. Komplexe Teile
(Formulare, Listen mit Live-Status, später Network Map, Diagramme, Signal-Pulse, leuchtende Verbindungen) sind
**Bridge-Bausteine**, die ein Layout platziert und per CSS/Variablen gestaltet.

**Aktionen** haben feste IDs (`node.start`, `node.stop`, `node.delete`, `app.delete`, `network.seal`,
`design.open-settings` …) und eine Gefahrenstufe. Jede **gefährliche** Aktion geht immer durch die
System-Bestätigung (§6.3) – egal, wie der Knopf beschriftet ist.

**Rückfall.**
- Seite, die zur Neben-Version des Pakets gehört, aber kein Layout hat → Standard-Layout mit dem CSS des Pakets
  (der Designer kannte die Seite und hat sie bewusst nicht umgebaut).
- Seite, die **neuer** ist als das Paket (Bridge-Update) → **diese Seite ganz im Standard** (Paket-CSS aus), der Rest im
  Design.
- Fehler beim Rendern eines Layouts (sollte nach der Prüfung nicht vorkommen) → Seite im Standard + Hinweis.

### 5.6a Animationen: Bridge-Bausteine für Bewegung
Pakete haben kein JS – Bewegung entsteht nur aus CSS (`transform`, `opacity`, `stroke-dashoffset` …, eine Uhr, keine
SMIL). Damit ein Design wie **Bridge Signature** trotzdem auf das reagieren kann, was wirklich passiert, liefert
Bridge drei Dinge. Alle gehören zur Schnittstelle (neue erhöhen die Neben-Version) und sind Bridge-Code – nie Code aus
einem Paket.
1. **Ereignisse** („einmal pro Ereignis“): Bridge setzt `data-event="<name>"` für einen Durchlauf an das betroffene
   Element (Zeile eines Knotens, einer App, die Seite, den Toast …) und nimmt es nach `animationend` wieder weg,
   spätestens nach 4 s. **Ursache vor Wirkung**: gesetzt wird erst, wenn die Daten es bestätigen (`node.ready` erst,
   wenn der Knoten wirklich läuft). Erste Liste (Etappe 3 legt sie fest): `page.enter` (mit `data-enter="forward|back"`),
   `node.starting`, `node.ready`, `node.stopped`, `node.failed`, `network.created`, `network.joined`, `member.sealed`,
   `app.published`, `app.removed`, `copy.done`, `save.done`, `update.available`, `toast.in`. Höchstens ein Ereignis je
   Element je 500 ms.
2. **Werte als Variablen**: Bridge setzt per CSSOM (CSP-konform, kein `style`-Attribut im Markup) `--i` (Position in
   `data-each`), `--n` (Anzahl), `--progress` (0–1), `--level` (Stufe 0–3) und je Element feste Zufallswerte `--r1`,
   `--r2` (0–1). Damit gehen gestaffeltes Erscheinen, Füllstände, unregelmäßige Bewegung – ohne JS im Paket.
3. **Animations-Bausteine** `<bc-anim name="…">`: Bridge baut eine feste, dokumentierte Struktur (HTML/SVG mit
   Klassen `bc-anim--<name>`, `bc-anim__…`) und rechnet Daten und Geometrie aus; das Paket bestimmt nur Aussehen und
   Bewegung per CSS. Erste Liste (Schnittstelle 1.0; was der Signature-Design-Chat zusätzlich braucht, kommt in
   Etappe 5 dazu):
   | Name | Was Bridge baut | Wofür (Beispiele) |
   |---|---|---|
   | `ambient` | Ebene hinter der Seite (`pointer-events: none`, `aria-hidden`) mit `count` (1–48) leeren Elementen, je mit `--i`, `--n`, `--r1`, `--r2` | Lichtpunkte, Glühwürmchen, Sterne, Nebel, ruhige Hintergründe |
   | `split-text` | Text eines Felds oder Katalog-Schlüssels in `<span>` je Wort oder Zeichen mit `--i` (≤ 200 Zeichen) | Titel und Begrüßung, die sich aufbauen |
   | `logo` | Logo eines Platzes als Inline-SVG; die benannten Gruppen des Pakets (`<g class="…">`) bleiben ansprechbar | Logo, das sich zeichnet oder atmet |
   | `signal` | ein Pfad zwischen zwei Ankern (z. B. „dieser PC“ → „Netz“) mit Puls-Element; bekommt die Ereignisse der Knoten | Signal-Puls, leuchtende Verbindung |
   | `network-map` | kleines SVG des Netzes: Knoten als Kreise, Verbindungen als Linien, Positionen von Bridge berechnet, Klassen nach Rolle und Zustand, Ereignisse an Knoten und Linien | lebendige Netz-Ansicht im Dashboard (später die große Network Map) |
   | `counter` | Zahl eines Felds mit `--value`/`--from` für CSS-Zähleffekte (`@property` + `counter`) | Kennzahlen, die hochzählen |
- **Bewegung** (§5.5): „Off“ → Bausteine statisch, `ambient` leer, keine Ereignisse (und `bridge-lock` stoppt alles);
  „Subtle“ → `ambient` leer, Ereignisse bleiben. Unsichtbares Fenster → alles pausiert; das Limit gleichzeitiger
  Animationen (§5.5) gilt auch hier; auf schwachen PCs hat `ambient` höchstens 16 Elemente und es laufen höchstens 3
  Ereignisse zugleich (sonst 6).
- **Kosten**: Ein Baustein, den kein Layout platziert, kostet nichts. Standard platziert keinen – er bleibt schlicht
  und schnell.
- **Grenzen**: ≤ 8 Animations-Bausteine je Seite, ≤ 48 Elemente in `ambient`, ≤ 64 Knoten in `network-map`.

### 5.7 Texte
- `texts/en.json`: flaches JSON wie der Katalog (`bridge_core::text`: Schlüssel `a-z0-9._-` ≤ 80 Zeichen, Texte ≤ 2.000
  Zeichen). Jeder Schlüssel muss im Katalog von BridgeControll existieren (sonst Warnung, wird ignoriert) und **dieselben
  Platzhalter** haben (sonst abgelehnt).
- **System-Schlüssel sind nicht überschreibbar** (abgelehnt). Sie stehen in einer festen Liste
  (`texts/system-keys.json`); ein Test prüft, dass jeder Text der System-Schicht darin steht und umgekehrt. Die
  System-Schicht liest ihre Texte direkt aus dem eingebauten Katalog, nie aus den Überschreibungen.
- Später weitere Sprachen: `texts/<sprache>.json`.

## 6. System-Schicht (kein Design kommt dran)
### 6.1 Was dazugehört
Immer Standard-Look, echte Texte, echtes Bridge-Logo:
- **Bestätigung jeder gefährlichen Aktion** (§6.3) – so kann ein falsch beschrifteter Knopf nie ohne echten Dialog
  Schaden anrichten.
- **24 Wörter** (Assistent Schritt 2, „Restore“, Owner-Backup), Zusatz-Passwort, Bridge-PIN, Passkey/Login, Gerät
  koppeln (sobald es diese in BridgeControll gibt), die Seite „Not logged in“.
- **Warnungen und Sicherheits-Hinweise**: Schloss und Schranken im Bridge-Browser (18+, neuer Inhaber, „nicht
  geöffnet“), Beweis-Alarm (Log-Führer zeigt zwei Versionen), Netz-Wappen, LENA-Alarme (später).
- **Alles rund ums Design selbst**: Import-Dialog mit Herkunft („unknown author – at your own risk“), „Keep this
  design?“-Countdown, Hinweise beim Rückfall auf Standard, der Notausgang (§7).

### 6.2 Wie sie abgekapselt ist
Fünf unabhängige Sicherungen (jede allein soll reichen; zusammen sind sie die Tiefe nach Z6):
1. **Ebenen** (§5.2): Paket-CSS steckt in der Ebene `design` und kann Bridges Regeln in `bridge-lock` und außerhalb
   der Ebenen nie schlagen.
2. **Oberste Schicht des Browsers**: Jeder System-Dialog ist ein `<dialog>`, geöffnet mit `showModal()` – er liegt
   über allem; nichts aus dem Paket kann ihn überdecken (Layouts dürfen keine `dialog`, `popover`, `popovertarget`,
   `command`/`commandfor` enthalten, §8.2). Der Dialog liegt **im** Shadow DOM (Sicherung 3) – kein Selektor des
   Pakets erreicht ihn. `bridge-lock` hält an `html`, `body` und dem Wirt `bc-system` fest: `display`, `visibility`,
   `opacity`, `transform`, `filter`, `clip-path`, `mask`, `zoom`, `position`, `inset`, `pointer-events`,
   `content-visibility` (ein verstecktes `html`/`body` würde auch die oberste Schicht verstecken). Hinweise der
   System-Schicht („Standard design is back.“) sind `popover` im selben Shadow DOM – ebenfalls oberste Schicht.
3. **Geschlossenes Shadow DOM**: Der Inhalt ist ein eigenes Element `<bc-system>` (direkt in `body`) mit geschlossenem
   Shadow Root und eigener Datei `/ui/system.css`. Selektoren des Pakets erreichen das Innere nicht. In `:host` stehen
   `all: initial !important` sowie `direction: ltr`, `unicode-bidi: isolate`, `color-scheme: light` (je
   `!important` – bei `!important` gewinnt das Innere). Die System-CSS nutzt **keine CSS-Variablen**, **feste Maße**
   (px, für die Fenstergröße vw/vh; kein `rem`, das hinge an `html`) und nur die Schriften `Bridge System Sans/Display/Mono` (reservierte Namen, §5.4) –
   so kann ein Paket weder über Variablen, `@property` noch über eine Schrift mit vertauschten Zeichen
   („Delete“ sieht aus wie „Save“) hineinwirken. Die `@font-face`-Regeln dieser Schriften stehen außerhalb jeder Ebene
   in `/ui/system-fonts.css` (Chrome liest `@font-face` im Shadow DOM nicht). Die System-Schicht hat **keine
   Animationen**: Dialoge erscheinen sofort – nichts zu pausieren oder zu begrenzen, und die Sichtbarkeits-Prüfung sieht
   nie einen halb eingeblendeten Dialog.
4. **Sichtbarkeits-Prüfung zur Laufzeit**: Bevor Bridge einen Klick in der System-Schicht ausführt (und beim Öffnen),
   prüft es: Dialog im Bild, berechnete Stile sichtbar (auch von `html`/`body`), und `elementFromPoint` an mehreren
   Punkten trifft wirklich den Dialog. Schlägt das fehl → **sofort Standard** für diese Sitzung + Hinweis (fail
   closed, Z8).
5. **Prüfung beim Import** (§8.2) lehnt die bekannten Angriffe schon vorher ab (reservierte Schriften, `@property`
   auf reservierte Namen, `popover` …), und die **CSP** bleibt streng – selbst ein durchgerutschter Fehler kann
   nichts nachladen.

### 6.3 Gefährliche Aktionen
- Jede Aktion der Schnittstelle hat eine Gefahrenstufe. Bei `danger` ruft Bridges JS **nie** direkt die API, sondern
  öffnet die System-Bestätigung mit dem **echten** Namen der Aktion und dem Ziel aus dem eingebauten Katalog
  (z. B. „Delete node “Paddys PC”?“). Wo es heute schon so ist, bleibt es (Löschen erst nach Eintippen des Namens).
- Gefährlich ist, was sich nicht zurücknehmen lässt, etwas Laufendes beendet, etwas ins Internet stellt, Vertrauen im
  Netz ändert oder die 24 Wörter braucht. Die Liste steht in `apps/bridgecontroll/ui/danger.json` (Routen-Muster mit
  `*` für eine ID); Bridges JS bekommt sie als `/ui/danger.js`. Ein Test ordnet **jede** `POST`-Route von
  `api.rs` entweder der Liste oder der Liste der harmlosen Routen zu – eine neue Route ohne Einordnung macht den Test
  rot. Stand Etappe 2: Knoten stoppen, Knoten löschen, BridgeControll beenden, Update installieren (startet alles neu),
  Website/App löschen, fremde Einträge löschen, Bridge-3-Server stoppen/löschen, siegeln/Siegel entziehen,
  sperren/entsperren, Aktionen aus Meldungen, Namen widerrufen, Anmelde-Knoten setzen/wechseln, öffentlich
  machen/„Websites an/aus“/nicht mehr öffentlich, Netz wiederherstellen (24 Wörter). Etappe 4: Design importieren/
  löschen. Später: Owner-Wechsel, Not-Aus, LENA/LENA Apex. „Back up now“ ist **nicht** gefährlich (legt nur eine
  verschlüsselte Kopie ab).
- **Sperre im Code**: Bridges `api()` schickt eine Route der Liste nur mit einem **Einmal-Pass**, den allein die
  System-Bestätigung ausgibt – nachdem der Nutzer dort bestätigt hat und die Sichtbarkeits-Prüfung bestanden ist; der
  Pass gilt für genau diese Route und einen Aufruf. Fehlt er, lehnt `api()` ab (und meldet es in der Konsole – der
  UI-Test schlägt dann fehl). So kann auch ein späterer Fehler im Layout-Renderer (Etappe 3) keine gefährliche Aktion
  ohne echte Bestätigung auslösen.
- **Mit Formular** (Siegeln, Sperren, Anmelde-Knoten, Öffentlich machen): Das Formular bleibt im Design; „Absenden“
  öffnet die System-Bestätigung mit Aktion, Ziel und den gewählten Werten. **Wiederherstellen** (24 Wörter) ist ganz
  System-Schicht. Schritt 2 des Assistenten (24 Wörter anzeigen und abfragen) wird in Etappe 3 eine System-Seite, die
  kein Layout ersetzen kann – bis dahin kann ohnehin kein Paket die Struktur ändern.

## 7. Immer zurück zum Standard (Notausgänge)
Mehrere unabhängige Wege; kein Design kann sie blockieren (Z6):
| # | Weg | Wann | Wie |
|---|---|---|---|
| 1 | **Tastenkürzel `Ctrl+Alt+Shift+S`** | Etappe 2 | Bridges JS fängt es als Erstes ab (Capture, vor allem anderen) → sofort Standard, gespeichert; System-Hinweis „Standard design is back.“ Geht nicht, solange der Fokus in einer fremden Seite im Bridge-Browser liegt |
| 2 | **Startmenü „BridgeControll (standard design)“** | Etappe 2 | zweiter Eintrag neben „BridgeControll“, startet `bridgecontroll --standard`; wird beim Start ergänzt, wenn er fehlt. **Läuft BridgeControll schon** (Paddy 08.12.): die laufende Instanz schaltet auf Standard und öffnet den Browser – der Wunsch „standard“ steckt im MAC des Start-Protokolls (`POST /api/launch` mit `X-Launch-Want: standard`; Beweis unter der eigenen Domäne `bridgecontroll/launch-standard`, ein normaler Start-Beweis gilt dafür nicht), ohne Beweis des Start-Schlüssels passiert nichts. Kennt die laufende Instanz das noch nicht (älteres Programm), öffnet der zweite Start wenigstens den Browser. Offene Seiten merken den Wechsel spätestens nach 2 s (sie fragen `GET /api/designs/state` mit der Design-Epoche) |
| 3 | **Startoption `--standard`** | Etappe 2 | wie 2, für den Notfall aus der Konsole |
| 4 | **Konsole `bridge design reset`** | Phase 10 | sobald die Konsole `bridge` existiert |
| 5 | **„Keep this design?“** | Etappe 2 | nach jedem Wechsel auf ein anderes Design als Standard und nach jedem Import: 15 s Countdown in der System-Schicht, „Keep“ oder „Go back“; ohne „Keep“ zurück zum vorigen Design (wie bei der Windows-Bildschirmauflösung). **Der Server zählt mit**: ohne „Keep“ bis Ablauf + 5 s schaltet er selbst zurück – auch wenn die Seite kaputt, versteckt oder geschlossen ist; ein Neustart während des Countdowns startet mit dem vorigen Design. Zurück zu Standard braucht keinen Countdown |
| 6 | **Automatisch** | Etappe 2 | Paket lädt nicht, ist kaputt, Prüfung schlägt beim Laden fehl, falsche Schnittstellen-Version, Sichtbarkeits-Prüfung schlägt fehl → Standard + Hinweis (mit Grund) |
| 7 | **Tray-Symbol** „Standard design“ | Etappe 8 (gebaut 15.12., docs/11 §26, ADR 0043) | Paddy 08.12.: „beides“ – Symbol unten rechts mit „Open BridgeControll“, „Standard design“, „Quit“. Gehört zum System (kein Design) |

## 8. Import, Export, selber machen
### 8.1 Import
1. Settings → Look → **„Import design…“** (Datei wählen). Die Datei geht an `POST /api/designs/import` – eigene Route
   mit größerem Körper (≤ 8 MiB statt 64 KiB), sonst wie jede API (Sitzung, CSRF-Schutz); höchstens ein Import
   zugleich.
2. Der Server prüft alles (§8.2). Ergebnis: abgelehnt mit Gründen (englisch, aus dem Katalog) oder geprüft mit
   Warnungen (Kontrast, ignorierte Text-Schlüssel) und Herkunft (§8.3).
3. **System-Dialog**: Name, Version, Autor, Herkunft, Ziele, Warnungen und der Satz „Designs from unknown authors can
   change every text and button you see. Bridge still asks before anything dangerous.“ → „Install“ / „Cancel“.
4. Installiert heißt noch nicht aktiv: „Use“ schaltet um (mit Countdown, §7 Nr. 5). Gleiche `id` wie ein
   installiertes Paket: nur mit demselben Signatur-Schlüssel als Update, sonst abgelehnt („Another design already uses
   this id.“). Eingebaute IDs sind reserviert.

### 8.2 Prüfungen (beim Import **und** bei jedem Laden)
Bridge liefert **nie die Original-Bytes** aus, sondern eine aus dem geprüften Baum neu geschriebene Fassung (CSS aus
den Tokens, SVG/HTML aus dem Element-Baum). So sieht der Browser genau das, was geprüft wurde – keine Unterschiede
zwischen zwei Parsern.
- **ZIP**: Größen- und Anzahlgrenzen (§11), entpackte Bytes werden beim Lesen gezählt (Kopfangaben zählen nicht),
  Verhältnis entpackt/gepackt ≤ 100 je Datei (ZIP-Bombe), keine verschlüsselten Einträge, keine Links, keine
  doppelten Namen (auch nicht nur in Groß/Klein verschieden).
- **Pfade**: nur `a-z 0-9 - _ .`, Teile durch `/`, höchstens 4 Ebenen und 100 Zeichen, kein `..`, kein `.` am Anfang
  eines Teils, kein absoluter Pfad, kein `\`, kein Laufwerk, keine Steuerzeichen; nur die Ordner und Endungen aus §4.1.
- **Keine Adressen nach außen**: kein `http(s)://`, kein `//…`, kein `data:`, kein `javascript:` – in CSS, HTML und
  SVG. `url()` nur auf vorhandene Dateien des Pakets der passenden Art (Bilder, Schriften).
- **CSS** (Tokenizer nach CSS Syntax 3): erlaubt sind `@media`, `@supports`, `@layer`, `@keyframes`, `@font-face`,
  `@container`, `@property`, `@starting-style`; verboten `@import`, `@namespace`, `@page`, `@counter-style`,
  `@document` und alles Unbekannte; keine `expression()`, kein `behavior`, kein `-moz-binding`; `attr()` nur in
  `content`; `url()` nicht in `cursor`; keine Schriftnamen `Bridge System…`; keine Variablen `--sys-…` und kein `@property`
  für `--bridge-…` (die Paletten-Tokens `--bridge-…` des Standards darf ein Paket setzen); keine Escapes, die Namen verstecken (`u\72l(` …).
- **SVG** (XML, kein DOCTYPE/keine Entities): erlaubte Elemente (Formen, Gruppen, Verläufe, Muster, Masken,
  Clip-Pfade, Filter ohne `feImage`, `use` nur mit `#id`, `title`, `desc`); verboten `script`, `foreignObject`,
  `image`, `a`, `style`, `animate*`/`set` (SMIL – Grove nutzt ohnehin nur CSS-Animation), alle `on*`-Attribute,
  `style`-Attribute (die CSP würde sie ohnehin blocken), Verweise außer `#id`.
- **HTML-Layouts** (XML-Syntax, damit sie eindeutig lesbar sind): nur erlaubte Elemente (`div`, `span`, `section`,
  `article`, `aside`, `header`, `footer`, `main`, `nav`, `h1–h6`, `p`, Listen, `strong`, `em`, `b`, `i`, `small`,
  `br`, `hr`, `figure`, `figcaption`, `img`, `a`, `button`, Tabellen, `details`/`summary` und die `bc-…`-Elemente) und
  Attribute (`class`, `id`, `role`, ausgewählte `aria-…`, `title`, `alt`, `hidden`, `src` nur Paket-Bilder, `href` nur
  Routen der Liste, die `data-…` der Vorlagen-Sprache). Verboten: `<script>`, `<style>`, `style=`, `on*`,
  `javascript:`, `<iframe>`, `<object>`, `<embed>`, `<form>`, Eingabefelder, `<dialog>`, `<template>`, `<base>`,
  `<meta>`, `<link>`, `popover`, `popovertarget`, `command`, `commandfor`, `autofocus`. Unbekannte Felder, Aktionen,
  Bausteine, Routen → abgelehnt (mit Datei und Zeile).
- **Texte**: §5.7. **Schriften**: WOFF2-Kennung `wOF2`, Art TrueType oder CFF, angegebene Länge = echte Länge, 1–64
  Tabellen, reserviertes Feld 0, ≤ 1 MiB (`bridge_design::check::woff2`, seit Etappe 6); die Glyphen prüft der Browser
  zusätzlich mit seinem eigenen Sanitizer. **Bilder**: Kennung (PNG/WebP), Größe, Abmessungen ≤ 4.096 × 4.096 aus dem Kopf.
- **Kontrast** (nur Warnung, wie im Plan): Haupttext auf Grund und Karte, `--on-accent` auf `--accent`,
  Status-Farben auf ihrem Grund, aus den aufgelösten Tokens nach WCAG. Unter 4,5 : 1 → Warnung, unter 3 : 1 → deutliche
  Warnung („Text may be unreadable“). Was nicht auflösbar ist: „Contrast could not be checked“.
- Die **CSP** von BridgeControll bleibt unverändert streng (§2.1).

### 8.3 Herkunft und Signatur
- Optional `signature.json`: Ed25519-Schlüssel des Autors und Signatur über die Liste aller Dateien mit SHA-256
  (sortiert) plus `id` und `version`, Domäne `bridge/design-package/v1`. Das Format steht im Kern (`bridge-core`, nach
  dem Muster von `release`), Krypto nur dort (N1, ADR 0008).
- Anzeige: **„Built in“** (eingebaut) · **„From you“** (mit dem eigenen Autor-Schlüssel signiert oder im eigenen
  Design-Ordner) · **„Signed by <author> · <Fingerabdruck>“** (gültige Signatur eines anderen Schlüssels – der Name
  ist ungeprüft, der Fingerabdruck nicht) · **„Unknown author – at your own risk“** (keine Signatur).
- **Ungültige Signatur → abgelehnt** (das Paket wurde verändert). Ein installiertes Paket, das auf der Platte
  verändert wurde, gilt danach als „Unknown author“ (ehrlich statt still).
- Teilen im Netz / Marktplatz: **später** (Phase 14/15, Paddy 08.12.) – das Format reicht dafür schon.

### 8.4 Selber machen
- Jedes Design liegt als Ordner `<App-Ordner>/designs/<id>/` (Windows: `%APPDATA%\BridgeControll2\designs\<id>\`).
- **„New design from Standard“** legt einen Ordner mit dem vollständigen Standard-Paket an (alle Layouts, Tokens, CSS,
  Logos, Icons) – das Beispiel-Paket zum Abändern. Settings zeigt den Pfad zum Kopieren.
- **„Reload“** prüft den Ordner neu und wendet ihn an (Fehler mit Datei und Zeile).
- **„Export“** schreibt `<id>-<version>.bridgedesign` (Download), signiert mit dem eigenen Autor-Schlüssel
  (`<App-Ordner>/design-author.key`, beim ersten Export erzeugt, nur für den Nutzer lesbar).
- Doku für Design-Macher: diese Datei + die erzeugte Schnittstellen-Tabelle (Etappe 3). Später ein Design-Editor
  (Idee aus Grove „Laub“).

## 9. Speichern und Ausliefern
- `<App-Ordner>/appearance.json` (≤ 4 KiB): `{"design": "<id>", "motion": "auto|full|subtle|off", "pending":
  {"previous", "until"}?}`; das alte `{"theme": …}` wird gelesen. Unbekannt, kaputt, zu groß → Standard und Auto.
- Pakete werden **nur beim Laden** (Start, Wechsel, „Reload“) gelesen, voll geprüft und neu geschrieben im Speicher
  gehalten (nur das aktive Paket + Standard). Ausgeliefert unter `/designs/<id>/<hash>/<pfad>` – genaue Pfade aus dem
  geprüften Verzeichnis, kein Dateisystem hinter der URL (wie `assets.rs`); mit Sitzung; `<hash>` = Hash des
  geprüften Pakets (darf gecacht werden).
- Die Startseite kommt gleich mit `data-design` und `data-motion` aus dem Programm (kein Aufblitzen). Die Lade-Datei
  `/designs/look.css` (immer frisch, `no-store`; nach einem Wechsel lädt die Seite sie mit `?e=<Epoche>` neu) setzt
  die Ebenen (§5.2), lädt `/ui/lock.css` in `bridge-lock`, Standard (bei `base: standard`) in `standard` und die
  Dateien des Pakets unter `/designs/<id>/<hash>/…` in `design`, danach außerhalb der Ebenen `color-scheme`.
  `<hash>` wechselt mit dem Inhalt; ein falscher Hash oder Pfad → 404. Bilder (SVG, WebP) und Schriften (WOFF2) eines Pakets gibt es nur
  unter genau den Pfaden, die sein CSS nennt (eine Liste, kein Ordner dahinter); sie dürfen einen Tag gecacht werden.
- API (Etappe 2): `GET /api/designs` (Liste mit Namen, Vorschau, aktiv, Countdown, Motion), `GET /api/designs/state`
  (nur Design, Motion, Epoche, Hinweis – klein, für die 2-s-Abfrage), `POST /api/designs/use` `{"design"}`, `/keep`,
  `/revert` (Countdown abbrechen → voriges Design), `/standard` `{"reason"?}` (Notausgang, Rückfall),
  `/motion` `{"motion"}`. Etappe 4: `/import`, `/delete`, `/reload`, `/new`, `GET /api/designs/<id>/export`. Die
  frühere Einstellung `POST /api/settings {"theme"}` entfällt. Wechsel, Rückfall und Notausgänge stehen mit Grund im
  Protokoll `bridgecontroll.log` (kein Transparenz-Log: rein lokale Einstellung).

## 10. Vorlagen-Websites und Bridge-Browser (Etappe 7)
- Teil `templates/` eines Pakets: `templates/design.css` setzt die Variablen der Vorlagen (`--bg --fg --muted --accent
  --on-accent --card --line --radius --font --font-head`) und darf die Klassen `.b-card`, `.b-btn`, `.b-list` gestalten
  (docs/13 §3); dazu Schriften und Bilder. Beim Veröffentlichen kopiert BridgeControll die **geprüften** Dateien in
  die Website – sie lädt weiter nichts von außen. Besucher sehen das Design des Owners, sie tauschen es nicht.
- Hell/Dunkel/Bunt werden der `templates`-Teil eingebauter Pakete; ihre IDs (`hell`, `dunkel`, `bunt`) bleiben.
- Layouts für Vorlagen-Websites (Struktur) und der `browser`-Teil für den herunterladbaren Browser werden in Etappe 7
  genauer festgelegt (eigene Schnittstelle je Vorlage).

## 11. Grenzen (Z5)
| Was | Grenze |
|---|---|
| installierte Pakete | ≤ 50 |
| Paket-Datei | ≤ 8 MiB; entpackt ≤ 16 MiB; ≤ 400 Dateien; je Datei ≤ 2 MiB; Verhältnis ≤ 100 |
| `design.json` | ≤ 16 KiB |
| CSS | je Datei ≤ 512 KiB, zusammen ≤ 1 MiB |
| Layouts | ≤ 40 Dateien, je ≤ 128 KiB, ≤ 5.000 Elemente, Tiefe ≤ 32, `data-each` ≤ 4 ineinander |
| SVG | je ≤ 256 KiB, ≤ 5.000 Elemente, Tiefe ≤ 32 |
| Schriften | ≤ 24 Dateien, je ≤ 1 MiB |
| Bilder | je ≤ 2 MiB, ≤ 4.096 × 4.096 |
| Texte | ≤ 4.000 Schlüssel, je ≤ 2.000 Zeichen (wie der Katalog) |
| Animationen | ≤ 8 Animations-Bausteine je Seite; `ambient` ≤ 48 Elemente; `network-map` ≤ 64 Knoten; `split-text` ≤ 200 Zeichen; Ereignis ≤ 4 s, höchstens eins je Element je 500 ms |
| Countdown | 15 s, Server-Rückfall nach 20 s |
| Animationen zugleich | ≤ 24, auf schwachen PCs ≤ 12 (§5.5); Ereignisse zugleich ≤ 6 (schwach: 3) |
| Import | ein Import zugleich, Körper ≤ 8 MiB |

## 12. Abteile und Dateien
- **Neues Abteil `crates/bridge-design`**: Paket-Format, ZIP lesen/schreiben mit Grenzen, alle Prüfungen, Neuschreiben,
  Kontrast, die Schnittstelle (Seiten, Felder, Aktionen mit Gefahrenstufe, Bausteine, Icon-/Logo-Plätze,
  System-Schlüssel) als Daten. Reine Funktionen wie der Kern (kein I/O, keine Uhr, kein Zufall). Hängt nur von
  `bridge-core` und geprüften Parser-Bibliotheken ab (geplant: `zip`, `cssparser` von Mozilla, `roxmltree`; endgültig
  in Etappe 4 mit cargo-deny).
- **`bridge-core`**: Signatur-Format der Pakete (Modul `design`, wie `release`).
- **`apps/bridgecontroll`**: `src/designs.rs` (Speichern, Laden, Wechseln, Countdown, Ausliefern, API; ersetzt
  `appearance.rs`), Layout-Renderer, Aktions-Verteiler, Ereignisse und Animations-Bausteine in `ui/app.js` (bei
  Bedarf eigene Dateien unter `ui/`), System-Schicht in `ui/system.js` +
  `ui/system.css`, Lade-Datei mit den Ebenen, eingebaute Pakete in `designs/<id>/`. `design/` bleibt beim
  Design-Claude.
- Reihenfolge der Abhängigkeiten: `bridge-core` → `bridge-design` → `apps/bridgecontroll` (und später die
  Vorlagen/der Browser).

## 13. Tests
- **Einheit** (`bridge-design`): Paket-Leser, jede Prüfung mit je einem Angriff, Neuschreiben (Ergebnis besteht die
  Prüfung erneut), Text-Überschreibung (System-Schlüssel abgelehnt, Platzhalter), Schnittstellen-Version, Rückfall je
  Seite, Kontrast-Rechnung, Signatur (gültig, verändert, fremd). Alle eingebauten Pakete bestehen die Prüfung.
- **Angriffs-Pakete** (in den Tests mitgeliefert): versteckt die System-Schicht per CSS (`display:none`, `opacity`,
  `visibility`, `transform: scale(0)`, `clip-path`, Überlagerung mit `body::after` und `z-index`, `direction: rtl`,
  `filter` auf `html`, `@property`-Trick, Schrift `Bridge System Sans` mit vertauschten Zeichen); lädt externe
  Schrift/Bild (`@import`, `url(https://…)`, `url(//…)`, `data:`, Escapes); SVG mit Skript, `onload`,
  `foreignObject`, externem `use`, `<animate>` auf `href`, Entity-Bombe; Layout mit `<script>`, `on*`,
  `javascript:`, `<iframe>`, `<form>`, `popovertarget`, `<style>`; beschriftet „Delete“ als „Save“ (→ echter
  Bestätigungsdialog erscheint); ZIP-Bombe; Pfad nach außen (`../`, `/abs`, `C:\`, `\\server`); doppelte Namen.
- **BridgeControll**: Wechsel, Countdown (ohne Klick zurück – auch mit geschlossener Seite, über den Server),
  `--standard` mit und ohne laufende Instanz, gefälschte Start-Anfrage ohne Schlüssel (nichts passiert), kaputtes Paket
  beim Start, Motion „Off“ erzwungen, Motion „Auto“ folgt `prefers-reduced-motion` (im UI-Test per Emulation), Pause
  bei verstecktem Tab, Limit gleichzeitiger Animationen (30 endlose Deko-Animationen → höchstens 24 laufen, mit
  `data-weak` höchstens 12; Lade-Anzeigen laufen immer), jede `POST`-Route eingeordnet, `api()` ohne Pass abgelehnt.
- **Animationen**: Ereignis wird genau einmal gesetzt und wieder entfernt (auch ohne `animationend`, nach 4 s), erst
  nach Bestätigung durch die Daten; Grenzen der Bausteine (`count` 49 → abgelehnt); „Off“ → keine Ereignisse, `ambient`
  leer; „Subtle“ → `ambient` leer; Standard platziert keinen Animations-Baustein.
- **UI-Rauchtest** (`smoke.py`) mit Standard, Bridge Signature **und** Grove; Notausgänge einzeln (Kürzel, `--standard`, Countdown,
  kaputtes Paket); die System-Schicht sichtbar trotz Angriffs-Paket (Bildschirmfoto + `elementFromPoint`).

## 14. Checkliste (00_GRUNDSAETZE)
1. **Wer darf?** Nur der angemeldete Nutzer von BridgeControll wählt und importiert, nur für sich; das Design einer
   Website wählt nur ihr Owner. Ein Paket selbst darf nichts tun (kein JS, gefährliche Aktionen nur über die
   System-Bestätigung). → Z4
2. **Was wird geprüft?** Alles in §8.2, beim Import und bei jedem Laden; Signatur; Schnittstellen-Version. → Z3
3. **Grenzen?** §11. → Z5
4. **Was sieht ein böser Knoten?** Pakete kommen bis zum Marktplatz nicht über das Netz. Der Website-Teil wird beim
   Veröffentlichen geprüft; Besucher bekommen nur geprüfte, neu geschriebene Dateien. → Z1
5. **Ausfall/Lüge?** Kaputtes Paket → Standard. Ein Paket, das lügt (falsche Knopf-Texte), kann nichts Gefährliches
   auslösen – die System-Bestätigung zeigt die echte Aktion. Sieben unabhängige Notausgänge. → Z6, Z8
6. **Transparenz-Log?** Nein (lokale Einstellung); Wechsel, Rückfälle und Importe stehen im lokalen Protokoll. → Z9
7. **Abteil und Schnittstelle?** Neues Abteil `bridge-design`; neue API `/api/designs…` in BridgeControll; die
   Seiten-Schnittstelle ist versioniert. → S1, S2, S5
8. **Tests?** §13 (normal, Angriff; Chaos: Paket während des Ladens verändert, Neustart im Countdown).

## 15. Etappen (je eine Sitzung)
1. **Ist-Stand + Spezifikation** – diese Datei, ADR 0035 (erledigt 08.12.2026).
2. **Fundament**: Lade-Datei mit Ebenen, `bridge-lock`, Tokens statt fester Werte in `app.css`, Standard und die 5
   Farb-Vorlagen als eingebaute Pakete, `data-design`/`data-motion`, Einstellung „Motion“ (Voreinstellung Auto nach
   Windows), Pause bei unsichtbarem Fenster, Limit gleichzeitiger Animationen, System-Schicht abgekapselt (Dialog +
   Shadow DOM + Sichtbarkeits-Prüfung), gefährliche Aktionen über die System-Bestätigung (mit Sperre in `api()`),
   Notausgänge 1, 2 (Startmenü, auch bei laufender Instanz), 3, 5, 6. Noch kein Import (nur eingebaute Pakete); das
   Abteil `bridge-design` beginnt mit `design.json`.
3. **Layouts**: Schnittstelle 1.0 (Seiten, Daten, Aktionen, Bausteine, Ereignisse, Variablen, Animations-Bausteine
   aus §5.6a), Renderer, Standard-Layouts = heutiges Aussehen, englische Routen, Schritt 2 des Assistenten als
   System-Seite.
4. **Import/Export + alle Prüfungen**, Design-Ordner mit „Reload“, „New design from Standard“, Signatur, Angriffs-Pakete
   in den Tests.
5. **Bridge Signature**, sobald das ZIP aus dem Design-Chat in `Bridge_Claude\design\bridge-signature\` liegt
   (Liste: `ICONS.md` dort): Assets prüfen und nach `apps/bridgecontroll/designs/signature/` übernehmen, fehlende
   Animations-Bausteine in Bridge bauen (Schnittstelle 1.x), **Vorschau an Paddy vor dem Einbau**.
   **Teil 1 gebaut (08.12.2026, vor Etappe 3)** – Paddy hatte Stil A „Sticker“ im Design-Chat freigegeben und wollte
   Signature gleich drin haben: ZIP geprüft (kein Skript, keine Adressen nach außen), Paket mit `tokens.css`,
   `style.css` (auf die echten Klassen von BridgeControll abgestimmt – Knöpfe als Sticker mit weißem Rand, Karten mit
   Stufen-Schatten, Amber-Punkt, Schalter/Häkchen/Segmente, Schritte, Toasts), Seiten-Hintergründe über
   `body[data-page]`, schwebender Amber-Punkt (aus bei „Subtle“ und auf schwachen PCs), Vorschau-Bild. Erste Prüfung
   der Paket-Dateien (`bridge_design::check`: CSS, SVG, WebP – strenger als §8.2, bis Etappe 4 sie ersetzt).
   Nachgebessert (Paddy, 08.12.2026: „die Einzelteile sind gut, aber schlecht zusammengesetzt … größer, nicht so eng
   wie Standard“): Signature ist eine Stufe größer und luftiger – Schrift, Knöpfe, Felder, Ecken und Abstände über die
   Tokens und `style.css`; Netze, Knoten und Apps als Sticker-Karten statt Zeilen zwischen Linien, die Seitenspalte des
   Dashboards als Kartenstapel, leere Listen als gestrichelte Felder, auf der Startseite die anderen Wege als weiße
   Kacheln unter dem großen Sticker.
   **Teil 2 (nach Etappe 3)**: Icons und Logos über die Plätze (§5.3), Illustrationen (leere Zustände, Assistent,
   Erfolg), Ereignisse `data-event`, Bausteine `logo`, `split-text`, `signal`, `counter`, `ambient`,
   `network-map` und die Wünsche aus `WUENSCHE.md` des Design-Chats (u. a. Konfetti bei `network.created`).
6. **Grove-Paket** – **gebaut 08.12.2026** (Paddy: „von Grove die Icons, Farben, Animationen, alles … bei Laub mehrere
   Themes … auf Grove drücken, dann eine UI, wo man alle Styles von Grove auswählen kann“; Antworten: alle 9
   Laub-Presets, Logo = Grove-Zeichen „Bridge“ + „Bridge“ in der Grove-Schrift, Schriften einmal laden und ins Paket,
   Icons neu im Grove-Strich). Eine **Familie** `grove` (§4.2) aus 9 eingebauten Paketen (§4.3); `make_grove.py` in
   `designs/grove/` liest Groves Presets und Bilder (nur lesen) und schreibt Tokens, `design.json` und die
   eingefärbten Bilder (Groves Umfärbung `ORIGINAL` → Palette, Kommentare und C2PA-Metadaten entfernt). Gemeinsames
   `style.css`: Schein von oben, Filmkorn, Szene am Fuß der Seite, Hintergrund-Animationen nur mit CSS
   (Glühwürmchen, Nebel, Blätter, Noten, Sporen, Schnee, Polarlicht – zwei Pseudo-Elemente je Stil, Teilchen als
   `box-shadow` oder als Bildstreifen), Eingänge (aufsteigen, wachsen, einblenden) und Hover (heben, leuchten, kippen,
   ruhig) je Preset über `:root[data-design]`; bei „Subtle“, auf schwachen PCs und bei „weniger Bewegung“ keine
   Hintergrund-Animation. 19 Icons im Grove-Strich (Masken, §5.3), Logos per `content: url()`, 11 Schriften als
   WOFF2 (OFL, Lizenzen in `designs/grove/FONTS.md`), neue Prüfung `check::woff2` (§8.2). Groves Szenen sind nur
   Bild, keine Logik. Quellen in Grove (nur
   lesen, kopieren): 52 SVGs in `src/public/bilder/` (marke/, zeichen/, dienste/, szenen/), `src/css/basis.css`
   (Palette „Lichtung“: Grund `#1C1420`, Amber `#E3A15A` …), `thema.css` (Bewegungsstufen), `animationen.css`, Presets
   in `src/js/kern/thema-daten.js`, Entwürfe in `docs/design/`. Schriften Fraunces + Instrument Sans als WOFF2 (OFL).
   Grove-Pets brauchen JS → nicht im Paket.
7. **Bridge-Browser-Rahmen und Vorlagen-Websites** (§10).
8. **Tray-Symbol** (§7 Nr. 7).

Etappe 5 und 6 dürfen tauschen – je nachdem, was zuerst fertig ist (Signature-ZIP oder Paddys Grove-Freigabe).

## 16. Offen
- Struktur (Layouts) für Vorlagen-Websites und der `browser`-Teil: Etappe 7.
- Endgültige Wahl der Parser-Bibliotheken: Etappe 4 (cargo-deny, Lizenzen).
- In Grove liegt ein älterer, nie freigegebener Entwurf „Bridge in Grove“ (31.10.2026, noch für Bridge 3: Realms,
  Clients, Express, Agent) mit 43 Bridge-Zeichen und Animationen BR01–BR18 (`docs/design/entwuerfe/bridge/`,
  `docs/specs/bridge-design.md`). Etappe 6 hat ihn nicht genutzt (Paddy wählte die Laub-Presets); er bleibt ein
  möglicher Vorrat für Etappe 3 (Illustrationen, Animations-Bausteine).
- Später: weitere Sprachen der Text-Überschreibungen, Marktplatz (Phase 14/15), `bridge design reset` (Phase 10),
  Design-Editor.
