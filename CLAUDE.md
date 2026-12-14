# CLAUDE.md – Arbeitsregeln für Bridge 4

Zuerst lesen: `docs/00_GRUNDSAETZE.md` (Zero Trust Z1–Z10, Struktur S1–S6, Checkliste). Sie gelten für jede Änderung.

## Immer
- **Zero Trust**: jede Eingabe prüfen, alles Wichtige signieren, Inhalte Ende-zu-Ende verschlüsseln, überall
  Obergrenzen, kleinste Rechte, im Zweifel ablehnen.
- **Krypto nur in `bridge-core::crypto`** (Invariante N1, ADR 0008); kein anderes Modul ruft Krypto-Bibliotheken
  direkt auf. Einzige Ausnahme: TLS im Abteil `transport` (rustls mit ring, rcgen; ADR 0011).
- **Abteile = Crates**, Abhängigkeiten nur nach unten: `bridge-core` → `bridge-store` / `bridge-transport` →
  `bridge-guard` → `bridge-net` → `bridge-node` → `services/*` (z. B. `services/ai`, nur `bridge-plugin-api` +
  `bridge-core`; Dienste nur über `bridge-plugin-api`). `bridge-oskey` (Schlüsselspeicher von Windows, ADR 0040) hängt
  nur von windows-sys ab und ist das einzige Crate mit `unsafe`; nur `bridge-core::crypto` nutzt es. `bridge-wasm`
  (Sandbox, ADR 0020) hängt nur von wasmi ab,
  `bridge-design` (ADR 0035) nur von `bridge-core` + geprüften Parsern, `bridge-gate` (das Tor, ADR 0025) von keinem
  Bridge-Crate, nur von hyper; `sdk/rust` nur von `bridge-core` + `bridge-transport`. SDKs in `sdk/` (Rust, Python,
  JavaScript, Java, Luau) bestehen die Testvektoren in `sdk/vectors` (ADR 0021). `tests/e2e` (Crate `bridge-tests`)
  testet über alle Abteile. Kein globaler Zustand, `#![forbid(unsafe_code)]` überall (außer `bridge-oskey`).
- **Spezifikation vor Code**, wenn sich Verhalten, Protokoll, Format oder Sicherheit ändert: erst `docs/`, größere
  Entscheidungen als ADR (`docs/adr/`), dann bauen.
- **Tests**: jede Funktion mit normalen Tests **und** Angriffs-Tests. Während der Arbeit nur die betroffenen
  (`cargo test -p <crate> <filter>`), vor jedem Commit alles grün: `cargo fmt --all`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- Doku auf Deutsch, Code und Kommentare auf Englisch.

## Schnell, ohne Abstriche
- **Kleine Updates** (Fehler, Tests, CI, Texte, kleine UI-Wünsche ohne neues Verhalten): Code + Test + Commit; STAND.md
  nur, wenn sich ein Status ändert. Keine Spec, kein ADR, keine Plan-Karte.
- **Ein Test-Programm pro Crate**: Integrationstests sind Module von `tests/main.rs` – eine neue Datei dort mit `mod`
  eintragen (sonst wird `every_test_file_is_a_module` rot). Alle Tests eines Crates laufen gleichzeitig: keine festen
  Ports; Tests mit öffentlichen Knoten in BridgeControll nehmen zuerst `common::PUBLIC_NODES`.
- **Rust-Version**: `rust-toolchain.toml` = `ci.yml` = `release.yml`; nur bewusst hochziehen, alle drei mit dem Code.
- **Doku gezielt**: große Specs (docs/06, 07, 08, 11, 14) nur abschnittsweise lesen und ändern. Nichts doppelt
  schreiben: Commit-Text steht in git, Status in STAND.md, Details in der Spec. `docs/05_FAHRPLAN.md` (Phasen,
  Abnahme-Kriterien) nicht je Ziel nachtragen.
- **Für Paddys Test**: am Ende eines Ziels BridgeControll lokal bauen (`cargo build --release -p bridgecontroll`) und
  `target\release\bridgecontroll.exe` nach `C:\Users\phili\AppData\Local\Programs\BridgeControll4\` kopieren – nur
  wenn kein `bridgecontroll.exe` läuft (sonst Paddy bitten, BridgeControll zu beenden). Die CI baut die Artefakte
  weiter wie bisher.

## STAND.md und Pläne
- `STAND.md` (Repo-Wurzel) = **was es im Code wirklich gibt**, eine Zeile pro Feature (Status geplant/halb/fertig/
  getestet, Code, Tests, Teil, was fehlt). Gepflegt **aus dem Code**, nicht aus den Plänen. Pläne (`PLAN_TEIL…`,
  `UEBERGABE.md`, Gesamtplan) liegen nur in `C:\Users\phili\Documents\Bridge_Claude`.
- Vorschläge aus dem Planungs-Chat sind **nur Vorschläge**: vor jedem neuen Teil gegen Code und STAND.md prüfen (gibt
  es schon / halb / neu) und das Ergebnis in den Plan schreiben.
- Plan-Karte je Ziel: Abgleich, „Gebaut“ in wenigen Zeilen mit Commit, „Paddy testet“. In `UEBERGABE.md` eine Zeile
  je Ziel.
- **Fertig** = Spec, Code, Tests, UI (wo nötig) und „Paddy testet“-Anleitung erledigt; **getestet** erst, wenn Paddy
  es benutzt/freigegeben hat. Jeder Teil endet mit dem Update von STAND.md (im selben Commit wie der Code).

## Nie
- Eigene Krypto-Verfahren. Unbegrenzte Listen/Schleifen/Eingaben. Vertrauen in Daten anderer Knoten ohne Prüfung.
- `unsafe` (außer nach ADR). Panics bei fremden Eingaben – Fehler werden zurückgegeben.
- JavaScript in Design-Paketen (docs/14, ADR 0035), auch nicht in eingebauten. Eingebaute Pakete liegen in
  `apps/bridgecontroll/designs/<id>/`, nicht in `design/`.
- Etwas ändern, bauen oder committen in `C:\Users\phili\Documents\Grove` und `Bridge2` (nur lesen; Benötigtes nach
  Bridge4 kopieren) oder in `apps/bridgecontroll/design/` (gehört dem Design-Claude; nur an `FRAGEN.md` anhängen).

## Projekt
- Repo `PhilippDwinger/Bridge`, Branch `bridge-4`, lokal `C:\Users\phili\Documents\Programmieren\Projekte\Bridge4`.
  Bridge 3 läuft auf `bridge-3` (Ordner `Bridge`) weiter, nur Fehlerbehebungen.
- **Pushen**: fertige Commits selbst auf `bridge-4` pushen, sobald fmt, clippy und Tests lokal grün sind. Nie
  force-push, nie andere Branches, nichts aus `Bridge2`/Grove. Danach die CI ansehen und rote Läufe beheben. Commits,
  die nur Doku ändern (`docs/`, STAND.md, CLAUDE.md, README.md, NUTZUNGSREGELN.md), starten keine CI.
