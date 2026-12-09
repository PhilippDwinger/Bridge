# CLAUDE.md – Arbeitsregeln für Bridge 4

Zuerst lesen: `docs/00_GRUNDSAETZE.md` (Zero Trust Z1–Z10, Struktur S1–S6, Checkliste). Sie gelten für jede Änderung.

## Immer
- **Zero Trust**: jede Eingabe prüfen, alles Wichtige signieren, Inhalte Ende-zu-Ende verschlüsseln, überall
  Obergrenzen, kleinste Rechte, im Zweifel ablehnen. Krypto nur in `bridge-core` (Modul `crypto`), Invariante N1
  (ADR 0008).
- **Abteile = Crates**: `bridge-core` → `bridge-store` / `bridge-transport` → `bridge-guard` → `bridge-net` →
  `bridge-node` → `services/*` (z. B. `services/ai`, nur `bridge-plugin-api` + `bridge-core`); `bridge-wasm` (Sandbox,
  ADR 0020) hängt nur von wasmi ab; `bridge-design` (Design-Pakete, ADR 0035) nur von `bridge-core` + geprüften
  Parser-Bibliotheken; `bridge-gate` (das Tor, ADR 0025) von keinem Bridge-Crate, nur von hyper. SDKs in
  `sdk/` (Rust, Python, JavaScript, Java, Luau) müssen die Testvektoren in `sdk/vectors` bestehen (ADR 0021).
  Abhängigkeiten nur nach unten; Dienste nur über `bridge-plugin-api`.
  Kein globaler Zustand. `#![forbid(unsafe_code)]` überall. `sdk/rust` nutzt nur `bridge-core` + `bridge-transport`;
  `tests/e2e` (Crate `bridge-tests`) testet über alle Abteile.
- Krypto-Bausteine nur über `bridge-core::crypto`; andere Module rufen die Krypto-Bibliotheken nie direkt auf.
  Einzige Ausnahme: TLS-Verbindungen im Abteil `transport` (rustls mit ring, rcgen; ADR 0011).
- **Spezifikation vor Code**: erst `docs/` ändern, dann bauen. Größere Entscheidungen als ADR in `docs/adr/`.
- **Tests**: jede Funktion mit normalen Tests **und** Angriffs-Tests; `cargo fmt`, `cargo clippy -- -D warnings`,
  `cargo test` müssen grün sein.
- Doku auf Deutsch, Code und Kommentare auf Englisch.

## STAND.md und Pläne (Paddy, 09.12.2026)
- `STAND.md` (Repo-Wurzel) = **was es im Code wirklich gibt**, eine Zeile pro Feature (Status geplant/halb/fertig/
  getestet, Code, Tests, Teil, was fehlt). Gepflegt **aus dem Code**, nicht aus den Plänen. STAND.md liegt nur im Repo,
  Pläne (`PLAN_TEIL…`, Übergabe, Gesamtplan) nur in `C:\Users\phili\Documents\Bridge_Claude`.
- Jeder Vorschlag aus dem Planungs-Chat ist **nur ein Vorschlag**. Vor jedem neuen Teil: gegen Code und STAND.md
  prüfen (gibt es schon / halb / neu) und das Ergebnis in den Plan schreiben.
- Ein Feature ist erst **fertig**, wenn Spec, Code, Tests, UI (wo nötig) und „Paddy testet“ (Anleitung in der
  Plan-Karte) erledigt sind; **getestet** erst, wenn Paddy es benutzt/freigegeben hat.
- **Jeder Teil endet mit dem Update von STAND.md** (im selben Commit wie der Code).

## Nie
- Eigene Krypto-Verfahren. Unbegrenzte Listen/Schleifen/Eingaben. Vertrauen in Daten anderer Knoten ohne Prüfung.
- `unsafe` (außer nach ADR). Panics bei fremden Eingaben – Fehler werden zurückgegeben.
- JavaScript in Design-Paketen (docs/14, ADR 0035) – auch nicht in eingebauten. Eingebaute Pakete liegen in
  `apps/bridgecontroll/designs/<id>/`, nicht in `design/`.
- Den Ordner `C:\Users\phili\Documents\Grove` ändern, bauen oder committen – nur lesen; Benötigtes nach Bridge4 kopieren.
- Ordner `Bridge2` ändern. `apps/bridgecontroll/design/` ändern (gehört dem Design-Claude; nur an `FRAGEN.md`
  anhängen).

## Projekt
- **Pushen**: Claude pusht fertige Commits selbst auf `bridge-4`, sobald fmt, clippy und Tests lokal grün sind
  (Paddy, 08.12.2026: „Pushe ab nun immer automatisch, wenn es passt“). Nie force-push, nie andere Branches,
  nichts aus `Bridge2`/Grove. Danach die CI ansehen und rote Läufe beheben.
- Repo `PhilippDwinger/Bridge`, Branch `bridge-4`, lokal `C:\Users\phili\Documents\Programmieren\Projekte\Bridge4`.
  Bridge 3 läuft auf `bridge-3` (Ordner `Bridge`) weiter, nur Fehlerbehebungen.
- Lizenz PolyForm Shield 1.0.0 (`LICENSE`).
- Fahrplan und Abnahme-Kriterien: `docs/05_FAHRPLAN.md`.
- Windows-Programme baut die CI (`.github/workflows/`). Lokal auf Paddys PC ist inzwischen Rust installiert (neuer als
  1.97.0) – gut zum Testen, maßgeblich bleibt die CI.
- Die CI nutzt **fest Rust 1.97.0** (wie Claudes Cloud-Umgebung), nicht „stable“: eine neue Rust-Version bringt neue
  clippy-Regeln und darf einen fertigen Commit nicht über Nacht rot machen. Hochziehen nur bewusst, zusammen mit dem
  Code (ci.yml und release.yml).
