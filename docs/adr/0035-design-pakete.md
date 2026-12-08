# ADR 0035 – Design-Pakete: alles Sichtbare änderbar, nichts, was passiert

- **Status**: angenommen (08.12.2026; Teil 46, Etappe 1. Plan von Paddy vom 06.12., Antworten und Ergänzung vom 08.12.).
  Spezifikation: docs/14. Löst ADR 0017 Nachtrag 6 (Farb-Vorlagen) ab.
- **Kontext**: Paddy will Designs, die nicht nur Farben, sondern **alles** ändern – Logos, Icons, Schriften,
  Animationen, die Struktur der Oberflächen –, bei gleichen Funktionen. Designs soll man selbst machen und importieren
  können; fremde Pakete sind auf eigene Gefahr; der Weg zurück zum Standard muss immer gehen, auch wenn ein Design die
  Einstellungen versteckt. Grove wird ein solches Design (nur Look, keine Tools). Eingebaut sind zwei Bridge-Pakete:
  „Standard“ (schlicht, schnell) und „Bridge Signature“ (gleicher Stil mit Animationen, Hintergründen, Details).
  BridgeControll baut heute jede Seite in `ui/app.js`; das Design-System in `design/` gehört dem Design-Claude.
- **Entscheidung**:
  - **Kein JavaScript in Design-Paketen.** Ein Paket (`.bridgedesign`, ZIP) bringt nur `design.json`, CSS (Tokens +
    Stil), deklarative Layouts, SVG/PNG/WebP, WOFF2, Text-Überschreibungen und Lizenzen.
  - **Der Standard ist selbst ein Paket** – wie alle eingebauten (Standard, Bridge Signature, die 5 Farb-Vorlagen, später
    Grove) ohne Sonderrechte und durch dieselbe Prüfung. Die IDs der Farb-Vorlagen bleiben.
  - **Struktur über eine versionierte Schnittstelle** je Seite (Daten, Aktionen mit Gefahrenstufe, Bridge-Bausteine).
    Layouts sind HTML ohne Skript mit wenigen `data-…`-Attributen; **Bridges eigenes JS** rendert sie, Daten nur als
    Text. Seiten, die neuer sind als ein Paket, erscheinen im Standard.
  - **Bewegung ohne Paket-Code**: Bridge setzt Ereignisse (`data-event`, einmal je Ereignis, erst wenn die Daten es
    bestätigen), Variablen (`--i`, `--progress` …) und baut **Animations-Bausteine** (`ambient`, `split-text`, `logo`,
    `signal`, `network-map`, `counter`); das Paket animiert nur per CSS. Neue Bausteine (z. B. für Bridge Signature)
    kommen als Bridge-Code in die Schnittstelle und stehen jedem Paket offen. Einstellung „Motion“; „Off“ erzwingt
    Bridge.
  - **System-Schicht** (gefährliche Bestätigungen, 24 Wörter, Login/PIN, Warnungen, alles rund ums Design selbst) mit
    fünf Sicherungen: Kaskaden-Ebenen (Paket-CSS nur per `@import … layer(design)`), Top-Layer-`<dialog>`,
    geschlossenes Shadow DOM mit `!important` im Inneren und ohne Variablen/`rem`/fremde Schriftnamen,
    Sichtbarkeits-Prüfung zur Laufzeit (sonst sofort Standard), Prüfung beim Import + strenge CSP.
  - **Notausgänge**: `Ctrl+Alt+Shift+S`, Startmenü „BridgeControll (standard design)“ – schaltet auch eine laufende
    Instanz um (über das Start-Protokoll mit MAC) –, `--standard`, später `bridge design reset`, „Keep this design?“
    (15 s, der Server zählt mit), automatischer Rückfall, später Tray.
  - **Prüfen und neu schreiben**: Jede Datei wird beim Import und bei jedem Laden geprüft (Grenzen, Pfade, keine
    Adressen nach außen, CSS-Tokenizer, SVG/Layouts als XML mit Positivliste, Texte, Kontrast als Warnung) und aus dem
    geprüften Baum neu geschrieben ausgeliefert – nie die Original-Bytes.
  - **Herkunft**: optionale Ed25519-Signatur des Autors (Format im Kern, Domäne `bridge/design-package/v1`); ungültig →
    abgelehnt, fehlt → „Unknown author – at your own risk“.
  - **Neues Abteil `bridge-design`** (reine Funktionen, nur `bridge-core` + geprüfte Parser-Bibliotheken); BridgeControll
    liest Pakete nur beim Laden, hält sie geprüft im Speicher und liefert sie über genaue Pfade aus.
  - Websites aus Vorlagen: Design wählt der Owner, Besucher tauschen es nicht. Teilen im Netz/Marktplatz später; das
    Format reicht dafür.
- **Alternativen**:
  - Designs mit JavaScript (z. B. im Sandbox-`iframe`): könnten mehr, aber ein fremdes Design könnte mitlesen oder Knöpfe
    drücken – abgelehnt (Paddys Grundregel).
  - Nur Farben/Tokens (wie Nachtrag 6): erfüllt „alles ändern“ nicht.
  - Ganze HTML-Seiten im Paket, Daten als Text-Ersetzung eingesetzt: HTML aus Daten ist die klassische Lücke (XSS) –
    abgelehnt zugunsten eines DOM-Renderers mit `textContent`.
  - System-Schicht in eigenem Fenster oder `iframe`: BridgeControll läuft im normalen Browser ohne eigenes Fenster,
    Popups sind unzuverlässig, und ein `iframe` ließe sich von außen per CSS verstecken – Top-Layer + Shadow DOM +
    Laufzeit-Prüfung decken dasselbe ab.
  - CSS-Prüfung per Textsuche/Regex: Escapes und Kommentare umgehen sie – Tokenizer + Neuschreiben.
  - Eigene Parser für CSS/XML: mehr eigener Code an der empfindlichsten Stelle; geprüfte Bibliotheken bevorzugt
    (endgültig in Etappe 4).
  - Animationen im Paket per SMIL oder Skript: Skript verboten; SMIL ist eine zweite Uhr neben CSS (Erfahrung aus
    Grove) – CSS + Bridge-Bausteine.
  - Tray sofort: braucht unter Windows eine Fensterschleife und eine neue Bibliothek – zuerst der Startmenü-Eintrag,
    Tray als eigene Etappe (Paddy: „beides“).
- **Folgen**: Der größte Umbau ist `ui/app.js` → Schnittstelle + Renderer + Standard-Layouts (Etappe 3). BridgeControll
  liest zum ersten Mal Dateien zur Laufzeit (ADR 0017 kannte nur eingebaute) – nur beim Laden, voll geprüft. Die
  Bausteine des Design-Claude bleiben unverändert (Ebene `standard`); feste Werte darin ersetzt `ui/app.css` über neue
  Tokens. Gefährliche Aktionen bekommen überall eine echte Bestätigung. Jede neue Seite, jedes Feld, jede Aktion und
  jeder Animations-Baustein ändert die Schnittstellen-Version; ein Test hält Code und Doku gleich. Das Tastenkürzel
  wirkt nicht, solange der Fokus in einer fremden Seite im Bridge-Browser liegt – die anderen Notausgänge schon. Neue
  Abhängigkeiten (geplant `zip`, `cssparser`, `roxmltree`) gehen in Etappe 4 durch cargo-deny.

## Nachtrag 1 (08.12.2026): Familien, Grove, Icons und Logos vor Etappe 3
- **Kontext**: Paddy wollte Grove gleich drin haben – alle 9 Laub-Presets, mit Groves Icons, Farben und Animationen,
  und in den Einstellungen **eine** Karte „Grove“, die ein Fenster mit allen Grove-Stilen öffnet. Etappe 3
  (Icon-/Logo-Plätze, Layouts) ist noch nicht gebaut.
- **Entscheidung**:
  - `design.json` bekommt das optionale Feld `family` (docs/14 §4.2). Die Auswahl zeigt eine Familie als eine Karte mit
    einem Fenster ihrer Stile; gewechselt wird wie immer mit „Keep this design?“. Familien eingebauter Pakete sind
    reserviert (`bridge_design::FAMILIES`).
  - Grove = 9 eingebaute Pakete `grove-<preset>` mit `base: standard` (nur Look). Was alle teilen (CSS, Icons,
    Schriften), liegt einmal im Programm und wird unter dem Pfad jedes Stils ausgeliefert; jeder Stil wird beim Laden
    vollständig geprüft wie bisher.
  - Schriften im Paket als WOFF2 mit eigener Kopf-Prüfung (`check::woff2`), ausgeliefert als `font/woff2`.
  - Übergang bis Etappe 3: Icons tragen `data-icon`, ein Paket ersetzt sie per CSS-Maske mit eigenen, geprüften SVGs;
    Logos per `content: url()`. Kein Paket-SVG gelangt dabei ins DOM.
- **Alternativen**: neun lose Karten in der Auswahl (unübersichtlich, Paddy wollte ein Fenster); Icons schon jetzt als
  Inline-SVG einsetzen (das gehört zum geprüften Neuschreiben von Etappe 3/4 – bis dahin ist die Maske der sichere Weg);
  Grove mit `base: none` (hieße, alle Bausteine nachzubauen – Grove soll nur anders aussehen).
- **Folgen**: Etappe 3 ersetzt Masken und `content: url()` durch die echten Plätze; `data-icon` bleibt als Haken. Das
  Programm wird um etwa 0,6 MiB größer (Schriften und Szenen).
