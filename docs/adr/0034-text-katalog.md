# ADR 0034 – Ein Text-Katalog je Programm, Englisch zuerst

- **Status**: angenommen (05.12.2026; Teil 40, Paddy: „Englisch + Text-Katalog“, BridgeControll zuerst).
- **Kontext**: Der Gesamtplan (02.12.) verlangt: alles Sichtbare Englisch, alle sichtbaren Texte in einem Katalog je
  Programm, weitere Sprachen später möglich. Bisher standen die Texte verstreut im Code, meist Deutsch (BridgeControll:
  etwa 400 Stellen in `app.js`, etwa 400 in den Server-Meldungen; dazu Knoten-Seiten, Konsole, Tor).
- **Entscheidung**:
  - Je Programm eine Datei `texts/en.json` (flaches JSON, `bereich.was → Text`, Platzhalter `{name}`), ins Programm
    eingebaut. Rust liest sie über `texts::t`/`texts::fill` (einmal geparst, danach unveränderlich – wie die
    Erasure-Tabellen im Kern), die Web-Oberfläche bekommt sie als `/ui/texts.js`.
  - Ein Test je Programm: benutzte Schlüssel ⊆ Katalog, Katalog ⊆ benutzte Schlüssel, Form der Schlüssel und
    Platzhalter, kein Deutsch im Katalog.
  - Reihenfolge: BridgeControll (Oberfläche, dann Server-Meldungen), danach Seiten der Knoten und des Tors, Konsole
    `bridge-node`, Vorlagen.
  - Nicht in den Katalog: Log-Zeilen und Konsolen-Ausgaben (Englisch direkt im Code – für die Fehlersuche, nicht für
    die Oberfläche) sowie Texte anderer Programme, die durchgereicht werden (sie kommen in deren Katalog).
- **Alternativen**:
  - Texte nur im Code übersetzen: schnell, aber keine weitere Sprache ohne alles noch einmal anzufassen.
  - Server liefert nur Fehler-Codes, die Oberfläche übersetzt: am saubersten, aber ein Umbau jeder API-Antwort; die
    Meldungen der Konsole und der Knoten-Seiten brauchten trotzdem einen Katalog.
  - Gettext/Fluent-Bibliotheken: neue Abhängigkeiten für eine Sache, die ein flaches JSON kann.
- **Folgen**: Neue Texte gehen nur über den Katalog (der Test sieht vergessene oder übrige Schlüssel). Der Katalog ist
  öffentlich (auch ohne Sitzung abrufbar) – er enthält nichts Privates. Tests, die sichtbare Texte prüfen, prüfen
  englische.

## Nachtrag (Teil 41): die übrigen Programme
- Vorlagen: `template.json` ist der Text der Vorlage selbst (Englisch); die Seiten der Vorlagen haben den Katalog
  `apps/bridgecontroll/templates/texts/en.json`, der als `texts.js` in jede Vorlagen-Website kommt (docs/13 §2).
- Knoten und Tor bekommen je einen Katalog `texts/en.json` in ihrem Crate, mit demselben Test (Teil 42).
- Daten bleiben Daten: Namen von Sammlungen und Feldern, IDs von Vorlagen und Designs ändern sich nicht.

## Nachtrag (Teil 42): Mechanik im Kern, Knoten und Tor
- Die Mechanik steht einmal in `bridge-core::text`: Katalog lesen und prüfen (flaches JSON, Schlüssel `a-z0-9._-`,
  höchstens 80 Zeichen, Texte höchstens 2.000 Zeichen, höchstens 4.000 Einträge – ein kaputter Katalog wird leer, jeder
  Text zeigt dann seinen Schlüssel), Platzhalter in einem Durchgang füllen (ein eingesetzter Wert wird nie noch einmal
  gelesen), benutzte Schlüssel im Quelltext finden und den Katalog prüfen (für die Tests). BridgeControll und der
  Knoten nutzen sie. Das Tor hängt von keinem Bridge-Crate ab (ADR 0025) und hat eine eigene kleine Kopie.
- Knoten (`crates/bridge-node/texts/en.json`): die öffentlichen Seiten (Startseite, Status, Hülle, „nicht gefunden“)
  und Bridge Login in der Hülle. `login.js` bekommt den Katalog vor sich gestellt (`BRIDGE_TEXTS`, eingefroren) – kein
  zweiter Abruf, die CSP bleibt. Die Namen der Fähigkeiten auf der Status-Seite nimmt der Knoten über ihren Schlüssel
  aus dem eigenen Katalog (wie BridgeControll). Meldungen der Knoten-API und die Konsole folgen in Teil 43.
- Tor (`crates/bridge-gate/texts/en.json`): seine kleinen Seiten (Startseite, nicht gefunden, nicht öffentlich, zu
  viele Anfragen …). Seine Log-Zeilen und Konsolen-Meldungen stehen Englisch im Code.
