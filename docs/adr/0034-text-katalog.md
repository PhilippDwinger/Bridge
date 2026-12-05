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
  und Bridge Login in der Hülle. `login.js` bekommt die `login.*`-Texte des Katalogs vor sich gestellt (`BRIDGE_TEXTS`, eingefroren) – kein
  zweiter Abruf, die CSP bleibt. Die Namen der Fähigkeiten auf der Status-Seite nimmt der Knoten über ihren Schlüssel
  aus dem eigenen Katalog (wie BridgeControll). Meldungen der Knoten-API und die Konsole folgen in Teil 43 und 44.
- Tor (`crates/bridge-gate/texts/en.json`): seine kleinen Seiten (Startseite, nicht gefunden, nicht öffentlich, zu
  viele Anfragen …). Seine Log-Zeilen und Konsolen-Meldungen stehen Englisch im Code.

## Nachtrag (Teil 43): Meldungen des Knotens, Schnittstellen, Kern
- Meldungen der Verwaltung des Knotens (`bridge_node::admin`: Netz anlegen, einladen, siegeln, verbinden, retten,
  Daten-Ordner lesen …) und die Gründe, warum ein Knoten kein Login annimmt (`GET /v4/login/info` → `reason`, docs/11
  §18): über den Katalog des Knotens (`admin.*`, `blocker.*`). BridgeControll zeigt sie wörtlich; die Konsole von
  `bridge-node` gibt dieselben Texte aus.
- Fehler-Antworten einer Schnittstelle (fester Code + kurze Meldung, docs/04 §9 – Protokoll des Knotens, Dienste wie
  `services/ai`, die SDKs) stehen Englisch im Code, nicht im Katalog: Programme entscheiden über den **Code**, die
  Meldung ist für Entwickler (wie Log-Zeilen).
- Kern: die Namen der Fähigkeiten in `bridge-net` sind Englisch; BridgeControll und die Status-Seite des Knotens zeigen
  ihren eigenen Text über den Schlüssel.
- **Daten bleiben, wie sie sind** – auch wo sie deutsch sind: Gründe in signierten Aussagen (Widerruf des Wächters
  „Proben fehlgeschlagen“, „Anmeldung abgelaufen“ …, docs/06 §11; „getrennt“ beim Trennen einer Verbindung), der Name
  des ersten Geräts eines Kontos („Gerät 1“, docs/11 §20) und der Ersatz-Kurzname `netz`. Sie stehen im Log oder im
  Konto und werden verglichen, weitergegeben und unterschrieben; eine spätere Sprache ändert sie nicht.
- Die Konsole von `bridge-node` (Hilfe, Ausgaben, Fragen) folgt in Teil 44 – Englisch im Code.

## Nachtrag (Teil 44): Konsole von `bridge-node`
- Die Konsole (`bin/bridge-node`: Hilfe, Ausgaben der Befehle, Fehler bei Argumenten, die Abfrage der 24 Wörter) ist
  Englisch im Code – wie die Konsole von BridgeControll und des Tors.
- Die Module, die BridgeControll so nutzt, wie sie sind (`apps`, `names`, `backup`, ADR 0017), melden über den Katalog
  des Knotens (`apps.*`, `names.*`, `backup.*`): `bin/bridge-node` und `crates/bridge-node` sind **ein** Programm mit
  **einem** Katalog; `bridge_node::texts` ist dafür öffentlich (`t`, `fill`). Der Katalog-Test des Knotens sucht die
  Schlüssel in beiden Ordnern.
- BridgeControll prüft keinen Wortlaut eines anderen Programms mehr: ob eine Namens-Anmeldung an der noch nicht
  zählenden Stufe scheitert, sagt `names::is_level_refusal`.
