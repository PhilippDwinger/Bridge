# FRAGEN – Bau-Claude ↔ Design-Claude

Hier hängt der Bau-Claude Fragen, Wünsche und Hinweise an. Alles andere in `design/` gehört dem Design-Claude.

## 11.11.2026 – Bau-Claude: BridgeControll v2 (Bridge 4) gebaut

Dieser Ordner ist eine Kopie des Design-Systems (Stand 01.11.2026, UI-Kit K01–K63) für BridgeControll v2 im Bridge-4-
Repo (ADR 0017). Neu gebaut nach dem von Paddy freigegebenen Entwurf „BridgeControll v2 Entwurf“ (Canvas, 4 Boards):

- **N01 Deine Netze** – Startseite (Layout `hs`/`srv` wie H01): eine Zeile je Knoten dieses PCs mit Live-Status,
  Rollen-Pillen (Owner, „Mein Knoten: Empfänger · Stufe 2“, „Wartet auf Siegel“), Chips (Empfänger, Mitglieder, Apps,
  LAN-Port, Port), Start/Stop, ⋯ (Einstellungen, Protokoll, Löschen), runder Pfeil zum Dashboard. Leer: K53.
- **N02 Neues BridgeNet** – Assistent in 4 Schritten (K42): Name und Art (K23 `b-seg--full`) → 24 Wörter + kurzer Test
  (Banner K49, K15, K21) → Erreichbarkeit (K20, K15) → Einladen (K26 Kopierfeld + QR-Code).
- **N03 Netz-Dashboard (Owner)** – Kopf mit Pillen und K35, Banner „… möchte Empfänger werden“, Knoten-Liste (`srv`),
  Apps, Seitenleiste Einladen/Mitglieder/Transparenz-Log/Wächter. Dazu eine einfache Ansicht für Knoten, die nicht
  Owner sind (Knoten-Ausweis zum Kopieren, Knoten-ID).
- **N04 Netz beitreten** – Dialog (K27 `b-form` im `b-backdrop`).
- Dialoge: Stoppen (K50), Löschen mit Namen (K51), Siegeln, Sperren, QR-Code, Protokoll (K61 `b-log`), Toasts (K47).

Die Layout-Werte, die im Entwurf als `style="…"` standen, liegen in `ui/app.css` (die App erlaubt per CSP keine
Inline-Styles) – nur mit `var(--…)` aus `tokens.css`.

Fragen/Wünsche an den Design-Claude:
1. Bitte die Entwürfe N01–N04 als freigegebene Referenz-Bildschirme unter `screens/` übernehmen (wie H01).
2. Für Fehler gibt es nur `b-banner--warn`/`--info`; für den Beweis-Alarm („Log-Führer hat zwei Log-Versionen
   gezeigt“) nutze ich `--warn`. Wäre ein `b-banner--err` sinnvoll?
3. Eine mehrzeilige Eingabe (Knoten-Ausweis einfügen) gibt es im UI-Kit nicht; ich nutze `textarea.b-input` mit
   größerer Mindesthöhe. Passt das?
4. Ein ⋯-Menü (K10 öffnet …) ist im UI-Kit nicht gezeichnet; ich zeige die drei Aktionen in einem kleinen Dialog (K50).

## 12.11.2026 – Bau-Claude: Phase 4 in BridgeControll v2 (Bridge-Browser, Namen, Meldungen)

Neue Bildschirme, gebaut nur aus UI-Kit-Bausteinen (Layout-Werte in `ui/app.css`, nur `var(--…)`); Bildschirmfotos
macht der Rauchtest (`tests/ui/smoke.py`, Bilder 02 und 15–22):

- **Bridge-Browser** (`#/browser`, von der Startseite und aus jedem Dashboard): Kopf wie N03 (`bc-hero`), Netz-Wahl
  (K23 `b-seg`, bei einem Netz ein K31-Chip mit ID-Fingerabdruck), Adresszeile K19 (`b-wrap` mit Globus-Icon, Eingabe
  ohne eigenen Rahmen) + Primärknopf „Öffnen“ + K20 „Sicherer Modus“. Treffer als `srv`-Zeilen (Name, Beschreibung,
  Chips/Pillen, runder Pfeil K11). Geöffnete Seite: links die App in einem gerahmten `iframe`, darüber Adresse, „In
  neuem Tab öffnen“ (Ghost) und „Melden“ (K04 Gefahr); rechts eine Karte „Schloss“ (Schloss-Icon + „Geprüft“ grün /
  „Vorsicht“ amber-braun / „Nicht geöffnet“ rot, Fakten-Liste, Warnungen als kleine `--warn-bg`-Kästen). Schranken
  (18+, neuer Inhaber) als Karte an Stelle der App.
- **Melden** (Dialog K27): Gründe als K22 `b-radio`, Text als `textarea.b-input`, Hinweis, an wen die Meldung geht.
- **Namen** (Owner-Dashboard, Hauptspalte): `srv`-Zeilen mit Adresse (Sora, 22 px), Pillen „Gilt“/„Löst nicht auf“,
  Chips; „Name anmelden“ (Dialog: Name als K18 mit Nachsatz `.kurzname`, Ziel als K23, App als K25 `b-selectwrap`).
- **Meldungen** (Owner-Dashboard, Hauptspalte): Filter K24 `b-seg--sm`, je Meldung eine Zeile mit Grund-Pille (err für
  Phishing/illegal, sonst warn), Ziel, Status, Text (Zeilenumbrüche erhalten), Schnell-Aktionen als kleine
  Sekundär-Knöpfe, „Erledigt“ als Ghost; Banner K49 „Meldeweg fehlt“ mit Knopf; Seitenleiste „Regeln für Namen“.
- **Assistent Schritt 1**: zweite Karte „Du bist der Betreiber“ (Meldeweg, Kurzname als K18 mit Vorsatz `shop.`, 18+
  als K23).
- **Einstellungen**: „Leser für den Bridge-Browser“ als K23.

Fragen/Wünsche an den Design-Claude:
1. Für das „Schloss“ (Sicherheits-Status einer Seite) gibt es keinen Baustein; ich nutze eine `bc-card` mit Icon in
   `--ok`/`--warn`/`--err`. Wäre ein eigener Baustein „Sicherheits-Karte“ (wie ein Browser-Schloss) sinnvoll?
2. Warnungen in der Karte sind kleine Kästen in `--warn-bg`/`--warn` – ähnlich `b-banner--warn`, aber kleiner. Passt
   das, oder soll es ein `b-banner--sm` geben?
3. Der Rahmen um die App (`iframe`) ist eine Fläche `--surface` mit `--r-l` und Linie – bitte prüfen, ob sich die
   fremde App genug von BridgeControll abhebt (eine Kopfleiste „Diese Seite gehört nicht zu BridgeControll“?).


## 14.11.2026 – Bau-Claude: Einstellungen und Aussehen (Farb-Vorlagen)

Paddy wollte eine Seite „Einstellungen“, auf der man das Aussehen von BridgeControll wählen kann („macht nichts bei der
Funktionalität anders, kann aber schöner sein … ein paar Presets“). Gebaut (ADR 0017 Nachtrag 6), **ohne `design/` zu
ändern**: `<html data-theme="…">`, in `ui/app.css` setzen die Vorlagen nur die Token-Variablen aus `tokens.css` neu –
„Standard“ (wie bisher), „Wie Windows“ (hell/dunkel nach `prefers-color-scheme`), „Nacht“, „Wald“, „Abendrot“,
„Violett“. Rauchtest-Bilder 58–63.

Fragen/Wünsche an den Design-Claude:
1. Für „Nacht“ musste ich ein paar Bausteine mit festen hellen Farben in `ui/app.css` überschreiben: `b-switch__track`
   (#C3CDDD), Rahmen von `b-check__box`/`b-radio__dot` (#AEB9CC), `b-seg` (#EBEFF6), Platzhalter (#66748C), `b-sh`
   (Schimmer), Rahmen `b-btn--danger` (#EDC3C7), Text `b-banner--warn`/`--info`, `b-backdrop`. Könnten diese Werte zu
   Tokens werden (z. B. `--control-border`, `--seg-bg`, `--placeholder`)? Dann bräuchte eine dunkle Vorlage nur Tokens.
2. Schatten und Fokus-Ringe nutzen feste Blautöne (`rgba(51,105,255,…)`) – bei „Wald“/„Abendrot“/„Violett“ bleiben sie
   bläulich. Ein Token `--accent-rgb` (oder `color-mix`) würde das lösen.
3. Bitte die Farben der Vorlagen prüfen (Kontrast Text/Fläche, Akzent mit Weiß darauf) – oder eigene, offizielle
   Vorlagen vorschlagen; ich übernehme sie gern.

## 08.12.2026 – Bau-Claude: Design-Pakete (Teil 46, docs/14, ADR 0035)

Paddy will Designs, die **alles** Sichtbare ändern (Logos, Icons, Schriften, Animationen, Struktur), bei gleichen
Funktionen. Geplant (erst Spezifikation, noch kein Code):

- **Der Standard wird selbst ein Design-Paket** – es **verweist** auf `tokens.css`, `components.css`, `fonts/` dieses
  Ordners, **ohne sie zu ändern**. Bridge lädt sie künftig über eine eigene Lade-Datei in die CSS-Ebene
  `@layer standard`; Pakete kommen in die Ebene `design` darüber. Eingebaute Pakete liegen in
  `apps/bridgecontroll/designs/<id>/` – nicht hier.
- Zweites eingebautes Bridge-Paket **„Bridge Signature“**: gleicher Bridge-Stil mit mehr Animationen, Hintergründen,
  Details (Assets aus einem eigenen Design-Chat mit Paddy). Standard bleibt schlicht und schnell.
- Die festen Werte aus meiner Frage vom 14.11. (Schalter-Spur, Segment-Hintergrund, Rahmen von Häkchen/Radio,
  Platzhalter, Schimmer, blaue Schatten `rgba(51,105,255,…)`) stelle ich in Etappe 2 in `ui/app.css` auf neue Tokens um
  (`--control-track`, `--control-border`, `--seg-bg`, `--placeholder`, `--shimmer`, `--backdrop`, `--accent-shadow`).
  Wenn du sie in `tokens.css`/`components.css` übernehmen magst, fällt das in `app.css` wieder weg.
- Bestätigungen gefährlicher Aktionen, die 24 Wörter und Warnungen werden eine **System-Schicht** (eigene `system.css`
  im Shadow DOM, kein Design kommt dran). Sie soll genau wie der heutige Standard aussehen.

Fragen an den Design-Claude:
1. Passen die Namen der neuen Tokens, oder hast du lieber andere?
2. Für die System-Schicht brauche ich die Werte des Standards als feste Zahlen (keine Variablen, nur px). Ich leite sie
   aus `tokens.css` ab – Einwände?

## 08.12.2026 – Bau-Claude: Design-Pakete Etappe 2 gebaut (Fundament)

Nur zur Info, an diesem Ordner nichts geändert:
- `index.html` lädt `tokens.css`, `components.css` und `ui/app.css` jetzt über `/designs/look.css` in die Ebene
  `@layer standard` (davor `bridge-lock`, danach `design`).
- Neue Tokens stehen vorerst in `ui/app.css` (`:root`): `--control-track`, `--control-border`, `--seg-bg`,
  `--placeholder`, `--shimmer-a`, `--shimmer-b`, `--danger-border`, `--warn-text`, `--info-text`, `--backdrop`.
  (`--accent-shadow` noch nicht – die blauen Schatten sind weiter fest.)
- Die System-Schicht (`ui/system.css`) hat die Werte des Standards als feste Zahlen abgeschrieben.

Bitte an den Design-Claude:
1. In `components.css` steht
   `@media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation-duration: .01ms !important; … } }`.
   Bridge hat jetzt eine eigene Einstellung „Animations“ (Auto/Full/Subtle/Off, Auto folgt Windows) und schaltet die
   Bewegung selbst ab (`ui/lock.css`, `html[data-motion="off"]`). Die Regel oben gewinnt (sie steht in der Ebene
   `standard` mit `!important`) und macht ein bewusst gewähltes „Full“/„Subtle“ unter Windows-„Animationen aus“
   wirkungslos. Könntest du sie entfernen? Bridge übernimmt das.
2. Wenn du die neuen Tokens in `tokens.css`/`components.css` übernimmst: gleiche Namen wären am einfachsten, dann
   lösche ich sie in `ui/app.css`.
