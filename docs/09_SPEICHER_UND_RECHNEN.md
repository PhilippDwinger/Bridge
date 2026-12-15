# 09 – Speicher und Rechnen (Phase 5)

Stand: 12.11.2026 (Paddy weg, „entscheide selber“). Grundlage: 00 (Zero Trust), 06 (BridgeNet, Wächter §11),
07 (Dateien und Apps), ADR 0019 (Speicher), ADR 0020 (WebAssembly mit wasmi).

## 1. Grundsätze
- **Der Speicher-Knoten sieht nur Chiffretext.** Der Client verschlüsselt jede Datei selbst (07 §1, `bridge-core::file`)
  und behält den Schlüssel. Kein Knoten kann eine Datei lesen, keiner allein sie verlieren lassen.
- **Kein Knoten wird geglaubt**: Jedes Stück ist ein Blob (Inhalts-Adresse, jeder Teil gegen seinen Hash geprüft).
  Ob ein Knoten wirklich speichert, zeigen **Proben** (zufällige Teile, geprüft gegen die Hash-Liste).
- **Wer lügt, verliert seine Stufe**: Die Stufe 1 für Speicher und Rechnen vergibt der Wächter nur nach bestandenen
  Proben – und entzieht sie nach `fail_limit` Fehlschlägen in Folge (06 §11).
- **Fremder Code nur in der Sandbox**: Rechen-Aufträge, Plugins und Server-Code von Apps laufen als WebAssembly mit
  festen Grenzen (Rechenschritte, Speicher, Ein-/Ausgabe) und nur mit den Fähigkeiten, die ausdrücklich gegeben sind.

## 2. Datei → Stücke (Erasure Coding)
- Ablauf beim Speichern: Datei → `encrypt_file` (zufälliger Schlüssel, 07 §1) → Chiffretext → Reed-Solomon mit `k`
  Daten- und `m` Paritäts-Stücken (`bridge-core::erasure`, GF(2^8), Cauchy-Matrix, systematisch) → `n = k + m` Stücke
  gleicher Länge → jedes Stück ist ein Blob auf einem **anderen** Speicher-Knoten.
- Standard `k = 6`, `m = 4`: Die Datei überlebt den Ausfall **beliebiger 4 von 10** Knoten und kostet das 1,67-fache.
  Erlaubt: `1 ≤ k`, `k + m ≤ 64`.
- Grenzen: ein Streifen je Datei, ein Stück höchstens 64 MiB (bei `k = 6` also Dateien bis 384 MiB). Größere Dateien:
  später mehrere Streifen.

## 3. Speicher-Karte (bleibt beim Besitzer)
`StorageMap` (JSON, nur für den Besitzer lesbar abgelegt – sie enthält den Schlüssel):
`{"v":1,"t":"storage-map","net","size","cipher","k","m","shard","key","shards":[{"i","blob","node","urls"}],
"created","renewed"}`. `key` ist der Datei-Schlüssel (`FileKey::to_bytes`, Base64url), `cipher` die Länge des
Chiffretexts, `shard` die Länge eines Stücks. Die Karte wird streng geprüft (Felder, Grenzen, `i` = 0..n−1 genau einmal,
verschiedene Knoten).

## 4. Speicher-Knoten und Verteilung
- Ein **Speicher-Knoten** hat ein aktives Siegel (Stufe ≥ 1) mit dem Dienst `storage` – vom Admin oder vom Wächter
  (§6). Er nimmt Blobs von Mitgliedern an wie jeder Knoten (07 §1: Kontingent nach Stufe, Anheften bis 30 Tage).
- **Verteilung**: jedes Stück auf einen anderen Knoten; zusätzlich **nie zwei Stücke auf Knoten mit demselben Host**
  ihrer ersten Adresse (verschiedene PCs/Besitzer – das Netz kennt Besitzer von Knoten nur über ihre Adressen;
  Grenze §9). Reichen die Knoten nicht, bricht das Speichern ab (fail closed), statt Stücke zu häufen.
- **Verlängern**: Der Besitzer heftet seine Stücke vor Ablauf erneut an (`renew`, wieder bis 30 Tage).

## 4a. Speicher freigeben (Anbieter-Seite, 14.11.2026)
Paddy: „Der Client soll einstellen können, wie viel Speicher er freigeben will. Aber es soll auch ein Minimum geben,
damit kein Speicher nur so wenig annimmt, dass keine Daten voll gespeichert werden können.“
- **Wo die Daten liegen** (der Knoten legt den Ordner beim Start an; leer, bis das erste Stück kommt): im Ordner des
  Knotens, `<Daten-Ordner>/blobs/` – bei BridgeControll
  `%APPDATA%\BridgeControll2\nodes\<knoten>\blobs\` (Windows) bzw. `~/.local/share/bridgecontroll2/nodes/…`. Jede Datei
  ist ein Blob mit seiner Inhalts-ID als Namen; welche Blobs wem gehören, steht in der Datenbank `node.db` daneben. Ein
  Speicher-Knoten bekommt nur **Stücke** (§2) von **verschlüsselten** Dateien: Er kann sie nicht lesen und aus einem
  Stück allein nichts zusammensetzen. Dazu kommen die Dateien der Websites, die der Knoten hostet (07 §4), und
  Proben-Blobs der Wächter (§6).
- **Wie viel**: die Obergrenze für alle Blobs des Knotens (`BlobLimits::max_node_bytes`, Kommandozeile
  `--storage-gib <n>`, Standard 20 GiB wie bisher). **Mindestens 2 GiB** (= 32 Stücke der größten Art, 64 MiB, §2) –
  kleinere Werte lehnt der Knoten beim Start ab, BridgeControll schon im Formular; höchstens 65.536 GiB und nie mehr,
  als auf dem Laufwerk frei ist (zuzüglich dem, was der Knoten schon belegt).
- **Nie die Platte voll**: Unabhängig von der Grenze nimmt der Knoten einen **neuen** Blob nur an, wenn danach auf dem
  Laufwerk noch **1 GiB** frei bleibt (sonst `429 QUOTA_EXCEEDED`, wie „Knoten voll“). Ein Blob wird bei `begin` ganz
  reserviert (07 §1) – ein Stück liegt also ganz oder gar nicht auf einem Knoten.
- **Platz ansagen**: `GET /v4/storage/space` (ohne Anmeldung, Lese-Grenze je Adresse) →
  `{"total","used","free","min_free_disk","max_shard"}` in Bytes; `free` = kleiner von (Grenze − belegt) und
  (frei auf dem Laufwerk − 1 GiB). So wählt ein Client nur Knoten, auf die sein Stück passt.
- **Client (SDK `storage::store`/`repair`)**: fragt vor dem Hochladen jeden Kandidaten nach seinem Platz (je 5 s,
  höchstens 64 Kandidaten); wer nicht antwortet oder zu wenig frei hat, fällt weg. Reichen die übrigen nicht für
  `k + m` verschiedene Knoten auf verschiedenen Rechnern, bricht das Speichern **vor dem ersten Stück** ab (fail
  closed, Meldung nennt die Zahlen). Lehnt ein Knoten ein Stück trotzdem ab (inzwischen voll), nimmt der Client den
  nächsten passenden Kandidaten – die Datei wird ganz gespeichert oder gar nicht.
- **BridgeControll**: je Knoten **„Speicher fürs Netz“** (Menü „⋯“ und Kasten „Was kann mein Netz?“): belegt / Grenze,
  frei auf dem Laufwerk, der Ordner; die Grenze in GB einstellen (2 GB bis frei); der Knoten startet dafür neu. Ist
  der Knoten noch kein Speicher-Knoten: beim Owner-Knoten dieses PCs „Als Speicher-Knoten siegeln“ (neues Siegel mit
  seinen Diensten + `storage`, Stufe bleibt), sonst der Hinweis, den Knoten-Ausweis an den Owner zu schicken.

## 4b. Dateien in BridgeControll (Besitzer-Seite, 16.12.2026)
Paddy (16.12.): „Oberfläche für den verteilten Speicher – Speicher zuerst, weil Bridge Drive darauf aufbaut.“ Das ist
die Grundlage; Ordner, Teilen und Synchronisieren (Bridge Drive) kommen später darauf.
- **Wo**: im Dashboard jedes Knotens dieses PCs (Owner- und Mitglieds-Knoten) der Abschnitt **„Files“**. Die Dateien
  gehören dem Schlüssel `owner-key.json` des Knoten-Ordners (der Schlüssel, der auch Websites veröffentlicht; ein
  Mitglied des Netzes). Beim Owner-Knoten nimmt BridgeControll ihn beim ersten Speichern als Mitglied auf (Admin-
  Schlüssel, ggf. Bridge-PIN, docs/11 §27); beim Mitglieds-Knoten ist er dessen Hüter.
- **Speicher-Knoten**: aus dem Log des eigenen Knotens alle mit aktivem Siegel `storage` (Stufe ≥ 1, §4), gebannte
  und widerrufene nicht, mit Adresse in der Karte (LAN-only-Knoten haben keine und fallen weg).
- **Sicherheit der Datei** (Auswahl beim Speichern; nur was das Netz gerade schafft, ist wählbar – die anderen stehen
  daneben mit „needs N computers, your network has M“):

  | Stufe | `k + m` | Computer | dürfen ausfallen | Platz |
  |---|---|---|---|---|
  | Strong | 6 + 4 | 10 | 4 | 1,67-fach |
  | Good | 4 + 2 | 6 | 2 | 1,5-fach |
  | Small network | 2 + 1 | 3 | 1 | 1,5-fach |
  | Two copies | 1 + 1 | 2 | 1 | 2-fach |
  | One copy | 1 + 0 | 1 | keiner | 1-fach (Warnung: fällt der eine Computer aus, ist die Datei weg) |

  Vorgewählt ist die stärkste mögliche Stufe. „Computer“ heißt wie in §4: verschiedene Knoten mit verschiedenen Hosts
  der ersten Adresse. Ein Netz auf einem einzigen PC schafft daher nur „One copy“ – ehrlich angezeigt.
- **Speichern**: der Pfad einer Datei auf diesem PC (Textfeld wie bei Websites; die Oberfläche schickt keine Inhalte,
  Anfragen sind auf 64 KiB begrenzt). Höchstens `k × 64 MiB` (ein Stück ≤ 64 MiB, §2) und höchstens **384 MiB**; die
  Datei wird ganz im Speicher verarbeitet. Name = Dateiname (höchstens 200 Zeichen, ohne Steuerzeichen, kein Pfad).
  Kontingent beachten: ein Speicher-Knoten nimmt je Mitglied nach dessen Stufe an (07 §1: Stufe 0 = 50 MiB).
- **Die Karte** (§3) liegt im App-Ordner unter `files/<knoten>/<datei>.json` (`<datei>` = 16 Zufallsbytes,
  Base64url), geschützt wie ein Schlüssel (DPAPI, ADR 0040): `{"v":1,"t":"bc-file","name","map":{…§3…}}`. Höchstens
  **1000** Dateien je Knoten; beim Lesen streng geprüft (kaputte Dateien erscheinen als „damaged“, werden nie
  überschrieben).
- **Holen** („Save“): legt die Datei in den Ordner **Downloads** des Benutzers, nie über eine vorhandene Datei
  („Name (2).ext“ …); die Antwort nennt den Pfad. Jedes Stück wird gegen seine Blob-ID geprüft, der Chiffretext ist
  authentisiert (§2) – ein falscher Speicher-Knoten kann nichts unterschieben.
- **Prüfen** („Check“, §5): jedes Stück; Anzeige „10 of 10 ok“ oder was fehlt bzw. falsch ist.
  **Reparieren** („Repair“, §7): fehlende und falsche Stücke auf neue Speicher-Knoten; die neue Karte ersetzt die alte
  erst, wenn alles hochgeladen ist (die alte bleibt sonst).
- **Verlängern** (Hintergrund): Stücke sind 30 Tage angeheftet (07 §1). Alle 6 Stunden heftet BridgeControll jede
  Datei neu an, deren letzte Verlängerung 7 Tage her ist (nur bei laufendem Knoten); bestätigen nicht alle Halter,
  folgt eine Reparatur, wenn genug Speicher-Knoten da sind. Probleme stehen an der Datei.
- **Entfernen** („Remove“, gefährlich – Bestätigung der System-Schicht): BridgeControll vergisst die Karte; die Stücke
  laufen bei den Speicher-Knoten nach höchstens 30 Tagen ab. Danach ist die Datei nicht mehr zu holen.
- **Schnittstellen** (BridgeControll):

  | Aufruf | Was |
  |---|---|
  | `GET /api/nodes/<id>/files` | `{files:[{id,name,size,k,m,created,renewed,error}], levels:[{k,m,needs,ok}], computers}` |
  | `POST /api/nodes/<id>/file-store` `{"path","k","m"}` | speichert → die neue Zeile |
  | `POST /api/nodes/<id>/file-save` `{"file"}` | holt in Downloads → `{"path"}` |
  | `POST /api/nodes/<id>/file-check` `{"file"}` | `{"ok","missing","false"}` (Anzahl Stücke) |
  | `POST /api/nodes/<id>/file-repair` `{"file"}` | `{"moved"}` |
  | `POST /api/nodes/<id>/file-remove` `{"file"}` | vergisst die Karte (gefährlich) |
- **Grenzen** (bewusst, später): die Karte liegt nur auf diesem PC (Sicherung ins Netz, z. B. mit dem Owner-Backup,
  später – §9); ein Streifen je Datei; keine Ordner, kein Teilen; Speichern und Holen laufen in der Anfrage der
  Oberfläche (höchstens 10 min – sehr große Dateien über langsame Verbindungen später im Hintergrund mit Fortschritt).
- **SDK**: `Client::connect` wartet bei `RATE_LIMITED` mit kurzer Wartezeit (≤ 10 s) und versucht es bis zu 5-mal –
  sonst scheitern Verlängern und Prüfen vieler Dateien am selben Knoten an der Anmelde-Drossel.
- **Abnahme**: Unit-Tests der Karten-Datei (streng, Angriffe: fremde Felder, zu groß, falsche Version, Pfad im Namen);
  bc-t: Netz auf einem PC, Owner-Knoten als Speicher-Knoten → nur „One copy“ wählbar, 6+4 abgelehnt; speichern, Liste,
  holen (gleicher Inhalt, kein Überschreiben), prüfen, verlängern, entfernen; Pfad-Angriffe (Ordner, fehlende Datei,
  zu groß) abgelehnt.

## 5. Proben des Besitzers (Audit)
Je Stück: die Hash-Liste vom Knoten (geprüft gegen die Blob-ID), dann **ein zufälliger Teil** (`/v4/blob/get`), geprüft
gegen seinen Hash. Ergebnis je Stück: `ok`, `missing` (nicht erreichbar oder nicht da) oder `false` (falsche Daten).
Kein Knoten erfährt vorher, welcher Teil gefragt wird.

## 6. Wächter-Proben für `storage` und `compute` (Stufe verlieren)
- Der Wächter (06 §11) darf jetzt Knoten-Siegel der Stufe 1 mit den Diensten `web`, `storage` und `compute` geben
  (`WATCH_SERVICES`). Ein Knoten bittet darum wie bisher (`--probe web,storage,compute`).
- **Speicher-Probe**: Bei der ersten Probe legt der Wächter einen **Proben-Blob** (40 KB Zufall – er reist in einer
  signierten Anfrage, höchstens 64 KiB) beim Knoten ab – `POST /v4/storage/probe`, op `storage-probe`; der Knoten nimmt
  sie nur von einem Wächter des Netzes an, höchstens einen je Wächter (ein neuer ersetzt den alten), angeheftet 30 Tage
  unter `probe:<wächter>`, außerhalb der Kontingente. Der Wächter merkt sich die Hash-Liste (nur im Speicher; nach
  einem Neustart legt er einen neuen Proben-Blob ab). Jede weitere Probe holt den Blob (`/v4/blob/get`) und prüft ihn.
  Falsch oder fehlend = Probe nicht bestanden. Grenze: Ein Knoten, der nur den Proben-Blob behält und die Stücke der
  Mitglieder wegwirft, besteht die Proben – das finden die Proben der Besitzer (§5) und ihre Meldungen.
- **Rechen-Probe**: Der Wächter schickt eine kleine eingebaute Prüf-Aufgabe (WebAssembly, §10) mit zufälliger Eingabe
  an `POST /v4/compute/run` und rechnet sie selbst nach. Anderes Ergebnis = Probe nicht bestanden.
- `fail_limit` Fehlschläge in Folge → der Wächter **widerruft sein Siegel**: Stufe weg, kein Speicher-/Rechen-Knoten
  mehr (Clients wählen ihn nicht mehr, §4).

## 7. Umzug bei Ausfall (Reparatur)
`repair`: Das Audit findet fehlende oder falsche Stücke → aus beliebigen `k` guten Stücken werden alle `n` wieder
berechnet → die schlechten gehen auf **neue** Speicher-Knoten (nach den Regeln von §4) → neue Karte. Die Datei bleibt so
lange lesbar, wie `k` Stücke da sind.

## 8. Endpunkte (Speicher)
| Endpunkt | Eingabe | Antwort |
|---|---|---|
| `POST /v4/storage/probe` | signierte Anfrage eines Wächters, op `storage-probe`, Body `{"data":"<b64, ≤40 KB>"}` | `{"blob":"<id>"}` |
| `GET /v4/storage/space` | – | `{"total","used","free","min_free_disk","max_shard"}` (Bytes, §4a) |
Alles andere sind die Blob-Endpunkte von 07 §7.

## 9. Grenzen und offene Punkte (Speicher)
- „Verschiedene Besitzer“ heißt im Netz: verschiedene Knoten **und** verschiedene Hosts der ersten Adresse. Ein
  Betreiber mit vielen Adressen kann mehrere Stücke bekommen – Abhilfe später: Besitzer-Angabe im Siegel.
- Ein Knoten könnte ein Stück bei Bedarf aus `k` anderen Stücken zurückrechnen, statt es zu halten – das kostet ihn
  `k`-fachen Verkehr bei jeder Probe; Zeitgrenzen für Proben kommen später.
- Die Karte liegt nur beim Besitzer (BridgeControll: im App-Ordner, §4b). Geht sie verloren, ist die Datei verloren –
  Sicherung der Karte (verschlüsselt im Netz) später.

## 10. Die Sandbox (`bridge-wasm`)
- WebAssembly mit **wasmi** (Interpreter, deterministisch, Rechenschritte als „Fuel“; ADR 0020).
- **Schnittstelle (ABI)**: Das Modul exportiert `memory`, `alloc(len: i32) -> i32` und die Einstiegsfunktion
  (`run` bzw. `handle`) `(ptr: i32, len: i32) -> i64` = `ptr << 32 | len` der Ausgabe. Importe nur aus dem Modul
  `bridge` und nur die gegebenen Fähigkeiten; ein Modul, das etwas anderes importiert, startet nicht.
- **Grenzen** je Aufruf: Fuel (Standard 100 Mio. Schritte, höchstens 10 Mrd.), Speicher höchstens 16 MiB (256 Seiten),
  Modul höchstens 4 MiB, Eingabe und Ausgabe je höchstens 1 MiB, eine Instanz, keine Tabellen über 10.000 Einträge.
  Jede Überschreitung ist ein Fehler (`LIMIT`), nie ein Absturz des Knotens. Läuft in einem Blocking-Thread.

## 11. Rechnen (`compute`)
- Ein Knoten mit Siegel `compute` (oder mit `--compute` ohne Netz) nimmt Aufträge an:
  `POST /v4/compute/run` (Sitzung, Mitglied) `{"module":"<b64>","input":"<b64>","fuel"?}` → `{"output","fuel",
  "result"}`. `result` ist eine vom Knoten signierte Aussage `compute` (`{"module","input","output","fuel"}` als
  SHA-256), so kann der Auftraggeber beweisen, was der Knoten geantwortet hat. Reine Funktionen: keine Importe.
- **Stichproben** (`run_checked` im SDK): Mit Wahrscheinlichkeit `rate` (Standard 0,1; 1 = immer) rechnet ein zweiter
  Knoten denselben Auftrag. Weichen die Ergebnisse ab, sind beide signierten Ergebnisse der Beweis; das SDK meldet
  beide Knoten (Meldung an die Admins, 08 §6) und gibt den Fehler `MISMATCH` zurück.
- Begrenzt je Adresse (wie Lesen) und auf höchstens 2 gleichzeitige Aufträge je Knoten.

## 12. Plugins fremder Herausgeber
- Ein Plugin = WebAssembly-Modul + Aussage `plugin` (`{"plugin","card","name","version","module","capabilities",
  "limits"}`), signiert vom **Plugin-Schlüssel** (eigener Schlüssel je Plugin, wie bei Apps; seine ID ist die
  Plugin-ID). `module` = SHA-256 der `.wasm`-Datei.
- **Fähigkeiten**: `kv` (eigener Schlüssel-Wert-Speicher, höchstens `limits.kv_bytes`, Standard 16 MiB), `log`
  (Protokollzeile), `caller` (ID des aufrufenden Mitglieds). Nichts sonst – kein Netz, keine Dateien, keine Schlüssel.
- **Installieren** nur durch den Betreiber des Knotens: `bridge-node plugin install --data <ordner> --manifest
  <plugin.json> --wasm <plugin.wasm>` → `plugins/<id>/`. **Updates**: höhere Version, derselbe Plugin-Schlüssel; mehr
  Fähigkeiten als bisher nur mit `--allow-new-capabilities yes`.
- **Aufruf**: `POST /v4/plugin/<id>/call` (Sitzung, Mitglied) `{"input":"<b64>"}` → `{"output"}`; Einstieg `handle`.
- **Not-Aus**: `bridge-node plugin disable` (lokal) und ein `ban` der Plugin-ID im Netz-Log – jeder Knoten startet das
  Plugin dann nicht mehr. Die Daten (`kv`) bleiben in Quarantäne liegen.
- **In BridgeControll** (14.12.2026): Abschnitt „Plugins“ im Dashboard jedes Knotens (Owner und Mitglied), direkt auf
  dem Ordner des Knotens wie die Kommandozeile.
  - **Liste**: Name, Version, Plugin-ID, Fähigkeiten, Grenzen (Arbeitsspeicher, eigener Speicher); Zustand an, aus
    oder im Netz gesperrt (`ban` im Log). Höchstens 256 (wie `plugin list`).
  - **Ausschalten** (Not-Aus) ohne Hürde: ein Klick, eine einfache Rückfrage (`POST /api/nodes/<id>/plugin-off
    {plugin}`).
  - **Einschalten** nur über die Bestätigung der System-Ebene (gefährlich, docs/14 §6.3; `plugin-on`). Ein im Netz
    gesperrtes Plugin bleibt trotzdem aus.
  - **Installieren / Update** in zwei Schritten:
    1. Pfade zu `plugin.json` und `plugin.wasm` auf diesem PC (absolut, je höchstens 1024 Zeichen; Dateien höchstens
       64 KiB bzw. 4 MiB). `plugin-check` prüft wie `install` (Unterschrift, Hash, Sandbox, höhere Version, mehr
       Fähigkeiten?) und schreibt nichts.
    2. Die System-Ebene zeigt Name, Version (neu oder Update von …), Plugin-ID und Fähigkeiten. Will ein Update
       mehr Fähigkeiten, steht das dort, und erst die Bestätigung erlaubt sie (`plugin-install {manifest, wasm,
       statement, allow_new}`, gefährlich). `statement` ist der SHA-256 der geprüften Aussage (aus `plugin-check`; sie
       enthält den Hash des Moduls): Haben sich die Dateien seit der Prüfung geändert, wird nichts installiert.
       Geprüft wird beim Installieren noch einmal ganz.
  - Entfernen gibt es nicht (wie in der Kommandozeile): Ausschalten reicht, die Daten bleiben.
  - **Beta** (Paddy 15.12.2026): Abschnitt und Dialog tragen das Schild „Beta“ und sagen, dass heute nur Programme in
    Rust (SDK) ein Plugin aufrufen können. Später (geplant, nicht gebaut): Katalog im Netz (welcher Knoten bietet
    welches Plugin), dasselbe Plugin auf mehreren Knoten mit Auswahl des freien, Aufrufe aus allen SDKs und aus dem
    Server-Code von Websites – damit Plugins zu den Commands aus Bridge 3 werden, nur mit Code im Knoten statt beim
    Host.

## 13. Apps Stufe 2: Server-Code und Ereignis-Log
- Das App-Manifest bekommt das optionale Feld `server`: Pfad einer `.wasm`-Datei der Version. Jeder Host führt sie für
  `POST /app/<id>/api/<pfad>` aus (Sandbox, Einstieg `handle`, Eingabe `{"path","body"}`, Ausgabe
  `{"status","type","body"}`), mit den Fähigkeiten `events` und `log`. Mit einem gültigen Bridge-Login-App-Zeichen im
  Kopf `X-Bridge-Login` kommen `"user"` (Nutzer-ID nur für diese App) und `"name"` dazu (docs/11 §9.4). Ein Knoten,
  der die App nicht hostet, reicht den Aufruf als Leser an einen Host weiter (docs/08 §8 Punkt 6).
- **Ereignis-Log pro App** (07 §6): Der Server-Code hängt Ereignisse an (`event_append`, höchstens 4 KiB); jedes
  Ereignis wird vom Host signiert (`appevent` `{"app","host","seq","data"}`). Hosts holen die Ereignisse der anderen gültigen
  Hosts der App je App-Runde (`POST /v4/app/events {"app","host","after"}`, höchstens 256 je Antwort), prüfen jede
  Signatur und Folge (`seq` lückenlos) und ordnen alle nach `(iat, host, seq)`. Der Server-Code liest sie
  (`event_count`, `event_read`) und rechnet daraus seinen Zustand – Bridge synchronisiert Ereignisse, keine Daten.
- Grenzen: höchstens 10.000 Ereignisse je App und Host und 50.000 je App, je Aufruf höchstens 16; je Lauf höchstens
  1.000 Aufrufe von Host-Funktionen (`MAX_HOST_CALLS`, auch für Plugins).
