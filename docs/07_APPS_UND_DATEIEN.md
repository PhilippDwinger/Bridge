# 07 – Apps und Dateien (Phase 4a)

*Stand 11.11.2026: gebaut (siehe „Beim Bau festgelegt“ in §3, nach §5 und §8; Grenzen in §9). Nachgeschärft nach
dem 7. Review (Kontingent-Reservierung, Rang-Gedächtnis, Stopp-Signale, Lesefehler, Ströme – „Review 7“ in §3, §5,
§8, §9 und ADR 0015).*

Paddys Idee (11.11.2026): Clients erstellen **Bridge-Apps**. Eine App ist wie eine Website, nur größer, und kann von
**mehreren Hosts** gleichzeitig angeboten werden. Fällt einer aus, läuft sie bei den anderen weiter. Der **Owner**
bestimmt, wer mit-hosten darf. Bridge verteilt Code und Dateien der App selbst. App-**Daten** gleicht die App selbst ab;
Bridge liefert dafür Werkzeuge (Stufe 2, §6).

Stufe 1 (dieses Dokument): Apps **ohne eigenen Server-Code** (Oberfläche + Dateien). Server-Code kommt mit der
WebAssembly-Sandbox (Phase 5). Grundlage für beides ist die **Datei-Übertragung** (§1).

## 1. Dateien (Blobs)
- Eine Datei wird in **Teile à 64 KiB** zerlegt (das letzte kürzer; eine leere Datei hat 0 Teile).
- **Blob-ID** = Base64url(SHA-256(`"bridge4/blob/v1\n"` ‖ Größe als 8 Byte big endian ‖ h₀ ‖ h₁ ‖ …)),
  hᵢ = SHA-256(Teil i). Die ID legt Größe und jeden Teil fest. Wer die ID kennt, kann jede Quelle prüfen.
- **Hash-Liste**: die hᵢ der Reihe nach (max. 65.536 Teile = 4 GiB). Ein Downloader holt zuerst die Hash-Liste,
  prüft sie gegen die ID, dann die Teile – von **beliebig vielen Quellen parallel**, jeden Teil einzeln geprüft,
  fortsetzbar.
- Bridge sieht Blobs nur als Bytes. **Private Dateien** verschlüsselt der Client vorher (Werkzeug in `bridge-core`:
  Datei-Schlüssel 32 Byte Zufall, je Teil ChaCha20-Poly1305 mit Nonce = Zufalls-Präfix 8 Byte ‖ Teilnummer, AAD =
  `"bridge4/file/v1"` ‖ Teilnummer ‖ letztes-Flag; N1 gilt). Der Schlüssel reist im Umschlag (Klartext-Art `data`).
- **Lesen**: Wer die Blob-ID kennt, darf lesen (256 Bit, nicht zu erraten). Vertrauliches ist verschlüsselt.
- **Schreiben**: nur angemeldete Mitglieder. Kontingente je Stufe (Standard: Stufe 0 = 50 MiB, 1 = 1 GiB,
  2+ = 10 GiB; Knoten gesamt einstellbar). Ein Blob bleibt, solange er **festgehalten** wird: vom Hochlader mit
  Ablauf (max. 30 Tage, verlängerbar) oder von einer App-Version, die der Knoten hostet. Sonst räumt der Knoten auf.
- Ablauf Hochladen: `begin` (Größe + Hash-Liste, Kontingent wird reserviert) → `chunk` × n (jeder Teil wird gegen
  seinen Hash geprüft) → fertig, wenn alle Teile da sind. Doppelte Blobs werden nur einmal gespeichert.

## 2. App-Identität
- Jede App hat einen **eigenen Schlüssel** (Rolle `app`); **App-ID** = dessen ID. Der Owner hält den App-Schlüssel
  (Datei im eigenen Datenordner) – nie ein Host.
- Jede Version trägt zusätzlich die Signatur des **Owners** (ein Mitglied des Netzes). So weiß das Netz, wer für die
  App verantwortlich ist (Missbrauch, Meldungen, Sperren).

## 3. App-Manifest (eine Version)
Aussage der Art `app` (04 §3), `net` = Netz-ID, **zwei Signaturen** (`sigs`: App-Schlüssel + Owner):
```json
{"app":"<app-id>","owner":"<mitglied-id>","name":"Mein Spiel","description":"…","version":3,
 "entry":"index.html",
 "files":[{"path":"index.html","blob":"<blob-id>","size":1234,"type":"html"}],
 "hosts":["<knoten-id>","<knoten-id>"],
 "card":<schlüsselkarte des app-schlüssels>,"owner_card":<schlüsselkarte des owners>}
```
- `version` steigt um genau 1. Die höchste gültige Version gilt; `exp` max. 1 Jahr.
- `files`: max. 10.000 Einträge, zusammen max. 4 GiB. `path`: max. 200 Zeichen, nur `a-z A-Z 0-9 . _ - /`, keine
  leeren Teile, kein `.`/`..`, nicht mit `/` beginnend, jeder Pfad nur einmal. `type` aus einer festen Liste
  (html, css, js, json, png, jpg, gif, webp, svg, ico, wasm, woff2, txt, mp3, ogg, mp4, webm, bin).
- `hosts`: 1–64 Knoten-IDs. Ein Host muss im Netz ein gültiges Siegel mit Dienst `web` haben (Stufe ≥ 1), sonst
  zählt er nicht. Die Karte (mit Adressen) kommt aus dem Siegel.
- Gültig ist ein Manifest nur, wenn: beide Signaturen stimmen, der Owner Mitglied ist, nicht gesperrt, mindestens
  die Stufe `apps.min_level` aus dem Netz-Manifest hat (neues optionales Feld, Standard 0), und weder App noch Owner
  gesperrt sind (`ban` im Netz-Log wirkt auch auf App-IDs).
- *Beim Bau festgelegt*: Beide Schlüsselkarten reisen im `body` mit (`card`: Rolle `app`, ID = `app`; `owner_card`:
  Rolle `client` oder `node`, ID = `owner`) – so prüft jeder beide Signaturen ohne weitere Quelle (wie `card` in der
  Delegation). Alle Felder sind Pflicht, unbekannte Felder (auch in `files`-Einträgen: genau `{path, blob, size,
  type}`) machen das Manifest ungültig. `name` 1–64 Zeichen, `description` 0–500 (Zeilenumbruch erlaubt), `files`
  1–10.000, `entry` muss eine der Dateien sein, App-ID ≠ Owner. `type` steht als Kurzname im Manifest (`html`,
  `css`, …); der `Content-Type` beim Ausliefern kommt aus einer festen Zuordnung (§5).
- *Beim Bau festgelegt*: Ein App-Manifest darf bis **960 KiB** groß sein (andere Aussagen 64 KiB, 04 §1) – es muss in
  eine Anfrage (1 MiB) passen. 10.000 Dateien gehen damit nur mit kurzen Pfaden (~100 Byte je Eintrag).
- *Beim Bau festgelegt*: **Versionen**. Der Owner zählt um genau 1 hoch (SDK und Kommandozeile tun das). Ein Host nimmt
  jede **höhere** Version (er kann welche verpasst haben); bei gleicher Version gewinnt der größere Hash der Aussage
  (ohne Signaturen, 06 §3) – so landen alle Hosts bei derselben. Ältere Versionen lehnt er ab (`409 REPLAY`,
  Rollback-Schutz), auch nach dem Aufhören.
- *Beim Bau festgelegt (Review 7)*: **Rang-Gedächtnis**. Rang = (Version, Hash der Aussage). Je App merkt sich ein
  Knoten den höchsten Rang, über den er entschieden hat: angenommen, abgelehnt (Kontingent, Dateien nicht zu
  bekommen, §5) oder die Version, die ihn als Host **entfernt** hat. Angenommen wird danach nur, was **echt höher**
  ist; die gerade ausgelieferte oder wartende Version noch einmal ist `ok` und ändert nichts, alles andere →
  `409 REPLAY`. Das gilt auch nach dem Aufhören – ein entfernter Host lässt sich nicht mit der alten Version
  wiederbeleben; nach einer Sperre, einem Ablauf oder einer Ablehnung veröffentlicht der Owner eine neue Version.
  In der Datenbank wird der Rang nur erhöht (`MAX`), nie gesenkt.
- *Beim Bau festgelegt (Review 7)*: **Beendete Apps** behalten nur App-ID, Owner und Rang (rund 150 Byte, keine
  Manifeste). Vergessen wird ein Eintrag erst **1 Jahr + 1 Tag** nach dem Aufhören – dann ist jede Version, die es
  damals gab, abgelaufen (`exp` max. 1 Jahr), das Vergessen öffnet also keinen Rückweg. Zusätzlich je Owner höchstens
  1.024 beendete Apps auf einem Knoten (darüber seine ältesten: das schwächt nur den Schutz seiner eigenen Apps) und
  je Knoten höchstens 100.000; ist das voll, nimmt der Knoten **keine neue** App an (`429 QUOTA_EXCEEDED`, fail
  closed), bis Einträge alt genug sind.
- *Beim Bau festgelegt*: Die Art `app` steht **nicht** im Log (wie `home`); das Log bleibt der Verwaltung. `blob/v1` und
  `file/v1` sind nur Hash- bzw. AAD-Domänen (nichts wird damit signiert) und kollidieren mit keiner Aussage-Art.
  Schlüssel der Rolle `app` melden sich nie an (`FORBIDDEN`).

## 4. Hosten und Verteilen
- **Veröffentlichen**: Der Owner lädt die Dateien als Blobs zu einem seiner Hosts hoch und gibt dort das Manifest ab
  (`/v4/app/publish`). Ein Knoten nimmt ein Manifest nur an, wenn er selbst in `hosts` steht.
- **Abholen statt schicken**: Jeder Host fragt die anderen Hosts der App alle 30 s nach dem neuesten Manifest
  (`/v4/app/manifest`). Bei einer neuen Version holt er die **fehlenden** Blobs von allen anderen Hosts (parallel,
  geprüft), stellt erst um, wenn alles da und geprüft ist (atomar), und behält die vorige Version als Rückweg.
- **Host entfernen**: neue Version ohne diesen Host. Ein Host, der sich nicht mehr in der neuesten Version findet,
  hört sofort auf auszuliefern und gibt die Blobs frei. Sperrt das Netz die App oder den Owner, hören alle Hosts auf.
  **Löschen** (der Owner) über einen Rückzug im Log: §10.
- **Grenzen**: max. 64 gehostete Apps pro Knoten (einstellbar), je Owner nach seiner Stufe höchstens 4 / 16 / 64
  (Stufe 0 / 1 / 2+, einstellbar), Speicher über die Kontingente des Owners auf diesem Knoten – bei der Annahme für die
  ganze Version reserviert (§5).

## 5. Ausliefern an Browser
- `GET /app/<app-id>/<pfad>` liefert die Datei der aktuellen Version, `GET /app/<app-id>/` den `entry`.
- **Jede App bekommt eine eigene, abgeschottete Herkunft**: `Content-Security-Policy: sandbox allow-scripts
  allow-forms allow-popups allow-downloads` (ohne `allow-same-origin`). App-Code kommt so weder an andere Apps noch an den Knoten.
  Dazu `X-Content-Type-Options: nosniff`, `Content-Type` nur aus dem Manifest, `Cache-Control` mit der Blob-ID als
  ETag.
- Die Bridge-API (`/v4/…`) erlaubt Aufrufe aus Apps (CORS `*`, nur mit Bearer-Token, keine Cookies).
- Clients wählen einen Host aus `hosts` (LAN vor Internet, dann der schnellste). Fällt er aus, nehmen sie den nächsten.
- *Phase 4*: Der Browser eines Nutzers lädt Apps über den **Leser** seines eigenen Knotens, der Version und jeden Teil
  selbst prüft (08 §8). Eine als `adult` gekennzeichnete App-ID gilt in Netzen mit `adult: "forbidden"` nicht mehr –
  Hosts hören auf wie bei einer Sperre (08 §5).

*Beim Bau festgelegt (§1, §4, §5):*
- **Dateien auf der Platte**: `blobs/<2 hex>/<64 hex>` im Daten-Ordner, benannt nach der Blob-ID in Kleinbuchstaben-Hex
  (Base64url unterschiede sich auf manchen Dateisystemen nur in Groß/Klein). Solange Teile fehlen, heißt die Datei
  `<hex>.part`; ist der letzte Teil da, wird sie gesichert (`fsync`) und umbenannt. Metadaten in SQLite (Schema 5,
  ergänzt in Schema 6): Blob (Größe, Teile, welche da sind), Hash-Liste (Zeilen zu 1.024 Hashes), Festhalter
  (`up:<id>` = Hochlader mit Ablauf, `app:<app-id>` = gehostete App, bis zur Freigabe; seit Schema 6 mit der Größe,
  die er reserviert), Apps (aktuelle, vorige, wartende Version, Zustand, seit Schema 6 der Rang als Version + Hash).
- **Jeder gelesene Teil wird erneut gegen seinen Hash geprüft.** Passt er nicht (kaputte Platte), wird er nie
  ausgeliefert, gilt als fehlend und wird beim nächsten Takt von einem anderen Host geholt.
- *Review 7* – **Lesefehler sind kein Datenverlust**: Als verloren gilt ein Teil nur, wenn sein Hash nicht passt oder
  die Datei zu kurz ist. Jeder andere Lesefehler (Datei gerade weg oder gesperrt, keine Rechte, Platte hängt) →
  `503 UNAVAILABLE`, ohne etwas zu ändern (beim Strom: Verbindung abbrechen). Bevor fehlende Teile der ausgelieferten
  Version von anderen Hosts geholt werden (Reparatur im Takt), prüft der Host die eigene Datei: Teile, die dort
  (wieder) stimmen, zählen sofort wieder als da – so repariert sich auch ein Host ohne andere Quelle.
- **Hochladen**: `begin` braucht die ganze Hash-Liste; über 4.096 Teile (256 MiB) in Seiten zu 4.096 (`from` = 0,
  4.096, …, der Reihe nach). Seiten warten **je Hochlader** (max. 4 Listen je Hochlader, 64 je Knoten, 1 Stunde) – so
  kann niemand eine Blob-ID mit einer falschen Liste für andere besetzen. Erst die vollständige, gegen die ID geprüfte
  Liste legt den Blob an. `keep_days` 1–30 (Standard 1); ein Festhalten wird nie kürzer, nur länger. `chunk` nur von
  einer Identität, die den Blob mit `begin` festhält.
- **Kontingente**: gezählt werden die **verschiedenen** Blobs, die ein Owner festhält (gleich ob als Hochlader oder
  über seine Apps), jeder mindestens mit 4 KiB (gegen Fluten winziger Blobs). Knoten gesamt Standard 20 GiB und
  1.000.000 Blobs. Ein Festhalter einer App zählt mit der Größe aus dem Manifest, auch solange der Blob hier noch
  fehlt (Reservierung, siehe „Kontingent auf dem Host“). Apps gibt es nur im Netz.
- *Review 7* – **Knoten ohne Netz**: Ohne Netz ist jede angemeldete Identität anonym (beliebig viele, je 50 MiB
  würden die Platte füllen). Daher nimmt ein Knoten ohne Netz **standardmäßig keine Blobs an** (`begin`/`chunk` →
  `403 FORBIDDEN`). Einschalten nur bewusst mit einer Obergrenze für alle Blobs zusammen (`Limits::standalone_blobs`,
  Kommandozeile `--standalone-blobs <MiB>`); dann gilt je Identität das Kontingent von Stufe 0 und für den Knoten
  höchstens diese Grenze (und nie mehr als die Knoten-Grenze). Lesen geht immer.
- **Aufräumen**: Der Hausmeister (alle 60 s) löscht abgelaufene Festhalter, Festhalter `app:<id>` von Apps, die dieser
  Knoten nicht (mehr) hostet (Netz gegen Wettläufe beim Aufhören), alte wartende Hash-Listen und dann bis zu 1.000
  Blobs, die niemand mehr festhält (erst die Zeile, dann die Datei). `chunk` zählt nur Festhalter, die noch nicht
  abgelaufen sind.
- **Private Dateien**: Klartext-Stücke zu 65.520 Byte – ein verschlüsseltes Stück (+16 Byte Tag) ist genau ein Teil
  von 64 KiB, Teile lassen sich also einzeln und in beliebiger Reihenfolge öffnen (paralleles Laden). Eine leere Datei
  hat ein Stück (nur der Tag). Der Schlüssel für den Umschlag sind 40 Byte (Schlüssel ‖ Präfix), `FileKey::to_bytes`.
- **Wie der zweite Host von einer Version erfährt**: Ein Host, der bei einem anderen Host der App nichts oder eine
  ältere Version findet, **bietet** ihm seine an: `POST /v4/node/app` mit `{"manifest":<aussage>,"rq":<rq>}` (`op:
  "app"`, `body: {"manifest":"<hash der aussage>"}`, signiert vom anbietenden Host – wie bei der Weiterleitung bindet
  die Anfrage die große Aussage über ihren Hash). Angenommen nur, wenn der Anbieter ein Host mit `web`-Siegel ist,
  in der Version steht, die Anfrage frisch und einmalig ist und die Version für den Empfänger selbst gilt (oder – als
  Stopp-Signal, s. u. – eine echt neuere Version einer App ist, die er hostet). Die Dateien holt der Empfänger danach
  selbst (Abholen statt schicken). Lehnt ein Host ein Angebot ab, bietet der Anbieter ihm dieselbe Version erst nach
  einer Pause wieder an (Takt × 2ⁿ, höchstens 6 Stunden; je App und Host gemerkt, max. 4.096 Einträge).
- **Takt je App** (Standard 30 s, `NetTiming::apps`): gilt die neueste Version noch (Ablauf, Netz-Regeln, dieser Knoten
  ein gültiger Host)? Sonst sofort aufhören. Dann höchstens 8 andere Hosts fragen – *Review 7*: erst die
  **Kopf-Form** (`/v4/app/manifest` mit `{"app","head":true}` → `{"version","hash"}`, ein paar Byte); das ganze Manifest
  (bis 960 KiB) nur, wenn dessen Rang höher ist als alles, worüber dieser Knoten schon entschieden hat. Einer neueren
  gültigen Version folgen (oder aufhören, wenn sie diesen Knoten nicht mehr nennt), Hosts mit einer älteren oder
  keiner Version die eigene anbieten (mit Pause nach Ablehnung, s. o.). Dann fehlende Blobs der wartenden Version:
  Blobs, die hier schon angelegt sind, bekommen ihre fehlenden Teile; für Blobs, die hier noch fehlen, fragt der Host
  **höchstens 64 je Takt** bei bis zu 8 anderen Hosts `/v4/blob/info` und holt die Hash-Liste nur von einem Host, der
  den Blob mit der richtigen Größe hat (erste Liste, die zur ID passt). Teile: 4 Blobs zugleich mit je 8 Teilen parallel über alle anderen Hosts verteilt; ein Host, der einen falschen Teil
  schickt, wird für diesen Blob nicht mehr gefragt, der Teil kommt von einem anderen. Umgestellt wird erst, wenn alle
  Teile da sind – erst in der Datenbank, dann im Speicher; die vorige Version bleibt mit ihren Blobs festgehalten
  (aktuelle ∪ vorige).
- *Review 7* – **Aufgeben mit Pause**: Ein Takt, in dem für die wartende Version kein Teil dazukommt, ist ein
  Fehlversuch; der nächste Versuch kommt erst nach Takt × 2ⁿ (höchstens 16 × Takt, Standard 8 min). Nach **12
  Fehlversuchen in Folge** (Standard rund 70 Minuten ohne jeden Fortschritt) wird die wartende Version verworfen: Rang
  als abgelehnt gemerkt, Reservierung frei; ohne ausgelieferte Version hört der Host ganz auf (sein Platz ist frei).
  Ein Takt mit Fortschritt setzt den Zähler zurück; bleibt dabei Arbeit übrig (Grenze 64 erreicht), folgt der nächste
  Takt sofort. So kostet eine Version, deren Dateien es nirgends gibt, höchstens 12 Holversuche mit je ≤ 64 × 8
  `info`-Fragen (dazu die üblichen ≤ 8 Kopf-Fragen je Takt, solange sie wartet).
- **Kontingent auf dem Host** – *Review 7*: Bei der Annahme **reserviert** der Host die ganze Version auf das
  Kontingent ihres Owners (nach seiner Stufe): jeder Blob der Version wird sofort für die App festgehalten, mit der
  Größe aus dem Manifest, auch wenn er hier noch fehlt – in derselben Transaktion wie die App-Zeile. Gezählt wird wie
  bei Blobs (verschiedene Blobs, je mind. 4 KiB), aktuelle + vorige + neue Version zusammen. Reicht es nicht:
  `429 QUOTA_EXCEEDED`, es wird nichts gespeichert und kein Platz belegt; hostet der Knoten die App schon, merkt er
  sich den Rang als abgelehnt. Holen legt einen Blob nur an, wenn die App ihn dann noch festhält – ein Festhalter
  entsteht nie außerhalb der Annahme (kein Wettlauf mit dem Aufhören). Ist beim Holen der Knoten voll, wird die
  wartende Version verworfen wie oben. Dazu je Owner höchstens 4 / 16 / 64 gehostete Apps (Stufe 0 / 1 / 2+,
  `Limits::max_apps_per_owner`) neben der Knoten-Grenze von 64.
- **Veröffentlichen** geht an einen Host, der zugleich **Empfänger** ist: Anmelden (Sitzung) gibt es nur bei
  Empfängern (06 §7). Antwort `{"ok":true,"version":n,"active":bool}` (`active`: sofort ausgeliefert, sonst holt der
  Host noch Dateien). Ein Host zählt nur mit einem Siegel Stufe ≥ 1 mit Dienst `web`; ein Empfänger ohne `web` lehnt
  ab (`FORBIDDEN`), ebenso ein Knoten, der nicht in `hosts` steht (außer als Stopp-Signal für eine App, die er hostet:
  dann `{"ok":true,"version":n,"active":false}`).
- **Aufhören**: neueste Version nennt diesen Knoten nicht mehr, App oder Owner gesperrt, Owner kein Mitglied mehr oder
  unter `apps.min_level`, Version abgelaufen. Dann sofort nichts mehr ausliefern, Blobs freigeben, Rang merken (bei
  einer neueren Version, die den Knoten nicht nennt: deren Rang). Eine Sperre wirkt beim Ausliefern sofort (jede
  Anfrage prüft den Netz-Zustand), der Takt räumt danach auf.
- *Review 7* – **Stopp-Signal und Host-Wechsel**: Eine gültige, echt neuere Version, die diesen Knoten nicht nennt,
  ist für einen Knoten, der die App hostet, ein **Stopp-Signal** – voll geprüft (beide Signaturen, Netz-Regeln), egal
  ob sie beim Fragen der anderen Hosts kommt, als Angebot (`/v4/node/app`), vom Owner (`/v4/app/publish`) oder von
  irgendwem über `POST /v4/app/update` (ohne Anmeldung, Lese-Grenze; nur für Apps, die der Knoten hostet – sonst
  `404`; die doppelte Signatur ist der Beweis, wer sie bringt, ist egal). Eine neuere Version, die ihn nennt, nimmt
  er dort genauso an wie ein Angebot. Wer zu einer neueren Version wechselt oder wegen einer aufhört, schickt sie
  einmal (bestmöglich, höchstens 4 solche Läufe zugleich) per `/v4/app/update` an die Hosts seiner bisherigen Version,
  die sie nicht mehr nennt. Ein ganz neuer Host kennt die alten Hosts nicht – deshalb gibt die Kommandozeile bzw. das
  SDK (`announce_app`) beim Ändern der Hosts die neue Version auch an die alten Hosts (§8). So hört bei
  v1 [Owner, a] → v2 [b] niemand zu spät auf. Die neuen Hosts müssen die Dateien dann schon haben oder von einem Host
  der neuen Version holen können (ein alter Host, der aufhört, gibt sie frei) – deshalb verlangt die Kommandozeile
  beim Umzug ohne Hochladen, dass ein bisheriger Host bleibt (§8).
- *Review 7* – **Neustart**: Geladen werden höchstens `max_hosted_apps` Apps – die zuletzt geänderten zuerst, bei
  Gleichstand nach App-ID. Weitere (z. B. nach dem Senken der Grenze) werden beendet (Blobs frei, Rang gemerkt). Eine
  Version, die nur abgelaufen ist, wird trotzdem geladen und im ersten Takt ganz normal beendet – der Rang bleibt,
  nichts wird stillschweigend genullt.
- **Ausliefern**: genau diese Köpfe bei jeder Antwort unter `/app/` (auch Fehler und Ablehnungen):
  `Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups allow-downloads`, `X-Content-Type-Options: nosniff`,
  `Access-Control-Allow-Origin: *` (die abgeschottete Herkunft ist `null` – ohne diesen Kopf gingen `fetch` und
  Modul-Skripte der App auf ihre eigenen Dateien nicht; die Dateien sind ohnehin öffentlich), `Referrer-Policy:
  no-referrer`; bei Dateien zusätzlich `Content-Type` aus der festen Zuordnung (`html` → `text/html; charset=utf-8`,
  `js` → `text/javascript; charset=utf-8`, `svg` → `image/svg+xml`, `bin` → `application/octet-stream` …),
  `Cache-Control: no-cache` und `ETag: "<blob-id>"`. Nur `GET`. `/app/<id>` (ohne `/`) → `308` mit relativem
  `Location: <id>/` (geht auch hinter einem Pfad-Präfix) – nur auf einem Knoten mit Netz, sonst `404`. Dateien bis
  64 KiB kommen in einem Stück, größere als Strom (Teil für Teil von der Platte, je Teil geprüft, mit
  `Content-Length`; scheitert ein Teil, wird die Verbindung abgebrochen – nie eine kurze Datei als „fertig“).
- *Review 7* – **Langsame Leser**: Ströme sind begrenzt – höchstens 8 zugleich je Adresse und 128 je Knoten (darüber
  `429 RATE_LIMITED`, `Retry-After: 5`); je Strom gilt eine Mindestrate von 16 KiB/s im Schnitt, geprüft ab 10 s,
  und eine Höchstdauer von 1 Stunde – wer langsamer liest oder länger braucht, wird getrennt. Alles einstellbar
  (`ServerConfig::stream_*`, `max_streams*`) und auch hinter vertrauten Proxys wirksam (dort zählt die
  weitergeleitete Adresse).
- **CORS für `/v4/…`**: jede Antwort mit `Access-Control-Allow-Origin: *` und `Access-Control-Expose-Headers:
  Retry-After`; `OPTIONS` (Vorabfrage) → `204` mit `Access-Control-Allow-Methods: GET, POST`,
  `Access-Control-Allow-Headers: Authorization, Content-Type`, `Access-Control-Max-Age: 600`. Nie
  `Allow-Credentials` – Sitzungen nur per Bearer-Token. `OPTIONS` auf andere Pfade: `404`. Dafür kennt der Transport
  jetzt `OPTIONS`, eigene Antwort-Köpfe und Antworten als Strom (`BodyStream`). *Review 7*: Auch Antworten, die der
  Transport selbst erzeugt (`405`, `413`, `408`, Zeitüberschreitung, zu viele Ströme), tragen diese Köpfe – unter
  `/app/` die Sandbox-Köpfe (`Handler::decorate`).
- **Lese-Grenze**: `/v4/blob/info|hashes|get`, `/v4/app/manifest`, `/v4/app/update` und `GET /app/…` zählen
  zusätzlich in einem Eimer je Adresse (Standard 10/s, kurz bis 40; einstellbar), über der allgemeinen Grenze.

### 5a. Websites voneinander trennen (Teil 36, 02.12.2026)
Alle Websites eines Eingangs liegen unter derselben Adresse (`<gerät>.ts.net/bridge4/<netz>/…`). Getrennt sind sie
durch die **Herkunft im Browser**, nicht durch den Pfad. So ist das gebaut – und so wird es geprüft:
- **Seiteninhalt nie in der Herkunft des Eingangs**: Alles, was eine Website liefert, kommt über `/app/<id>/…` und trägt
  bei jeder Antwort (Seite, Datei, `308`, `404`, `405`, Ablehnung, Antworten, die der Transport selbst macht) die
  Sandbox aus §5 – auch bei einem direkten Link, über den Leser und hinter dem Tor. Das Tor setzt auf seinen eigenen
  Seiten (Startseite, Weiterleitung, Not-Aus, Fehler) ebenfalls `sandbox`; Antworten des Knotens reicht es unverändert
  durch. `allow-downloads` ist neu dabei (Downloads, die der Besucher selbst anstößt); `allow-same-origin`,
  `allow-top-navigation`, `allow-modals` und `allow-popups-to-escape-sandbox` bleiben aus.
- **`/web/<name>/` ist Bridges Hülle, keine Website**: Sie enthält nur Bridges eigenes Skript (`/login.js`) und den
  `iframe` mit denselben Rechten wie die Sandbox der App. Die Hülle kann selbst **kein** `sandbox` tragen – sie braucht
  `fetch`, Cookie und Speicher ihrer Herkunft, und ein Fenster oder `iframe` darin erbte die Sandbox. Dafür wählt die
  Hülle die App **aus ihrer eigenen Adresse** (`data-app`) – eine Seite kann also kein Zeichen für eine andere App
  anfordern (das ginge bei einem Login-Fenster, das nur glaubt, was die Seite sagt).
- **Nur die geladene Seite hört etwas** (Nachbesserung nach der Prüfung, 03.12.2026): `event.source === iframe` allein
  reicht nicht – navigiert sich der Rahmen weiter (ein Link ohne `target="_blank"` nach `…/app/<B>/`, eine
  Bridge-3-Seite derselben Herkunft), ist das neue Dokument derselbe `contentWindow`. Deshalb:
  - Der Knoten schreibt bei jeder Auslieferung der Hülle ein **frisches Einmal-Geheimnis** in die Adresse des `iframe`
    (`../../app/<id>/#bridge=<pass>`, 16 Zufallsbytes, Base64url, 22 Zeichen); die Hülle hat `Cache-Control: no-store`.
  - Die App schickt jede Frage mit `pass` **und genau einem eigenen `MessagePort`**; die Hülle antwortet nur bei
    passendem `pass` (voll verglichen, gleiche Zeit) und **nur über diesen Port** – er gehört dem fragenden Dokument und
    stirbt mit ihm. Ohne gültigen `pass` in der eigenen Adresse antwortet die Hülle niemandem.
  - Ungefragt sagt die Hülle nur `{"bridge":"login","changed":true}` (beim Start, beim Laden des Rahmens, nach An- und
    Abmelden) – nie ein Zeichen oder einen Wert; wer im Rahmen ist, muss dann mit `pass` fragen.
  - **Mehrseitige Websites**: `carryPass()` (SDK `login.js`; `bridge.js` der Vorlagen schaltet es beim Laden ein)
    hängt `#bridge=<pass>` an Links und Formulare **derselben App** – gleiches Schema, gleicher Host und Port, unter
    demselben `/app/<id>/` (Pfad nach dem Auflösen von `..`). Nur der normale Klick, der im Rahmen öffnet (kein
    `target` außer `_self`, keine Zusatztaste, nicht die mittlere Taste, kein `download`, nicht schon von der App
    abgefangen); bei Formularen `action` bzw. `formaction` des Knopfs. **Nie** an eine andere App, eine andere Adresse,
    andere Schemata (`javascript:`, `mailto:`, `data:` …) oder einen Sprung auf derselben Seite (`#oben`). Navigation
    aus Code (`location.href = …`) deckt es nicht ab – dafür `passLink(href, location.href, pass)`. Eine Seite ohne
    Geheimnis gilt als fremd (kein Login, Speicher nur im Arbeitsspeicher).
  - Geprüft im Node-Nachbau (`sdk/javascript/test/store.test.js`, `carry.test.js`) und im echten Browser
    (`sdk/javascript/test/browser.test.js`, ohne Abhängigkeiten: startet das installierte Chrome/Edge headless; läuft
    in der CI im Job „SDKs“ mit `node --test` und schlägt dort fehl, wenn kein Browser da ist – lokal ohne Browser
    übersprungen; A bekommt Zeichen und Speicher, B im selben Rahmen nur `changed` – gegen den alten Stand bekam B das
    Zeichen von A; A Seite 1 → Link → Seite 2 → Formular → Seite 3 haben Login, ein Link zu B trägt nichts mit – ohne
    `carryPass()` verlieren Seite 2 und 3 den Login).
- **Zeichen je Website**: Das App-Zeichen (docs/11 §9.4) enthält die App; der Host prüft sie bei jedem Aufruf
  (`X-Bridge-Login`) – bei Server-Code wie bei `records`. Ein Zeichen für App A ist an App B `401`; die Sitzung selbst
  nimmt keine App an. Die Nutzer-ID ist je App eine andere (`H(Konto, App)`).
- **Speicher der Seite** (Ersatz für `localStorage`/Cookies, die in der Sandbox nicht gehen): Die App schickt der Hülle
  `postMessage({bridge:"store", id, op, key, value, pass}, "*", [port])` mit `op` = `get`, `set`, `remove` oder `keys`;
  die Hülle antwortet nur über `port` mit `{bridge:"store", id, ok, value|keys|error}`. Gespeichert wird ein JSON-Objekt je App unter
  `bridge4.site.<app-id>` im Browser-Speicher der Hülle (Schlüssel aus `data-app`, nie aus der Nachricht). Grenzen:
  Schlüssel `[A-Za-z0-9._-]` 1–64 Zeichen, Wert ein Text bis 16.384 Zeichen, höchstens 64 Schlüssel, 65.536 Zeichen
  zusammen je App, höchstens 100 Apps je Eingang; Beschädigtes wird beim Lesen verworfen. Ohne Hülle (lokaler Browser,
  Test), ohne `pass` oder ohne Antwort in 2 s bleiben die Werte im Speicher der Seite bis zum Schließen. **Keine Geheimnisse**
  dort ablegen: Es ist Klartext im Browser des Besuchers, und Seiten mit eigenem Skript auf derselben Herkunft (§9.5 in
  docs/11, z. B. Bridge-3-Seiten) könnten ihn lesen. Anmeldung und Sitzung berührt das nicht – sie bleiben nur im Speicher der Hülle.
- Hilfe für Apps: `sdk/javascript/src/store.js` (`pageStore()`, in jeder Vorlage als `store.js`, über
  `bridge.js` → `storage()`).

## 6. Stufe 2 (später): Daten-Werkzeuge und Server-Code
Bridge synchronisiert keine App-Daten selbst, liefert aber:
- **Ereignis-Log pro App**: jeder Host hängt signierte Ereignisse an, Bridge verteilt sie geordnet an alle Hosts; die
  App rechnet daraus ihren Zustand (funktioniert für jeden Datentyp).
- **Kanal zwischen den Hosts** einer App, **versionierter Speicher mit Konflikt-Meldung**, **Sperren auf Zeit**.
- **Server-Code** nur als WebAssembly in der Sandbox (03 §4) mit Rechten aus dem Manifest.

## 7. Endpunkte (Phase 4a)
| Endpunkt | Wer | Zweck |
|---|---|---|
| `POST /v4/blob/begin` | Mitglied (Sitzung; ohne Netz nur mit `--standalone-blobs`) | `{"blob","size","hashes":[…],"from"?,"keep_days"?}` → Kontingent reservieren; Antwort `{"size","parts","known","complete","missing":[…]}` (`known`: Hashes angekommen, `missing`: bis 4.096 noch fehlende Teilnummern; erneut aufrufen = Stand abfragen/verlängern, dann ohne `hashes`) |
| `POST /v4/blob/chunk` | Mitglied (Sitzung) | `{"blob","i","data"}` (Base64url, max. 64 KiB) → `{"ok":true,"complete":bool}` |
| `POST /v4/blob/info` | alle | `{"blob"}` → `{"size","parts","complete"}` |
| `POST /v4/blob/hashes` | alle | `{"blob","from","max"}` → `{"from","hashes":[…]}` (max. 4.096 je Antwort) |
| `POST /v4/blob/get` | alle | `{"blob","i"}` → `{"i","data"}` (nur vorhandene, geprüfte Teile) |
| `POST /v4/app/publish` | Owner (Sitzung) | Body = die `app`-Aussage (nur bei gelisteten Hosts mit `web`-Siegel, oder als Stopp-Signal) → `{"ok":true,"version":n,"active":bool}` |
| `POST /v4/app/manifest` | alle | `{"app"}` → `{"manifest":<neueste gültige Version hier>,"hosts":[<karten der gültigen hosts>]}`; Kopf-Form `{"app","head":true}` → `{"version":n,"hash":"<hash der aussage>"}` |
| `POST /v4/app/update` | alle | Body = eine `app`-Aussage einer App, die der Knoten hostet: echt neuer und gültig → wie ein Angebot (nennt sie den Knoten: annehmen, sonst Stopp-Signal) → `{"ok":true,"active":bool,"hosted":bool}`; App hier nicht gehostet → `404`, nicht neuer → `409 REPLAY` |
| `POST /v4/node/app` | Hosts der App | Version anbieten: `{"manifest":<aussage>,"rq":<rq op "app">}` → `{"ok":true,"active":bool}` (§5 „Wie der zweite Host …“; `active:false` auch beim Stopp-Signal) |
| `POST /v4/app/host-state` | alle | `{"app"}` → `{"state":"serving"|"fetching"|"asked"|"declined"|"none"}` (§11.6) |
| `POST /v4/admin/hosting` | dieser Knoten (Knoten-Schlüssel) | `{"app","do":"accept"|"decline"|"leave"}` → `{"ok":true,"state","active"?}` (§11.6) |
| `POST /v4/admin/app-host-states` | dieser Knoten (Knoten-Schlüssel) | `{"app"}` → `{"hosts":[{"id","state"}]}` (§11.6) |
| `GET /app/<app-id>/<pfad>` | alle | Datei ausliefern (§5) |
| `OPTIONS /v4/…` | Browser | CORS-Vorabfrage (§5) |

Lese-Endpunkte haben ein eigenes, engeres Limit pro Adresse (wie die Log-Nachweise). Fehler wie 04 §9, u. a.: falsches
Teil oder falsche Hash-Liste → `400 BAD_FORMAT`; Teil ohne `begin` → `404 NOT_FOUND`; Kontingent/Knoten voll oder zu
viele Apps (Knoten oder Owner) → `429 QUOTA_EXCEEDED`; zu viele Ströme → `429 RATE_LIMITED`; nicht gelistet, kein
`web`-Siegel, nicht der Owner, keine Zustimmung (`ASKED`, `ASK_FULL`, `DECLINED`, §11.6), Hochladen auf einem Knoten ohne Netz → `403 FORBIDDEN`; Lesefehler der Platte →
`503 UNAVAILABLE`; ältere oder gleiche, schon entschiedene Version → `409 REPLAY`; eine Signatur fehlt oder falscher Unterzeichner → `401 BAD_SIGNATURE`. Ein Knoten ohne Netz
kennt `/v4/app/…`, `/v4/node/app` und `/app/…` nicht (`404`).

## 8. Kommandozeile und SDK (Phase 4a)
*Beim Bau festgelegt*:
- `bridge-node app create --data <ordner> --name <text>` legt den App-Schlüssel `apps/<app-id>.json` im Daten-Ordner
  an (nur für den Besitzer lesbar, nie auf einen Host kopieren) und zeigt die App-ID.
- `bridge-node app publish --data <ordner> --app <id> --folder <pfad> [--host <knoten-id>]… [--entry index.html]
  [--description <text>] [--node <adresse>]` veröffentlicht den Ordner als nächste Version (Version + 1; ohne
  `--host` die Hosts der letzten Version, sonst der Owner-Knoten). Die Version zählt von der höheren Zahl weiter: was
  die Hosts zeigen oder was dieser Ordner zuletzt veröffentlicht hat (Notiz `apps/<app-id>.version`) – ein Host, der
  eine App gestoppt hat (§4 „Aufhören“), kennt ihren Rang noch, zeigt sie aber nicht mehr. Beim Hochladen wartet der
  Client auf `RATE_LIMITED` die verlangte Zeit (höchstens 10 s, höchstens 5 Versuche je Anfrage) – ein Ordner mit vielen
  kleinen Dateien schickt viele Anfragen auf einmal.
- `bridge-node app hosts --data <ordner> --app <id> [--add <knoten-id>]… [--remove <knoten-id>]… [--node <adresse>]`
  macht eine neue Version mit denselben Dateien und geänderten Hosts.
- `bridge-node app renew --data <ordner> [--app <id>] [--node <adresse>]` (14.12.2026): Endet die aktuelle Version in
  höchstens **60 Tagen**, eine neue Version mit denselben Dateien, Hosts und Texten, wieder 1 Jahr gültig (wie
  `app hosts` ohne Änderung; Besucher merken nichts). Ohne `--app` alle App-Schlüssel des Ordners. Hosts ohne
  `web`-Siegel: Bis **14 Tage** vor dem Ende wartet die Erneuerung auf sie (Fehler mit ihren IDs, nichts
  veröffentlicht), danach geht sie ohne sie weiter und sagt ihnen, dass sie aufhören. BridgeControll macht das für alle
  laufenden Knoten des PCs 10 Minuten nach dem Start und dann alle 6 Stunden; Probleme stehen im Log und werden in der
  nächsten Runde wieder versucht.
- *Review 7*: Fallen dabei Hosts weg (`app hosts --remove`, `app publish --host …` mit anderen Hosts), gibt die
  Kommandozeile die neue Version auch an jeden weggefallenen Host (`/v4/app/update`, ohne Anmeldung) – er hört sofort
  auf; wen sie nicht erreicht, meldet sie (der hört auf, sobald er die Version anders erfährt). Weil `app hosts` keine
  Dateien hochlädt, muss dabei **mindestens ein bisheriger Host bleiben** – von ihm holen die neuen Hosts die Dateien;
  sonst Abbruch mit Hinweis (fail closed). Ganz umziehen: erst `--add`, warten, bis der neue Host ausliefert, dann
  `--remove` – oder `app publish --host <neu>` (lädt die Dateien zum neuen Host hoch).
- *Review 7*: `bridge-node --standalone-blobs <MiB>` erlaubt Hochladen auf einem Knoten ohne Netz (§5), mit dieser
  Obergrenze für alle Blobs zusammen.
- **Owner**: Die Befehle laufen im Daten-Ordner des Owner-Knotens (mit `admin-key.json` aus `net create`). Der Owner
  ist eine eigene Client-Identität `owner-key.json` in diesem Ordner (beim ersten Mal angelegt, nur für den Besitzer
  lesbar); ist sie noch kein Mitglied, nimmt der Admin-Schlüssel sie auf (`member`, 1 Jahr). Die Befehle holen das Log
  vom Owner-Knoten, prüfen, dass jeder Host ein `web`-Siegel hat (sonst Abbruch mit dem passenden `net seal`-Befehl),
  melden den Owner beim ersten Host an, der auch Empfänger ist, laden fehlende Dateien hoch und geben die Version ab.
  Die anderen Hosts holen sie sich selbst. Der Owner-Knoten selbst wird Host mit
  `net seal … --level 3 --services gateway,log,witness,web`.
- **SDK** (`sdk/rust`, Modul `apps`): `Client::upload_blob`/`upload_file` (Hash-Liste in Seiten, dann nur fehlende
  Teile), `download_blob` (in eine Datei, von mehreren Quellen parallel, jeder Teil geprüft, `<ziel>.part` wird beim
  nächsten Mal fortgesetzt) und `fetch_blob` (in den Speicher, mit Obergrenze), `Client::publish_folder` (Ordner
  einlesen – keine symbolischen Links, max. 16 Ebenen, Pfade nach §3, Typ nach Endung, Unbekanntes = `bin` – Dateien
  hochladen, mit App-Schlüssel und Owner signieren, abgeben), `Client::sign_app` + `publish_app`, `fetch_app`
  (Version holen und beide Signaturen prüfen; die mitgelieferten Host-Karten nur, wenn die Version sie nennt),
  `pick_host`/`reachable_hosts` (je Host erst LAN mit dem Pin aus seiner Karte, dann seine Adressen; der nächste Host,
  wenn einer ausfällt). *Review 7*: `announce_app(quelle, aussage)` gibt eine neuere Version an einen Host
  (`/v4/app/update`) – so erfährt ein alter Host beim Host-Wechsel davon. Eine Quelle, die Unsinn antwortet (keine
  Größe, kaputte Hash-Seite), wird beim Herunterladen übersprungen; die nächste wird gefragt.

## 8a. BridgeControll: Website hochladen (12.11.2026, ADR 0017 Nachtrag 4)
Im Owner-Dashboard bei „Apps“: **„Website hochladen“** – Ordner auf diesem PC, Name (1–64 Zeichen), Startdatei
(Standard `index.html`), Beschreibung und Adresse (`<name>.<kurzname>`) optional – und je App mit Schlüssel im Ordner des
Owner-Knotens **„Neue Version“** (Version + 1, dieselben Hosts). Dahinter dieselben Schritte wie §8: App-Schlüssel
`apps/<id>.json` anlegen, Owner-Schlüssel aufnehmen, hochladen, abgeben. Dazu:
- Vorher wird der Ordner geprüft (Anzahl, Größe, Dateinamen nach §3, Startdatei) und **abgelehnt, wenn er Schlüssel
  enthalten könnte**: im App-Ordner von BridgeControll oder ihn enthaltend, oder mit `admin-key.json`, `owner-key.json`,
  `node-key.json`, `node-tls.pem`, `backup-app.json`, App-Schlüsseln oder geschützten Schlüsseldateien (`.json`/`.pem`
  mit `"t":"protected"`, ADR 0040) darunter.
- Der Owner-Knoten wird Host; ohne `web`-Siegel siegelt BridgeControll ihn neu (Stufe 3, bisherige Dienste + `web`).
- „Ansehen“ öffnet die Website über den Leser dieses PCs in einem neuen Tab (jeder Browser dieses PCs).
- *Phase 8*: Ist das Netz öffentlich, zeigt jede Website mit Namen die Adresse und **„Öffentlich“** (`<öffentliche
  Adresse>/web/<name>/` – mit Bridge Login, docs/11 §9). Eigene Apps (Schlüssel im Ordner) haben **„Löschen“** statt
  „Sperren“ (§10); „Sperren“ bleibt für fremde Apps.
- **Mithosten** (15.11.2026, Paddy: „wie kann ein anderer Knoten eine Website mithosten?“): je eigene App
  **„Hosts“** → Dialog mit allen Knoten des Netzes. Wählbar ist jeder Knoten mit Siegel samt Dienst `web` (sonst der
  Hinweis, ihn erst mit „Apps (web)“ zu siegeln); der **Owner-Knoten bleibt immer Host** (von ihm holen die neuen
  Hosts die Dateien, und nur so bleibt die Website hier im Dashboard). Speichern = §8 `app hosts`: neue Version mit
  denselben Dateien und den gewählten Hosts (höchstens 64); neue Hosts holen alles selbst (§4), abgewählte hören auf.
  `POST /api/nodes/<owner>/app-hosts {"app","hosts":[…]}` – nur Owner, nur Apps mit Schlüssel im Ordner, nicht das
  Owner-Backup (docs/12 §10); IDs geprüft, doppelte zählen einmal. Mehr Hosts heißt: die Website ist auch erreichbar,
  wenn ein PC aus ist, der Bridge-Browser anderer PCs findet mehr Quellen, und `builtin:records` läuft auf jedem Host
  (Einträge über das Ereignis-Log, docs/13 §4).
- *Teil 47* (docs/11 §22, ADR 0036): Ein Mithost ab Stufe 2 mit `web` zeigt die Website auch Besuchern aus dem
  Internet (unter seiner Adresse; auf demselben PC weicht das Tor beim Link des Owner-Knotens auf ihn aus). „View“
  nimmt einen laufenden Knoten dieses PCs, nicht fest den Owner-Knoten.

## 9. Grenzen und offene Punkte von Phase 4a
- Kein `Range` und kein `If-None-Match` beim Ausliefern (der `ETag` ist da; Videos spielen, Springen geht noch nicht).
- Die Lese-Grenze je Adresse gilt auch, wenn Hosts voneinander holen (Standard 10 Teile/s ≈ 640 KiB/s je Paar);
  große Apps verteilen sich entsprechend langsam (einstellbar).
- Welche Hosts gelten, sagt ein Client nicht selbst nach (er hat das Log nicht): die Karten aus `/v4/app/manifest` sind
  das Wort des Knotens (nur Karten, die die Version nennt; Adresse und ID prüft der Client beim Verbinden).
- Eine Version gilt max. 1 Jahr; BridgeControll signiert sie 60 Tage vor dem Ende automatisch neu (§8 `app renew`).
  Geht das nicht, steht der Grund in beiden Dashboards an der Website, bis eine Runde sie erneuert oder sie nicht
  mehr fällig ist. Ohne BridgeControll (nur Kommandozeile) muss man `app renew` selbst aufrufen.
- Die Kommandozeile braucht den Ordner des Owner-Knotens (Admin-Schlüssel); Owner ohne eigenen Knoten → später
  BridgeControll bzw. das SDK.
- Stürzt ein Knoten zwischen dem Löschen der Zeile und der Datei ab, bleibt eine verwaiste Datei in `blobs/` (wird
  nicht mehr ausgeliefert). Das Aufräumen (§9.1) löscht sie nach einer Stunde.
- Hochladen schickt die Teile nacheinander (Herunterladen ist parallel).
- *Review 7*: Eine verworfene wartende Version (12 Fehlversuche ohne Fortschritt, Knoten voll, Kontingent) bleibt auf
  diesem Host abgelehnt, auch wenn ihre Dateien später auftauchen – der Owner veröffentlicht eine neue Version. Das
  ist bewusst streng (kein Wiederholungs-Sturm), kostet aber Verfügbarkeit, wenn alle Quellen über eine Stunde aus
  waren.
- *Review 7*: Fehlt eine Blob-Datei (z. B. von Hand gelöscht), antwortet der Host `503` – ein einzelner Lesefehler ist
  kein Beweis für Verlust. Fehlt sie dauerhaft, erkennt das Aufräumen (§9.1) das und holt sie neu.
- *Review 7*: Die Mindestrate gilt nur für Ströme. Kleine Antworten (≤ 1 MiB) an einen Leser, der nicht liest, halten
  eine Verbindung, bis die Verbindungs-Grenzen greifen (32 je Adresse, 1.024 je Knoten; hinter einem vertrauten Proxy
  nur die Knoten-Grenze).
- *Review 7*: Die vorige Version zählt im Kontingent mit: Wer eine App mit lauter neuen Dateien aktualisiert, braucht
  Platz für aktuelle + vorige + neue Version.
- Daten-Werkzeuge und Server-Code: Stufe 2 (§6).

### 9.1 Aufräumen der Blob-Dateien (15.12.2026)
Jeder Knoten prüft im Hintergrund, ob Datenbank und Ordner `blobs/` zusammenpassen. Standard: ein Schritt je Minute
(`NodeConfig::blob_check`), unabhängig vom Netz.
- **Fehlende Dateien**: Je Schritt höchstens 256 Blobs mit vorhandenen Teilen (der Reihe nach, danach von vorn). Fehlt
  die Datei unter beiden Namen (fertig und `.part`), merkt sich der Knoten das. Fehlt sie bei einer späteren Prüfung
  noch, mindestens 10 Minuten nach der ersten, gelten alle Teile als nicht mehr vorhanden: `have` leer, `present` 0,
  nicht fertig. Eine gehostete App holt sie dann über die Reparatur (§4) von den anderen Hosts neu. Andere Fehler
  (gesperrt, keine Rechte) beweisen nichts und ändern nichts. Gemerkt werden höchstens 4.096 Blobs; eine wieder da
  seiende Datei wird vergessen.
- **Verwaiste Dateien**: Je Schritt ein Unterordner (`00` … `ff`, der Reihe nach), darin höchstens 4.096 Einträge.
  Eine Datei namens `<64 hex>` oder `<64 hex>.part`, zu der es keine Zeile gibt und die seit mindestens einer Stunde
  nicht geändert wurde, wird gelöscht (beide Namen). Andere Namen und Ordner bleiben unberührt. Die Stunde schützt
  einen Blob, der gerade wieder angelegt und geschrieben wird.
- Ganzer Durchlauf: 256 Schritte für die Unterordner (gut 4 Stunden); bei wenigen Blobs ist jeder Blob jede Minute
  dran.
- Grenzen: Eine Datei, die nur dieser Knoten hatte (eigener Upload ohne zweiten Host), kommt nicht wieder; sie war
  schon vorher verloren. Eine verwaiste Datei belegt bis zu gut 4 Stunden lang Platz, bevor ihr Unterordner dran ist.

## 10. Apps löschen (Phase 8, ADR 0028)
- **Rückzug** = Log-Eintrag der Art `retire` (06 §3): `{"app","owner","card","owner_card"}` (Karten wie im Manifest),
  unterschrieben von **App-Schlüssel und Owner** (`sigs`), Laufzeit mindestens 1 Jahr und höchstens 1 Jahr + 1 Tag.
  Angenommen nur, wenn der Owner Mitglied ist, keiner der beiden gesperrt ist und die App noch nicht zurückgezogen ist.
  Er zählt im Topf der Namen (06, Review 9), höchstens 100.000 gelten gleichzeitig (darüber `429`, fail closed).
- **Wirkung**, solange er gilt (`NetState::is_retired`):
  - Jede Version der App ist ungültig (`check_standing`): Hosts nehmen keine an, die gehostete hört in ihrer nächsten
    Runde auf und gibt die Blobs frei (wie bei einer Sperre), der Leser liefert nichts mehr aus, `/v4/app/publish`
    lehnt ab (`403`).
  - Alle Namen, die auf die App zeigen, enden (wie widerrufen: frei, mit Untergrenze gegen alte Aussagen); neue Namen
    für sie werden abgelehnt.
  - Nicht widerrufbar (nur der Hauptschlüssel), bleibt auch bei `revoke identity … cascade` des Owners.
- **Kommandozeile**: `bridge-node app delete --data <ordner> --app <id> [--node <adresse>]` – unterschreibt mit
  `apps/<id>.json` und `owner-key.json`, gibt den Rückzug an den Owner-Knoten, wartet, bis er gilt, und löscht dann den
  App-Schlüssel.
- **BridgeControll**: „Löschen“ bei eigenen Apps (Rückfrage mit Name und Adresse; „kann nicht rückgängig gemacht
  werden“), dahinter dieselbe Funktion.

## 11. Websites von Mitgliedern (Teil 47 Ziel 2, ADR 0037)
Paddy (09.12.2026): **Jeder Knoten**, nicht nur der Owner, lädt eigene Websites und Apps hoch, wählt Mithosts und fragt
andere Knoten an. Mitglieder veröffentlichen im Netz ab Stufe 1 (Standard), öffentlich wie bisher ab Stufe 2; ohne
Rückfrage hosten nur die eigenen Knoten. Gebaut in drei Schritten: **2a** Betreiber-Schlüssel und Hochladen (§11.1–11.5),
**2b** Mithost-Anfragen (§11.6), **2c** App-API über den Leser (§11.7).

### 11.1 Betreiber-Schlüssel und Log-Art `keeper`
- Der Mensch hinter einem PC hat je Netz einen **Mitglieds-Schlüssel** (Rolle `client`, Datei `owner-key.json` im
  Ordner des Knotens wie bisher, §8). Er ist **Inhaber** der Apps und Namen, die dieser PC veröffentlicht.
- Mehrere Knoten desselben Netzes auf einem PC nutzen **denselben** Schlüssel: BridgeControll legt ihn vor dem Start
  in den Ordner jedes Knotens – den vorhandenen des Owner-Knotens, sonst den des ältesten Knotens dieses Netzes, sonst
  einen neuen. Ein vorhandener Schlüssel wird nie überschrieben.
- Jeder Knoten trägt diesen Schlüssel als seinen **Betreiber** ins Log ein (Log-Art `keeper`, 06 §3):
  `{"node":"<knoten-id>","keeper":"<mitglieds-id>","node_card":<karte des knotens>,"card":<karte des betreibers>}`,
  unterschrieben von **Knoten und Betreiber** (`sigs`) – kein Knoten kann eine fremde Identität als Betreiber
  eintragen. Regeln (Zustand, 06 §6):
  - gültig nur, wenn der Knoten eine Stufe hat (Mitglied oder Siegel) und keiner der beiden gesperrt ist; nicht in
    **geschlossenen** Netzen (dort nimmt nur ein Admin auf); Laufzeit höchstens 1 Jahr;
  - je Knoten gilt der neueste Eintrag (er ersetzt den vorigen, auch mit anderem Betreiber); je Betreiber höchstens
    **16 Knoten**; je Knoten höchstens **4 Einträge am Tag**; alle Einträge zusammen höchstens `limits.members`, und sie
    zählen zum Topf der Namens-Einträge (06 §5), damit sie den allgemeinen Topf nicht aufbrauchen;
  - **Wirkung**: Der Betreiber ist Mitglied, solange einer seiner Einträge gilt und dessen Knoten eine Stufe hat, und
    hat die Stufe seines besten Knotens, **höchstens 2** (Stufe 3 für Menschen gibt nur ein Siegel des Owners). Eine
    Stufe kommt nur über einen Schritt: die Stufe eines Knotens zählt nie über einen Betreiber-Eintrag.
  - Widerruf durch Knoten, Betreiber oder Admin mit `members`; Widerruf oder Sperre von Knoten oder Betreiber beendet
    die Wirkung sofort.
- **Der Knoten trägt sich selbst ein**: Liegt `owner-key.json` in seinem Datenordner, prüft er alle 10 s, ob ein
  Eintrag mit genau diesem Schlüssel gilt (noch mindestens 60 Tage). Sonst unterschreibt er einen neuen (1 Jahr) und
  reicht ihn ein – als Log-Führer selbst, als Empfänger beim Log-Führer, sonst über einen Empfänger:
  `POST /v4/node/keeper` mit `rq` des Knotens (`op:"keeper"`, `body:{"statement":…}`); der Empfänger prüft
  Anfrage und Eintrag wie der Log-Führer und gibt ihn weiter. Nach einem Versuch wartet der Knoten 5 Minuten.
- **Ein Mitglieds-Schlüssel je Netz und PC**: BridgeControll legt vor dem Start eines Knotens `owner-key.json` in seinen
  Ordner, falls dort keiner liegt – den des Owner-Knotens dieses Netzes auf diesem PC, sonst den des ältesten Knotens
  dieses Netzes hier, sonst einen neuen. Ein vorhandener Schlüssel wird nie ersetzt. So hosten alle Knoten eines PCs in
  einem Netz die Websites derselben Person. Das Netz eines Ordners erkennt BridgeControll am Admin-Schlüssel, am
  Beitrittslink oder – bei längst beigetretenen Knoten, deren Link schon gelöscht ist – an der Datenbank des Knotens.

### 11.2 Hochladen beim eigenen Knoten
- Anmelden geht sonst nur an Empfängern (06 §8). Neu: Ein Knoten nimmt die Anmeldung **seines eigenen Betreibers**
  (gültiger `keeper`-Eintrag) auch an, wenn er kein Empfänger ist. Diese Sitzung dient **nur** dem Hochladen
  (`/v4/blob/begin`, `/v4/blob/chunk`) und Veröffentlichen (`/v4/app/publish`); `home` wird dort nicht gespeichert,
  alles andere antwortet `403`.
- Der eigene Knoten hostet: Er braucht ein Siegel mit `web` (Stufe ≥ 1) – vom Wächter (Beitritt mit „Host apps“, Proben)
  oder vom Owner.

### 11.3 Regeln des Owners, Schutz
- `apps.min_level` (06 §4) gilt für Mitglieder wie für alle. **Neue Netze** aus BridgeControll bekommen `min_level: 1`;
  ältere behalten ihren Wert (ohne das Feld: 0). Im Owner-Dashboard unter den Websites: „Members put up their own
  websites from level N“ mit Knöpfen für die anderen Stufen **0, 1 und 2** (`POST /api/nodes/<owner>/apps-min-level`
  `{"level"}`, Bestätigung der Systemschicht, neue Manifest-Version mit dem Admin-Schlüssel wie beim Meldeweg;
  `apps.public_level` bleibt). Höher stellen stoppt die Websites der Inhaber darunter sofort bei allen Hosts (§4
  „Aufhören“); sie kommen mit einer neuen Version zurück, sobald die Stufe reicht. Stufe 3 bietet BridgeControll nicht an: Ein Betreiber bekommt von seinem Knoten höchstens
  Stufe 2, Stufe 3 beendete also alle Mitglieds-Websites, und der Mitglieds-Schlüssel des Owners bräuchte ein Siegel der
  Stufe 3 (Mehr-Augen). Wer das will, setzt es mit der Kommandozeile.
- Besucher aus dem Internet sehen wie bisher nur Websites von Inhabern ab Stufe 2 (docs/11 §5) – bei Mitgliedern also,
  wenn ihr Knoten Stufe 2 hat.
- Der Owner sperrt Mitglieds-Websites mit „Block“ (Sperre der App, umkehrbar); löschen (`retire`) kann nur der Inhaber.
- Die Ordner-Prüfung von §8a (keine Schlüsseldateien, nicht im App-Ordner von BridgeControll) gilt für alle.

### 11.4 BridgeControll: „Your websites“ im Dashboard eines Mitglieds-Knotens
- Liste der eigenen Apps (Schlüssel im Ordner dieses Knotens) mit „New version“, „View“, „Delete“, bei Vorlagen „Edit“
  und „Entries“; Knöpfe „Upload website“ und „Website from template“ (dieselben Dialoge wie beim Owner).
- Darüber der Stand und, wenn Hochladen noch nicht geht, der Grund (in dieser Reihenfolge): geschlossenes Netz, kein
  Mitglieds-Schlüssel im Ordner, der Knoten selbst hat keine Stufe (beigetreten ohne „Host apps“ und nicht gesiegelt –
  nur Proben-Knoten treten als Mitglied bei), Betreiber-Eintrag noch nicht im Log, Stufe unter der Regel des Netzes,
  kein `web`-Siegel des Knotens.
- **Hochladen**: Ordner prüfen (§8a), App-Schlüssel im Ordner dieses Knotens, Betreiber meldet sich am eigenen Knoten
  an, Hosts = dieser Knoten (neue Version: die bisherigen Hosts).
- **Löschen**: `retire` (App-Schlüssel + Betreiber), eingereicht über einen Empfänger: `POST /v4/names/submit` nimmt
  dafür auch den Rückzug einer **eigenen** App (Inhaber = angemeldetes Mitglied).
- **Einträge** der Vorlagen: `POST /v4/admin/app-entries` und `/v4/admin/app-entry-remove` nehmen auch Anfragen des
  **Inhabers** genau dieser App an (unterschrieben mit seinem Schlüssel, Karte aus der gehosteten Version).
- Was noch fehlt, prüft BridgeControll **vor** dem Anlegen eines App-Schlüssels (ein abgewiesener Versuch hinterlässt
  nichts); eine Adresse beim Hochladen wird abgewiesen.
- Namen („Address“), Mithosts und „Public“ für Mitglieder: Schritt 2b-2 (§11.6).

### 11.5 Abnahme (Schritt 2a)
- `bridge-net`: Feldprüfung, beide Signaturen, ein Eintrag je Knoten, höchstens 16 je Betreiber, geschlossene Netze,
  Sperre und Widerruf von Knoten und Betreiber, Stufe höchstens 2 und höchstens die des Knotens, kein zweiter Schritt,
  Abspielen ergibt denselben Zustand.
- Knoten (e2e): Ein Mitglied tritt per Einladung bei; sein Knoten trägt den Betreiber selbst ein; der Betreiber meldet
  sich am eigenen Knoten (kein Empfänger) an, lädt hoch und veröffentlicht; die Website wird ausgeliefert; löschen über
  einen Empfänger. Angriffe: ein fremder Schlüssel meldet sich am Nicht-Empfänger an (`403`); die Betreiber-Sitzung für
  `send`/`poll` (`403`); ein Eintrag mit fremdem Betreiber ohne dessen Unterschrift; gesperrter Knoten → Betreiber kein
  Mitglied mehr; `min_level` über der Stufe; Rückzug fremder Apps über `names/submit`; Einträge fremder Apps.
- BridgeControll: Mitglied lädt hoch, Vorlage, neue Version, Einträge, Löschen; nur eigene Apps; Owner-Schalter.

### 11.6 Mithosten nur mit Zustimmung (Schritt 2b, ADR 0038)
Paddys Antwort 3 (09.12.2026): Ohne Rückfrage hosten nur die **eigenen Knoten**; alle anderen – auch der Netz-Owner –
fragen an, der Host nimmt an oder lehnt ab und kann jederzeit austreten. Gebaut in zwei Teilen: **2b-1** Zustimmung
im Knoten, Anfragen und Status je Host in BridgeControll; **2b-2** Hosts, Adressen und „Public“ für Mitglieder (unten).

**Regel (Knoten).** Ein Knoten nimmt eine gültige Version einer App, die **er noch nicht hostet** und die ihn als Host
nennt (Angebot `/v4/node/app`, Abgabe `/v4/app/publish`), nur an, wenn
1. ihr Inhaber der **Mitglieds-Schlüssel im Ordner dieses Knotens** ist (`owner-key.json`, §11.1 – alle Knoten eines
   PCs in einem Netz haben denselben, das sind die „eigenen Knoten“), oder
2. der Knoten dieser App für **diesen Inhaber** zugestimmt hat (`accepted`, 1 Jahr), oder
3. der Knoten mit `--host-apps anyone` läuft (Vorab-Zustimmung für alles, z. B. ein Dauer-Host; Standard `asked`).

Was er schon hostet (bei der Umstellung und danach), gilt als angenommen: neue Versionen nimmt er wie bisher, auch
über `/v4/app/update`. Hört er auf (§4 „Aufhören“), braucht eine spätere Version wieder 1., 2. oder 3.

**Anfrage.** Sonst merkt er die Version als **Anfrage** (`asked`; je App die neueste, ersetzt eine ältere) und
antwortet `403 ASKED`; der anbietende Host pausiert wie nach jeder Ablehnung (§5). Eine Anfrage gilt 30 Tage, höchstens
bis zum Ablauf der Version. Grenzen: höchstens **4 offene Anfragen je Inhaber** und **32 je Knoten** (darüber
`403 ASK_FULL`, nichts gespeichert); abgelehnte Apps (`declined`, 90 Tage) antworten `403 DECLINED` ohne Speichern;
alle Einträge zusammen höchstens 4.096 – ist die Tabelle voll, wird der älteste entschiedene vergessen. Eine Anfrage
kostet den Host nur den Datenbankeintrag (die Aussage, ≤ 960 KiB): keine Dateien, kein Kontingent, bis er annimmt.
Eine Version eines anderen Inhabers als in der Zustimmung ist eine neue Anfrage.

**Annehmen, Ablehnen, Austreten.** `POST /v4/admin/hosting` `{"app","do":"accept"|"decline"|"leave"}`, unterschrieben
mit dem **Knoten-Schlüssel** (`op:"hosting"`, an diesen Knoten, frisch, einmal) – also nur von dem, der den Ordner des
Knotens hat (BridgeControll auf diesem PC). Antwort `{"ok":true,"state":"accepted"|"declined","active"?}`.
- `accept`: nur eine offene Anfrage. Die Zustimmung wird gemerkt, dann nimmt der Knoten die gemerkte Version wie ein
  Angebot (voll prüfen, reservieren, Dateien von den anderen Hosts holen). Scheitert das (Version abgelaufen,
  Kontingent, Inhaber nicht mehr berechtigt), kommt der Fehler zurück, die Zustimmung bleibt.
- `decline`: nur eine offene Anfrage → `declined`, die Aussage wird gelöscht.
- `leave`: nur eine App, die hier gehostet wird und **nicht** dem eigenen Betreiber gehört (eigene Apps: Hosts ändern
  oder löschen) → sofort aufhören wie §4 (Rang bleibt, kein Rückfall auf alte Versionen), `declined`.
- Unbekannte App oder falscher Zustand → `404`/`409 STATE`; fremder Unterzeichner → `403`; Wiederholung → `409 REPLAY`.

**Status je Host.** `POST /v4/app/host-state` `{"app"}` (alle, Lese-Grenze) → `{"state":"serving"|"fetching"|"asked"|
"declined"|"none"}`. Der Knoten des Inhabers fragt die Hosts seiner neuesten Version: `POST /v4/admin/app-host-states`
`{"app"}` (Knoten-Schlüssel, `op:"app-host-states"`, nur Apps, die er hostet) → `{"hosts":[{"id","state"}]}`; ein
Host, der nicht in 5 s antwortet, ist `"unreachable"` (alle zugleich, höchstens 64).

**BridgeControll (2b-1).**
- In **jedem** Knoten-Dashboard (Owner und Mitglied) der Abschnitt **„Hosting requests“**, wenn es welche gibt: je
  Anfrage Name, Inhaber (kurz, Stufe), Version, Größe, „Accept“ und „Decline“ (Bestätigung der Systemschicht, sie nennt
  Größe und Inhaber). Darunter **„Websites you host for others“**: Apps fremder Inhaber, die der Knoten hostet, mit
  „Leave“ (Bestätigung). Die Listen liest BridgeControll aus der Datenbank des Knotens (wie die gehosteten Apps), die
  Entscheidung geht an den laufenden Knoten (`POST /api/nodes/<id>/hosting` `{"app","do"}`).
- Der **Hosts-Dialog** zeigt je gewähltem Host den Stand: „serving“, „fetching“, „asked“, „declined“, „not reachable“
  (`POST /api/nodes/<id>/app-host-states` `{"app"}`). Er sagt, dass andere PCs erst zustimmen müssen.

**Schritt 2b-2: Hosts, Adresse und „Public“ für Mitglieds-Websites (gebaut 10.12.2026).** Paddy (10.12.): Websites eines
Mitglieds waren nur im Netz zu sehen – kein Mithosten, keine Adresse, nichts öffentlich, beim Owner nirgends sichtbar.
- **Hosts.** Im Mitglieds-Dashboard je ausgelieferter Website „Hosts“ – derselbe Dialog wie beim Owner. Wählbar sind
  der eigene Knoten (bleibt immer Host) und jeder Knoten mit `web`-Siegel im Netz, wie dieser PC den Netz-Zustand
  sieht (höchstens 64, Name aus seiner Karte). `POST /api/nodes/<id>/app-hosts` gilt auch am Knoten eines Mitglieds:
  der App-Schlüssel liegt im Ordner, der eigene Knoten bleibt Host, jeder andere braucht `web`; die neue Version geht
  wie `bridge-node app hosts` in einem Mitglieds-Ordner über den eigenen Knoten. Knoten anderer PCs – auch der
  Owner-Knoten – bekommen eine Anfrage (oben); der Dialog zeigt den Stand je Host.
- **Adresse.** Beim Hochladen („Address“) und später je Website ohne Adresse („Address“). `POST
  /api/nodes/<id>/name-register` nimmt am Knoten eines Mitglieds nur `target: "app"` mit einer App aus dem eigenen
  Ordner. Der Mitglieds-Schlüssel unterschreibt mit dem App-Schlüssel und reicht die Anmeldung an einen Empfänger des
  Netzes (Sitzung des Mitglieds-Schlüssels, `/v4/names/submit`, wie `bridge-node name register` in einem
  Mitglieds-Ordner). Es gelten die Namensregeln (docs/08: `names.min_level`, Kontingent je Stufe, reservierte Wörter).
- **„Public“.** Je Website ein Link „Public“ (`…/web/<name>/`, mit Bridge Login), wenn alles gilt: sie hat eine
  Adresse, ihr Inhaber hat Stufe ≥ 2 in einem Netz ohne 18+ (`public_owner`, docs/11 §4; Paddy 10.12.: bleibt so), und
  es gibt einen Eingang: der eigene Knoten, wenn er öffentlich ist und seine Websites zeigen darf (docs/11 §22.1),
  sonst der erste Website-Eingang (Siegel Stufe 3) mit öffentlicher Adresse (`https://`) in seiner Karte. Sonst nennt
  die Zeile den Grund: keine Adresse, Inhaber unter Stufe 2 (der Owner siegelt den Knoten mit Stufe 2), Netz mit 18+
  oder kein öffentlicher Eingang.
- **Beim Owner** (Paddy 10.12.): Websites von Mitgliedern stehen unter „Names“ und „Websites in the network“ (§11.8),
  sobald sie eine Adresse haben, und unter „Websites“, wenn der Owner-Knoten mithostet. Ohne Adresse bleiben sie privat zwischen Mitglied und seinen Hosts
  – kein eigener Log-Eintrag dafür.
- **Abnahme (2b-2).** BridgeControll, zwei PCs: das Mitglied wählt den Owner-Knoten als Host → Anfrage dort, Annehmen
  → ausgeliefert, Status „serving“; das Mitglied meldet eine Adresse an → sie löst auf und steht im Owner-Dashboard
  unter „Names“; „Public“-Grund bei Stufe 1 „level“. Angriffe: Hosts einer App ohne Schlüssel im Ordner, ein Host
  ohne `web`, der eigene Knoten abgewählt, Adresse für eine fremde App, Ziel `node`/`member` am Mitglieds-Knoten.

**Abnahme (2b-1).**
- `bridge-store`: Anfrage speichern/ersetzen, Grenzen je Inhaber und Knoten, Ablauf, Entscheidungen, volle Tabelle.
- Knoten (e2e): fremde App → `asked`, Host-Status `asked`, kein Hosten; Ablehnen → `declined`, weitere Angebote
  `DECLINED`; Annehmen → der Host holt die Dateien und liefert aus; Austreten → hört auf, `declined`; eigene Knoten
  (gleicher Mitglieds-Schlüssel im Ordner) ohne Rückfrage; `--host-apps anyone`; schon gehostete Apps bleiben.
  Angriffe: `hosting` mit fremdem Schlüssel, Wiederholung, für einen anderen Knoten; Annehmen ohne Anfrage; Austreten
  einer eigenen App; mehr als 4 Anfragen eines Inhabers.
- BridgeControll: Anfrage erscheint beim Mitglieds-Knoten, Annehmen → die Website des Owners wird dort ausgeliefert,
  Hosts-Dialog-Status, Austreten.

### 11.7 App-API über den Leser (Schritt 2c, gebaut 14.12.2026)
- Der Leser reicht `POST /app/<id>/api/…` an einen Host der aktuellen Version weiter, damit Vorlagen mit Einträgen
  (Gästebuch & Co.) auch im Bridge-Browser, unter „View“ und auf einem Eingang gehen, der die Website nur liest. Regeln,
  Grenzen und Vertrauen: docs/08 §8 Punkt 6 (ADR 0018 Nachtrag 2).

### 11.8 Übersicht beim Owner: Websites des Netzes, Namen der Mitglieder (Schritt 2d, gebaut 10.12.2026)
Paddy (10.12.): im Owner-Dashboard alle Websites sehen, ohne dass die Seite bei vielen voll wird; bei „Members“ stand
nur „Member“ statt eines Namens.
- **„Websites in the network“** (Owner-Dashboard, unter „Websites“): alle Websites mit Adresse – die Namen im Log mit
  Ziel `app` (Paddy 10.12.: Übersicht nur über Adressen, Websites ohne Adresse bleiben privat). `GET
  /api/nodes/<owner>/net-sites?q=&after=&public=1`: höchstens **20 je Seite**, nach Name sortiert, `after` = letzter
  Name der vorigen Seite (`next` in der Antwort, sonst `null`); höchstens 5.000 Namen je Anfrage durchsucht. `q`
  (höchstens 64 Zeichen, ohne Groß/klein) findet Name, Beschreibung, Schlagworte, Inhaber-ID und Inhaber-Name;
  `public=1` nur Websites, die Besucher aus dem Internet sehen dürfen (Inhaber ab Stufe 2 in einem Netz ohne 18+,
  docs/11 §4).
- Je Website: Adresse, Beschreibung, Inhaber (Name wie unten, Stufe), Zahl der Hosts aus der Anmeldung, Stand
  („Public“ / „Network only“ / gesperrt / löst nicht auf mit Grund), ob der Owner-Knoten sie hostet; „View“ (Leser
  dieses PCs), „Public“ (öffentliche Adresse des Owner-Knotens + `/web/<name>/`, wenn er öffentlich ist), „Block“
  (Sperre wie bei „Websites“).
- **Namen der Mitglieder** (Owner-Dashboard „Members“ und die Inhaber oben): eine Adresse der Person (Name mit Ziel
  `member`), sonst der Name ihrer Karte – zuerst die Karte im Siegel (Log), dann die Karten, die der Knoten kennt –,
  sonst bei einem Betreiber-Schlüssel (§11.1) „Operator of <Knoten>“: die Namen der Knoten, die er betreibt (höchstens
  4). Betreiber-Schlüssel sind Mitglieder über ihren Knoten und stehen deshalb mit in der Liste (die gesiegelten
  Knoten, die dieser PC kennt). Die Suche bei „Members“ findet auch diese Namen.
- Abnahme: BridgeControll, zwei PCs – die Website eines Mitglieds mit Adresse steht beim Owner in der Liste (Suche,
  Filter, Seiten), ohne Adresse nicht; der Betreiber-Schlüssel des Mitglieds heißt „Operator of <Knoten>“. Angriffe:
  zu lange Suche, kaputtes `after`, falsche Werte für `public`, ein Mitglieds-Knoten fragt die Liste ab.
