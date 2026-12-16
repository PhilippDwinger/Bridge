# 11 – Phase 7: Öffentlich, Bridge-3-Server im Netz, Bridge Login

Stand: 13.11.2026 – mit Paddy im Chat besprochen und freigegeben („Mach jetzt weiter“). Entscheidungen: ADR 0025 (das
Tor: öffentlich über einen Tailscale-Port), ADR 0026 (Bridge-3-Server statt eigener Realms).

Ziel: Bridge 4 wird **öffentlich** – Websites, Apps und Knoten eines Netzes sind aus dem Internet erreichbar, mehrere
Netze teilen sich **einen** Tailscale-Port. Ein Netz kann **Bridge-3-Server** enthalten (Realms, Topics, Commands,
Friends wie bisher). Websites bekommen später ein **Bridge Login** mit Konten.

## 0. Grundsätze (von Paddy)
- **Kostenlos, ohne Abos**: Bridge läuft auf eigenen PCs; erreichbar über Tailscale (kostenlos). Keine fremden
  Cloud-Dienste (kein Supabase o. Ä.) – „ich will das selber haben“. Eine eigene Domain kommt höchstens **optional**
  ganz am Ende.
- **Bridge 4 hat keine eigenen Realms**: Bridge 4 ist „riesiger“ und kann viele Bridge-3-Server enthalten; die Dinge
  aus Bridge 3 (Realms, Topics, Commands …) macht man in diesen Servern.
- **Das Netz nutzt sich selbst**: Ein Feature, das Rückhalt braucht (z. B. Konten), wird erst freigeschaltet, wenn das
  Netz die passenden Knoten hat. Fehlen sie, ist das Netz dafür „nicht stark genug“.
- **Bridge gibt Werkzeuge, die App entscheidet**: z. B. wo eine App speichert (lokal auf ihrem Knoten oder im
  Bridge-Speicher) – das legt das Programm selbst fest.
- **Lange Adressen sind egal** – dafür gibt es den Bridge-Browser.

## 1. Überblick

| Schritt | Was | Wo |
|---|---|---|
| 1 | **Öffentlich**: das Tor (ein lokaler Eingang für alle Netze), Knopf „Öffentlich machen“ mit Tailscale Funnel, öffentliche Websites mit Hülle und Startseite, Not-Aus | `crates/bridge-gate`, `bridge-node` (Leser `public`, `/`, `/web/`), BridgeControll v2 |
| 2 | **BridgeControll 3** legt Server unter `/bridge3/<id>` ab (ältere Server: „Pfad umstellen“) | Ordner `BridgeControll` (Bridge 3) |
| 3 | **Bridge-3-Server im Netz**: echte Bridge-3-Server, von BridgeControll v2 gestartet, unter `/bridge4/<netz>/bridge3/<id>/` | BridgeControll v2, Tor, Netz-Eintrag |
| 4 | **Was kann mein Netz?** (Fähigkeiten-Ampel) und **Bridge Login** (Konten mit Passkeys auf den Speicher-Knoten, Nutzer-ID pro App) | `bridge-core::webauthn`, `bridge-net`, Knoten, Hülle, BridgeControll v2 |

## 2. Adressen

Alles auf **einem** Funnel-Port (Standard 443, wählbar 8443 oder 10000 – mehr bietet Tailscale nicht):

| Adresse | Was |
|---|---|
| `https://<gerät>.<tailnet>.ts.net/bridge4/<netz>/` | Startseite des Netzes: Name, Meldeweg, öffentliche Websites |
| `…/bridge4/<netz>/web/<name>/` | Website `<name>` in der **Hülle** (Leiste mit Netz, Name, „Melden“) |
| `…/bridge4/<netz>/app/<app-id>/…` | die App selbst (sandboxed, wie bisher `/app/<id>/` am Knoten) |
| `…/bridge4/<netz>/v4/…` | der Knoten (Protokoll v4: Beitritt, SDKs, andere Knoten) |
| `…/bridge4/<netz>/bridge3/<id>/` | Bridge-3-Server im Netz (Schritt 3) |
| `…/bridge3/<id>/` | Bridge-3-Server aus BridgeControll 3 (Schritt 2) |

- **`<netz>`** (Netz-Schlüssel): der **Kurzname** des Netzes beim Veröffentlichen (z. B. `testnetz`), ohne Kurzname
  die Netz-ID in Kleinbuchstaben. Er bleibt danach fest (Adressen sollen sich nicht ändern, auch wenn der Kurzname
  später wechselt), ist auf dem PC eindeutig und nie `bridge3` oder `bridge4`.
- Die öffentliche Adresse eines Knotens ist `https://<gerät>.<tailnet>.ts.net[:<port>]/bridge4/<netz>` (ohne `:443`).
- Der **erste** öffentliche Knoten eines Netzes auf einem PC bekommt `/bridge4/<netz>`, **jeder weitere**
  `/bridge4/<netz>/<knoten>` (*Teil 38*, §19.4). Bis Teil 38 war pro Netz und PC nur ein Knoten öffentlich.

## 3. Das Tor (Schritt 1, ADR 0025)

Ein eigener Prozess `bridgecontroll gate` (Abteil `crates/bridge-gate`), gestartet und überwacht von BridgeControll
v2 wie die Knoten (Watchdog). Er hält **keine Schlüssel**, kennt keine Sitzungen der Oberfläche und spricht nur mit
den Knoten-Ports dieses PCs auf `127.0.0.1`.

- **Lauscht** nur auf `127.0.0.1:<port>` (ab 7390). Tailscale Funnel leitet `/bridge4` dorthin – **ein** Eintrag für
  alle Netze; ein neues Netz braucht keine Tailscale-Änderung.
- **Routen** aus einer Datei, die BridgeControll schreibt (`gate/routes.json`, nur für den Besitzer lesbar):
  `{"routes":[{"key":"testnetz","port":7401,"web":true}]}` – höchstens 64 Routen, `port` nur `1024–65535`.
  Bei einer Änderung startet BridgeControll das Tor neu (Long-Polls der Clients verbinden sich von selbst neu).
- **Pfad**: höchstens 2.048 Zeichen; nur `/`, `A–Z a–z 0–9 - . _ ~ ! $ & ' ( ) * + , ; = : @ %` und gültige
  `%XX`; abgelehnt werden `.`/`..`-Segmente (auch kodiert), `//`, `%2F`/`%5C` (kodierte Schrägstriche), `%00`.
  Ein führendes `/bridge4` wird entfernt, falls Tailscale es nicht schon abgeschnitten hat (beides funktioniert).
  - `/` → kleine Seite „Bridge 4“ ohne Liste (fremde Netze dieses PCs werden nicht verraten).
  - `/<netz>` → `308` auf `<netz>/` (relativ – funktioniert mit und ohne abgeschnittenes `/bridge4`).
  - *Teil 38* (§19.4): Eine Route darf auch `<netz>/<knoten>` heißen (weitere Knoten desselben Netzes). `/<netz>/<seg>/…`
    geht an die Route `<netz>/<seg>`, wenn es sie gibt, sonst an `<netz>`; `/<netz>/<seg>` → `308` auf `<seg>/`.
    `<knoten>` ist nie ein Pfad des Knotens oder des Tors (reservierte Namen, `bridge_gate::route::RESERVED`).
  - `/<netz>/<rest>` → an `http://127.0.0.1:<port>/<rest>` (Abfrage `?…` bleibt). Unbekanntes Netz → `404`.
  - **Not-Aus** (`"web": false`): `/<netz>/`, `/<netz>/web/…`, `/<netz>/app/…` → `503` „The websites of this network are
    not public right now“; `/<netz>/v4/…` bleibt (das Protokoll ist signiert und verschlüsselt, Mitglieder
    unterwegs brauchen es).
- **Methoden**: `GET`, `POST`, `OPTIONS`; sonst `405`. Keine Anfragen in absoluter Form (`GET http://…`).
- **Kopfzeilen**: Hop-by-Hop-Köpfe (`Connection`, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`,
  `Upgrade`) und `Forwarded`, `X-Forwarded-*`, `X-Real-IP` werden **nie** weitergegeben. Das Tor setzt selbst
  `X-Forwarded-For: <client>`, `X-Forwarded-Proto: https`, `Host: 127.0.0.1:<port>`. `<client>` ist der letzte Eintrag
  von `X-Forwarded-For`, den Tailscale (vom vertrauten `127.0.0.1`) anhängt – sonst die Adresse des Aufrufers.
  Antworten gehen unverändert zurück (ohne Hop-by-Hop-Köpfe).
- **Grenzen**: höchstens 512 Verbindungen, 32 gleichzeitige Anfragen je Client-Adresse (IPv6: je /64), Kopfzeilen in
  10 s, höchstens 64 Köpfe und 16 KiB Kopf; Anfrage-Inhalt höchstens 4 MiB (der Knoten prüft genauer). Antworten
  werden gestreamt (App-Dateien, Long-Polls); die Zeitgrenzen der Antwort setzt der Knoten (docs/04 §7).
- Antworten des Tors selbst: kleine HTML-Seiten auf Deutsch, `no-store`, CSP `default-src 'none'; style-src
  'unsafe-inline'`, `frame-ancestors 'none'`, `nosniff`, kein Referrer.
- **Nie ein offener Proxy**: Ziele nur aus der Routen-Datei, nur `127.0.0.1`.
- *Teil 47* – **Ausweichen auf die Hosts einer Website** (§22, ADR 0036): Eine Route darf `sites` tragen – die Websites,
  die ihr Knoten hostet und Besuchern zeigen darf. Scheitert der Verbindungsaufbau zum Knoten einer Route, nimmt das
  Tor für `/web/<name>/…` und `/app/<id>/…` eine andere Route desselben Netzes, deren `sites` genau diese Website
  nennen, für `/login.js` eine mit irgendeiner Website. Sonst `502` wie bisher.

## 4. Knoten (Schritt 1)

- **Leser `public`** (`--reader public`, docs/08 §8): wie `local`, dazu **jeder** Aufrufer – auch über den vertrauten
  Proxy (das Tor). Nur für einen Knoten hinter dem Tor gedacht; der eigene Browser nutzt weiter den Loopback-Leser
  (`--reader-listen`). Der Leser holt und prüft Apps, die der Knoten nicht selbst hostet, genau wie für den eigenen
  Browser (Bann, Kennzeichnung, Ablauf, gültige Hosts), mit seinen Grenzen (LRU, Ströme je Adresse).
- **`GET /`** (nur wenn der Knoten ein Netz hat): Startseite – Netzname, Meldeweg, bis zu 100 öffentliche Websites
  (Namen der Art `app`, die jetzt auflösen, sichere Suche: kein 18+, Inhaber ab Stufe 2, Sperrlisten beachtet),
  sortiert, Links `web/<name>/`.
- **`GET /web/<name>/`**: die **Hülle** – eine HTML-Seite ohne Skripte: oben eine Leiste (Netzname, `<name>`, „Report a
  problem: <Meldeweg>“, Link „Only the page“), darunter die App im `<iframe sandbox="allow-scripts allow-forms
  allow-popups allow-downloads" src="../../app/<app-id>/">`. CSP `default-src 'none'; style-src 'unsafe-inline'; frame-src 'self'`,
  `frame-ancestors 'none'`. Name, der nicht (mehr) auflöst, nicht auf eine App zeigt oder 18+ ist → `404`-Seite.
  `/web/<name>` ohne `/` → `308` auf `<name>/`.
- Der Meldeweg wird HTML-kodiert; ein `mailto:`-Link nur bei einer einfachen E-Mail-Adresse, ein Link nur bei
  `https://…`.
- Beide Seiten: nur `GET`, `no-store`, keine Cookies, nichts aus Daten wird als HTML ausgeführt.
- **Besucher aus dem Internet** (Anfragen über den vertrauten Proxy, also über das Tor) bekommen Apps – Hülle,
  Startseite und `/app/…`, gehostet oder über den Leser – nur von Inhabern **ab Stufe 2** und nur in Netzen, die 18+
  verbieten (`NetState::public_owner`). Der eigene Browser (Loopback-Leser) sieht alles wie bisher.
- *Phase 8*: Websites zeigt den Besuchern aus dem Internet nur ein Knoten mit **Siegel Stufe 3** (§13).

## 5. BridgeControll v2 (Schritt 1)

- **„Öffentlich machen“** (im Owner-Dashboard – **nur der Owner** entscheidet, ob die Websites seines Netzes ins
  Internet gehen; ein Mitglieds-PC kann das in BridgeControll nicht):
  1. Prüfen: Owner-Knoten, läuft und kennt sein Netz; das Netz **verbietet 18+** (`adult: "forbidden"`) – Netze, die 18+
     erlauben, werden nie öffentlich (ADR 0018, JMStV). *(Bis Teil 38 auch: kein anderer Knoten dieses Netzes auf dem PC
     ist öffentlich – jetzt bekommt ein weiterer einen eigenen Pfad, §19.4.)*
  2. Tailscale fragen (`tailscale status --json`): läuft und angemeldet, `Self.DNSName` (ohne Punkt am Ende).
  3. Tor-Port vergeben (ab 7390), Routen schreiben, Tor (neu) starten.
  4. Falls noch nicht: `tailscale funnel --bg --https=<port> --set-path=/bridge4 http://127.0.0.1:<tor-port>`. Den Port
     wählt BridgeControll seit *Teil 38* selbst (§19.1); wählbar bleibt er unter „Advanced“.
  5. Knoten: Netz-Schlüssel festhalten, öffentliche Adresse setzen, Leser `public`, Loopback-Leser-Port; neu starten.
  6. **Eigener Owner-Knoten**: automatisch **neu siegeln** (gleiche Stufe und Dienste), damit das Netz die neue
     Adresse kennt.
- **„Websites aus“ / „Websites an“** (Not-Aus): nur die Route (`web`), sofort, ohne Knoten-Neustart (das Tor startet
  neu; offene Long-Polls verbinden sich von selbst wieder).
- Das Neu-Siegeln nimmt Stufe und Dienste aus dem **aktuellen Log des Knotens** (nicht aus dem Status-Zwischenspeicher)
  – ein Siegel mit `web` darf dabei nie verloren gehen, sonst hörten seine Apps auf.
- **„Nicht mehr öffentlich“**: Route weg, Adresse zurück auf lokal, Leser zurück auf die vorige Einstellung, Owner-Knoten
  neu siegeln; war es das letzte öffentliche Netz: `tailscale funnel --https=<port> --set-path=/bridge4 off` und Tor
  stoppen.
- **Nur eigene Tailscale-Einträge**: nie `tailscale serve reset`, nie ein anderer Pfad als `/bridge4` – Einträge von
  BridgeControll 3 oder von Hand bleiben unberührt. Programm: `BRIDGECONTROLL_TAILSCALE` (für Tests), sonst
  `C:\Program Files\Tailscale\tailscale.exe` (Windows, wenn vorhanden), sonst `tailscale` im Pfad; feste Argumente,
  keine Shell, Zeitgrenze 40 s; Fehlertexte (z. B. „Funnel ist im Tailnet nicht erlaubt“ mit Link) werden angezeigt –
  seit *Teil 38* auf Englisch mit dem Schritt, der hilft (§19.1).
- **Aufräumen** (jede Statusrunde): erlaubt das Netz inzwischen 18+ → Websites automatisch aus (Not-Aus) und Hinweis.
- **Einstellungen**: `public` in `bridgecontroll.json`: `{"gate_port":7390,"funnel_port":443,"funnel_on":true,
  "host":"pc.tail1234.ts.net"}`; pro Knoten `public_key` (Netz-Schlüssel) und `public_web`. Eine öffentliche Adresse
  von Hand (`public_url` ohne `public_key`) geht weiter wie bisher; solange ein Knoten über das Tor öffentlich ist, ist
  seine Adresse nicht von Hand änderbar.

## 6. Sicherheit (Schritt 1)

| Angriff | Abwehr |
|---|---|
| Alle Websites haben **dieselbe Herkunft** (`<gerät>.ts.net`) – eine böse Seite liest Cookies/Speicher einer anderen | Jede App läuft in einer eigenen undurchsichtigen Herkunft (CSP `sandbox` ohne `allow-same-origin`, docs/07 §5) – sie hat gar keine Cookies und keinen Speicher der Herkunft; die Hülle hat nur Bridges eigenes Login-Skript (§9.4). Login nur über Bridge, nie in der App. Das App-Zeichen gilt nur für seine App (Teil 36, docs/07 §5a): Die Hülle wählt die App aus ihrer eigenen Adresse und schickt das Zeichen nur an ihren `iframe`; der Host prüft die App bei jedem Aufruf. |
| Tor als **offener Proxy** | Ziele nur aus der Routen-Datei, nur `127.0.0.1`, nur bekannte Netz-Schlüssel |
| **Gefälschte Kopfzeilen** (`X-Forwarded-For`, `Host`) | werden entfernt und vom Tor neu gesetzt; der Knoten vertraut nur `127.0.0.1` und nur dem letzten Eintrag |
| **Pfad-Tricks** (`..`, kodierte `/`, `\`, Nullbytes) | im Tor abgelehnt, bevor geroutet wird; der Knoten prüft App-Pfade noch einmal (`check_path`) |
| **Überlast** durch Fremde | Grenzen im Tor (Verbindungen, je Adresse) und im Knoten (Wächter-Eimer, Ströme); Not-Aus ohne Neustart |
| **18+** öffentlich | Netze, die 18+ erlauben, werden nie öffentlich; erlaubt ein Netz es später, gehen die Websites automatisch aus |
| **Phishing** über öffentliche Seiten | Hülle zeigt immer Netz und Name und den Meldeweg; Startseite nur sichere Namen (Stufe ≥ 2) |
| Fremde Tailscale-Einträge kaputt machen | nur `/bridge4` auf dem eigenen Port, nie `reset` |
| Internet erreicht die Oberfläche oder Schlüssel | das Tor ist ein eigener Prozess ohne Schlüssel; die Oberfläche bleibt auf `127.0.0.1` mit Host-Prüfung |

Restrisiko: Was ein öffentlicher Knoten hostet, sieht die ganze Welt – der Owner ist dafür verantwortlich
(NUTZUNGSREGELN.md). Tailscale sieht die Verbindungen (TLS endet bei Tailscale auf dem eigenen PC, nicht bei Dritten).

## 7. Schritt 2: BridgeControll 3 auf `/bridge3/<id>` (gebaut 13.11.2026)
- Neue Server: Pfad `/bridge3/<id>` (bisher `/<id>`), Website `/bridge3/<id>/site` (`servers.json`:
  `"path_style": "bridge3"`). Server-IDs `bridge3` und `bridge4` sind gesperrt.
- **Ältere Server** behalten `/<id>` (ihre Adresse ist ihre Identität), bis Paddy beim Server **„Pfad umstellen“**
  klickt: alte Funnel-Einträge raus, Neustart mit `/bridge3/<id>` – laufende Spiele/Mods brechen so nicht ungefragt ab.
  Danach brauchen Clients die neue Adresse; vertraute Server müssen neu vertrauen.
- Weiterhin nur eigene Einträge, nie `reset`, nie `/bridge4`. Tests: `tests/test_bridgecontroll.py` (76 grün).
- Gilt erst nach `BUILD_EXE.bat` (die Bridge-3-BridgeControll läuft als gebaute Exe).

## 8. Schritt 3: Bridge-3-Server im Netz (ADR 0026)
- **Echter Bridge-3-Code** (Branch `bridge-3`, z. B. Paddys Ordner `Bridge`) mit Python des PCs – Realms, Topics,
  Commands, Friends, Express und alle Extensions funktionieren unverändert, nur die Adresse ist neu.
- **Einstellungen** (einmal pro PC, im Dashboard „Bridge-3-Server“): **Bridge-3-Ordner** (muss `main.py` und
  `bridge/server/base_path.py` enthalten) und **Python** (leer = automatisch: `<Ordner>\..\BridgeControll\.venv`,
  `<Ordner>\.venv`, dann `py -3` bzw. `python3`). Geprüft wird, ob dieses Python `fastapi`, `uvicorn`, `argon2`,
  `httpx` laden kann; sonst eine klare Meldung (`pip install -r requirements.txt`).
- **Server** (nur am Owner-Knoten eines Netzes – der Owner entscheidet): ID (`a-z 0-9 -`, 2–40, nicht `bridge3`,
  `bridge4` und nicht die Bridge-Pfade `admin, server, …`), Name, Admin-Passwort (mind. 8 Zeichen), Autostart. Port
  vergibt BridgeControll (ab 7801). Höchstens 32 Server pro PC.
- **Start**: BridgeControll schreibt sein eigenes kleines Startskript (`bridge3/runner.py` im App-Ordner) und startet
  `python runner.py` mit `BRIDGE_CODE_DIR`, `PORT`, `BRIDGE_PASSWORD`, `BRIDGE_PUBLIC_URL`, `BRIDGE_TRUST_PROXY=1`,
  `BRIDGE_TRUST_PROXY_IPS=127.0.0.1,::1`. Das Skript bindet **nur 127.0.0.1** (nicht wie `main.py` alle Adressen –
  aus dem Heimnetz kommt niemand am Tor vorbei) und stoppt sauber, wenn die Standard-Eingabe zugeht (Backup an
  vertraute Server). Watchdog wie bei den Knoten, Protokoll pro Server.
- **Adresse** (= Identität in Bridge 3): ist das Netz öffentlich `https://<gerät>.ts.net[:port]/bridge4/<netz>/bridge3/<id>`,
  sonst `http://127.0.0.1:<port>`. Wird das Netz öffentlich (oder nicht mehr), starten seine Bridge-3-Server mit der
  neuen Adresse neu – am besten das Netz zuerst öffentlich machen, dann Server anlegen.
- **Tor**: die Route des Netzes kennt seine Bridge-3-Server (`"bridge3":[{"id":"spiel","port":7801}]`);
  `/<netz>/bridge3/<id>/…` geht an `127.0.0.1:<port>/…` (Bridge 3 kommt mit und ohne Pfad zurecht). Der Not-Aus der
  Websites betrifft sie nicht (eigenes Starten/Stoppen).
- Sicherheit: Ein Bridge-3-Server hat die Sicherheit von Bridge 3 (Passwort, alles im RAM) – als eigener Prozess
  abgeschottet, ohne Zugriff auf Schlüssel von Bridge 4, nur über das Tor erreichbar. Das Passwort steht in den
  Einstellungen von BridgeControll (nur für den Besitzer lesbar), wie bei BridgeControll 3.
- Später: Eintrag im Netz (Name) und auf der Startseite; Server auf einem anderen PC des Netzes über den öffentlichen PC;
  Server eines Netzes vertrauen sich automatisch; Bridge-4-SDKs sprechen Bridge-3-Server an.

## 9. Schritt 4: Was kann mein Netz? und Bridge Login (ADR 0027, gebaut 13.11.2026)

### 9.1 Was kann mein Netz? (Fähigkeiten-Ampel)
Jedes Feature nennt, was es im Netz braucht; BridgeControll rechnet es aus dem Netz-Zustand aus
(`NetState::abilities`) und zeigt es im Owner-Dashboard als Ampel: grün = bereit, gelb = geht, aber schwach,
rot = fehlt – mit dem, was fehlt. Gezählt werden Knoten mit gültigem Siegel und dem Dienst (Stufe ≥ 2, nicht
gebannt):

| Feature | grün ab | gelb ab | rot |
|---|---|---|---|
| Nachrichten | 2 Empfänger (`gateway`) | 1 | 0 |
| Websites und Apps | 2 Web-Hosts (`web`) | 1 | 0 |
| Speicher | 10 Speicher-Knoten (`storage`, 6+4) | 1 (weniger Ausfallschutz) | 0 |
| Rechnen | 2 Rechen-Knoten (`compute`) | 1 | 0 |
| **Bridge Login (Konten)** | Anmelde-Knoten + 1 Kopie (§18) | der Anmelde-Knoten allein | kein Anmelde-Knoten – Login ist dann aus |
| Wächter | 1 Wächter (`watch`) | 1 | 0 |

### 9.2 Bridge Login – Grundidee
> **Seit 15.11.2026 (§18):** Angemeldet wird nur noch am **einen Anmelde-Knoten** des Netzes (Dienst `login`, Stufe
> 3). Die Speicher-Knoten (Stufe ≥ 2) halten nur noch geprüfte **Kopien** der Konten. Was unten über „Speicher-Knoten
> als Eingang“ steht, gilt so nur noch für den Anmelde-Knoten.

- **Konten** für Besucher der Websites/Apps eines Netzes. Sie liegen auf den **Speicher-Knoten** des Netzes (Dienst
  `storage`, Stufe ≥ 2 – „ein Knoten zum Speichern, der eine Verifizierung hat“, `NetState::login_nodes`). Ohne einen
  solchen Knoten ist Login aus („das Netz ist dafür nicht stark genug“).
- **Eingang**: Login läuft an einem Knoten, der selbst Speicher-Knoten ist **und** eine öffentliche `https`-Adresse
  hat (für Tests `http://localhost:<port>`). In BridgeControll: „Login hier einschalten“ gibt dem öffentlichen
  Owner-Knoten zusätzlich den Dienst `storage` (Stufe und übrige Dienste bleiben). Andere Knoten sagen bei
  `GET /v4/login/info`, warum Login bei ihnen aus ist, und lehnen den Rest ab (`403`).
- **Passkeys** (WebAuthn) statt Passwörtern: ES256 (P-256, fast alle Geräte) und EdDSA (Ed25519), ohne Attestation.
  Auf dem Netz liegt nur der öffentliche Schlüssel (SPKI aus `getPublicKey()`) – nichts, was man stehlen und benutzen
  könnte. Ein Passwort gibt es nicht, eine E-Mail auch nicht.
- **Wiederherstellungs-Code** beim Anlegen: 15 Byte = 120 Bit, gezeigt als 24 Zeichen Base32 in 6 Blöcken, dazu die
  Konto-ID (32 Zeichen). Nur einmal sichtbar; das Netz kennt nur seinen Hash. Damit bekommt ein Konto einen neuen
  Passkey (Gerät verloren).
- **Eine Nutzer-ID pro App** (`H(Konto, App)`): Apps können Nutzer nicht über Apps hinweg verfolgen.
- **Der Login läuft in der Hülle** (`/web/<name>/`, Bridges eigene Seite), nie in der App: die App fragt per
  `postMessage`, die Hülle antwortet mit Nutzer-ID, Anzeigename und einem **App-Zeichen** (9.4).
- **Relying Party** (WebAuthn): der Host der öffentlichen Adresse des Knotens (z. B. `muttchen.tail91b057.ts.net`);
  erlaubter Ursprung genau `https://<host>[:port]`. Ein Passkey gilt damit für diesen Eingang (Host); weitere PCs als
  Eingänge brauchen eigene Passkeys oder später eine gemeinsame Domain. Weitere Geräte für dasselbe Konto: §14.

### 9.3 Konten-Einträge (selbst-beglaubigt, abgeglichen zwischen Speicher-Knoten)
Ein Konto ist eine Folge von Einträgen; **jeder Speicher-Knoten prüft jeden Eintrag selbst** – ein Knoten kann kein
fremdes Konto übernehmen (`bridge-core::login`):
- `create` (Version 1): `{account, name, credential:{id, alg, key}, recovery:H(code), at}` mit
  `account = H("bridge4/login/account" ‖ key ‖ H(code))` (Base32, 20 Byte). Der Anzeigename (1–40 Zeichen, keine
  Steuerzeichen, Leerzeichen am Rand werden entfernt) ist **nicht** eindeutig.
- `recover` (Version + 1): neuer Passkey und neuer `H(code)`, belegt mit dem **alten Code im Klartext** – danach ist der
  alte Code wertlos, **alle** bisherigen Passkeys ebenso (das Konto hat danach genau ein Gerät, „Gerät 1“).
- `add` / `remove` (Version + 1): ein weiteres Gerät bzw. eines weniger, unterschrieben von einem Passkey des Kontos
  (§14). Ein Konto hat 1–8 Geräte, jedes mit eigenem Passkey.
- Ein Passkey gehört zu genau einem Konto. Gültig ist immer die nächste Version; Speicher-Knoten holen alle paar
  Sekunden bei bis zu 8 anderen Speicher-Knoten die Einträge seit ihrem Stand (`POST /v4/node/accounts`, signierte
  Knoten-Anfrage, Antwort höchstens 200 Einträge) und prüfen jeden. Grenzen: 100.000 Konten je Netz und Knoten,
  Einträge ≤ 16 KiB. Gespeichert in der Datenbank des Knotens (Schema 14: Konten, Einträge in Ankunftsreihenfolge,
  Signatur-Zähler; Schema 15: Tabelle `login_credentials` – welcher Passkey zu welchem Konto gehört).

### 9.4 Anmelden, Sitzung, App-Zeichen
- `GET /v4/login/info` → `{enabled, reason, rp_id, origin, login_nodes}`.
- `POST /v4/login/challenge` → 32 Byte, 2 min gültig, genau einmal (höchstens 10.000 offen, im RAM).
- `POST /v4/login/register` `{name, credential:{id, alg, key}, client_data, auth_data, recovery}` – prüft `type`
  (`webauthn.create`), Challenge, Ursprung, `crossOrigin`, `rpIdHash`, Flag „User Present“ → `create` + Sitzung.
  Höchstens 5 neue Konten je Adresse und Stunde.
- `POST /v4/login/assert` `{credential_id, client_data, auth_data, signature}` – prüft wie oben (`webauthn.get`) +
  Signatur + Zähler (zählt der Authenticator, muss der Zähler steigen – sonst Verdacht auf kopierten Passkey) →
  **Sitzung**: vom Knoten signierte Aussage `t:"session"`, `{account}`, höchstens 12 h.
- `POST /v4/login/recover` `{account, code, credential, client_data, auth_data, recovery}` (Zeremonie
  `webauthn.create` für den neuen Passkey) → `recover` + Sitzung.
- *Seit Teil 45*: `POST /v4/login/move/start` (am alten Knoten) und `POST /v4/login/move` (am Anmelde-Knoten) – ein
  Gerät zieht mit seinem Passkey zum neuen Anmelde-Knoten um (§21); `info` nennt dafür `move_from`.
- `POST /v4/login/app` `{session, app}` → **App-Zeichen**: vom Knoten signierte Aussage `t:"login"`,
  `{app, user:H(account,app), name}`, höchstens 1 h. Zeichen gehen als Base64url ihrer kanonischen Bytes über die
  Leitung. *Seit Teil 39* nur für eine Website, der das Konto zugestimmt hat (§20), sonst `403 CONSENT_NEEDED`.
- Sitzung und App-Zeichen gelten nur, solange ihr Aussteller ein Speicher-Siegel ab Stufe 2 hat – an jedem Knoten des
  Netzes (die Sitzung von Knoten A gilt auch an Knoten B).
- **Server-Code der App** (docs/09 §13): kommt `POST /app/<id>/api/…` mit dem Kopf `X-Bridge-Login: <App-Zeichen>`
  (höchstens 4 KiB, sonst `400`), prüft der Host das Zeichen (Netz, App, Ablauf, Aussteller mit Speicher-Siegel ab
  Stufe 2, Signatur) und gibt `user` und `name` an den Handler (`{"path","body","user","name"}`); ein falsches Zeichen
  ist `401`. Ohne Kopf läuft der Handler wie bisher ohne Nutzer. Der Browser fragt vorher per `OPTIONS` nach
  (`Access-Control-Allow-Headers: Content-Type, X-Bridge-Login`). Speichern pro Nutzer entscheidet die App selbst
  (lokal am Host oder Bridge-Speicher).
- **Die Hülle** hat jetzt ein Skript – nur Bridges eigenes (`/login.js`; CSP `script-src 'self'`,
  `connect-src 'self'`, keine Inline-Skripte, kein HTML aus Zeichenketten) und `Cross-Origin-Opener-Policy:
  same-origin` (*seit Teil 47, §23:* `same-origin-allow-popups` und `connect-src` zusätzlich der Ursprung des
  Anmelde-Knotens, damit die Hülle ihr Login-Fenster erreicht). Die Sitzung liegt **nur im Speicher der Seite** (weg beim Neuladen) – andere Seiten desselben
  Ursprungs (andere Netze, Bridge-3-Server) können sie nicht aus dem Browser-Speicher lesen.
- `postMessage` (nur vom eigenen `iframe`, nur mit dem Einmal-Geheimnis `pass` aus der Adresse des `iframe` und genau
  einem eigenen `MessagePort`, docs/07 §5a): App → Hülle `{"bridge":"login","pass":…}` (wer ist angemeldet?) oder
  `{"bridge":"login","ask":true,"pass":…}` (Anmelde-Fenster öffnen; angemeldet, aber ohne Zustimmung: die Frage
  „<Website> wants to use your Bridge Login“, §20); die Hülle antwortet **nur über den Port**
  `{"bridge":"login","user":…,"name":…,"token":…,"exp":…}` oder `{"bridge":"login","user":null}`. Dazu der
  **Speicher der Seite** (`{"bridge":"store",…,"pass":…}`, docs/07 §5a): dieselbe Hülle, derselbe Weg, nur für die App
  dieses Rahmens – nie für eine Angabe der App selbst. Ungefragt sagt die Hülle nur `{"bridge":"login","changed":true}`
  (beim Start, wenn der Rahmen lädt, nach An- und Abmelden); die App fragt dann neu. Ein App-Zeichen, das in 5 Minuten
  abläuft, fragt der Helfer vor dem nächsten Aufruf neu an (die Hülle holt dann ein frisches).
  *Seit 03.12.2026* (Teil 36): vorher schickte die Hülle das Zeichen beim Laden und nach dem Anmelden an jedes Dokument
  im Rahmen – auch an eine Seite, zu der sich der Rahmen weiternavigiert hatte. Apps mit einer alten Kopie von
  `login.js` bekommen keinen Login mehr, bis sie die neue Kopie haben (Vorlagen: einmal „Bearbeiten“ → speichern).

### 9.5 Restrisiken (bewusst)
- **Gemeinsamer Ursprung**: alle Netze und Bridge-3-Server hinter einem Tor teilen `https://<gerät>.ts.net`. Eine
  Seite mit Skript auf diesem Ursprung (z. B. eine Bridge-3-Seite) könnte selbst eine Passkey-Anmeldung anstoßen. Die
  Hülle schützt die Sitzung (nur im Speicher, COOP), Apps laufen ohne `allow-same-origin`. Bridge-3-Server auf dem PC
  gelten als vertrauenswürdig (eigener Code des PC-Besitzers). Abhilfe später: eigene Domain (§10).
- Wer einen Wiederherstellungs-Code an einem bösen Speicher-Knoten einlöst, verrät ihn diesem Knoten (er könnte
  schneller sein) – deshalb nur an einem Eingang des Netzes einlösen, dem man traut.
- Ein böser Speicher-Knoten kann viele Konten anlegen und die Grenze von 100.000 füllen (neue Konten gehen dann nicht
  mehr) oder Konten verweigern. Abhilfe: Siegel entziehen (der Owner).
- Eine App, die sich selbst auf eine fremde Seite umleitet, kann ihr eigenes App-Zeichen dorthin mitnehmen – es gilt
  nur für diese App und höchstens 1 h.
- Der Abgleich merkt sich seinen Stand nur im RAM: nach einem Neustart holt ein Speicher-Knoten alle Einträge noch
  einmal (schon bekannte kosten nur einen Vergleich).

### 9.6 Abnahme Schritt 4
- e2e (`tests/e2e/tests/phase7_login.rs`, Test-Authenticator ES256): registrieren, anmelden, wiederherstellen, Abgleich
  zum zweiten Speicher-Knoten; Angriffe (Challenge zweimal, fremder Ursprung/RP, falsche Zeremonie, fremder Passkey,
  Zähler rückwärts, falsche Signatur, falscher Code, verbrauchter Code, Sitzung eines Fremden, Grenze 5 je Stunde);
  App-Zeichen für den Server-Code (fremde App, kaputt, zu lang, Aussteller ohne Siegel, Preflight); Hülle mit Skript.
- In Chromium mit virtuellem Authenticator geprüft (registrieren → Code → abmelden → mit Passkey anmelden → neuer
  Authenticator → wiederherstellen; die App bekommt Nutzer, Name und Zeichen).
- BridgeControll: Ampel und „Login hier einschalten“ (auch durch das Tor), Ablehnungen; UI-Rauchtest Bilder 34–35.

## 10. Später (optional)
- **Eigene Domain** (eigene Herkunft pro Netz, schönere Adressen) – ganz am Ende und nur optional; Bridge muss ohne
  Kosten funktionieren.
- Das Tor auch hinter anderen kostenlosen Tunneln oder einer Portfreigabe.

## 11. Abnahme Schritt 1
- Tor: Routing (mit und ohne `/bridge4`), Not-Aus, Methoden, Pfad-Angriffe, gefälschte Köpfe, Grenzen, Streaming einer
  großen Datei und eines Long-Polls – Tests mit echten Knoten hinter dem Tor.
- Knoten: Leser `public` nur mit dieser Einstellung; Startseite und Hülle (HTML-Kodierung, 18+, gebannte App, unbekannter
  Name, CSP).
- BridgeControll: „Öffentlich machen“/„Websites aus“/„Nicht mehr öffentlich“ mit einem Tailscale-Ersatz (Befehle,
  Fehler, nie `reset`, nur `/bridge4`), 18+-Netz abgelehnt, Owner-Knoten neu gesiegelt.
- `cargo fmt`, `clippy -D warnings`, alle Tests grün; Sicherheits-Prüfung.

## 12. Offen
- Ob Tailscale den Pfad `/bridge4` abschneidet, hängt von der Version ab – das Tor kann beides; Paddys erster Echttest
  zeigt es.
- ~~Öffentliche Knoten von Mitgliedern~~ und ~~Tor-Neustart bei jeder Änderung~~: gelöst in §13 (Phase 8).
- ~~App-API (`/app/<id>/api/…`) öffentlich nur, wenn der öffentliche Knoten die App selbst hostet~~: gelöst in Teil 47
  Ziel 2c – ein Eingang, der die App nur liest, reicht die Aufrufe an einen Host weiter (docs/08 §8 Punkt 6).

## 13. Phase 8, Schritt 2: Eingänge auf PCs von Mitgliedern (gebaut 13.11.2026)
Damit ein PC außerhalb des LANs dem Netz helfen kann (Speicher, Empfänger, zweiter Login-Knoten), müssen die anderen
Knoten ihn erreichen. Dafür braucht er eine eigene öffentliche Adresse – Websites zu zeigen ist eine andere Sache.
- **Erreichbar machen** (BridgeControll, Knoten eines Mitglieds): derselbe Ablauf wie „Öffentlich machen“ (§5) auf
  dem eigenen PC – Tailscale Funnel `/bridge4` → Tor → Knoten, Adresse `https://<sein gerät>.ts.net/bridge4/<netz>`,
  Leser `public`. Neu siegeln kann nur der Owner: das Mitglied schickt ihm seinen **Knoten-Ausweis** (enthält die neue
  Adresse), der Owner siegelt damit („Knoten von einem anderen PC siegeln“), z. B. mit `storage` auf Stufe 2.
- **Websites nur bei Stufe 3** (die Regel im Knoten, `Node::website_entrance`): Startseite, Hülle, `/login.js` und
  `/app/…` für Besucher aus dem Internet gibt es nur an einem Knoten, dessen Siegel Stufe 3 hat – der Owner-Knoten oder
  ein Knoten, dem der Owner so vertraut (Stufe 3 heißt im Netz „vertraut“). Jeder andere öffentliche Knoten ist nur für
  das **Protokoll** (`/v4/…`) erreichbar; `/` sagt das („No websites here“). Bridge Login (`/v4/login/…`)
  läuft auch an solchen Speicher-Knoten – Konten anlegen und anmelden lässt die Hülle aber nur an Website-Eingängen.
  Ein Mitglied, das seinen Knoten von Hand anders startet, umgeht das nur auf dem eigenen PC (er hat die Daten ja);
  das Netz zeigt seine Adresse erst, wenn der Owner sie siegelt.
  *Teil 47* (§22): Ausnahme für **Mithosts** – ein Knoten ab Stufe `apps.public_level` (Standard 2) mit `web` zeigt die
  Websites, in deren signierter Host-Liste er steht.
- **Das Tor lädt seine Routen ohne Neustart**: BridgeControll schreibt die Routen-Datei ganz (umbenennen), das laufende
  Tor nimmt sie binnen einer halben Sekunde (laufende Anfragen behalten ihre Routen); eine kaputte Datei ändert nichts.
  Neu gestartet wird es nur, wenn es nicht läuft.
- Tests: e2e `phase7_public` (Stufe 2 nur Protokoll, mit Stufe 3 Websites), Tor (neue Routen ohne Neustart, kaputte
  Datei), BridgeControll (zweiter PC macht seinen Knoten erreichbar: Protokoll durch sein Tor, keine Websites).

## 14. Phase 8, Schritt 3: Ein Konto auf mehreren Geräten (gebaut 14.11.2026)
Paddy: dasselbe Konto auf PC und Handy – ohne die Windows-/Google-Fenster für Passkeys fremder Geräte. Jedes Gerät
bekommt deshalb **seinen eigenen Passkey**; ein Gerät, das schon angemeldet ist, nimmt das neue ins Konto auf.

### 14.1 Einträge `add` und `remove`
- `add` `{op, v, account, cred:{id, alg, key}, label, at, approval}`: neues Gerät mit Namen (1–40 Zeichen wie der
  Anzeigename), höchstens 8 Geräte, ein Passkey nur einmal (auch nicht in einem anderen Konto).
- `remove` `{op, v, account, target, at, approval}`: der Passkey `target` geht; das letzte Gerät bleibt immer.
- `approval` `{cred, client_data, auth_data, sig}`: eine WebAuthn-Anmeldung (`webauthn.get`) eines **Passkeys, den das
  Konto schon hat**, über die Challenge `H("bridge4/login/approve\n" ‖ kanonischer Eintrag ohne approval)`. Jeder
  Speicher-Knoten prüft selbst: Passkey gehört zum Konto, Zeremonie, Challenge, Flag „User Present“, Signatur. Ursprung
  und Relying Party prüft nur der Eingang, der den Eintrag annimmt (wie bei `create`). Ein Knoten kann also kein Gerät
  in ein fremdes Konto schmuggeln und keines entfernen.
- Gespeicherte Form des Kontos: `devices:[{cred, label, added}]` (die alte Form mit einem `cred` wird weiter gelesen).

### 14.2 Gerät hinzufügen (A: angemeldet, B: neues Gerät)
1. A: **„Geräte“ → „Gerät hinzufügen“** – `POST /v4/login/pair/start {session, link}` → **Kopplungs-Code**: 8 Zeichen
   aus `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (ohne Verwechsler 0/O, 1/I/L), gezeigt als `XXXX-XXXX`, 5 Minuten gültig,
   genau einmal; dazu derselbe Code als **QR-Code** von `<link>#koppeln=<code>`. `link` muss eine Seite des eigenen
   Eingangs sein (≤ 512 Zeichen); der Teil nach `#` geht nie an einen Server.
2. B: öffnet dieselbe Website → Anmelden → **„Konto schon auf einem anderen Gerät? Verbinden“**, gibt den Code ein
   (Groß/klein, Leerzeichen und `-` egal) und einen Gerätenamen – oder scannt den QR-Code, dann steht der Code schon
   drin. `pair/join {code, label}` → Ticket (16 Byte), Challenge, Kontoname. **Falsche Codes: höchstens 5 je Adresse
   in 10 Minuten**, dann `429`.
3. B legt **seinen eigenen Passkey** an (`webauthn.create` mit dieser Challenge, geprüft wie beim Registrieren) –
   `pair/offer {ticket, credential, client_data, auth_data}` → **Prüfzahl**: 3 Ziffern aus
   `H("bridge4/login/pair\n" ‖ ticket ‖ öffentlicher Schlüssel)`.
4. A sieht (`pair/status`) den Gerätenamen und dieselbe Prüfzahl. Stimmt sie, bestätigt A mit **seinem** Passkey
   (`pair/approve`, signiert den `add`-Eintrag) – oder lehnt ab (`pair/cancel`). Die Prüfzahl verhindert, dass jemand,
   der den Code mitgelesen hat, schneller ist und sein eigenes Gerät unterschieben lässt.
5. B fragt alle 2 Sekunden (`pair/wait {ticket}`) und bekommt nach der Bestätigung seine Sitzung – angemeldet. Danach
   meldet sich B mit seinem eigenen Passkey an, A weiter mit seinem.

Alles Offene (Codes, Tickets, Fehlversuche) liegt nur im RAM des Eingangs, höchstens 10.000 je Art; A und B müssen
denselben Eingang benutzen.

### 14.3 Meine Geräte
- `POST /v4/login/devices {session}` → Name und Geräte (Name, hinzugefügt am); die Leiste zeigt „Geräte“ neben
  „Abmelden“ und markiert „(dieses Gerät)“.
- **Entfernen**: `remove/prepare {session, target}` → Challenge (2 min) des `remove`-Eintrags;
  `remove {session, credential_id, client_data, auth_data, signature}` mit einem Passkey des Kontos → Eintrag. Wer
  das eigene Gerät entfernt, ist danach abgemeldet. Ein verlorenes Gerät entfernt man von einem anderen; sind alle weg,
  hilft der Wiederherstellungs-Code (§9.3, danach hat das Konto wieder nur ein Gerät).

### 14.4 Restrisiken
- Wer Code **und** Prüfzahl von einem fremden Bildschirm abliest und A zum Bestätigen bringt, hat ein Gerät im Konto –
  dagegen hilft nur, die Prüfzahl wirklich zu vergleichen; „Meine Geräte“ zeigt jedes Gerät mit Namen und Datum.
- Ein Passkey gilt weiter nur für den Host eines Eingangs (§9.2); für einen zweiten Eingang braucht jedes Gerät dort
  einen eigenen Passkey (später: gemeinsame Domain).

### 14.5 Abnahme Schritt 3
- Kern (`bridge-core::login`): `add`/`remove` nur mit Unterschrift eines Passkeys des Kontos (nicht der neue selbst,
  kein fremder, keine andere Challenge, keine falsche Zeremonie), höchstens 8, letztes bleibt, `recover` wirft alle
  anderen hinaus, alte gespeicherte Form lesbar. Speicher: Passkey → Konto über `login_credentials`, Entfernen gibt ihn
  frei.
- e2e (`tests/e2e/tests/phase8_devices.rs`): koppeln, Prüfzahl, bestätigen, B meldet sich mit eigenem Passkey an, der
  `add`-Eintrag erreicht den zweiten Speicher-Knoten, entfernen, letztes Gerät bleibt, ablehnen; Angriffe (Link eines
  fremden Ursprungs, Code zweimal, der neue Passkey bestätigt sich selbst, ein fremdes Konto bestätigt, Code raten →
  `429`, ohne Sitzung `401`).
- In Chromium mit zwei virtuellen Authenticatoren geprüft (A zeigt Code und QR-Code, B öffnet `#koppeln=…`, gleiche
  Prüfzahl, A bestätigt, beide Apps sehen dieselbe Nutzer-ID, B meldet sich neu an, A entfernt „Handy“).

## 15. Phase 8, Schritt 6: Status-Seite und Zahl der Konten (gebaut 14.11.2026)
- **Status-Seite** `…/bridge4/<netz>/status` (`GET /status` am Knoten, nur mit Leser `public`): Netzname, „This
  entrance: running“ (beim Log-Führer mit Hinweis), das Transparenz-Log (Größe des neuesten bezeugten Kopfes und wie
  alt er ist) und die Ampel „What can the network do?“ (§9.1). Keine Adressen, keine IDs, keine Mitglieder, kein Skript (CSP der
  Seiten). Sie ist **keine Website**: jeder öffentliche Knoten zeigt sie (auch einer mit Stufe 2), und das Tor leitet
  sie auch beim Not-Aus weiter. Die Startseite verlinkt sie, BridgeControll unter „Öffentlich“ ebenso.
- **Zahl der Konten** im Owner-Dashboard (Kasten „Was kann mein Netz?“), wenn Login am Owner-Knoten läuft
  (`admin::login_accounts`, nur lokal aus der Datenbank des Knotens; nicht auf der Status-Seite).
- Tests: e2e `phase7_public` (Status an einem Knoten mit Stufe 2, ohne Adressen/IDs; ohne Leser `public` 404), Tor
  (`/status` beim Not-Aus), BridgeControll `public.rs` (Konten 0 nach „Login hier einschalten“).

## 16. Phase 8, Schritt 6: Angemeldet bleiben (gebaut 14.11.2026)
Bisher lag die Sitzung nur im Speicher der Hülle – nach jedem Neuladen wieder den Passkey. Jetzt:
- Im Anmelde-Fenster **„Angemeldet bleiben“** (Standard an). Dann gibt der Eingang nach einer erfolgreichen Zeremonie
  (`assert`, `register`, `recover`, `pair/wait` mit `"remember": true`) einen **Merk-Schlüssel** aus: 32 Byte Zufall als
  Cookie `bl_remember` – `HttpOnly` (kein Skript kann ihn lesen), `Secure`, `SameSite=Strict`, `Path` = Pfad der
  öffentlichen Adresse des Knotens (z. B. `/bridge4/testnetz/`: jedes Netz hinter dem Tor hat seinen eigenen),
  `Max-Age` 30 Tage. Der Knoten speichert nur seinen SHA-256 (Schema 16 `login_remember`) mit Konto, Gerät (Passkey)
  und Ablauf; höchstens 16 je Konto, 100.000 je Netz (die ältesten gehen).
- Beim Laden fragt die Hülle `POST /v4/login/resume`: gilt der Merk-Schlüssel (nicht abgelaufen, das Gerät gehört noch
  zum Konto – nach „Entfernen“ oder einer Wiederherstellung nicht mehr), gibt es eine neue Sitzung und einen **neuen**
  Merk-Schlüssel (der alte ist damit verbraucht, wieder 30 Tage). Sonst `401` und das Cookie wird gelöscht. Nur mit
  `Sec-Fetch-Site: same-origin`, wenn der Browser es schickt (Apps laufen in einer eigenen, undurchsichtigen Herkunft).
- **Abmelden** (`POST /v4/login/logout`) löscht Merk-Schlüssel und Cookie.
- Restrisiko (wie §9.5): Ein Skript auf demselben Ursprung (eine Bridge-3-Seite dieses PCs) kann `resume` selbst
  aufrufen und bekäme eine Sitzung. Bridge-3-Server des PCs gelten als vertrauenswürdig; wer das nicht will, nimmt den
  Haken weg. Apps können es nicht (Sandbox ohne `allow-same-origin`, `SameSite=Strict`, keine CORS-Freigabe mit
  Cookies).
- Tests: e2e `phase8_remember` (Cookie-Eigenschaften, Pfad, einmal verwendbar, neuer Schlüssel, `cross-site` → 403,
  kaputte Cookies, Abmelden, Wiederherstellung beendet es, keine CORS-Freigabe), Speicher (einmal, Ablauf, 16 je Konto),
  in Chromium geprüft (Konto anlegen → Neuladen: angemeldet, die App kennt den Nutzer; Abmelden → Neuladen: abgemeldet,
  `document.cookie` leer).

## 17. Phase 8, Schritt 6: Helfer für Apps im JavaScript-SDK (gebaut 14.11.2026)
`sdk/javascript/src/login.js` (`bridgeLogin`, ohne Abhängigkeiten, zum Kopieren in eine App oder Vorlage): fragt die
Hülle per `postMessage` (mit `pass` aus `#bridge=…` und eigenem `MessagePort`, Antworten nur über den Port; ohne
`pass` fragt er nichts), nimmt von `window.parent` nur `changed` und nur geprüfte Werte (Nutzer-ID Base32 ≤ 64,
Name ≤ 40 Zeichen, Zeichen Base64url ≤ 4 KiB, `exp` Zahl; ein ungültiger Nutzer wird ignoriert, nicht als „abgemeldet“
gewertet), `ready` (erste Antwort, nach 3 s `null`), `ask()` (Anmelde-Fenster), `fetch`/`api` mit `X-Bridge-Login`.
Tests: `sdk/javascript/test/login.test.js`.

## 18. Ein Anmelde-Knoten je Netz (15.11.2026, ADR 0027 Nachtrag 2)
Paddy: „Jedes Netz hat einen Knoten, der die Anmelde-Daten speichern muss. Das muss einer sein, und alle
Anmelde-Versuche gehen zu diesem Knoten. Gibt es ihn noch nicht, geht es noch nicht. Gibt es ihn, kann man beim Siegel
den Dienst nicht mehr auswählen – so gibt es keinen zweiten. Will sich jemand anmelden, solange es ihn nicht gibt, kommt
eine Warnung. Den Anmelde-Knoten soll man später wechseln und die Daten mitnehmen können. Leicht zu bedienen.“

Grund in der Technik: Ein Passkey gilt nur für den Host, an dem er angelegt wurde (§9.2, Relying Party). Mehrere
Eingänge hätten mehrere Passkeys je Nutzer gebraucht. Mit genau einem Anmelde-Knoten hat jedes Konto genau eine
Adresse.

### 18.1 Die Rolle
- **Dienst `login`** („Anmeldung“) im Siegel – neben `gateway`, `storage` usw. (Wire-Name `login`, neunter Dienst).
- **Nur auf Stufe 3** (vertraut): Der Anmelde-Knoten stellt für jeden Nutzer die App-Zeichen aus, denen die Apps
  glauben – wer ihn kontrolliert, könnte sich gegenüber Apps als jeder Nutzer ausgeben.
- **Nur mit öffentlicher Adresse** (15.11.2026, Paddy siegelte einen Knoten ohne): Die Karte des Knotens (im Siegel oder
  seine neueste im Log) muss eine Adresse nennen, deren Host Relying Party sein kann (`https://…`; für Tests
  `http://localhost`). Sonst wird das Siegel übersprungen – ein Anmelde-Knoten ohne Adresse könnte niemanden anmelden,
  die Ampel wäre aber grün. BridgeControll sagt es vorher auf Deutsch; im Siegel-Dialog ist das Häkchen dann aus.
- **Genau einer**: Das Netz nimmt ein Siegel mit `login` nur an, wenn kein **anderer** Knoten gerade ein gültiges
  Siegel mit `login` hat (nicht abgelaufen, nicht entzogen, Knoten nicht gebannt). Das prüft jeder Knoten beim
  Abspielen des Logs (`NetState`), also auch der Log-Führer beim Annehmen – ein zweites wird übersprungen, auch wenn
  jemand die Oberfläche umgeht. Derselbe Knoten darf neu gesiegelt werden. Gäbe es durch ein altes Log doch zwei, gilt
  der mit dem älteren Siegel (`NetState::login_node`, eindeutig).
- **Wer Konten hält** (`NetState::account_holders`): der Anmelde-Knoten und alle Speicher-Knoten ab Stufe 2. Sie
  gleichen die Konten-Einträge wie bisher untereinander ab (§9.3) und prüfen jeden selbst – die Speicher-Knoten haben
  so eine **Sicherungskopie**. Anmelden, Konto anlegen, wiederherstellen, Geräte koppeln, angemeldet bleiben und
  App-Zeichen ausgeben gibt es **nur am Anmelde-Knoten**; jeder andere sagt bei `GET /v4/login/info`, warum nicht, und
  lehnt den Rest ab (`403`).
- **App-Zeichen und Sitzungen** zählen nur, wenn der Anmelde-Knoten sie unterschrieben hat (Hosts prüfen das beim
  Server-Code einer App). Nach einem Wechsel melden sich alle einmal neu an (Zeichen gelten ohnehin höchstens 1 h).

### 18.2 Ohne Anmelde-Knoten
- Login ist aus. `GET /v4/login/info` → `{"enabled": false, "reason": "This network has no login node yet …",
  "login_url": null}`.
- **Warnung** in der Hülle (`/web/<name>/`): In der Leiste steht „Anmelden: noch nicht eingerichtet“; klickt jemand
  darauf oder fragt die App nach einer Anmeldung (`ask`), erklärt ein Fenster: Der Betreiber muss in BridgeControll
  einen Anmelde-Knoten festlegen. Die App bekommt sofort „nicht angemeldet“.
- Der Bridge-Browser (docs/08 §12) sagt dasselbe; „Was kann mein Netz?“ zeigt Bridge Login rot mit dem Knopf
  **„Anmelde-Knoten festlegen“**.

### 18.3 Ein anderer Eingang
Zeigt ein Knoten Websites (Stufe 3, §13), ist aber nicht der Anmelde-Knoten, nennt `info` dessen Adresse
(`login_url`: erste `https://`-Adresse auf seiner Karte im Log, nur ohne Leer- und Steuerzeichen und Anführungszeichen).
Die Hülle zeigt dann **„Anmelden“**. *Seit Teil 47 (§23):* Sie öffnet das **Login-Fenster** des Anmelde-Knotens; der
Besucher bleibt auf der Website. Bis dahin schickte sie ihn zur selben Website am Anmelde-Knoten
(`<login_url>/web/<name>/`) – dort lief aber der Server-Code von Websites nicht, die der Anmelde-Knoten nicht hostet.

### 18.4 BridgeControll (leicht zu bedienen)
- **„Was kann mein Netz?“ → Bridge Login**: zeigt den Anmelde-Knoten (Name, Adresse) und wie viele Kopien es gibt.
  Ohne ihn: **„Anmelde-Knoten festlegen“** → Auswahl der Knoten mit öffentlicher `https`-Adresse (der eigene
  Owner-Knoten oben, mit „empfohlen, wenn dieser PC meistens läuft“). Fehlt jede Adresse: der Hinweis auf „Öffentlich
  machen“ (eigener PC) bzw. „Erreichbar machen“ (anderer PC). Ein Klick siegelt den gewählten Knoten mit Stufe 3 und
  seinen bisherigen Diensten + `login`.
- **„Login hier einschalten“** (bisher: Owner wird Speicher-Knoten) macht jetzt den öffentlichen Owner-Knoten zum
  Anmelde-Knoten – derselbe eine Klick.
- **Übernehmen** (Netze von vor diesem Schritt): Hält der Owner-Knoten schon Konten (Speicher-Siegel + öffentliche
  Adresse), aber niemand hat `login`, zeigt das Owner-Dashboard ein Banner „Bridge Login ist aus – dein Owner-Knoten hat
  die Konten schon“ mit **„Weiter wie bisher“**: er wird Anmelde-Knoten, Adresse und Passkeys bleiben gleich.
- **Siegel-Dialog**: Das Häkchen **„Anmeldung (Bridge Login)“** gibt es nur, solange kein anderer Knoten Anmelde-Knoten
  ist; sonst ist es ausgegraut mit „Anmelde-Knoten ist schon ‚<name>‘“. Angehakt setzt der Dialog Stufe 3. Die
  Steuer-API prüft dasselbe (Stufe 3, kein anderer) – mit einer Meldung statt eines übersprungenen Log-Eintrags.
- **Wechseln** (bei „Bridge Login“: „Anmelde-Knoten wechseln“): neuen Knoten wählen, Bestätigung mit Warnung (siehe
  §18.5). Dann zwei Siegel: der alte behält seine Dienste ohne `login` und mit `storage` (er bleibt Kopie), danach
  bekommt der neue `login` (Stufe 3). Der neue holt sich alle Konten von den Kopien (§9.3).

### 18.5 Wechsel und Passkeys (Restrisiko, bewusst)
Die **Daten** ziehen mit (Abgleich, s. o.), die **Passkeys** nicht: Sie liegen auf den Geräten der Nutzer und gehören
zur alten Adresse. Nach einem Wechsel zu einem Knoten mit anderer Adresse braucht jeder Nutzer an der neuen Adresse
einen neuen Passkey – mit seinem Wiederherstellungs-Code (das macht die alten Passkeys ungültig, §9.3). Deshalb sagt
BridgeControll beim Festlegen: Nimm ein Gerät, das immer läuft. *Seit Teil 45* (§21): ein „Umzug“, bei dem eine
Weile beide laufen und jedes Gerät am neuen Knoten einen Passkey anlegt, bestätigt mit dem alten.

### 18.6 Abnahme
- Netz: ein Siegel mit `login` unter Stufe 3 und ein zweiter Anmelde-Knoten werden übersprungen; derselbe Knoten neu
  gesiegelt bleibt; entzogen/abgelaufen/gebannt → keiner; zwei aus einem alten Log → der ältere; Kopien = Anmelde-Knoten
  + Speicher ab Stufe 2; Ampel rot/gelb/grün.
- Knoten: nur der Anmelde-Knoten meldet an; ein Speicher-Knoten bekommt jedes Konto als Kopie, lehnt Anmelden ab und
  nennt `login_url`; App-Zeichen eines anderen Knotens zählen nicht; ohne Anmelde-Knoten ist alles aus; nach einem
  Wechsel meldet der neue mit den kopierten Konten an.
- Hülle: Warnung ohne Anmelde-Knoten, Weiterleitung von einem anderen Eingang.
- BridgeControll: festlegen (Owner), Übernehmen-Banner, Siegel mit `login` für einen zweiten abgelehnt, Wechsel, UI-Test.


## 19. Adresse automatisch, mehrere Knoten je Netz, Gründe für Ausgegrautes (Teil 38, 04.12.2026)
Paddy (03.12.): Die öffentliche Adresse von Hand einzutragen (`https://pc.tail1234.ts.net:8443/netz1`) nervt – beim
Anlegen und beim Beitreten soll sie automatisch kommen. Ein zweiter Knoten desselben Netzes auf einem PC soll auch
öffentlich werden können. Und wo ein Knoten in einer Auswahl ausgegraut ist, soll man sehen, warum – mit einem Knopf,
der es behebt. Die Dialoge, die das betrifft, sind englisch.

### 19.1 Eine Funktion für Adresse und Funnel
- **Eine** Funktion in BridgeControll (`public::plan` + `public::apply`) – genutzt von „Make public“/„Make
  reachable“ im Dashboard (§5, §13), Schritt 3 des Assistenten (§19.2), „Join network“ (§19.3) und „Make reachable
  now“ in Auswahlen (§19.5). Keine zweite Variante.
- `plan`: 18+ verboten? (sonst nie öffentlich) → `tailscale status --json` → Port wählen → Netz- und Knoten-Schlüssel
  (§19.4) → Adresse `https://<gerät>[:<port>]/bridge4/<schlüssel>`. Ändert nichts.
- `apply`: Schlüssel und Adresse in den Einstellungen, Route ins Tor, Funnel `/bridge4` (falls noch nicht an); bei
  einem Fehler alles zurück wie vorher.
- **Klare Meldungen mit dem nächsten Schritt** (englisch): Tailscale nicht installiert („Install Tailscale from
  https://tailscale.com/download, sign in, then try again“), nicht angemeldet/verbunden, kein Name (MagicDNS),
  Funnel nicht erlaubt (Statusfeld `Self.CapMap` ohne `funnel`, wenn das Feld da ist – oder die Meldung von
  `tailscale funnel`: Link zur Freigabe), alle Ports belegt (s. u.).
- **Port-Wahl** (443, 8443, 10000): `tailscale serve status --json` sagt je Port, ob dort schon `/bridge4` liegt, ob
  Funnel an ist und ob es andere Einträge gibt. Funnel gilt immer für den ganzen Port – ein Port mit anderen Einträgen
  **ohne** Funnel (nur im Tailnet) wird darum **nie** genommen, sonst würden sie öffentlich. Reihenfolge: der Port, den
  BridgeControll schon gesetzt hat → ein Port mit `/bridge4` → ein Port mit Funnel an → ein leerer Port (443 zuerst).
  Kein Port frei → Meldung, nichts geändert. Ist der Status nicht lesbar (alte Tailscale-Version), gilt 443 wie bisher.
  Unter „Advanced“ lässt sich der Port selbst wählen (dieselbe Prüfung).
- Weiter wie §5: feste Argumente, keine Shell, 40 s, nur `--set-path=/bridge4`, **nie** `tailscale serve reset`.
- `POST /api/public/preview` (`{"node"}`, `{"wizard"}` oder `{"net","short","adult","name"}`): dieselbe Planung ohne
  Änderung – der Dialog zeigt die Adresse zur Kontrolle (`{"ok":true,"url","port","host","key","shared"}`, `shared`: der Port
  dient schon anderen öffentlichen Knoten) oder die Meldung
  (`{"ok":false,"error"}`).

### 19.2 Assistent „Create network“ (Schritt 3)
- Statt des Freitext-Felds: Schalter **„Make reachable from the internet (Tailscale)“**, Standard **aus** (nichts
  wird ohne Zutun öffentlich). An → die ermittelte Adresse zur Kontrolle (oder die Meldung). **„Advanced“** klappt das
  Freitext-Feld auf (eigene Domain, ersetzt Tailscale – wie bisher eine Adresse von Hand, ohne Tor).
- Netze, die 18+ erlauben: Schalter gesperrt mit Grund.
- Ablauf: Gründung wie bisher (Karte mit lokaler Adresse) → `plan` + `apply` **bevor** der Owner-Knoten startet → er
  startet gleich mit der öffentlichen Adresse und wird neu gesiegelt (wie §5) → erst dann der Einladungslink: Er nennt
  die öffentliche Adresse.
- Klappt Tailscale nicht: Das Netz entsteht trotzdem, **nur LAN** (war LAN aus, wird es eingeschaltet). Schritt 4
  zeigt die Meldung; später „Make public“ im Dashboard.

### 19.3 „Join network“
- „LAN + Tailscale“ / „Tailscale only“: BridgeControll ermittelt die Adresse selbst (wie „Erreichbar machen“), zeigt
  sie zur Kontrolle; Freitext nur unter „Advanced“.
- Kurzname und 18+-Regel stammen aus dem Gründungs-Eintrag, den BridgeControll vom Empfänger im Link holt und bis zur
  Netz-ID prüft (`join/check`). Ist er nicht zu bekommen, wird der Knoten **nicht** öffentlich (fail closed) – Meldung,
  „Make reachable“ geht später im Dashboard.
- Route und Funnel entstehen **vor** dem ersten Start: Die Karte des Knotens nennt die öffentliche Adresse von Anfang
  an, der Owner siegelt ihn gleich damit.
- Klappt Tailscale nicht: Knoten trotzdem angelegt, **nur LAN** (bei „Tailscale only“ wird LAN eingeschaltet), Meldung.

### 19.4 Mehrere öffentliche Knoten eines Netzes auf einem PC
- **Ursache bis Teil 38**: eine ausdrückliche Prüfung in „Öffentlich machen“ („Ein anderer Knoten dieses Netzes ist auf
  diesem PC schon öffentlich“), weil der Netz-Schlüssel die einzige Route je Netz war (`/bridge4/<netz>`).
- **Jetzt**: Der erste öffentliche Knoten behält `/bridge4/<netz>` (bestehende Links und Siegel bleiben gültig), jeder
  weitere bekommt `/bridge4/<netz>/<knoten>`. Wird der erste später privat, bekommt der nächste, der öffentlich wird,
  wieder `/bridge4/<netz>`; vergebene Schlüssel bleiben fest.
- `<knoten>`: aus dem Namen des Knotens – Kleinbuchstaben, Ziffern, `-` (ä/ö/ü/ß → ae/oe/ue/ss, alles andere `-`, keine
  doppelten oder äußeren `-`), höchstens 24 Zeichen, leer → `node`. Ist er schon vergeben **oder reserviert**, wird eine
  Zahl angehängt (`-2`, `-3` …).
- **Reserviert** (`bridge_gate::route::RESERVED`, eine Liste): `api`, `app`, `apps`, `bridge3`, `bridge4`, `login`,
  `logout`, `site`, `sites`, `status`, `web` und `v<Ziffern>` – die Pfade des Knotens (`/v4/`, `/app/`, `/web/`,
  `/login.js`, `/status`) und des Tors. Das Tor nimmt keine Route mit einem solchen `<knoten>` an.
- Ob ein öffentlicher Knoten zum selben Netz gehört, weiß BridgeControll aus seinem Status. Unbekannt (lief noch
  nicht) → er gilt als **anderes** Netz: Ein Knoten kommt nie unter das Präfix eines fremden Netzes.
- Das Tor routet je Knoten (§3): Protokoll, Websites (`/web/`), Apps, Not-Aus und Bridge-3-Server je Route getrennt.
  Der Knoten baut seine Links relativ, braucht also nichts zu wissen.
- **Neu siegeln** wie §5. Neu: Ist der **Owner-Knoten** des Netzes auf demselben PC, siegelt BridgeControll auch einen
  Mitglieds-Knoten nach „Make reachable“ gleich neu (gleiche Stufe und Dienste, nur wenn er schon ein Siegel hat) –
  keine „Karte veraltet“, kein Knoten-Ausweis nötig.
- Restrisiko (bewusst): Das Cookie `bl_remember` des ersten Knotens (Pfad `/bridge4/<netz>/`) geht auch an die
  weiteren Knoten desselben PCs. Derselbe PC, derselbe Betreiber, dieselbe Herkunft ohnehin (§6); ein fremdes Cookie
  findet der Knoten in seiner Datenbank nicht.
- **Für später (Lens, LENA, Zeugen)**: Knoten auf **demselben PC** zählen nicht als unabhängige Besitzer – für
  Mehr-Augen, Zeugen-Mehrheiten (docs/02) und Kopien zählt ein PC einmal (erkennbar am selben Gerätenamen in der
  Adresse; ein Betreiber kann das umgehen, deshalb nur als Zusatz-Regel).

### 19.5 Ausgegraute Optionen erklären
- **Set login node / Switch login node** (§18.4): Alle Knoten des Netzes, die infrage kämen, stehen da – auch ohne `https`-Adresse,
  dann ausgegraut mit „Needs a public https address“. Knoten **dieses PCs** haben daneben **„Make reachable now“**
  (§19.1, danach gleich wählbar); bei Knoten anderer PCs steht, was dort zu tun ist („Make reachable“ + Knoten-Ausweis).
- **Seal dialog**: Häkchen „Sign-in (Bridge Login)“ ohne Adresse → Grund + „Make reachable now“ (Knoten dieses PCs).
- **Hosts (Mithosten)**: Knoten ohne Siegel mit „Apps (web)“ → Grund + **„Seal now“** (Siegel-Dialog mit „Apps
  (web)“ angehakt).
- Der Owner-Knoten kann selbst Anmelde-Knoten sein (§18.4) – er braucht nur die öffentliche Adresse; genau das sagt die
  Auswahl jetzt.

### 19.6 Abnahme
- Tor: Routen `<netz>/<knoten>` mit und ohne Haupt-Route, getrennt geroutet (Protokoll, Websites, Not-Aus,
  Bridge 3), `308` ohne `/`, reservierte und kaputte Schlüssel abgelehnt (Unit-Tests `bridge-gate`).
- BridgeControll mit Fake-Tailscale: Assistent mit Schalter → Adresse, Funnel, Siegel, Link mit öffentlicher Adresse;
  Port-Wahl (privater Port übersprungen, vorhandenes `/bridge4`, alles belegt, Status unlesbar); Fehler (nicht
  installiert, nicht angemeldet, Funnel nicht erlaubt) → Netz bzw. Knoten trotzdem angelegt, nur LAN; „Advanced“
  überschreibt; zweiter Knoten desselben Netzes öffentlich unter `/bridge4/<netz>/<knoten>`, beide erreichbar, erster
  unverändert; Mitglieds-Knoten neben dem Owner-Knoten wird neu gesiegelt; Vorschau.
- UI-Rauchtest (`tests/ui/smoke.py`): Schalter im Assistenten, Beitreten mit „LAN + Tailscale“, „Make reachable now“ in
  der Anmelde-Knoten-Auswahl.

## 20. Zustimmung je Website (Teil 39, 05.12.2026, ADR 0033)
Paddy (03.12.): Auf Website A anmelden → Website B neu laden → auch dort angemeldet; auf einem zweiten Knoten
dieselbe Website → auch angemeldet. Lücke aus Teil 36?

### 20.1 Befund
- **Gewolltes Single-Sign-on**: ein Bridge-Login-Konto fürs ganze Netz (§9.2). Die Sitzung liegt nur im Speicher der
  Hülle; jede Hülle holt sie beim Laden über das HttpOnly-Cookie `bl_remember` des Anmelde-Knotens zurück (§16).
- **Teil 36 hält**: Das Skript von B bekommt nie das Geheimnis oder ein Zeichen von A (Browser-Test
  `sdk/javascript/test/browser.test.js`), ein Zeichen von A gilt bei B nicht (`401`, e2e `phase7_login`).
- **Nutzer-IDs je Website verschieden** schon seit §9.4 (`user = H(account, app)`): Websites können Nutzer darüber
  nicht verknüpfen. Gleich ist nur der Anzeigename.
- **Zweiter Knoten**: Anmelden geht nur am einen Anmelde-Knoten (§18); jeder andere Eingang führt dorthin, wo das
  Cookie schon liegt. Passkeys hängen am Host (`<gerät>.ts.net`, RP-ID), nicht am Pfad.
- **Die eigentliche Lücke**: Jede Website des Netzes bekam das App-Zeichen sofort, ohne dass der Nutzer gefragt
  wurde.

### 20.2 Zustimmung im Konto
- Eine Website bekommt ein App-Zeichen erst, wenn das **Konto ihr zugestimmt hat**. Das prüft der Anmelde-Knoten
  selbst (`login/app` → `403 CONSENT_NEEDED`), nicht nur die Hülle.
- Zustimmung und Widerruf sind **Konto-Einträge** wie `add`/`remove` (§9.3, §14.1), signiert von einem **Passkey des
  Kontos** (Entscheidung Paddy 05.12.: „Allow“ fragt einmal je Website den Passkey). Jeder Halter prüft sie selbst,
  kein Knoten kann sie fälschen; sie gelten auf allen Geräten des Kontos.
  - `allow {op, v, account, app, label, at, approval}`: `app` noch nicht erlaubt, höchstens **256** Websites je Konto
    (`MAX_SITES`; mehr → erst eine widerrufen).
  - `revoke {op, v, account, app, at, approval}`: `app` ist erlaubt.
  - `label`: der Name der Website zur Zeit der Zustimmung (z. B. `shop.testnetz`, 1–100 Zeichen ohne Steuerzeichen),
    vom Anmelde-Knoten aus seinem Zustand eingesetzt – nur zur Anzeige.
- Konto-Zustand: neues Feld `sites` `[{app, label, at}]`; fehlt es (alte Konten), ist die Liste leer.
- Abläufe (wie „Gerät entfernen“, §14.3; vorbereitete Einträge 2 min, im RAM, begrenzt):
  - `POST /v4/login/allow/prepare {session, app, name}` → Challenge des `allow`-Eintrags. `name` muss jetzt auf diese
    App zeigen (Name der Hülle), sonst `400`.
  - `POST /v4/login/allow {session, credential_id, client_data, auth_data, signature}` → Eintrag, Antwort
    `{name, devices, sites}`.
  - `POST /v4/login/revoke/prepare {session, app}`, `POST /v4/login/revoke {…}` → ebenso.
  - `POST /v4/login/devices {session}` liefert zusätzlich `sites`.
- Knoten vor Teil 39 kennen `allow`/`revoke` nicht und könnten ein Konto danach nicht fortschreiben: alle Halter
  (Anmelde- und Speicher-Knoten) aktualisieren; der Abgleich holt die Einträge dann nach.

### 20.3 Die Hülle
- Fragt eine Website **still** (ohne `ask`), bekommt sie ohne Zustimmung `{"bridge":"login","user":null}` – kein
  Dialog, kein Hinweis (sie sieht „nicht angemeldet“).
- Fragt sie mit `ask: true` und es gibt eine Sitzung ohne Zustimmung: Dialog **„<Website> wants to use your Bridge
  Login“** mit Netz-Name, Website-Name und was sie bekommt (eine Nutzer-ID nur für diese Website und den Namen) –
  **„Allow“** (Passkey, dann `changed` an den Rahmen: die Seite fragt neu und bekommt das Zeichen) oder **„Not now“**.
  Ohne Sitzung zuerst wie bisher das Anmelde-Fenster, danach dieselbe Frage.
- Websites im Konto-Fenster („Devices“): Liste der erlaubten Websites mit **„Revoke“** (Passkey).
- **Widerruf wirkt sofort** für neue Zeichen (`login/app` → `403`) und in der Hülle, in der widerrufen wurde (Zeichen
  weg, `changed` an den Rahmen). Ein schon ausgegebenes App-Zeichen endet spätestens nach 1 h – wie beim Abmelden: Der
  Server-Code einer App sieht nur die Nutzer-ID je Website, nicht das Konto.
- Ein Nein ist nicht gespeichert: Die Website kann beim nächsten `ask` wieder fragen. Ein `ask` kommt nur von der Seite
  im eigenen Rahmen mit dem Geheimnis der Hülle; den Knopf „Allow“ drückt nur der Nutzer (die Seite liegt ohne
  `allow-same-origin` im Rahmen und erreicht die Hülle nicht).
- Netz-Wappen (Sicherheits-Liste) gibt es noch nicht – der Dialog zeigt den Netz-Namen der Hülle; das Wappen kommt mit
  seiner eigenen Aufgabe.
- Alle sichtbaren Texte der Hülle sind jetzt englisch (Anmelden, Geräte, Wiederherstellen, Hinweise ohne Anmelde-Knoten);
  der Name des ersten Geräts („Gerät 1“) steht als Daten im Konto und bleibt.

### 20.4 Abnahme
- Kern (`bridge-core::login`): `allow`/`revoke` lesen, schreiben, anwenden; Angriffe: fremder Passkey, falsche
  Version (Wiederholung), doppelt erlauben, unbekannte Website widerrufen, Grenze 256, alte Konten ohne `sites`.
- e2e (`phase9_consent`): ohne Zustimmung kein Zeichen (`403`); Zustimmung mit Passkey → Zeichen; zweites Gerät
  desselben Kontos bekommt das Zeichen ohne neue Frage; Abgleich auf einen Speicher-Knoten; Widerruf → sofort `403`;
  gestohlene Challenge mit fremdem Konto, Name einer anderen App → abgelehnt; IDs je Website verschieden.
- Browser (`sdk/javascript/test/browser.test.js`): Website ohne Zustimmung bekommt kein Zeichen (auch nicht nach
  Neuladen und nicht über Rahmen-Navigation); „Allow“ im Dialog → Zeichen.


## 21. Umzug des Anmelde-Knotens: Geräte ziehen mit (Teil 45, 05.12.2026, ADR 0027 Nachtrag 4)
Nach einem Wechsel (§18.4) ziehen die Konten mit, die Passkeys nicht (§18.5). Solange der **alte** Knoten läuft,
tauscht jetzt jedes Gerät seinen Passkey der alten Adresse gegen einen der neuen – bestätigt mit dem alten Passkey,
ohne Wiederherstellungs-Code. Name, Geräte und Zustimmungen des Kontos bleiben.

### 21.1 Eintrag `move`
- `{op:"move", v, account, cred:{id, alg, key}, to, nonce, exp, at, approval}`: der Passkey, der `approval`
  unterschreibt, wird durch `cred` ersetzt; der Gerätename bleibt, „hinzugefügt am“ wird `at`. Die Zahl der Geräte
  bleibt gleich.
- `approval` (wie §14.1) ist eine WebAuthn-Anmeldung (`webauthn.get`) eines Passkeys des Kontos über die Challenge
  `H("bridge4/login/move\n" ‖ kanonisch {"exp", "nonce", "to"})` – „dieses Gerät zieht zur Adresse `to` um“. Das Konto
  steht nicht darin: der Passkey bestimmt es.
- `to`: genau ein Ursprung (`https://<host>[:port]`, ≤ 200 Zeichen, wie §9.2), `nonce`: 16 Byte, `exp`: höchstens
  10 Minuten nach der Bestätigung. Jeder Speicher-Knoten prüft selbst: nächste Version, Passkey gehört zum Konto,
  Zeremonie, Challenge, „User Present“, Signatur, `at ≤ exp ≤ at + 12 min` (2 Minuten für abweichende Uhren), `cred` ist
  noch nicht im Konto. Dieselbe Bestätigung wirkt nur einmal: danach ist ihr Passkey nicht mehr im Konto.
- Ursprung und Relying Party der Bestätigung (die alte Adresse) und der Anlage des neuen Passkeys (die neue) prüft der
  Eingang, der den Eintrag annimmt – der Anmelde-Knoten, und nur, wenn `to` seine eigene Adresse ist.

### 21.2 Ablauf (A: alter Knoten, B: neuer Anmelde-Knoten)
1. Das Anmelde-Fenster an B (Hülle, §9.4) zeigt bei „Anmelden“ zusätzlich **„Vorher unter einer anderen Adresse
   angemeldet?“** mit den `https`-Adressen der anderen Konten-Halter (`login/info` → `move_from`, höchstens 4, aus dem
   Log). Ein Klick öffnet `<A>/login/move?site=<name>` (`site`: die Website, zu der es danach zurückgeht).
2. A, Seite `/login/move` (Bridges eigene Seite, Skript `/move.js`, CSP wie die Hülle): „Bridge Login dieses Netzes
   ist umgezogen nach <B>.“ **„Dieses Gerät umziehen“** → `POST /v4/login/move/start` → `{to, url, nonce, exp,
   challenge, rp_id}`: `to` ist der Ursprung des Anmelde-Knotens **aus dem Log** (nie aus der Anfrage), `url` seine
   Adresse (dort liegt seine Seite `/login/move`), `rp_id` der Host von A, `exp` = jetzt + 10 min. Nur wenn A
   selbst nicht Anmelde-Knoten ist, eine öffentliche Adresse hat und es einen Anmelde-Knoten mit Adresse gibt. A merkt
   sich nichts.
3. Das Gerät bestätigt mit seinem Passkey der alten Adresse (`webauthn.get`, RP = Host von A) und geht zu
   `<to>/login/move#<Bestätigung>` – der Teil nach `#` geht an keinen Server.
4. B, Seite `/login/move`: liest die Bestätigung und löscht sie aus der Adresse. **„Neuen Passkey anlegen“** →
   `webauthn.create` (RP = Host von B, Challenge von B) → `POST /v4/login/move {grant, credential, client_data,
   auth_data}`. B prüft: es ist Anmelde-Knoten, `to` ist seine Adresse, `exp` ist nicht vorbei; die Anlage wie beim
   Registrieren (§9.4); die Bestätigung: Ursprung ist die `https`-Adresse eines anderen Konten-Halters, `rpIdHash`
   dessen Host; das Konto über den Passkey (`login_credentials`). Dann der Eintrag `move` → `{account, name}`, die
   Seite sagt „Fertig“ und bietet „Zurück zur Website“ (`/web/<site>/`). Eine Sitzung gibt B hier nicht aus: die
   Seite könnte sie der Website nicht weitergeben (Sitzungen leben nur im Speicher der Hülle, §9.4).
5. Danach meldet sich das Gerät an B mit dem neuen Passkey an. Jedes Gerät des Kontos zieht einzeln um; eines, das nie
   umzieht, behält den alten Passkey (in „Meine Geräte“ sichtbar und entfernbar).

### 21.3 BridgeControll
„Anmelde-Knoten wechseln“ sagt jetzt: Lass den alten Knoten eine Weile laufen (etwa 30 Tage) – so lange ziehen die
Geräte der Nutzer mit „Dieses Gerät umziehen“ mit. Ist er weg, hilft nur noch der Wiederherstellungs-Code.

### 21.4 Restrisiken (bewusst)
- Der neue Anmelde-Knoten sieht die Bestätigung; er könnte statt des Geräts seinen eigenen Passkey eintauschen. Er ist
  vom Owner mit Stufe 3 gesiegelt und stellt ohnehin die Sitzungen aus.
- Die Bestätigung steht kurz in der Adresse der Umzugs-Seite (nur im Browser, 10 Minuten, einmal); Skripte anderer
  Seiten desselben Ursprungs hinter dem Tor sind das Restrisiko aus §9.5.
- Ein Gerät, das umzieht, braucht den alten **und** den neuen Knoten erreichbar. Ist der alte weg: Wiederherstellungs-
  Code (§9.3).

### 21.5 Abnahme
- Kern: `move` lesen, schreiben, anwenden (ersetzt genau den bestätigenden Passkey, Name bleibt); Angriffe: fremder
  Passkey, Challenge für ein anderes `to`/eine andere `nonce`, abgelaufen, zu lang gültig, zweimal (Wiederholung),
  neuer Passkey schon im Konto, `to` kein Ursprung.
- e2e: Wechsel von A zu B, Umzug über A und B, Anmelden an B mit dem neuen Passkey, der Eintrag erreicht A (Kopie);
  Angriffe: Bestätigung für ein anderes Ziel, abgelaufen, zweimal, Ursprung kein Konten-Halter, Start an B selbst,
  Eintrag an einem Knoten, der nicht Anmelde-Knoten ist.
- Katalog-Test (`move.*`), Sichtprüfung der Seiten im Browser.

## 22. Mithosten: Die Website bleibt da, solange ein Host läuft (Teil 47, 09.12.2026, ADR 0036)
Paddy (08.12.): zwei Knoten auf einem PC, Website auf dem Owner-Knoten, zweiter Knoten als Mithost, Owner-Knoten aus →
die Website ging nicht. Nachgestellt: „View“ und der öffentliche Link hingen fest am Owner-Knoten, die eigene Adresse
des Mithosts zeigte als Stufe-2-Knoten keine Websites (§13); nur der Bridge-Browser ging.

### 22.1 Mithosts zeigen ihre Websites
- Ein Knoten, der für Besucher aus dem Internet kein Website-Eingang ist (unter Stufe 3), zeigt ihnen trotzdem eine
  Website, wenn **alles** gilt (`NetState::shows_hosted_apps` + Knoten):
  - sein Siegel hat Stufe ≥ `apps.public_level` des Manifests (2 oder 3; ohne das Feld 2) und den Dienst `web`;
  - er hostet die App und liefert die aktuelle Version aus, die ihn in ihrer **signierten Host-Liste** nennt;
  - die üblichen Regeln: Inhaber ab Stufe 2, Netz ohne 18+, Name löst auf (Hülle), keine Sperre, kein Rückzug, keine
    Sperrliste – geprüft bei jeder Anfrage, eine Sperre wirkt sofort.
- Das gilt für die Hülle `/web/<name>/` (der Name muss auf eine solche App zeigen), `/app/<id>/…` (Dateien und
  Server-Code) und `/login.js` (das Skript der Hülle, wenn der Knoten überhaupt so eine Website hat). `/` bleibt „No
  websites here“, andere Websites (über den Leser) bleiben `404` – beides nur an Stufe-3-Knoten.
- **Regel des Owners**: `apps.public_level` im Manifest (docs/06 §4). BridgeControll, Owner-Dashboard bei „Apps“:
  „Co-hosts show the websites they host to visitors from the internet“ – an (ab Stufe 2, Standard) / aus (nur
  Stufe 3). `POST /api/nodes/<owner>/apps-public {"on":bool}` – neue Manifest-Version, signiert vom Admin-Schlüssel
  (Recht `rules`), wie der Meldeweg. Steht der Wert auf 2, bleibt das Feld weg (ältere Knoten lesen das Manifest
  weiter).

### 22.2 Das Tor weicht auf die Hosts aus
- Routen-Datei: je Route optional `"sites":[{"app":"<app-id>","names":["<name>",…]},…]` – höchstens 256 Websites je
  Route, je höchstens 8 Namen; App-ID und Namen nur `a-z 0-9 -` (1–64 Zeichen). BridgeControll schreibt sie für
  jeden öffentlichen Knoten mit Websites an: die Apps, die er ausliefert (seine Datenbank), mit ihren gültigen Namen,
  nur wenn der Knoten sie zeigen darf (Stufe 3 oder §22.1). Ändert sich etwas, schreibt BridgeControll die Datei im
  nächsten Status-Takt neu (das Tor lädt sie ohne Neustart).
- Ausweichen nur, wenn der **Verbindungsaufbau** zum Knoten der Route scheitert (Knoten aus): für `/web/<name>/…` zu
  Routen desselben Netzes (`<netz>` und `<netz>/<knoten>`), Websites an, deren `sites` den Namen nennen; für
  `/app/<id>/…` die die App nennen; für `/login.js` jede mit `sites`. In der Reihenfolge der Datei, höchstens 8
  Versuche. Nie für `/`, `/v4/…`, `bridge3/…`, nie bei Not-Aus der gewählten Route.
- Ein Knoten, der eine Verbindung verweigert hat, kommt **10 s** lang als letzter dran, wenn die Website andere Hosts
  hat (unter Windows dauert eine Verweigerung rund 2 s – sonst wartete jede Datei so lange). Höchstens 1.024 gemerkte
  Ports. Das Protokoll geht weiter sofort zu seinem Knoten.
- Ist die Datenbank eines Knotens gerade belegt, bleibt die Routen-Datei, wie sie ist (keine Runde ohne seine
  Websites); der nächste Takt versucht es wieder.
- Der Pfad bleibt derselbe (alle Knoten haben dieselben Pfade); die Hülle verlinkt relativ (`../../app/<id>/`), jede
  Anfrage weicht für sich aus.

### 22.3 „View“ und Bridge-Browser
- „View“ (Owner-Dashboard): der Leser des Owner-Knotens, wenn er läuft; sonst eines laufenden Knotens dieses PCs im
  selben Netz, der die Website ausliefert; sonst irgendeines laufenden mit Leser. Läuft keiner, gibt es keinen Link.
- Der Bridge-Browser nahm schon vorher einen laufenden Knoten (docs/08 §12).

### 22.4 Was nicht geht (echter Grund)
Eine öffentliche Adresse gehört einem Gerät (Tailscale Funnel). Ist ein PC ganz aus, geht sein Link nicht; die Website
bleibt über die Adressen der anderen Hosts und den Bridge-Browser erreichbar. Auf einem PC läuft das Tor weiter, auch
wenn der Owner-Knoten aus ist – dort geht sogar sein Link weiter. Ein Link für jeden Ausfall braucht einen
Dauer-Eingang (Oracle, Teil 48) oder eine eigene Domain.

### 22.5 Abnahme
- e2e (BridgeControll, echte Knoten, Tor, Tailscale-Attrappe): Owner + Mithost (Stufe 2, `web`) auf einem PC, beide
  öffentlich, Owner-Knoten aus → „View“, öffentlicher Link, Adresse des Mithosts und Bridge-Browser liefern die
  Website; Startseite des Mithosts bleibt „No websites“; eine fremde Website über den Mithost `404`; Sperre wirkt
  sofort; Regel auf „nur Stufe 3“ → Mithost zeigt nichts mehr.
- Knoten: Hülle/App/`login.js` am Stufe-2-Host nur für eigene Websites; Angriffe (fremde App, nicht ausgeliefert,
  Stufe 1, ohne `web`, Regel 3, Inhaber unter Stufe 2, gesperrt).
- Tor: Ausweichen nur bei Verbindungsfehler, nur gleiches Netz, nur passende `sites`, nie `/`, `/v4/`, `bridge3`,
  Not-Aus; kaputte `sites` in der Datei abgelehnt.


## 23. Anmelden auf der Website selbst: das Login-Fenster (Teil 47, Ziel 2e, 12.12.2026, ADR 0039)
Paddy (10.12.): Die Website eines Knotens, der nicht der Owner ist, läuft online. Anmelden auf der Website geht nicht
(rot „That did not work (not found)“), oben in der Leiste steht aber „eingeloggt“. Paddy will beim Anmelden **nicht**
auf den Login-Knoten wechseln: Man bleibt auf derselben Website (gleiche Adresse), der Login-Knoten kümmert sich nur
um die Anmeldedaten.

### 23.1 Befund (aus dem Code)
- Die Hülle eines Eingangs, der nicht Anmelde-Knoten ist, schickte zu `<login_url>/web/<name>/` (§18.3). Dort zeigt
  der Anmelde-Knoten die Website über seinen Leser (docs/08 §8). Server-Code (`POST /app/<id>/api/…`) läuft aber nur an
  Hosts (docs/09 §13): Der Anmelde-Knoten antwortet `404`, die Vorlage zeigt „That did not work (not found)“. Die
  Leiste meldet sich am Anmelde-Knoten an – daher „eingeloggt“.
- Warum es den Sprung gab: Ein Passkey gilt nur für den Host des Anmelde-Knotens (WebAuthn Relying Party, §9.2), und
  die Sitzung samt Merk-Cookie (§16) gehört diesem Ursprung. Eine Seite an einem anderen Ursprung kann beides nicht
  selbst benutzen.

### 23.2 Ablauf (H: Knoten der Hülle, L: Anmelde-Knoten)
Wie „Mit … anmelden“ bei großen Anbietern: ein kleines Fenster von L, die Website bleibt, wo sie ist.
1. Die Hülle an H (`info.login_node` = `elsewhere` mit `login_url`) zeigt **„Log in“**. Ein Klick darauf oder eine
   Anmelde-Bitte der Website (`ask`, §9.4) öffnet das **Login-Fenster** `<login_url>/login/window` als kleines
   Browser-Fenster (`window.open`). Lässt der Browser es nicht zu (ohne Klick des Nutzers), zeigt die Hülle einen
   kleinen Dialog mit dem Knopf „Log in“ – der Klick öffnet es.
2. Das Fenster (Bridges eigene Seite an L, §23.4) meldet sich beim Öffner: `{"bridge":"login-window","ready":true}`
   (an jeden Ursprung, ohne Geheimnis).
3. Die Hülle antwortet nur ihrem eigenen Fenster (`event.source`) und nur, wenn die Nachricht vom Ursprung von L kommt:
   `{"bridge":"login-window","app":…,"name":…,"nonce":…}` (Ziel-Ursprung = der von L).
4. Das Fenster nimmt nur Nachrichten seines Öffners. Den **Ursprung der Website** `O` nimmt es aus `event.origin` – den
   setzt der Browser, keine Seite kann ihn fälschen. Es prüft `app` (ID) und `name` (Namens-Zeichen) und meldet an wie
   in der Hülle an L: Merk-Cookie (`resume`, §16) oder Passkey, neues Konto, Gerät koppeln, wiederherstellen. Oben
   steht, für wen: „Log in to <name> on <Host von O>“.
5. Das Fenster fragt L `POST /v4/login/window {session, app, name, origin, credential_id, remember}` (§23.3) und
   bekommt `{key, key_exp, token, user, name, exp}`. Ohne Zustimmung des Kontos: `403 CONSENT_NEEDED` → die Frage
   „<Website> wants to use your Bridge Login“ (§20.3) im Fenster → „Allow“ (Passkey) → noch einmal.
6. Das Fenster schickt dem Öffner `{"bridge":"login-window","nonce",key,key_exp,token,user,name,exp,remember}` mit
   Ziel-Ursprung `O` (der Browser liefert nur, wenn der Öffner noch dort ist) und schließt sich.
7. Die Hülle prüft Quelle, Ursprung, `nonce` und jedes Feld (Formate, Längen), merkt sich den Schlüssel und sagt dem
   Rahmen `changed` – die Website fragt wie bisher und bekommt Nutzer, Name und App-Zeichen (§9.4).
8. **Neues App-Zeichen** (5 Minuten vor Ablauf, wenn die Website fragt): `POST <login_url>/v4/login/site {key, app}` –
   wie jede `/v4/`-Anfrage mit CORS, ohne Cookies → `{token, user, name, exp}`. `401`/`403`: der Schlüssel gilt nicht
   mehr → abgemeldet.
9. **Abmelden** in der Hülle: `POST <login_url>/v4/login/site/end {key}` → L löscht den Schlüssel; die Hülle vergisst
   ihn.
10. **Angemeldet bleiben** (Häkchen im Fenster; wer per Merk-Cookie hereinkommt, hatte es schon an): der Schlüssel gilt
    30 Tage und die Hülle hält ihn im `localStorage` ihres Ursprungs unter `bridge4.login.<app>` – nur die Hülle
    berührt ihn; der Seiten-Speicher der Websites (`bridge4.site.<app>`, docs/07 §5a) kommt nie an ihn heran. Sonst
    gilt er 12 Stunden und liegt nur im Speicher der Seite.

### 23.3 Website-Schlüssel an L
- 32 Byte Zufall. L speichert nur den SHA-256 mit Netz, Konto, Gerät (Passkey-ID), App, Ursprung und Ablauf
  (Datenbank, Schema 18 `login_site_keys`). Höchstens **64 je Konto** und **100.000 je Netz** (die ältesten gehen).
- Ein Schlüssel gibt **nur App-Zeichen für seine eine Website** – keine Sitzung, keine Konto-ID (Nutzer-ID je Website wie
  bisher, §9.4), keine Geräte, keine Zustimmungen.
- `POST /v4/login/window` prüft: L ist Anmelde-Knoten (§18); die Sitzung gilt und stammt von L; das Gerät
  (`credential_id`) gehört zum Konto; das Konto hat der Website zugestimmt (§20); `name` zeigt jetzt auf `app` (wie
  `allow/prepare`); `origin` darf diese Website zeigen:
  - Form `https://<host>[:port]` (für Tests `http://localhost[:port]`), Standard-Port weggelassen, ≤ 200 Zeichen;
  - gleich dem Ursprung einer öffentlichen Adresse auf der Karte (im Log) eines Knotens, der **diese Website zeigt**:
    ein Website-Eingang (Siegel Stufe 3, §13) oder ein Host, der für die aktuelle Version der App zählt und seine
    gehosteten Websites zeigen darf (§22.1). Die Version holt L über seinen Leser und prüft sie wie dort (beide
    Unterschriften, Inhaber, Sperren).
  - Sonst `403 ORIGIN_NOT_ALLOWED` – das Fenster sagt: „This page can not use the login of <Netz>.“
- `remember` (wahr/falsch) bestimmt den Ablauf: 30 Tage oder 12 Stunden.
- `POST /v4/login/site {key, app}` prüft: L ist Anmelde-Knoten; Schlüssel bekannt und nicht abgelaufen; `app` ist die des
  Schlüssels; das Gerät gehört noch zum Konto (entfernt oder wiederhergestellt → Ende); die Zustimmung gilt noch
  (widerrufen → Ende); der Ursprung darf die Website noch zeigen (Host entfernt, Siegel weg → Ende). Ein beendeter
  Schlüssel wird gelöscht → `401 NO_SESSION`.
- `POST /v4/login/site/end {key}` löscht den Schlüssel; Antwort immer `{"ok":true}` (verrät nicht, ob es ihn gab).
- **Wechsel des Anmelde-Knotens** (§18.4): Zeichen des alten zählen nicht mehr (§18.1), sein `site` antwortet `403`
  → die Hülle ist abgemeldet, der nächste Klick öffnet das Fenster am neuen.
- Grenzen wie alle Login-Aufrufe: Körper ≤ 16 KiB, Lese-Eimer je Adresse (`admit_read`).

### 23.4 Login-Fenster und Hülle
- **Fenster** `GET /login/window` an jedem öffentlichen Knoten (wie `/login/move`), statisch, mit Bridges eigenem
  Skript unter `/login/window.js` (derselbe Inhalt wie `/login.js`, im Fenster-Modus; eigener Pfad, damit der Not-Aus
  der Websites eines Knotens, §3, das Anmelden für die Websites anderer Knoten nicht abschaltet). CSP wie die Hülle,
  `frame-ancestors 'none'`, `no-store`, **ohne** Abschottung vom Öffner (`Cross-Origin-Opener-Policy: unsafe-none`) –
  sonst trennte der Browser das Fenster von der Hülle. Ist der Knoten nicht Anmelde-Knoten, sagt das Fenster, warum.
  Ohne Öffner (direkt aufgerufen) meldet es an und sagt danach „You are logged in. Go back to the website.“
- **Hülle an H**: `connect-src 'self' <Ursprung von L>` (nur wenn L woanders ist und eine Adresse hat) und
  `Cross-Origin-Opener-Policy: same-origin-allow-popups` (sie erreicht das Fenster, das sie öffnet; Fenster, die *sie*
  öffnen, bleiben abgeschottet). Leiste angemeldet: Name und „Log out“; Geräte und erlaubte Websites verwaltet man an
  L (Hülle dort oder Fenster). Der Sprung zu `<login_url>/web/<name>/` entfällt.
- **Hülle an L** bleibt wie bisher (Anmelden direkt, §9.4).
- Auf der Website am eigenen Host gehen die Server-Aufrufe damit sofort. Über den Leser („View“, Bridge-Browser) bleibt
  der Server-Code fremder Websites eine eigene Aufgabe (docs/07 §11.7, Ziel 2c).

### 23.5 Restrisiken (bewusst)
- Jede Seite an einem erlaubten Ursprung kann das Fenster öffnen und Schlüssel für Websites bekommen, denen das Konto
  zugestimmt hat – auch Hüllen anderer Netze und Bridge-3-Server hinter demselben Tor (gemeinsamer Ursprung, §9.5).
  Das ist dasselbe Risiko wie bisher für die Hülle an L.
- Der Betreiber von H sieht den Schlüssel (sein Knoten liefert die Hülle aus). Er ist Host der Website oder ein
  Stufe-3-Eingang und sieht die App-Zeichen beim Server-Code ohnehin; der Schlüssel gibt nur Zeichen für diese eine
  Website und nur, solange H sie zeigen darf.
- Mit „Angemeldet bleiben“ liegt der Schlüssel im `localStorage` von H: Skripte desselben Ursprungs könnten ihn lesen
  (§9.5, wie `bl_remember` in §16).
- Eine fremde Seite kann das Fenster öffnen, bekommt aber nichts: Den Ursprung setzt der Browser, L prüft ihn.
- L stellt weiter für jeden Nutzer die Zeichen aus (§18.1). Dass der Host die Passkey-Unterschrift selbst prüft, ist
  eine spätere, getrennte Härtung (ADR 0039, Alternativen).

### 23.6 Abnahme
- e2e (`phase10_window`): Fenster-Anfrage mit Zustimmung → Schlüssel und Zeichen, das am Host gilt; `site` → neues
  Zeichen; `site/end` → danach `401`; „angemeldet bleiben“ 30 Tage, sonst 12 h. Angriffe: fremder Ursprung, Ursprung
  eines Stufe-2-Knotens, der die Website nicht hostet, Ursprung eines Mithosts einer anderen Website, ohne Zustimmung,
  Name einer anderen Website, Sitzung eines anderen Knotens, fremdes Gerät, Schlüssel für eine andere App, kaputter
  Schlüssel, abgelaufen (Speicher-Test), Zustimmung widerrufen (auch nach neuer Zustimmung bleibt der Schlüssel weg),
  Gerät nicht mehr im Konto (nach Wiederherstellung), Mithost darf nicht mehr zeigen (`apps.public_level` 3), an einem
  Knoten, der nicht Anmelde-Knoten ist; Grenze 64 je Konto (Speicher-Test).
- Knoten: Kopfzeilen von Fenster und Hülle (CSP mit Ursprung von L, COOP), Fenster-Skript unter `/login/window.js`.
- Tor: `/login/window` und `/login/window.js` gehen auch beim Not-Aus durch, ohne Ausweich-Knoten.
- Browser (`sdk/javascript/test/window.test.js`, drei Ursprünge auf `localhost`: H, L, eine fremde Seite): Die Hülle
  öffnet das Fenster, das Fenster gibt den Schlüssel nur ihr; eine fremde Seite als Öffner bekommt nichts, auch wenn sie
  den Ursprung von H behauptet; die Hülle nimmt nichts mit falscher Nonce, in falscher Form oder von einem anderen
  Ursprung; die Website bekommt das Zeichen; Abmelden; „angemeldet bleiben“ übersteht das Neuladen.
- Paddy testet (Plan-Karte).

### 23.7 Im Bridge-Browser: ein Knoten dieses PCs bürgt (Teil 47, Ziel 2f, 14.12.2026)
Bisher (docs/08 §12) zeigte der Bridge-Browser Websites ohne Login. Angemeldet wurde nur an der öffentlichen Adresse
des Anmelde-Knotens („Mit Bridge Login öffnen“). Jetzt ist die Seite von BridgeControll die Hülle
(`http://127.0.0.1:<bc-port>`, auch `localhost`) und öffnet dasselbe Login-Fenster wie §23.2.
- **Problem**: Eine Adresse auf diesem PC steht auf keiner Karte. L kann sie nicht aus dem Log prüfen, und jedes
  Programm mit eigenem Webserver auf diesem PC hätte eine Adresse derselben Art.
- **Lösung: Ein Knoten dieses PCs bürgt** (`via`). BridgeControll unterschreibt mit dem Schlüssel eines eigenen
  Knotens, der im Netz ein **aktives Siegel** hat (der Knoten des Bridge-Browsers zuerst), eine Anfrage (`rq`, docs/04
  §7): `aud` = L, `op` = `browser-login`, Körper genau `{app, origin}`. Das kann nur, wer den Ordner des Knotens hat;
  ein fremder Webserver auf diesem PC kann es nicht.
- **Ablauf**:
  1. Die Website im Rahmen bittet ums Anmelden, oder der Nutzer klickt „Anmelden“ in der Leiste. Der Rahmen hat wie in
     der Hülle ein Einmal-Geheimnis (docs/07 §5a): BridgeControll hängt `#bridge=<pass>` an seine Adresse und antwortet
     nur mit passendem `pass` über den Port der Frage. Die Seite öffnet `<login_url>/login/window`. Sperrt der Browser
     das Fenster (ohne Klick), zeigt sie einen Dialog mit dem Knopf „Anmelden“.
  2. Meldet das Fenster `ready` (nur dieses Fenster, nur vom Ursprung von L), holt die Seite die Bürgschaft:
     `POST /api/browser/login {node, app, origin}`. BridgeControll unterschreibt nur für den eigenen Ursprung
     (`http://127.0.0.1:<bc-port>` oder `http://localhost:<bc-port>`) und nur, wenn das Netz einen Anmelde-Knoten hat.
     Die Seite antwortet dem Fenster `{bridge:"login-window", app, name, nonce, via}`.
  3. Das Fenster nimmt `http://127.0.0.1:<port>` als Ursprung an. Es zeigt „Log in to <name> in the Bridge-Browser on
     this PC“ und schickt `via` mit `POST /v4/login/window`.
  4. L prüft wie in §23.3, nur statt „Ursprung zeigt die Website“:
     - `origin` ist `http://127.0.0.1:<port>` oder `http://localhost:<port>` (Port 1–65535, ohne führende Null);
     - `via` ist eine Anfrage für L (`aud`) mit `op` `browser-login`, höchstens **30 Minuten** alt (Zeit zum Anmelden,
       auch mit neuem Konto; ±5 Minuten Uhrabweichung) und mit dem Körper genau `{app, origin}` dieser Anfrage;
     - sie ist von einem Knoten mit aktivem Siegel im Netz unterschrieben (nicht gesperrt);
     - die Nonce gilt nur einmal (zweimal → `409`). Verbraucht wird sie erst nach Geräte- und Zustimmungs-Prüfung:
       „Allow“ im Fenster fragt mit derselben Bürgschaft noch einmal.
     - Sonst `403 ORIGIN_NOT_ALLOWED`; `via` zu einem Ursprung im Internet oder nicht in der Form einer Anfrage → `400`.
  5. Der Schlüssel merkt sich den bürgenden Knoten (Schema 19, Spalte `via`). Bei `site` muss dessen Siegel noch
     gelten und der Knoten darf nicht gesperrt sein, sonst endet er (wie „Ursprung darf nicht mehr zeigen“).
  6. Die Seite hält Schlüssel und Zeichen im Speicher. Mit „Angemeldet bleiben“ legt sie den Schlüssel im
     `localStorage` von BridgeControll ab (`bridge4.login.<app>`, mit der Adresse von L und dem Ablauf). Neue Zeichen
     und Abmelden gehen direkt an L (`/v4/login/site`, `/site/end`).
  7. Die Website bekommt Nutzer, Name und Zeichen wie in der Hülle: nur mit `pass` und nur über ihren Port. Ihre
     Server-Aufrufe gehen über den Leser an einen Host (Ziel 2c), der das Zeichen prüft.
- **Seite von BridgeControll** (nur `/`):
  - `connect-src 'self'` plus die `https`-Ursprünge der Anmelde-Knoten der Netze dieses PCs;
  - `Cross-Origin-Opener-Policy: same-origin-allow-popups`, damit sie das Fenster erreicht, das sie öffnet.
- **Restrisiken**:
  - Ein Programm, das die Schlüsseldatei eines Knotens lesen kann (es läuft als dieser Windows-Nutzer), kann bürgen. Es
    könnte ohnehin alles, was BridgeControll kann.
  - Ein Schlüssel für `127.0.0.1` gibt nur Zeichen für diese eine Website und nur, solange der bürgende Knoten
    gesiegelt ist.
  - Wer bürgt, ist der Nutzer selbst: Ein fremder Knoten kann für `127.0.0.1` bürgen, aber der Browser liefert das
    Ergebnis nur an die Seite auf dem PC, an dem der Nutzer sitzt.
- **Abnahme**:
  - e2e (`phase10_window`): Mit Bürgschaft gibt es Schlüssel, Zeichen und `site`. Angriffe, die scheitern müssen:
    - ohne `via`;
    - `via` für einen anderen Knoten, eine andere App oder einen anderen Ursprung;
    - falsches `op`, zu alt, zweimal benutzt;
    - von einem Schlüssel ohne Siegel, mit kaputter Unterschrift;
    - `via` mit Internet-Ursprung.

    Wird das Siegel entzogen oder der Knoten gesperrt, endet der Schlüssel.
  - Speicher: Schema 19.
  - BridgeControll: `/api/browser/login` unterschreibt nur für den eigenen Ursprung und mit einem gesiegelten Knoten;
    CSP und COOP der Seite.
  - Browser-Test des Fensters: Ursprung `127.0.0.1`, `via` geht an L.

## 24. Windows-Benachrichtigungen (Phase 8, Schritt 6 Rest; 15.12.2026, ADR 0041)
BridgeControll sagt Bescheid, wenn auf diesem PC etwas passiert, das Paddy wissen oder entscheiden muss, auch wenn die
Seite von BridgeControll nicht offen ist.
- **Wann** (je Knoten dieses PCs):
  1. **Knoten ausgefallen**: Der Wächter gibt einen Knoten auf (Zustand `failed`: zu oft beendet, wird nicht mehr neu
     gestartet). Ebenso das Tor (öffentlicher Eingang). Einmal je Ausfall; nach einem neuen Start wieder.
  2. **Neue Meldung** (nur Owner-Knoten): offene Meldungen (`/v4/admin/reports`), die nach der zuletzt gesehenen
     eingegangen sind (`received`).
  3. **Neue Mithost-Anfrage** (jeder Knoten, docs/07 §11.6): offene Anfragen im Ordner des Knotens, nach der zuletzt
     gesehenen eingegangen (`at`).
  4. **Log-Alarm**: Die Zahl der Beweise gegen Log-Führer, die der Knoten hält, steigt (wie das rote Banner im
     Dashboard).
- **Inhalt**: nur der Netz-Name aus den eigenen Einstellungen (sonst der Knoten-Name) und Zahlen – **nie Text von
  anderen** (Meldetext, Name einer Website, Name eines Mitglieds): Eine Windows-Meldung sieht aus wie eine vom System,
  fremder Text darin wäre ein Weg für Täuschung. Steuerzeichen werden zu Leerzeichen, Titel ≤ 120, Text ≤ 300 Zeichen.
- **Klick** auf die Meldung öffnet `http://127.0.0.1:<port>/#/netz/<id>` (beim Ausfall des Tors und beim Test die
  Einstellungen) im Browser. Die Meldung enthält kein Geheimnis: Ohne Sitzung zeigt die Seite „nicht angemeldet“ – dann
  BridgeControll über das Startmenü öffnen.
- **Erstes Sehen**: Für einen Knoten ohne gespeicherten Stand gilt der heutige Stand als gesehen (keine Flut alter
  Meldungen beim ersten Start). Der Stand liegt in `notify.json` im App-Ordner (`{"on", "seen": {<knoten>: {"reports",
  "hosting", "evidence"}}}`, nur Knoten der Einstellungen, Datei ≤ 64 KiB).
- **Grenzen**: Runde alle 30 s. Je Art und Knoten höchstens eine Meldung in 10 Minuten; was in der Pause dazukommt,
  zählt die nächste mit („3 new reports“). Insgesamt höchstens 12 Meldungen je Stunde. Je Runde höchstens eine Abfrage
  der Meldungen je laufendem Owner-Knoten (100 Zeilen).
- **Ein/Aus**: Einstellungen → „Notifications“, Schalter „Windows notifications“ (Standard: an; `POST /api/notify
  {"on"}`). Aus: es wird nichts gezeigt, der gesehene Stand läuft weiter (nach dem Einschalten keine Flut). „Send a test
  notification“ (`POST /api/notify/test`) zeigt sofort eine Test-Meldung, auch wenn der Schalter aus ist, und sagt, ob
  Windows Meldungen von BridgeControll zulässt (sonst Hinweis: Windows-Einstellungen → System → Benachrichtigungen).
- **Technik** (Windows): Windows PowerShell 5.1 (`powershell.exe -NoProfile -NonInteractive -EncodedCommand`, ohne
  Fenster, wie das Startmenü) mit `Windows.UI.Notifications.ToastNotificationManager`. Absender-Kennung
  `Bridge4.BridgeControll`, angemeldet unter `HKCU\Software\Classes\AppUserModelId\Bridge4.BridgeControll`
  (`DisplayName` „BridgeControll“, `IconUri` = `bridgecontroll4.ico` im App-Ordner) – das Skript schreibt den Eintrag
  bei jeder Meldung (idempotent). Alle Werte stehen XML-maskiert in PowerShell-Strings mit einfachen Anführungszeichen
  (`'` verdoppelt). Ein Fehler (kein PowerShell, Meldungen in Windows aus) landet im Log, nie ein Abbruch.
- **Linux/macOS**: keine Meldungen; der Schalter sagt „only on Windows“.
- **Abnahme** (bc-t `notify`, mit einem Ersatz für Windows, der die Meldungen sammelt): Ausfall eines Knotens → genau
  eine Meldung, nach neuem Start und erneutem Ausfall wieder; neue Mithost-Anfrage → Meldung, alte beim ersten Sehen →
  keine; Meldung → Meldung mit Zahl; Pause und Obergrenze; Schalter aus → nichts, danach keine Flut; Test-Meldung.
  Angriffe: ein Netz-Name mit XML, Anführungszeichen und Steuerzeichen bricht weder aus dem XML noch aus dem Skript
  aus (U); Text anderer kommt nie in eine Meldung; kaputte `notify.json` → wie ohne Datei.

## 25. Melden auf öffentlichen Seiten mit Bridge Login (15.12.2026, ADR 0042)
Paddy (15.12.): Wer eine Website öffentlich aufruft, sieht nur die Melde-Mail, aber kein richtiges Meldesystem.

### 25.1 Befund (aus dem Code)
- Melden (docs/08 §6) braucht ein **Mitglied**: Sitzung am Empfänger, vom Mitglied signierte Anfrage, Text an den
  Log-Führer versiegelt (Umschlag vom Mitglied). Besucher öffentlicher Seiten sind keine Mitglieder. Sie haben
  höchstens ein Bridge-Login-Konto (Passkey), aber keinen Schlüssel, mit dem der Browser signieren oder versiegeln
  könnte – die Hülle hat bewusst keine Krypto-Bibliothek (§9.4).
- Der Rahmen zeigt deshalb nur „Report: <Kontakt>“ (Mail oder Link aus dem Manifest, docs/08 §2).

### 25.2 Entscheidung
- **Der Anmelde-Knoten L nimmt die Meldung an und bürgt für das Konto.** Sitzungen stellt ohnehin nur L aus (Passkey
  geprüft, §18) – er ist der Vertrauensanker der Konten. Neu: `POST /v4/login/report` (§25.3).
- **Gemeldet wird im Login-Fenster** (§23) – auch an einem anderen Eingang H öffnet die Hülle nur das Fenster von L.
  Text, Konto und Sitzung gehen nie über H; der Knoten der Hülle ist oft der Host der gemeldeten Website. Die Hülle an
  L meldet in ihrem eigenen Dialog.
- **Ohne Zustimmung zur Website** (§20): Wer eine Phishing-Seite meldet, gibt ihr damit nicht seinen Login. Die Website
  erfährt nichts (kein `changed`, kein Zeichen, kein Schlüssel).
- Die Kontakt-Mail bleibt (für Besucher ohne Konto).

### 25.3 `POST /v4/login/report`
`{session, app, name, origin?, reason, text}` → `{"ok":true,"id":…,"duplicate":bool}`.
- Nur am Anmelde-Knoten (sonst `403`, Grund wie bei `info`), Körper ≤ 16 KiB, Lese-Eimer je Adresse wie alle
  `/v4/login/…`.
- `session`: eine Sitzung dieses Knotens (§9.4), sonst `401 NO_SESSION`.
- `app` (ID) und `name` (Namens-Zeichen): `name` zeigt auf `app` (wie beim Fenster, §23.3) – gemeldet wird eine Website
  dieses Netzes. Ziel der Meldung ist die App-ID.
- `origin` (das Fenster schickt den Ursprung des Öffners, den der Browser nennt): Form wie §23.3, und dieser Ursprung
  darf die Website zeigen, sonst `403 ORIGIN_NOT_ALLOWED`. Ohne `origin`: die Hülle an L selbst.
- `reason`: `illegal|phishing|adult_unlabeled|spam|other`. `text`: 0–500 Zeichen, Zeilenumbruch erlaubt, sonst keine
  Steuerzeichen.
- **Melder** = Pseudonym je Netz und Konto: `Id::of_digest(SHA-256("bridge4/report/login" ‖ 0 ‖ Netz ‖ 0 ‖ Konto))`.
  Admins sehen nicht die Konto-ID. Dieselbe Person hat im Netz immer dasselbe Pseudonym (für Grenzen und Doppelte),
  verschiedene Konten haben verschiedene. Stufe 0.
- L baut daraus eine Meldung wie in docs/08 §6: signierte Anfrage **von L** (`iss` = `aud` = L, `op:"report"`) mit dem
  Body `{target, reason, sealed, login:<pseudonym>}`. Den Text versiegelt L an den ersten Log-Führer (Umschlag von L).
- Gespeichert und begrenzt wie jede Meldung bei ihrem Empfänger: je Melder 10 in 24 Stunden, Doppelte, volle Tabelle.
  Stufe 0 verdrängt keine anderen Meldungen. Weitergereicht wird sie wie jede andere (je Takt, bis zu 7 Tage).

### 25.4 Weitergabe und Prüfung beim Log-Führer
- Das Body-Feld `login` nimmt ein Knoten nur an, wenn `iss` der Meldung **der aktuelle Anmelde-Knoten** ist
  (`login_node`). Dann ist `login` der Melder (Stufe 0), sonst `403`. Ein Mitglied kann es nicht setzen:
  `POST /v4/report` lehnt das Feld ab (`403`).
- `POST /v4/node/report` nimmt der Log-Führer außer von Gateways auch vom Anmelde-Knoten an, wenn es dessen eigene
  Meldung ist. Der Anmelde-Knoten ist nicht immer ein Gateway.
- Admin-Antwort (`/v4/admin/reports`) mit neuem Feld `login`: wahr bei einem Besucher mit Bridge Login. Dann ist
  `reporter` das Pseudonym und `via` der Anmelde-Knoten. BridgeControll zeigt „from a visitor with Bridge Login“.

### 25.5 Hülle und Fenster
- Leiste: Knopf **„Report“** hinter An- und Abmelden, sobald das Netz einen Anmelde-Knoten mit Adresse hat. Ohne
  Anmelde-Knoten bleibt nur die Kontakt-Mail.
- **Hülle an L**: Ein Klick öffnet ohne Sitzung zuerst das Anmelden, danach den Dialog **„Report <Website>“**.
  Der Dialog zeigt Website und Netz, wer die Meldung liest, die Gründe als Auswahl, ein Textfeld (optional, ≤ 500
  Zeichen) und „Send report“.
  - Antwort: „Thank you – the admins of <Netz> got your report.“
  - Doppelt: „You reported this website already – the admins have it.“
  - Sonst der Fehler als Text (z. B. zu viele Meldungen heute).
- **Hülle an H**: Ein Klick öffnet das Login-Fenster im **Melde-Modus**: Der Gruß der Hülle an das Fenster trägt
  `report: true`. Das Fenster meldet an (Merk-Cookie oder Passkey), zeigt dann denselben Dialog statt den
  Website-Schlüssel zu holen und schickt als `origin` den Ursprung des Öffners. Dem Öffner gibt es nichts zurück. Nach
  dem Senden zeigt es den Dank und „Close“.
- Bridge-Browser: Er meldet weiter über BridgeControll (als Mitglied, docs/08 §12). Den Melde-Modus mit `via` gibt es
  nicht.

### 25.6 Restrisiken (bewusst)
- L liest den Text einer Konto-Meldung (er versiegelt ihn). L stellt aber auch die Sitzungen aus und hält die Konten
  (§9.3, §23.5).
- Wer viele Konten anlegt, kann öfter melden: höchstens 5 neue Konten je Adresse und Stunde, je Konto 10 Meldungen am
  Tag. Meldungen lösen nie etwas aus und verdrängen keine Meldungen von Mitgliedern.
- Eine fremde Seite kann das Fenster im Melde-Modus öffnen. Gemeldet wird aber nur, was der Nutzer selbst abschickt,
  und nur eine Website, die dieser Ursprung zeigen darf. Das Fenster nennt Website und Adresse.
- Wechselt der Anmelde-Knoten, bevor eine Meldung weitergereicht ist, lehnt der Log-Führer sie ab. Sie bleibt beim
  alten Anmelde-Knoten.

### 25.7 Abnahme
- e2e: Ein Konto meldet über L (Sitzung). Die Admins am Log-Führer sehen die Meldung mit `login: true`, Pseudonym,
  Grund, geöffnetem Text und `via` = L. Doppelt gemeldet → `duplicate`. Die 11. Meldung am Tag → `429`. Das Pseudonym
  ist je Konto gleich, zwischen Konten verschieden und nicht die Konto-ID.
- Angriffe: keine oder gefälschte Sitzung (`401`); Knoten ist nicht Anmelde-Knoten (`403`); Name einer anderen Website
  (`400`); fremder Ursprung (`403`); Text zu lang oder mit Steuerzeichen, unbekannter Grund (`400`); ein Mitglied
  setzt `login` (`403`); ein Gateway reicht eine Meldung mit `login` in eigenem Namen weiter (`403`).
- Hülle und Fenster im echten Browser (`sdk/javascript/test/window.test.js`, `browser.test.js`):
  - An H: „Report“ öffnet das Fenster im Melde-Modus. Gemeldet wird mit dem Ursprung von H nur an L, ohne
    Website-Schlüssel. Auch nach frischem Anmelden folgt der Dialog, und nach abgelaufener Sitzung kommt das Anmelden
    zurück.
  - Angriff: Melde-Modus zusammen mit `via`, das Fenster nimmt die Seite nicht an.
  - An L: erst Anmelden, dann der Dialog; die zweite Meldung zeigt „schon gemeldet“.
- Text-Katalog vollständig; Paddy-Test.

## 26. Tray-Symbol (15.12.2026, ADR 0043)
Paddy (08.12., docs/14 §7 Nr. 7): ein Symbol unten rechts mit „Open BridgeControll“, „Standard design“, „Quit“.

### 26.1 Verhalten
- Unter Windows zeigt BridgeControll beim Start ein Symbol im Infobereich (Bridge-Zeichen, Tooltip
  „BridgeControll“). Linker Klick: wie „Open BridgeControll“. Rechter Klick: das Menü.
  - **Open BridgeControll**: öffnet das Dashboard im Browser, angemeldet (neuer Anmelde-Link wie beim zweiten Start).
  - **Standard design**: zurück auf das Standard-Design (Grund „Menü“, wie das Startmenü „BridgeControll (standard
    design)“), dann wie „Open“.
  - **Quit**: beendet BridgeControll wie „Quit“ auf der Startseite (Knoten werden sauber gestoppt). Das Symbol
    verschwindet sofort.
- Texte aus dem Katalog (`tray.*`), nicht aus dem Design – das Symbol gehört zum System.

### 26.2 Umsetzung
- Ein versteckter Prozess von Windows PowerShell 5.1 (`-Sta`, ohne Fenster) zeigt das Symbol
  (`System.Windows.Forms.NotifyIcon`, `ContextMenuStrip`). Das Skript ist fest; Symbol-Pfad und Texte sind maskierte
  Strings.
- Ein Klick schreibt genau ein Wort als Zeile auf die Standardausgabe: `open`, `standard` oder `quit`. BridgeControll
  liest die Leitung und tut das Passende. Andere Zeilen werden übergangen; eine Zeile hat höchstens 64 Byte (längere
  werden verworfen). „Open“ und „Standard design“ höchstens einmal je 2 Sekunden.
- Das Skript prüft alle 500 ms, ob seine Eingabe-Leitung zu ist (BridgeControll beendet oder abgestürzt). Dann nimmt es
  das Symbol weg und endet.
- Endet der Prozess von selbst, startet BridgeControll ihn nach 30 s neu, höchstens 5 Mal je Programmstart.
- Ohne die Symbol-Datei (`bridgecontroll4.ico` im Datenordner, wie beim Startmenü) nimmt das Skript das Standard-Programmsymbol von
  Windows.

### 26.3 Grenzen
- Nur Windows. Unter Linux und macOS gibt es kein Symbol.
- Kein Schalter zum Abschalten (später, falls gewünscht).

### 26.4 Abnahme
- U: Das Skript enthält nur maskierte Texte, PowerShell liest es fehlerfrei. Zeilen: die drei Befehle, Fremdes und zu
  lange Zeilen werden übergangen, „Open“ ist gebremst.
- bc-t: ein nachgebildetes Symbol meldet `open` (Anmelde-Link geht auf), `standard` (Design ist danach Standard),
  `quit` (BridgeControll endet).
- Von Hand (Test mit `#[ignore]`): Das echte Symbol erscheint, und es verschwindet, wenn die Eingabe zugeht.


## 27. Bridge-PIN für den Admin-Schlüssel (16.12.2026, ADR 0044)
Paddy (16.12.): „Bridge-PIN für den Admin-Schlüssel: ja.“ docs/02 §5 und ADR 0040 hatten sie als eigenen Schritt
offen gelassen: DPAPI schützt eine **Kopie** des Ordners, aber nicht vor einem Schadprogramm, das als Paddy läuft.

### 27.1 Was die PIN schützt
- Nur `admin-key.json` des Owner-Knotens (Alltags-Schlüssel des Netzes: Siegel, Sperren, Einladungen, Regeln, Namen,
  Meldungen). Knoten-, App- und Betreiber-Schlüssel bleiben wie bisher (Knoten müssen ohne Mensch laufen).
- Mit PIN ist der Inhalt der Datei mit einem Schlüssel aus der PIN verschlüsselt (Argon2id → ChaCha20-Poly1305); unter
  Windows liegt das Ganze zusätzlich in DPAPI (ADR 0040). Ohne PIN kann niemand – auch kein Programm als Paddy – mit
  dem Admin-Schlüssel signieren, solange BridgeControll gesperrt ist.
- Die PIN ist **freiwillig** (empfohlen; das Owner-Dashboard zeigt einen Hinweis, solange keine gesetzt ist).

### 27.2 Format
Die Datei (unter Windows im DPAPI-Umschlag) enthält dann statt des Admin-Schlüssels:
```json
{"v":4,"t":"admin-key-locked","net":"<netz-id>","node":"<owner-knoten-id>","url":"<adresse>","admin":"<admin-id>",
 "pin":{"kdf":"argon2id","m":65536,"tc":3,"p":1,"salt":"<16 Byte>","nonce":"<12 Byte>","data":"<Chiffretext>"},
 "rescue":"<für den Hauptschlüssel versiegelt>"}
```
- `data` = der bisherige Inhalt (`{"v":4,"t":"admin-key",…}`) Byte für Byte, verschlüsselt mit ChaCha20-Poly1305;
  Schlüssel = Argon2id (Version 0x13) über die PIN mit `salt`, `m` KiB Speicher, `tc` Durchläufen, `p` Spuren, 32 Byte.
  Zusätzliche Daten: `"bridge4/admin-pin\n"` ‖ kanonisches JSON von `{admin, net, node, url}` – die lesbaren Felder
  lassen sich nicht unbemerkt ändern.
- Neu geschrieben werden immer `m = 65536` (64 MiB), `tc = 3`, `p = 1` und neue Zufallswerte für `salt` und `nonce`.
  Gelesen werden nur `m` 19.456–262.144, `tc` 1–10, `p` 1–4 (eine veränderte Datei kann keine 4 GiB verlangen, Z5).
- `rescue` = derselbe Inhalt, versiegelt für den Empfangs-Schlüssel des Hauptschlüssels aus dem Genesis-Manifest
  (`bridge-core::backup::seal`, wie das Owner-Backup). Nur die 24 Wörter öffnen ihn – wer sie hat, kann ohnehin neue
  Admins einsetzen; es entsteht kein neuer Weg.
- Lesbare Felder (`net`, `node`, `url`, `admin`) braucht BridgeControll ohne PIN (welches Netz, welcher Knoten).
- Grenzen: Datei ≤ 16 KiB (wie jede Schlüsseldatei, ADR 0040).

### 27.3 Regeln für die PIN
- 6–64 Zeichen (Ziffern, Buchstaben, Zeichen), keine Steuerzeichen. Abgelehnt: alles dasselbe Zeichen (`000000`) und
  reine Ziffernfolgen auf- oder absteigend (`123456`, `987654`). Empfohlen: 8 Zeichen oder mehr mit Buchstaben.
- Ändern braucht die alte PIN, Entfernen die aktuelle PIN, „PIN vergessen“ die 24 Wörter.

### 27.4 BridgeControll: Sperren und Entsperren
- **Gesperrt** (nach dem Start, nach „Lock now“ und nach der Wartezeit): Der Admin-Schlüssel liegt nicht im
  Speicher. Eine Aktion, die ihn braucht, antwortet `423` mit `{"error","pin":"<knoten>"}`; die Oberfläche fragt in der
  System-Schicht (docs/14 §6.1) nach der PIN und wiederholt danach dieselbe Aktion einmal (ihre Bestätigung gilt weiter;
  der PIN-Dialog bekommt keinen eigenen Pass).
- **Entsperrt**: Der geöffnete Inhalt liegt nur im Speicher von BridgeControll (wird beim Sperren überschrieben). Jede
  Aktion der Oberfläche (`POST`) verlängert die Zeit; Abfragen im Hintergrund nicht.
- **Wartezeit** (Einstellung „Lock after“, für alle Netze): 5, 15 (Standard), 60 oder 240 Minuten; gespeichert in
  `pin.json` im App-Ordner.
- **Falsche PIN**: Ab der 5. falschen Eingabe in Folge wartet BridgeControll vor der nächsten Prüfung 30 s, danach
  jeweils doppelt so lange, höchstens 15 min (Fehler mit der Wartezeit; das Dashboard zeigt `wait`). Es läuft höchstens eine PIN-Prüfung zur Zeit
  (Argon2id kostet Rechenzeit und 64 MiB).
- **Was wartet, solange gesperrt ist**: Owner-Backup (die Runde zeigt „Waiting for your Bridge PIN“), Benachrichtigung
  über neue Meldungen, neues Siegel nach geänderter Adresse, Erneuern von Website-Versionen des Owner-Knotens (sie
  beginnt 60 Tage vor dem Ende – jedes Entsperren in dieser Zeit reicht). Ehrlich: Das ist der Preis – ein Schlüssel,
  den ein Programm jederzeit benutzen kann, schützt nicht vor einem Programm.

### 27.5 Schnittstellen
| Aufruf | Was |
|---|---|
| `POST /api/nodes/<id>/pin-unlock` `{"pin"}` | entsperrt → `{"ok","pin"}` (Zustand wie im Dashboard) |
| `POST /api/nodes/<id>/pin-lock` | sperrt sofort |
| `POST /api/nodes/<id>/pin-set` `{"pin","old"?}` | setzt die PIN (Owner-Knoten muss laufen: Hauptschlüssel-Karte für `rescue`) oder ändert sie (`old`) |
| `POST /api/nodes/<id>/pin-remove` `{"pin"}` | entfernt die PIN (gefährlich: Bestätigung der System-Schicht) |
| `POST /api/nodes/<id>/pin-forgot` `{"words","pin"}` | neue PIN mit den 24 Wörtern (gefährlich) |
| `POST /api/pin/minutes` `{"minutes"}` | Wartezeit |
- Im Owner-Dashboard: `pin: {set, unlocked, until, minutes, choices, wait}` (`until` in ganzen Minuten, `wait` in
  Sekunden auf 5 aufgerundet – grob, damit die Oberfläche nicht bei jeder Abfrage neu zeichnet). Oberfläche: Karte „Bridge PIN“ (Set PIN, Change,
  Remove, Forgot PIN, Lock after), Anzeige „Locked“ / „Unlocked – locks in … min“ mit „Lock now“. Jede Eingabe von PIN
  und 24 Wörtern geschieht in der System-Schicht.
- **Kommandozeile**: Ist der Schlüssel gesperrt, fragt `bridge-node` nach „Bridge PIN“ (wie bei `net rescue`: unter
  Unix verdeckt, unter Windows sichtbar, docs/06 §10). Setzen und Ändern nur in BridgeControll.
- **Owner-Backup**: enthält den Inhalt der Datei wie er ist (mit PIN also gesperrt). Nach „Restore“ gilt dieselbe PIN;
  wer sie nicht mehr weiß, nimmt „Forgot PIN“ mit den 24 Wörtern.

### 27.6 Restrisiken (bewusst)
- Solange entsperrt ist, kann ein Schadprogramm als Paddy den Speicher von BridgeControll lesen; ein Keylogger sieht
  die PIN. Die Sperre verkürzt das Fenster, verhindert es nicht.
- Wer den Ordner **und** Paddys Windows-Anmeldung hat, kann PINs offline durchprobieren. Argon2id mit 64 MiB macht
  jeden Versuch teuer; eine 6-stellige Ziffern-PIN hält trotzdem nur Tage, nicht Jahre – daher der Rat zu längeren
  PINs. Unter Linux fehlt die DPAPI-Schicht.
- Die Sperre gilt für BridgeControll. Wer auf der Kommandozeile die PIN eingibt, hat den Schlüssel für diesen einen
  Befehl offen.

### 27.7 Abnahme
- core U: PIN-Regeln; Siegeln/Öffnen; falsche PIN, geänderte Felder, Salt, Nonce, Daten, zu große Parameter → Fehler.
- node U: Admin-Schlüssel sperren, mit PIN und mit `rescue` öffnen, ändern, entfernen; lesbare Felder ohne PIN;
  gesperrte Datei ohne PIN → klare Meldung; fremdes `rescue`.
- bc-t: ohne PIN wie bisher; PIN setzen → Admin-Aktion `423` → entsperren → Aktion geht; falsche PIN, Wartezeit nach
  5 Fehlern; sperren; ändern, entfernen, vergessen (24 Wörter); Owner-Backup wartet gesperrt und läuft entsperrt.
  „Zeit abgelaufen → wieder gesperrt“ und die Wartezeiten prüft der Unit-Test von `pin` (ohne echte Minuten).
- CLI U: gesperrter Schlüssel fragt nach der PIN.
