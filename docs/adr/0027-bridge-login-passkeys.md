# ADR 0027 – Bridge Login: Passkeys, Konten auf den Speicher-Knoten

- **Status**: angenommen (13.11.2026; Paddy: „extra Bridge Login Feature mit Accounts … nur freigeschaltet, wenn das
  BridgeNet einen Knoten zum Speichern mit Verifizierung hat“, kostenlos, ohne fremde Dienste).
- **Kontext**: Öffentliche Websites/Apps sollen Konten haben können. Alle Apps teilen eine Browser-Herkunft (Tor) und
  laufen sandboxed ohne Cookies – Login darf nicht in der App passieren. Passwörter wären stehlbar, E-Mail bräuchte
  einen fremden Dienst.
- **Entscheidung**: Passkeys (WebAuthn, ES256 + EdDSA, ohne Attestation – der Nutzer bestimmt seinen Schlüssel).
  Konten liegen als **selbst-beglaubigte Einträge** auf den Speicher-Knoten (`storage`, Stufe ≥ 2) und werden zwischen
  ihnen abgeglichen; jeder Knoten prüft jeden Eintrag selbst. Wiederherstellung über einen 120-Bit-Code (nur sein Hash
  liegt beim Netz). Der Login läuft in der Hülle (Bridges eigene Seite mit eigenem Skript); Apps bekommen per
  `postMessage` ein kurzlebiges, vom Knoten signiertes **App-Zeichen** mit einer Nutzer-ID nur für diese App; der Host
  prüft es für den Server-Code. Neues Krypto-Baustein-Paket: `p256` (RustCrypto) nur zum **Prüfen** von ES256 in
  `bridge-core::crypto` (Invariante: Krypto nur dort; Signieren nur im Test-Feature `test-vectors`).
- **Umfang v1** (gebaut 13.11.2026): ein Passkey je Konto, Einträge `create` und `recover`; Login an einem Knoten, der
  selbst Speicher-Knoten mit öffentlicher `https`-Adresse ist (BridgeControll: „Login hier einschalten“); Sitzung nur
  im Speicher der Hülle (kein Browser-Speicher, `Cross-Origin-Opener-Policy: same-origin`). Später: angemeldet
  bleiben, gemeinsame Domain für mehrere Eingänge.
- **Nachtrag 14.11.2026 – mehrere Geräte** (Phase 8, Schritt 3, docs/11 §14): 1–8 Passkeys je Konto, jedes Gerät mit
  eigenem Passkey (keine Passkey-Fenster für fremde Geräte). Neue Einträge `add`/`remove`, unterschrieben von einem
  Passkey, den das Konto schon hat – jeder Speicher-Knoten prüft das selbst. Gekoppelt wird mit einem Kopplungs-Code
  (8 Zeichen, 5 min, einmal; auch als QR-Code) und einer Prüfzahl, die beide Geräte zeigen. Verworfen: den Passkey
  selbst teilen (geht nur innerhalb eines Anbieters wie Google/Apple), Hybrid-Anmeldung per Bluetooth (das sind die
  Fenster, die Paddy stören), ein zweiter Wiederherstellungs-Code je Gerät (wäre ein Passwort).
- **Nachtrag 2, 15.11.2026 – ein Anmelde-Knoten je Netz** (docs/11 §18, Paddy): Angemeldet wird nur am **einen**
  Knoten mit dem neuen Dienst `login` (Stufe 3; das Netz lässt keinen zweiten zu). Speicher-Knoten ab Stufe 2 halten nur
  noch geprüfte Kopien der Konten. Grund: Ein Passkey gilt nur für einen Host – mit genau einem Eingang hat jedes Konto
  genau eine Adresse. Ohne Anmelde-Knoten ist Login aus (mit Warnung); wechseln geht, die Daten ziehen mit, die
  Passkeys nicht (Wiederherstellungs-Code, später ein Umzug mit beiden Knoten).
- **Nachtrag 3, 02.12.2026 – Websites voneinander trennen** (Teil 36, docs/07 §5a): Geprüft wurde die Sorge, eine Seite
  könne im Browser Speicher oder Zeichen einer anderen lesen. Ergebnis: Der Seiteninhalt läuft nur unter `/app/<id>/`
  in der Sandbox (nun mit `allow-downloads`), die Sitzung liegt nur im Speicher der Hülle, das App-Zeichen gilt nur für
  seine App. **Entschieden** (Paddy): Die Hülle `/web/<name>/` bleibt Bridges eigene Seite *ohne* `sandbox` mit der
  Login-Leiste; ein Login-Fenster auf eigenem Pfad wäre schwächer (es müsste der Seite glauben, für welche App es ein
  Zeichen ausstellt, und bräuchte `allow-popups-to-escape-sandbox`). Neu: `sandbox` auch auf den eigenen Seiten des
  Tors, der Speicher der Seite über die Hülle (je App getrennt, begrenzt) und Angriffs-Tests (`phase10_sites`,
  `sdk/javascript/test/store.test.js`). **Nachbesserung nach der Sicherheits-Prüfung (03.12.2026):** `event.source`
  allein band die Antwort nicht an die Seite – nach einer Navigation im Rahmen bekam die neue Seite Zeichen und Speicher
  der alten. Jetzt: Einmal-Geheimnis in der `iframe`-Adresse (vom Knoten je Auslieferung), Frage nur mit Geheimnis
  und eigenem `MessagePort`, Antwort nur über den Port, ungefragt nur „changed“. Folge: alte Kopien von `login.js`
  in Apps bekommen keinen Login mehr (fail closed), bis sie die neue haben. Mehrseitige Websites: `carryPass()` (in
  `bridge.js` an) trägt das Geheimnis nur zu Seiten derselben App weiter.
- **Nachtrag 4, 05.12.2026 – Umzug des Anmelde-Knotens** (Teil 45, docs/11 §21): Neuer Eintrag `move` – ein Gerät
  tauscht seinen Passkey der alten Adresse gegen einen der neuen, bestätigt mit dem alten über
  `H("bridge4/login/move\n" ‖ {to, nonce, exp})` (10 Minuten; einmal, weil der alte Passkey danach weg ist).
  **Entschieden**: erst am alten Knoten bestätigen, dann am neuen den Passkey anlegen – der alte Knoten nennt das Ziel
  aus dem Log, die Bestätigung reist nur im Browser. Verworfen: erst den neuen Passkey anlegen und ihn am alten
  bestätigen lassen (ein fremder Link könnte so den Passkey eines Angreifers zur Bestätigung vorlegen; nur eine
  Prüfzahl auf zwei Geräten wie bei §14 hülfe, die gibt es beim Umzug eines Geräts nicht); eine gemeinsame Domain für
  alle Anmelde-Knoten (kostet, gehört nicht allen); alte Passkeys einfach behalten (sie gelten an der neuen Adresse
  nicht). Restrisiko: der neue Anmelde-Knoten sieht die Bestätigung – er ist vom Owner gesiegelt und stellt die
  Sitzungen ohnehin aus.
- **Nachtrag 5, 12.12.2026 – Login-Fenster** (Teil 47, Ziel 2e, docs/11 §23, ADR 0039): Ein anderer Eingang schickt
  nicht mehr zum Anmelde-Knoten, sondern öffnet dessen Login-Fenster; die Website bekommt einen Website-Schlüssel
  (eine App, ein Ursprung) und tauscht ihn bei L gegen App-Zeichen.
- **Alternativen**: Passwörter mit Argon2 (stehlbar, Phishing); Login per E-Mail (fremder Dienst, kostet); OAuth bei
  großen Anbietern (fremd, Tracking); Konten im Transparenz-Log (öffentlich, bläht das Log auf).
- **Folgen**: Kein Geheimnis auf dem Server; ein Speicher-Knoten kann kein Konto übernehmen (nur verweigern). Ein
  Passkey gilt für den Host eines Eingangs (weitere PCs später). Ohne Speicher-Knoten mit Siegel gibt es kein Login.
  Restrisiken (gemeinsamer Ursprung hinter dem Tor, Code an einem bösen Knoten einlösen) in docs/11 §9.5.
