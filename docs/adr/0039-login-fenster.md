# ADR 0039 – Login-Fenster statt Sprung zum Anmelde-Knoten

- **Status**: angenommen (12.12.2026; Teil 47, Ziel 2e; Paddys Wunsch vom 10.12.2026). Ergänzt ADR 0027 (Bridge
  Login) und ersetzt dessen Weiterleitung von einem anderen Eingang (docs/11 §18.3).
- **Kontext**: Angemeldet wird nur am einen Anmelde-Knoten L (ADR 0027 Nachtrag 2), weil ein Passkey an dessen Host
  gebunden ist (WebAuthn Relying Party). Eine Hülle an einem anderen Knoten H schickte den Besucher deshalb zur selben
  Website an L. Seit Mitglieder eigene Websites hosten (ADR 0037, 0038) und Mithosts sie zeigen (ADR 0036), hostet L
  viele dieser Websites nicht: Ihr Server-Code antwortete dort `404` („That did not work (not found)“), obwohl die
  Leiste „eingeloggt“ zeigte. Paddy: kein Sprung, gleiche Adresse; der Login-Knoten kümmert sich nur um die
  Anmeldedaten.
- **Entscheidung** (docs/11 §23):
  - Die Hülle an H öffnet ein **Login-Fenster** von L (`/login/window`, Bridges eigene Seite). Passkey, Merk-Cookie und
    Sitzung bleiben am Ursprung von L.
  - Das Fenster spricht mit der Hülle nur über `postMessage`. Den Ursprung der Website nimmt es aus `event.origin`
    (setzt der Browser) und schickt sein Ergebnis nur dorthin.
  - L gibt einen **Website-Schlüssel** aus: 32 Byte Zufall, nur der Hash bei L gespeichert, gebunden an Konto, Gerät,
    eine App und einen Ursprung, 12 Stunden oder mit „Angemeldet bleiben“ 30 Tage. Er tauscht sich bei L nur gegen
    App-Zeichen dieser einen App (CORS ohne Cookies) und endet mit Abmelden, Ablauf, entferntem Gerät,
    Wiederherstellung, Widerruf der Zustimmung oder wenn der Ursprung die Website nicht mehr zeigen darf.
  - L gibt ihn nur für einen **Ursprung, der die Website zeigen darf**: die Adresse eines Stufe-3-Eingangs oder eines
    zählenden Hosts der aktuellen Version, der seine Websites zeigen darf (aus dem Log und der geprüften Version).
  - Die Hülle an L bleibt, wie sie ist.
- **Alternativen**:
  - **Sprung zu L** (bisher): bricht Websites, die L nicht hostet, und man verlässt die Adresse.
  - **Sitzung an H weitergeben**: H bekäme Zeichen für jede erlaubte Website und die Konto-ID (damit wären Nutzer über
    Websites hinweg verfolgbar) – ein Stufe-2-Mitglied hätte Macht über fremde Websites.
  - **Unsichtbares iframe von L**: Browser sperren oder trennen Drittanbieter-Cookies und -Speicher, das Merk-Cookie
    (`SameSite=Strict`) käme nicht an; Passkeys in fremden iframes sind eingeschränkt.
  - **WebAuthn „Related Origins“**: höchstens etwa fünf Domains, nicht in allen Browsern, und Tailscale-Namen gehören
    nicht dem Netz.
  - **Längere App-Zeichen** (statt Schlüssel): ein Zeichen ließe sich nicht vor Ablauf beenden; Widerruf und Abmelden
    wirkten erst nach Stunden.
  - **Host prüft die Passkey-Unterschrift selbst** (Paddys Frage „Brauchen wir den Login-Knoten überhaupt?“): Der
    Passkey bleibt trotzdem an einen Host gebunden – das Fenster braucht es also auch dann. Zusätzlich bräuchte jeder
    Host die Konten, jeder Besuch einen Passkey-Druck, und ein böser L könnte fremde Challenges weiterreichen. Bleibt
    eine spätere, getrennte Härtung (Z6): L ist heute schon Stufe 3 und vom Owner gesiegelt.
- **Folgen**:
  - Anmelden geht auf jeder Website an ihrer eigenen Adresse; ihr Server-Code läuft am Host, der sie ausliefert.
  - Neue Aufrufe an L (`/v4/login/window`, `/site`, `/site/end`), eine Tabelle (Schema 18), ein Fenster-Modus in
    `login.js`. Die Hülle an H darf L erreichen (`connect-src`) und Fenster öffnen (`same-origin-allow-popups`).
  - Nach dem Neuladen bleibt man an H angemeldet nur mit „Angemeldet bleiben“ (Schlüssel im `localStorage` von H, wie
    das Merk-Cookie an L ein bewusstes Restrisiko, docs/11 §9.5, §16).
  - Der Server-Code fremder Websites über den Leser („View“, Bridge-Browser) bleibt eine eigene Aufgabe (Ziel 2c).

## Nachtrag 1 (14.12.2026, Teil 47, Ziel 2f): Bridge-Browser
- **Kontext**: Der Bridge-Browser in BridgeControll zeigt Websites unter `127.0.0.1`. Diese Adresse steht auf keiner
  Karte, L kann sie nicht prüfen.
- **Entscheidung**: Die Seite von BridgeControll ist die Hülle und öffnet dasselbe Fenster. Für ihren Ursprung
  (`http://127.0.0.1:<port>` oder `http://localhost:<port>`) gibt L einen Schlüssel nur mit einer **Bürgschaft**: eine
  frische, einmalige Anfrage (`rq`, `op` `browser-login`, höchstens 30 Minuten alt) an L, unterschrieben von einem
  Knoten mit aktivem Siegel, mit genau dieser App und diesem Ursprung. Der Schlüssel endet, wenn das Siegel endet
  (docs/11 §23.7).
- **Alternativen**:
  - **Jeden Ursprung auf 127.0.0.1 annehmen**: Jedes Programm mit Webserver auf dem PC bekäme Schlüssel, bei einem
    gemerkten Login sogar ohne Klick.
  - **Geräte-Code wie bei Fernsehern** (BridgeControll holt den Schlüssel selbst bei L): Der Code ließe sich einem
    Opfer unterschieben (bekanntes Phishing-Muster), und BridgeControll bräuchte eine eigene TLS-Verbindung zu L.
  - **Mitglieds-Schlüssel statt Knoten-Schlüssel**: Nicht jeder PC hat einen Mitglieds-Schlüssel mit Stufe, und seine
    Karte steht nicht sicher im Log.
- **Folgen**: Schema 19 (Spalte `via`). Das Fenster nimmt `127.0.0.1` als Ursprung an. BridgeControll unterschreibt
  Bürgschaften (`/api/browser/login`), und seine Seite darf L erreichen und Fenster öffnen.
