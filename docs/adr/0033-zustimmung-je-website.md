# ADR 0033 – Zustimmung je Website für Bridge Login

- **Status**: angenommen (05.12.2026; Teil 39, Paddy: „Allow“ mit Passkey).
- **Kontext**: Bridge Login ist Single-Sign-on fürs ganze Netz (ADR 0027): Wer an einer Website angemeldet ist, war es
  an jeder – jede Website des Netzes bekam ihr App-Zeichen (mit Anzeigename) ohne Frage. Die Nutzer-ID ist je Website
  verschieden (`H(account, app)`), Teil 36 trennt die Websites im Browser; was fehlte, ist die Entscheidung des
  Nutzers, welche Website ihn überhaupt kennen darf.
- **Entscheidung**:
  - Zwei neue Konto-Einträge `allow` und `revoke` (`bridge-core::login`), signiert von einem Passkey des Kontos wie
    `add`/`remove`; jeder Halter prüft sie selbst. Das Konto hat eine Liste `sites` (höchstens 256).
  - Der Anmelde-Knoten gibt ein App-Zeichen nur für eine erlaubte Website (`403 CONSENT_NEEDED`); die Hülle fragt
    beim `ask` der Website („<Website> wants to use your Bridge Login – Allow / Not now“) und zeigt erlaubte Websites
    mit „Revoke“.
- **Alternativen**:
  - Zustimmung nur in der Hülle oder im Browser-Speicher: gälte nur auf einem Gerät und wäre keine Sperre am
    Aussteller – abgelehnt.
  - Zustimmung mit der Sitzung, vom Anmelde-Knoten bestätigt (ein Klick, ohne Passkey): Die Halter müssten dem
    Anmelde-Knoten glauben, auch einem früheren nach einem Wechsel (historische Prüfung) – mehr Code, schwächer im Sinne
    von Zero Trust; von Paddy abgelehnt.
  - Neue, je Website abgeleitete Nutzer-IDs: gibt es schon seit ADR 0027.
- **Folgen**: Je neuer Website einmal der Passkey (auf einem Gerät – gilt dann auf allen). Ein Widerruf sperrt neue
  Zeichen sofort; ein schon ausgegebenes endet spätestens nach 1 h. Knoten vor Teil 39 können Konten mit `allow`
  nicht fortschreiben – alle Halter aktualisieren. Bestehende Apps sehen bis zur Zustimmung „nicht angemeldet“.
