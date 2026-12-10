# ADR 0038 – Mithosten nur mit Zustimmung

- **Status**: angenommen (10.12.2026; Teil 47, Ziel 2, Schritt 2b-1; Paddys Antwort 3 vom 09.12.2026).
- **Kontext**: Bisher nahm ein Knoten mit `web`-Siegel **jede** gültige Version an, die ihn als Host nennt (07 §5).
  Solange nur der Owner Websites veröffentlichte, war das tragbar. Seit Schritt 2a (ADR 0037) veröffentlicht jedes
  Mitglied ab `apps.min_level` – ein Mitglied könnte fremde Knoten ungefragt Speicher und Bandbreite für seine Website
  geben lassen, und der Mensch hinter dem Knoten hätte keine Wahl. Paddy: ohne Rückfrage nur die eigenen Knoten, alle
  anderen – auch der Netz-Owner – fragen an; annehmen, ablehnen, jederzeit austreten.
- **Entscheidung**:
  - Ein Knoten nimmt eine App, die er **noch nicht hostet**, nur an, wenn ihr Inhaber der Mitglieds-Schlüssel in seinem
    Ordner ist (eigene Knoten, ADR 0037: ein Schlüssel je Netz und PC), wenn er für diese App und diesen Inhaber
    zugestimmt hat, oder wenn er mit `--host-apps anyone` läuft (Vorab-Zustimmung, z. B. ein Dauer-Host). Sonst merkt
    er die Version als **Anfrage** (begrenzt je Inhaber und Knoten, mit Ablauf) und lehnt das Angebot mit `ASKED` ab.
    Was er schon hostet, gilt als angenommen – die Umstellung stoppt keine Website.
  - Die Zustimmung ist eine **Entscheidung des Hosts** und bleibt bei ihm (eigene Tabelle `app_consent` in seiner
    Datenbank), nicht im Netz-Log: Niemand sonst muss sie prüfen, der Inhaber erfährt den Stand über
    `/v4/app/host-state`.
  - Annehmen, Ablehnen und Austreten unterschreibt der **Knoten-Schlüssel**: Wer den Ordner des Knotens hat, entscheidet
    für ihn (BridgeControll auf diesem PC). Das geht auch in geschlossenen Netzen und bevor ein Betreiber-Eintrag im Log
    steht.
  - Eigene Knoten erkennt der Host am **Schlüssel in seinem Ordner**, nicht am Betreiber-Eintrag im Log: Das ist eine
    lokale Tatsache, gilt sofort nach dem Start (kein Wettlauf mit dem Log) und folgt einem ersetzten Schlüssel.
- **Alternativen**:
  - Zustimmung als Log-Eintrag: alle Knoten müssten sie speichern und prüfen, obwohl nur der Host sie braucht; mehr
    Log-Last, mehr Angriffsfläche.
  - Unterschrift des Betreibers (Mitglieds-Schlüssel) statt des Knoten-Schlüssels: braucht den Eintrag im Log, geht in
    geschlossenen Netzen nicht und gibt dem, der den Knoten betreibt, keine zusätzliche Sicherheit.
  - Anfrage als eigene Nachricht des Inhabers: ein zweiter Weg neben dem Angebot unter Hosts; das Angebot (signierte
    Version mit Host-Liste) ist schon die Anfrage.
- **Folgen**:
  - Websites des Owners auf Knoten anderer PCs brauchen jetzt deren Zustimmung (Paddys Wunsch). Bestehende bleiben.
  - Eine Anfrage kostet den Host nur einen Datenbankeintrag (≤ 960 KiB) – höchstens 4 je Inhaber, 32 je Knoten.
  - Abgelehnt bleibt abgelehnt (90 Tage); wieder zulassen kommt mit einer Liste der abgelehnten Apps später.
