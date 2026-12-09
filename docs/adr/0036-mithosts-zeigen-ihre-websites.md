# ADR 0036 – Mithosts zeigen ihre Websites, das Tor weicht auf sie aus

- **Status**: angenommen (09.12.2026; Teil 47, Ziel 1, Paddys Antwort auf Frage 1).
- **Kontext**: Paddys Test (08.12.): zwei Knoten auf einem PC, Website auf dem Owner-Knoten, der zweite Knoten als
  Mithost, Owner-Knoten aus → die Website ging nicht, obwohl der Mithost lief und sie auslieferte. Nachgestellt
  (`apps/bridgecontroll/tests/hosts.rs`): „View“ zeigte fest auf den Leser des Owner-Knotens, der öffentliche Link
  ging über das Tor fest zum Owner-Knoten (`502`), und die öffentliche Adresse des Mithosts sagte „No websites“ – nach
  ADR 0025 Nachtrag zeigt nur ein Knoten mit Stufe 3 Websites, „Seal now“ im Hosts-Dialog gibt Stufe 2. Nur der
  Bridge-Browser ging. Erwartung: Solange ein Host läuft, ist die Website erreichbar.
- **Entscheidung**:
  - **Mithosts zeigen ihre eigenen Websites.** Ein Knoten mit Siegel **ab Stufe `apps.public_level`** (Standard 2)
    **mit Dienst `web`** zeigt Besuchern aus dem Internet die Websites, **in deren signierter Host-Liste er steht** und
    die er ausliefert: Hülle `/web/<name>/`, `/app/<id>/…` (auch Server-Code) und das Skript der Hülle `/login.js`.
    Startseite (mit der Namensliste) und alle anderen Websites (Leser für nicht gehostete Apps) bleiben bei Stufe 3.
    Die übrigen Regeln gelten unverändert (Inhaber ab Stufe 2, kein 18+, Sperrlisten, Sperren, Rückzug) – jede Anfrage
    prüft den Netz-Zustand, eine Sperre wirkt also sofort.
  - **Neue Netz-Regel** `apps.public_level` (2 oder 3, optional, ohne das Feld 2): Der Owner kann das abschalten
    (`3` = nur Stufe 3 zeigt Websites, wie vor Teil 47). Eine Regel an genau einer Stelle (`bridge-net`,
    `NetState::shows_hosted_apps`), die Knoten und BridgeControll benutzen.
  - **Das Tor weicht aus – auf genau diese Hosts.** BridgeControll schreibt je Route die Websites, die der Knoten
    hostet und öffentlich zeigen darf (App-ID und Namen). Scheitert der **Verbindungsaufbau** zum Knoten einer Route,
    nimmt das Tor für `/web/<name>/…` und `/app/<id>/…` eine andere Route **desselben Netzes** mit Websites an, deren
    Knoten genau diese Website hostet; für `/login.js` eine, die überhaupt eine Website zeigt. Nie für `/`, `/v4/…`
    (das Protokoll gehört zu genau einem Knoten) und `bridge3/…`, nie bei Not-Aus der Route, nie in ein anderes Netz,
    nur Routen aus der Datei. Weil nur der Verbindungsaufbau scheitern darf, geht keine Anfrage doppelt hinaus.
  - **„View“** nimmt den Leser eines laufenden Knotens dieses PCs im selben Netz (zuerst den Owner-Knoten, sonst einen,
    der die Website ausliefert, sonst irgendeinen) – nie einen Knoten, der aus ist.
- **Alternativen**:
  - Mithosts auf dem PC des Owner-Knotens automatisch Stufe 3 geben: hilft nur auf einem PC und macht einen Knoten zum
    Eingang für **alle** Websites des Netzes – mehr Recht als nötig (Z4); von Paddy nicht gewählt.
  - Regel streng lassen und nur erklären: die Website wäre bei ausgeschaltetem Owner-Knoten öffentlich weg, obwohl ein
    Host läuft – gegen den Sinn von Mithosten.
  - Tor weicht auf jede Route desselben Netzes aus und der Knoten dort entscheidet: Besucher bekämen statt `502` ein
    `404` eines Knotens, der die Website gar nicht hat; Paddy wollte genau die Hosts.
  - Tor leitet auch zu Knoten ohne eigene Route: ein Knoten ohne öffentliche Adresse vertraut keinem Proxy und hielte
    Besucher aus dem Internet für den eigenen PC – verworfen (offener Leser).
- **Folgen**: Ein Mithost (Stufe 2, `web`) ist öffentlich nur für seine eigenen Websites ein Eingang, unter seiner
  eigenen Adresse (`…/bridge4/<netz>/<knoten>/web/<name>/`) und – auf demselben PC – unter dem Link des Owner-Knotens,
  solange das Tor läuft. Ist ein PC ganz aus, geht sein Link nicht (die Adresse gehört dem Gerät); die Website bleibt
  über die Adressen der anderen Hosts und den Bridge-Browser erreichbar. Einen Link, der jeden PC-Ausfall übersteht,
  gibt erst ein Dauer-Eingang (Oracle, Teil 48) oder eine eigene Domain. Knoten vor Teil 47 lehnen ein Manifest mit
  `apps.public_level` ab – das Feld steht nur darin, wenn der Owner es auf 3 stellt.
