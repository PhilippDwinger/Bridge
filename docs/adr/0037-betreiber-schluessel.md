# ADR 0037 – Betreiber-Schlüssel: Websites von Mitgliedern über den eigenen Knoten

- **Status**: angenommen (10.12.2026; Teil 47, Ziel 2, Schritt 2a; Paddys Antworten 2–4 vom 09.12.2026).
- **Kontext**: Paddy will, dass **jeder Knoten** eigene Websites und Apps hostet, nicht nur der Owner. Der Kern konnte
  das (Inhaber einer App ist jedes Mitglied), aber zwei Dinge fehlten:
  1. Der Mitglieds-Schlüssel eines PCs (`owner-key.json`) ist in Einladungs- und geschlossenen Netzen **kein
     Mitglied** – Mitglied ist nur der Knoten selbst (er ist mit dem Code beigetreten). Eine zweite Nutzung der
     Einladung hilft nur beim Beitritt, nicht für Knoten, die schon drin sind, und nicht bei Einmal-Codes.
  2. Anmelden (und damit Hochladen) geht nur an **Empfängern**. Ein Mitglieds-Knoten ist meist keiner – er könnte die
     Dateien seiner eigenen Website nicht annehmen.
- **Entscheidung**:
  - **Log-Art `keeper`**: Ein Knoten trägt den Mitglieds-Schlüssel seines PCs als seinen **Betreiber** ein,
    unterschrieben von beiden (07 §11.1, 06 §3). Der Betreiber ist damit Mitglied, solange einer seiner Knoten eine
    Stufe hat, und bekommt die Stufe seines besten Knotens, **höchstens 2**. So gilt Paddys Regel „Mitglieder ab Stufe
    1 im Netz, ab Stufe 2 öffentlich“ mit der Stufe, die man in BridgeControll am Knoten sieht; Stufe 3 für Menschen
    bleibt ein Siegel des Owners. Nur ein Schritt (keine Stufe über Ketten), je Knoten ein Betreiber, je Betreiber
    höchstens 16 Knoten, nicht in geschlossenen Netzen (dort nimmt nur ein Admin auf). Der Knoten trägt sich selbst ein
    und verlängert – BridgeControll legt nur den Schlüssel in seinen Ordner (ein Schlüssel je Netz und PC).
  - **Anmelden beim eigenen Knoten**: Ein Knoten nimmt die Anmeldung seines eigenen Betreibers auch an, wenn er kein
    Empfänger ist – nur für Hochladen und Veröffentlichen (07 §11.2). Kein Postfach, kein Senden, keine Weiterleitung.
  - Neue Netze aus BridgeControll schreiben `apps.min_level: 1`; der Owner stellt es im Dashboard auf 0, 1 oder 2 um
    (3 beendete alle Mitglieds-Websites und bräuchte ein Siegel der Stufe 3 für seinen eigenen Mitglieds-Schlüssel –
    nur per Kommandozeile). Höher stellen stoppt die Websites der Inhaber darunter (07 §4).
  - Löschen eigener Apps geht über `POST /v4/names/submit` (Rückzug, Inhaber = angemeldet), Einträge der Vorlagen
    moderiert auch der Inhaber der App.
- **Alternativen**:
  - Den Knoten-Schlüssel selbst als Inhaber nehmen: Knoten-Schlüssel gehören in den Knoten-Prozess (Abteile), ein
    Knoten-Schlüssel als „Client“ an fremden Empfängern vermischt Rollen (Postfach, `home`), und mehrere Knoten eines
    PCs hätten verschiedene Inhaber – „eigene Knoten“ (Paddys Antwort 3) wäre nicht erkennbar.
  - Zweite Nutzung der Einladung beim Beitritt: kleiner, hilft aber bereits beigetretenen Knoten und Einmal-Codes nicht,
    und der Schlüssel bliebe auf Stufe 0, bis der Owner ihn von Hand siegelt.
  - Mitglieds-Knoten zu Empfängern machen: gibt ihnen viel mehr Recht als nötig (Postfächer, Weiterleitung; Z4).
- **Folgen**:
  - Mitglieder in Einladungs-Netzen können nun auch melden, Namen anmelden und Bridge Login nutzen (sie sind Mitglied).
  - Ein Mitglieds-Knoten verdoppelt höchstens die Zahl seiner Identitäten (Knoten + ein Betreiber); beide beginnen ohne
    eigenes Siegel, der Betreiber erbt nur die Stufe des Knotens (höchstens 2).
  - Mithost-Anfragen mit Zustimmung (Schritt 2b) bauen auf dem Betreiber auf: „eigene Knoten“ = gleicher Betreiber.
