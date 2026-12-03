# ADR 0032 – Beitritts-Anker im Einladungslink, Merkle-Baum im Kern

- **Status**: angenommen (03.12.2026; Teil 37, Paddy: Merkle nach `bridge-core`, großer Anker per
  Konsistenz-Nachweis, alle SDKs).
- **Kontext**: Beim ersten Kontakt war der einzige Vertrauensanker die Netz-ID (06 §10, Grenzen nach Prüfung 5): Wer
  die 24 Wörter hat, konnte einem ganz neuen Knoten oder Client ein ganz anderes Log ab Eintrag 0 zeigen – mit einem
  gültigen, aber anderen Gründungs-Manifest oder dem echten Anfang und einem erfundenen Rest. Die Übergangs-Köpfe
  (ADR 0013) schützen nur Knoten, die schon folgen. Das Rust-SDK darf nur `bridge-core` und `bridge-transport` nutzen;
  der Merkle-Baum lag in `bridge-net`.
- **Entscheidung**:
  - Der Einladungslink trägt optional `head=<größe>.<wurzel>`: Größe und RFC-6962-Wurzel der ersten Einträge des
    echten Logs (06 §7). `net create` setzt die Wurzel der Einträge, die es selbst schreibt; `net invite` und
    BridgeControll den neuesten bezeugten Kopf des Owner-Knotens.
  - Wer beitritt, prüft beim ersten Laden: Log mindestens so groß, die ersten `<größe>` Einträge ergeben genau die
    Wurzel. Der Knoten hat das ganze Log (`Tree::root_at`); ein Client liest höchstens 4.096 Einträge und prüft
    einen größeren Anker mit einem Konsistenz-Nachweis des Empfängers (vorhandener Endpunkt `consistency`).
  - Fehlt `head`, gilt der Link weiter (alte Links, Wiederherstellung), der Beitretende warnt in seinem Log.
  - Das Modul `merkle` zieht von `bridge-net` nach `bridge-core` (nur `bridge_core::crypto` darunter); `bridge-net`
    re-exportiert es als `bridge_net::merkle`. Alle SDKs (Python, JavaScript, Java, Luau) prüfen den Anker selbst,
    gegen neue Testvektoren (`merkle`, `anchor`, Links mit `head`).
- **Alternativen**: nur `node` als Anker (schützt nicht vor einem Empfänger mit eigenem Schlüssel und den Wörtern;
  Knoten nutzen Start-Adressen ohne Pin); eine Kopie des Merkle-Codes im SDK (zweimal derselbe heikle Code); den Client
  alle Einträge bis zum Anker lesen lassen (für große Netze zu schwer); Anker nur im Kurz-Code/Netz-Datei (gibt es noch
  nicht).
- **Folgen**: Links werden um etwa 70 Zeichen länger (Grenze 1.024 hält, auch mit 200 Zeichen Adresse und Code). Ein
  Anker ist so alt wie der Link; was danach kommt, prüfen Knoten wie beim Folgen, Clients nicht (06 §10). Ältere
  Programme übergehen `head` (unbekannte Schlüssel werden übergangen) und prüfen wie bisher.
