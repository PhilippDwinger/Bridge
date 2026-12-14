# ADR 0040 – Schlüsseldateien mit dem Schlüsselspeicher des Betriebssystems schützen

- **Status**: angenommen (14.12.2026). Setzt docs/02 §5 um („Programme ohne Mensch nutzen den Schlüsselspeicher des
  Betriebssystems, wo möglich“). Einzige Ausnahme von `forbid(unsafe_code)` (ADR 0003).
- **Kontext**: Die geheimen Schlüssel liegen als Klartext-Dateien im Daten-Ordner: Knoten (`node-key.json`), LAN-TLS
  (`node-tls.pem`), Admin (`admin-key.json`), Owner/Halter (`owner-key.json`), Apps (`apps/<id>.json`) und die
  Backup-App (`backup-app.json`). Unter Unix schützt nur `0600`, unter Windows nur der Benutzerordner. Wer eine Kopie
  des Ordners hat (Sicherung auf USB-Stick oder Cloud, Platte ausgebaut, anderer Benutzer mit Admin-Rechten), hat
  alle Schlüssel. Knoten laufen ohne Mensch (Autostart, Oracle-Server): ein Passwort beim Start geht dort nicht.
- **Entscheidung**:
  - Unter **Windows** wird jede dieser Dateien mit **DPAPI** des angemeldeten Benutzers geschützt
    (`CryptProtectData`, Benutzer-Bereich, nicht Maschinen-Bereich; `CRYPTPROTECT_UI_FORBIDDEN`; zusätzliche Entropie
    `bridge4/secret-file/v1`). Die Datei ist dann
    `{"v":4,"t":"protected","by":"windows-user","data":"<Base64url des DPAPI-Blobs>"}`; darin steckt der bisherige
    Inhalt Byte für Byte.
  - **Lesen** nimmt geschützte und Klartext-Dateien (ältere Dateien, Linux/macOS, Dateien der SDKs). Eine Klartext-Datei
    wird unter Windows nach erfolgreicher Prüfung ihres Inhalts **geschützt neu geschrieben**: temporäre Datei,
    zurücklesen und vergleichen, dann umbenennen. Geht das schief, bleibt die alte Datei und der Knoten läuft weiter
    (Warnung im Log). Eine beschädigte Datei wird nie angefasst (Z8).
  - **Linux/macOS**: unverändert (`0600`). Eine geschützte Datei dort ist ein klarer Fehler („mit Windows geschützt“).
  - **Nicht geschützt** werden Schlüssel an selbst gewählten Pfaden, die auch die SDKs lesen (`agent --agent-key`,
    KI-Dienst): Die SDKs (Python, JavaScript, Java) haben kein DPAPI.
  - **Owner-Backup** (docs/12 §10.2): enthält weiter den Inhalt der Dateien (verschlüsselt für den Netz-Schlüssel),
    nicht den DPAPI-Blob. Auf einem neuen PC schreibt die Wiederherstellung sie dort geschützt. Einen Daten-Ordner
    einfach auf einen anderen PC oder Benutzer zu kopieren geht dagegen nicht mehr: das ist der Zweck.
  - **Grenzen**: geschützte Datei ≤ 64 KiB, Inhalt ≤ 16 KiB.
  - **Code**: das neue Crate `bridge-oskey` (hängt nur von `windows-sys` ab, das schon im Baum ist) enthält die zwei
    Aufrufe mit `unsafe` (je ein Block, kommentiert; der Ausgabe-Puffer wird vor `LocalFree` überschrieben). Es ist das
    einzige Crate mit `unsafe`; nur `bridge-core::crypto` ruft es auf (Invariante N1, ADR 0008), alle anderen nutzen
    `bridge_node::keyfile`.
- **Was es schützt und was nicht**: Es schützt eine **Kopie** des Ordners (anderer PC, anderer Benutzer, ausgebaute
  Platte ohne das Windows-Passwort). Ein Schadprogramm, das als Paddy läuft, kann DPAPI ebenfalls aufrufen – dagegen
  helfen die Bridge-PIN (Admin-Schlüssel, Sperre nach Inaktivität; eigener Schritt) und die Wiederherstellung über die
  24 Wörter. Nach dem Umstellen kann der alte Klartext noch in freien Bereichen der Platte stehen (eine SSD überschreibt
  nicht gezielt); dagegen hilft nur Laufwerks-Verschlüsselung (BitLocker).
- **Alternativen**:
  - **Passwort (Argon2id) für alle Dateien**: Knoten müssen ohne Mensch starten. Für den Admin-Schlüssel kommt die
    Bridge-PIN als eigener Schritt.
  - **Windows-Anmeldeinformationsverwaltung** (Crate `keyring`): Das Geheimnis läge nicht mehr beim Ordner (Aufräumen
    beim Löschen eines Knotens, zweite BridgeControll mit `--data`), höchstens 2.560 Byte, fremdes Crate mit mehreren
    Backends.
  - **Crate `windows-dpapi`**: nur Maschinen-Bereich – jeder Benutzer des PCs könnte die Dateien öffnen; kleines,
    wenig geprüftes Crate.
  - **TPM**: aufwendig, nicht auf jedem PC, und an die Hardware gebunden.
  - **Linux-Server** (Oracle, Teil 48): kein Benutzer-Schlüsselspeicher ohne Sitzung; dort bleibt `0600`, später
    eventuell `systemd-creds`.
