# ADR 0043 – Tray-Symbol über PowerShell

- **Status**: angenommen (15.12.2026). Setzt docs/14 §7 Nr. 7 um (Paddy 08.12.: „Symbol unten rechts mit ‚Open
  BridgeControll', ‚Standard design', ‚Quit'“); Spec docs/11 §26.
- **Kontext**: BridgeControll läuft meist im Hintergrund (Autostart) und zeigt seine Oberfläche nur im Browser. Wer
  es öffnen, auf das Standard-Design zurück oder beenden will, braucht heute das Startmenü oder eine offene Seite.
- **Entscheidung**:
  - Das Symbol im Infobereich zeigt ein **eigener, versteckter Prozess von Windows PowerShell 5.1** mit
    `System.Windows.Forms.NotifyIcon` – wie Startmenü und Benachrichtigungen (ADR 0041): festes Skript als
    `-EncodedCommand`, ohne Fenster, jeder Text als maskierter String (`powershell::quote`).
  - **Rückweg nur über die Ausgabe-Leitung des Kindprozesses**: Ein Klick schreibt eine Zeile (`open`, `standard`,
    `quit`) auf seine Standardausgabe; nur BridgeControll liest sie. Kein Port, keine Datei, kein Schlüssel – kein
    anderes Programm kann so Befehle geben.
  - Ende über die Eingabe-Leitung: Schließt BridgeControll sie (Beenden, Absturz), räumt das Skript das Symbol weg und
    endet. So bleibt kein Geister-Symbol.
- **Alternativen**:
  - **`Shell_NotifyIcon` aus Rust** (Crate `windows-sys` oder `tray-icon`): braucht ein Fenster mit Nachrichtenschleife
    und `unsafe` (nur `bridge-oskey` darf das) oder ein großes Crate mit eigener Ereignisschleife – für drei
    Menüpunkte zu viel.
  - **Tauri-Hülle** (ADR 0003, 0017): bringt das Symbol mit, ist aber ein eigenes Projekt (WebView, Installer).
  - **Befehle über die lokale API** (Start-Schlüssel aus `instance.json`): das Skript müsste ein Geheimnis lesen und
    HTTP sprechen; die Leitung ist einfacher und gehört nur dem Kindprozess.
- **Folgen**: Ein PowerShell-Prozess läuft dauerhaft mit (etwa 40–60 MB). Stürzt er ab, startet BridgeControll ihn nach
  30 s neu (höchstens 5 Mal je Start). Linux/macOS bekommen (noch) kein Symbol.
