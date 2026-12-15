# ADR 0041 – Windows-Benachrichtigungen über PowerShell

- **Status**: angenommen (15.12.2026). Setzt docs/05 Phase 8 Schritt 6 („Windows-Benachrichtigung bei neuer Meldung
  oder ausgefallenem Knoten“) um; Spec docs/11 §24.
- **Kontext**: BridgeControll läuft meist im Hintergrund (Autostart, ohne offene Seite). Fällt ein Knoten aus, kommt
  eine Meldung oder eine Mithost-Anfrage, merkt Paddy das erst beim nächsten Blick ins Dashboard.
- **Entscheidung**:
  - Windows-Meldungen (Toasts) über **Windows PowerShell 5.1** und die WinRT-Klasse `ToastNotificationManager` – wie
    das Startmenü (`startmenu.rs`) mit `-EncodedCommand`, ohne Fenster, mit festem Skript und maskierten Werten.
  - Absender-Kennung `Bridge4.BridgeControll` über den Registry-Eintrag
    `HKCU\Software\Classes\AppUserModelId\Bridge4.BridgeControll` (nur der eigene Benutzer, keine Admin-Rechte).
    Ohne angemeldete Kennung verwirft Windows Meldungen von Programmen ohne Paket.
  - Inhalt nur eigene Namen und Zahlen, nie Text anderer (Täuschung über eine Meldung, die wie vom System aussieht).
  - Klick: Protokoll-Aktivierung mit der Adresse von BridgeControll auf `127.0.0.1`, ohne Geheimnis.
- **Alternativen**:
  - **Crate `windows` (WinRT direkt)**: kein PowerShell-Start je Meldung, aber ein großes zusätzliches Crate für ein
    paar Meldungen am Tag; PowerShell ist auf jedem Windows 10/11 da und schon im Einsatz.
  - **Browser-Benachrichtigungen** (Web Notifications): gehen nur, solange die Seite offen ist – genau dann braucht es
    sie am wenigsten.
  - **Infobereich-Symbol mit Sprechblase** (`Shell_NotifyIcon`): braucht ein Fenster und `unsafe`; kommt mit dem
    Tray-Symbol (Teil 46, Etappe 8), falls überhaupt.
  - **Eigenes URL-Schema** (`bridgecontroll:`), damit ein Klick das Programm mit Anmeldung öffnet: weitere Registry-
    Einträge und ein Eingang, den jede Website auslösen könnte – nicht nötig, das Startmenü öffnet mit Anmeldung.
- **Folgen**: Je Meldung startet PowerShell (~0,5 s, im Hintergrund). Windows speichert die Meldungen im Info-Center –
  deshalb nur Namen und Zahlen, kein Geheimnis. Linux/macOS bekommen (noch) keine Meldungen.
