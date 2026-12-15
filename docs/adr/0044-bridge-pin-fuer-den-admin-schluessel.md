# ADR 0044 – Bridge-PIN für den Admin-Schlüssel

- **Status**: angenommen (16.12.2026). Paddy: „Bridge-PIN für den Admin-Schlüssel: ja.“ Setzt docs/02 §5 („Schlüssel
  auf der Platte sind mit einem Passwort (Argon2id) verschlüsselt“) für den Admin-Schlüssel um; ergänzt ADR 0040.
  Spec docs/11 §27.
- **Kontext**: DPAPI (ADR 0040) schützt eine Kopie des Daten-Ordners, nicht aber vor einem Programm, das als Paddy
  läuft – es kann DPAPI genauso aufrufen und mit dem Admin-Schlüssel siegeln, sperren, Regeln ändern. Der
  Admin-Schlüssel ist der einzige Alltags-Schlüssel, den ein Mensch bedient; Knoten-, App- und Betreiber-Schlüssel
  müssen ohne Mensch arbeiten.
- **Entscheidung**:
  - Der Inhalt von `admin-key.json` kann mit einer **PIN** verschlüsselt werden: Argon2id (RFC 9106, Version 0x13,
    64 MiB, 3 Durchläufe, 1 Spur, 16 Byte Salz) → 32 Byte → ChaCha20-Poly1305 mit Zufalls-Nonce. Die lesbaren Felder
    (Netz, Knoten, Adresse, Admin-ID) bleiben offen und sind als zusätzliche Daten gebunden. Unter Windows liegt die
    Datei weiter im DPAPI-Umschlag.
  - **`rescue`**: Derselbe Inhalt, versiegelt für den Empfangs-Schlüssel des Hauptschlüssels (wie das Owner-Backup,
    `bridge-core::backup::seal`). „PIN vergessen“ geht mit den 24 Wörtern; ohne das wäre eine vergessene PIN ein
    verlorenes Netz (BridgeControll kann keinen neuen Admin einsetzen).
  - **BridgeControll hält den geöffneten Schlüssel nur im Speicher** und nur bis zur Sperre (Standard 15 Minuten ohne
    Aktion der Oberfläche, „Lock now“, Programmende). Gesperrt antwortet jede Admin-Aktion `423`; die Oberfläche fragt
    in der System-Schicht nach der PIN und wiederholt die Aktion. Hintergrund-Arbeit mit dem Admin-Schlüssel
    (Owner-Backup, Meldungs-Benachrichtigung, neues Siegel nach Adresswechsel, Erneuern der Websites des Owner-Knotens)
    wartet, bis entsperrt ist.
  - Bibliotheken nur hinter `bridge-core::crypto` (Invariante N1): das Crate `argon2` (RustCrypto) für die Ableitung,
    `chacha20poly1305` wie bisher. Salz und Nonce erzeugt `bridge-core` selbst; kein Aufrufer kann sie vorgeben.
  - Freiwillig, mit Hinweis im Owner-Dashboard. Die Kommandozeile fragt bei gesperrtem Schlüssel nach der PIN;
    setzen/ändern nur in BridgeControll.
- **Folgen**: Ein Schadprogramm braucht zusätzlich die PIN (Keylogger) oder muss die Zeit treffen, in der entsperrt
  ist. Hintergrund-Aufgaben des Owners hängen an einer Entsperrung – Paddy sieht das in der Oberfläche.
- **Alternativen**:
  - **Passwort für alle Schlüsseldateien**: Knoten starten ohne Mensch (Autostart, Server) – geht nicht (ADR 0040).
  - **Schlüssel nach dem ersten Entsperren dauerhaft im Speicher**: Hintergrund-Aufgaben liefen weiter, aber ein
    Programm als Paddy kann den Speicher von BridgeControll lesen – die PIN schützte dann nur bis zum ersten Entsperren.
  - **Eigener Lese-Schlüssel nur für Meldungen**: hielte Benachrichtigungen am Laufen, braucht aber eine neue Rolle im
    Knoten und im Log. Später möglich.
  - **scrypt / PBKDF2**: Argon2id ist der heutige Standard (RFC 9106, OWASP) und speicherhart; PBKDF2 ist auf
    Grafikkarten billig.
  - **Windows Hello / TPM**: an Hardware und Windows gebunden, nicht auf Linux-Servern, viel `unsafe`.
