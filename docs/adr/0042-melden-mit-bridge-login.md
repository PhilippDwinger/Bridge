# ADR 0042 – Melden auf öffentlichen Seiten: der Anmelde-Knoten bürgt

- **Status**: angenommen (15.12.2026). Spec docs/11 §25, docs/08 §6.
- **Kontext**: Melden (docs/08 §6, ADR 0018) braucht ein Mitglied mit eigenem Schlüssel: Es signiert die Meldung und
  versiegelt den Text an den Log-Führer. Besucher öffentlicher Seiten haben höchstens ein Bridge-Login-Konto (Passkey)
  und im Rahmen keine Krypto-Bibliothek. Sie sahen nur die Kontakt-Mail.
- **Entscheidung**:
  - Der **Anmelde-Knoten** nimmt Meldungen von Konten an (`POST /v4/login/report`, mit Sitzung). Er signiert die
    Meldung selbst, nennt den Melder als Pseudonym `H(Netz, Konto)` im Body-Feld `login` (Stufe 0) und versiegelt den
    Text an den Log-Führer. Jeder Knoten nimmt `login` nur vom aktuellen Anmelde-Knoten an.
  - An einem anderen Eingang wird **im Login-Fenster** gemeldet (Melde-Modus): Der Knoten der Hülle – oft der Host der
    gemeldeten Website – sieht weder Text noch Konto. Melden braucht keine Zustimmung zur Website.
- **Alternativen**:
  - **Krypto in der Hülle** (Schlüssel je Konto im Browser, signieren und versiegeln wie ein Mitglied): eine große
    Bibliothek im einzigen Skript der öffentlichen Seiten und ein Schlüssel im Browser-Speicher eines geteilten
    Ursprungs (§9.5). Der Passkey kann nur WebAuthn-Zusicherungen signieren.
  - **Passkey-Zusicherung je Meldung**, geprüft beim Log-Führer: Er müsste die Konten halten (nur Speicher- und
    Anmelde-Knoten tun das) und jede Meldung kostete eine Passkey-Geste.
  - **App-Zeichen als Beleg**: Die Website und ihr Server-Code sehen die Zeichen – eine bösartige Website könnte im
    Namen ihrer Besucher melden.
  - **Anonym über das Tor**: Es kennt nur die IP-Adresse; ohne Konto gibt es keine sinnvolle Grenze je Melder (Z9).
- **Folgen**: Der Anmelde-Knoten liest den Text von Konto-Meldungen, wie er ohnehin Sitzungen ausstellt und Konten hält.
  Viele Konten bedeuten mehr Meldungen, begrenzt durch die Konto-Grenze je Adresse und 10 Meldungen je Konto und Tag.
  Meldungen lösen nie etwas aus.
