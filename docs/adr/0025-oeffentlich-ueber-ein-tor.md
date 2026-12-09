# ADR 0025 – Öffentlich über ein Tor auf einem Tailscale-Port

- **Status**: angenommen (13.11.2026, mit Paddy besprochen).
- **Kontext**: Bridge 4 soll öffentlich werden (Websites, Apps, Knoten aus dem Internet). Tailscale Funnel ist
  kostenlos, bietet aber nur die Ports 443, 8443 und 10000. Mehrere Netze (und Bridge-3-Server) müssen sich einen Port
  teilen – über den Pfad, wie BridgeControll 3 es mit `/<server-id>` macht. Ob Tailscale den Pfad beim Weiterleiten
  abschneidet, ist nicht sicher.
- **Entscheidung**: Ein eigener Prozess, **das Tor** (`bridgecontroll gate`, Abteil `crates/bridge-gate`), lauscht
  auf `127.0.0.1` und bekommt von Tailscale **einen** Pfad: `/bridge4`. Es verteilt `/<netz>/…` an die Knoten dieses PCs
  (Ziele nur aus einer Routen-Datei von BridgeControll), setzt die Weiterleitungs-Köpfe selbst, begrenzt Verbindungen
  und kennt einen Not-Aus für Websites. Es kommt mit und ohne abgeschnittenes `/bridge4` zurecht. Netze, die 18+
  erlauben, werden nie öffentlich. Websites erscheinen öffentlich in einer **Hülle** des Knotens (Netz, Name, Meldeweg)
  und bleiben in ihrer undurchsichtigen Sandbox-Herkunft (docs/07 §5).
- **Alternativen**: (a) ein Tailscale-Eintrag pro Netz direkt auf den Knoten – hängt am Abschneide-Verhalten von
  Tailscale, jede Änderung braucht Tailscale (langsam, kann scheitern), keine eigenen Grenzen; (b) das Tor im Prozess
  der Oberfläche – das Internet wäre im selben Prozess wie Sitzungen und Admin-Schlüssel (gegen Z1/Abteile).
- **Folgen**: Ein neues Netz braucht keine Tailscale-Änderung; Not-Aus wirkt sofort. Das Tor funktioniert genauso
  hinter anderen Tunneln oder einer eigenen Domain (später, optional). Alle öffentlichen Websites teilen eine Herkunft –
  deshalb bleiben Apps sandboxed ohne eigene Cookies; Konten kommen über Bridge Login (docs/11 §9).
- **Nachtrag (Phase 8, 13.11.2026)**: Auch Knoten von Mitgliedern dürfen hinter ihrem eigenen Tor erreichbar sein
  („Erreichbar machen“) – für das Protokoll, damit ein PC außerhalb des LANs Speicher-Knoten oder Empfänger sein kann.
  **Websites** zeigt aber nur ein Knoten mit Siegel **Stufe 3** (der Knoten prüft das selbst). Statt einer neuen
  Manifest-Regel genügt die Stufe: Stufe 3 vergibt nur der Owner (bzw. Mehr-Augen), sie heißt im Netz ohnehin
  „vertraut“. Das Tor lädt geänderte Routen ohne Neustart (docs/11 §13).
- **Nachtrag 2 (Teil 38, 04.12.2026)**: Mehrere öffentliche Knoten **desselben** Netzes auf einem PC. Eine Route darf
  `<netz>/<knoten>` heißen; das Tor nimmt für `/<netz>/<seg>/…` die Route `<netz>/<seg>`, wenn es sie gibt, sonst
  `<netz>`. Damit sich die Pfade nicht überschneiden, ist `<knoten>` nie einer der reservierten Namen (Pfade des
  Knotens und des Tors, eine Liste in `bridge_gate::route::RESERVED`). Der erste Knoten behält `/bridge4/<netz>` –
  vorhandene Links und Siegel bleiben gültig. Alternative (verworfen): ein eigener Netz-Schlüssel je Knoten
  (`/bridge4/<netz-id>`) – Adressen desselben Netzes sähen fremd aus. Port-Wahl und Adresse beim Anlegen/Beitreten
  automatisch (docs/11 §19); Funnel nie auf einem Port, der Einträge nur fürs Tailnet hat.
- **Nachtrag 3 (Teil 47, 09.12.2026)**: Mithosts ab Stufe 2 mit `web` zeigen die Websites, die sie hosten; das Tor
  weicht beim Verbindungsfehler für `/web/<name>/…`, `/app/<id>/…` und `/login.js` auf eine Route desselben Netzes aus,
  deren Knoten genau diese Website hostet (je Route `sites` in der Routen-Datei). Siehe ADR 0036, docs/11 §3 und §13.
