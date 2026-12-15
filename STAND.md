# STAND – was es in Bridge 4 wirklich gibt (aus dem Code, Stand 16.12.2026)

Diese Datei beschreibt den **Code**, nicht die Pläne. Pläne liegen nur in `Bridge_Claude` (PLAN_TEIL…), STAND.md nur
hier. Jeder Teil endet mit einem Update dieser Datei (CLAUDE.md).

**Status**: `geplant` = nur Spec/Plan, kein Code · `halb` = Code da, aber Spec, Tests, UI oder Aktivierung fehlen ·
`fertig` = Spec + Code + Tests + UI (wo nötig) + „Paddy testet“-Anleitung in der Plan-Karte, Paddy hat es noch nicht
bestätigt · `getestet` = zusätzlich von Paddy benutzt/freigegeben. UI „–“ = keine Oberfläche nötig (Kern, Werkzeug).
**Pfade**: core/net/node/gate/design = `crates/bridge-*/src`, bin = `bin/bridge-node/src`, bc =
`apps/bridgecontroll/src`, sdk = `sdk/`. **Tests**: e2e = `tests/e2e/tests`, bc-t = `apps/bridgecontroll/tests`,
net-t = `crates/bridge-net/tests`, U = Unit-Tests im Modul. **Teil**: P = Phase (docs/05), T = Teil (PLAN_TEIL).

## Kern und Netz
| Bereich | Feature | Status | Code | Tests | Teil | Was fehlt |
|---|---|---|---|---|---|---|
| Kern | Umschlag, Krypto B4-1, N1, kanonisches JSON | fertig | core `crypto`, `envelope`, `json` | U, core `envelope_attacks`, e2e `phase2_*` | P2 | – |
| Kern | Nachrichten senden/abholen/ack, Replay-Schutz | fertig | node `lib.rs` (`/v4/send\|poll\|ack`), store | e2e `phase2_e2e`, `phase2_attacks` | P2 | Oberfläche kommt erst mit Chat (Phase 14) |
| Kern | Grenzen, Kontingente, PoW unter Last | fertig | `bridge-guard` | U, e2e `phase2_attacks` | P2 | – |
| Kern | Schlüsseldateien geschützt (Windows: DPAPI) | fertig | `bridge-oskey`, core `crypto::os_protect`, node `keyfile.rs` (alle Schlüssel des Daten-Ordners; alte Klartext-Dateien werden umgestellt) | U `keyfile`, `bridge-oskey`, core, bc `sites` | ADR 0040 | Linux/macOS weiter Klartext 0600 |
| Kern | Bridge-PIN für den Admin-Schlüssel (Argon2id, Sperre nach Inaktivität, „Forgot PIN“ mit 24 Wörtern) | fertig | core `pin.rs`, `crypto::argon2id`, node `admin_pin.rs`, `admin::At`, bin `opened_admin_key`, bc `pin.rs`, `ui/app.js` (Karte „Bridge PIN“, PIN-Dialog bei 423), `ui/system.js` (verdeckte Felder) | U core `pin`, node `admin_pin`, bc `pin`; bc-t `pin`; bin `tests/pin.rs` | docs/11 §27, ADR 0044 | PIN setzen/ändern nur in BridgeControll; Linux ohne DPAPI-Schicht |
| Netz | Netz erstellen (24 Wörter, Manifest, Assistent) | getestet | net `state.rs`, bc `wizard.rs` | net-t `net_build`, bc-t `control`, `smoke.py` | P3 | – |
| Netz | Beitreten per Link/QR, Einladungen | getestet | core `link.rs`, node `network/`, bc `ops.rs` | e2e `phase3_net`, bc-t `control` | P3 | Echttest mit zweitem PC (Paddy hat keinen) |
| Netz | Beitritts-Anker im Link | fertig | core `link.rs`, `merkle.rs`, alle SDKs | e2e `join_anchor` | T37 | Paddy-Test (PLAN_TEIL37) |
| Netz | Siegel, Stufen, Widerruf, Sperren | fertig | net `statements.rs`, bc `ops.rs` | net-t `net_attacks`, e2e `phase3_net`, bc-t `control` | P3 | – |
| Netz | Transparenz-Log, Zeugen, Gossip, Split-View-Beweis | fertig | net `log.rs`, node `network/` | net-t `net_review4–6`, e2e `phase3_review4–6` | P3 | Test mit mehreren Log-Führern, sehr große Lücken (06 §10) |
| Netz | Weiterleitung zwischen Empfängern (`home`) | fertig | node `network/relay.rs` | e2e `phase3_net` | P3 | – |
| Netz | LAN (mDNS + TLS-Pinning) | fertig | transport `lan/`, node `lan.rs` | e2e `phase3_lan`, U (`--ignored` echt) | P3 | Echttest auf zwei PCs; Zertifikats-Rotation (geplant) |
| Netz | Wächter (Stufe 1 automatisch) | fertig | node `network/watcher.rs`, net `state.rs` | net-t `net_watch`, e2e `phase3_watch` | P3 | Bürgen, Arbeit aufteilen, Aufnahme in `closed`-Netzen (06 §11.8) |
| Netz | Not-Wiederherstellung `net rescue` | halb | bin `lib.rs`, `secret.rs` | e2e `phase3_review5/6`, U | P3 | nur CLI; Windows-Teil nur gelesen geprüft |
| Netz | Log-Führer/Empfänger per Klick übergeben | geplant | – (heute `net rescue --file`) | – | T48 | alles |
| Netz | Föderation (Netze verbinden) | halb | net `federation.rs`, node `network/federation.rs`, CLI `net federate` | e2e `phase6_federation`, net-t `net_federation` | P6 | keine UI; nur Nachrichten (keine Namen/Apps übers Netz hinaus) |
| Netz | Sperrlisten fremder Herausgeber | halb | net `blocklist.rs`, node `blocklists.rs`, CLI `blocklist`, `net blocklists` | nur U + 1 CLI-Test | P4 | keine UI, kein e2e-Test |
| Netz | Namen (`shop.netz`), Suche | fertig | net `names.rs`, node `names.rs`, bc `moderation.rs`, `browser.rs` | net-t `net_names`, `net_review9`, e2e `phase4_names`, bc-t `browser` | P4 | Mitglieds-Knoten melden in BridgeControll nur Adressen eigener Websites an (T47 Z2b-2), keine Knoten-/Personen-Namen |
| Netz | Meldungen, Meldeweg, 18+-Kennzeichnung | fertig | node `reports.rs`, bc `moderation.rs`, CLI `net label` | e2e `phase4_names`, bc-t `browser` | P4 | Melden von Mitglieds-Knoten: in Einladungsnetzen erst, wenn der Knoten eine Stufe hat (Betreiber-Eintrag, T47 Z2a) oder der PC den Owner-Knoten hat; in geschlossenen Netzen nie (08 §11) |

## Apps und Websites
| Bereich | Feature | Status | Code | Tests | Teil | Was fehlt |
|---|---|---|---|---|---|---|
| Apps | Blobs (Dateien nach Inhalt, mehrere Quellen) | fertig | core `blob.rs`, store `blobs.rs`, node `blobs.rs` | e2e `phase4_apps`, `phase4_attacks`, `phase4_review7` | P4a | `Range`/`If-None-Match` (Video springen), paralleles Hochladen |
| Apps | Website hochladen, neue Version, „View“ (Owner) | getestet | bc `sites.rs`, node `apps.rs` | bc-t `sites`, `hosts` | P4a/P8 | – |
| Apps | Website aus Vorlage (13), Designs, Bearbeiten, Einträge | fertig | bc `templates.rs`, `templates/`, node `records.rs` | bc-t `templates`, e2e `phase9_records`, `smoke.py` | P9/T41 | Vorlagen Fotoalbum, Chat (geplant) |
| Apps | Apps löschen (`retire`) | fertig | net `retire.rs`, CLI `app delete`, bc `sites.rs` | e2e `phase8_delete`, bc-t `sites` | P8.1 | – |
| Apps | Server-Code (WASM) + Ereignis-Log je App | fertig | node `appserver.rs`, `bridge-wasm` | e2e `phase5_appserver` (1 Test) | P5 | API nur direkt am Host (Zeile unten) |
| Apps | App-API über den Leser (Bridge-Browser, „View“, Eingänge) | fertig | node `reader.rs` (`reader_api`), transport `post_app` | e2e `phase10_reader_api`, U `reader`, transport U | T47 Z2c | Paddy-Test (PLAN_TEIL47, 2c) |
| Apps | Websites voneinander trennen (Sandbox, Speicher) | fertig | node `apps.rs`, `public.rs`, sdk/javascript | e2e `phase10_sites`, `smoke.py` | T36 | – |
| Apps | Mithosten: Owner und Mitglieder wählen Hosts, Status je Host im Dialog | fertig | bc `sites.rs` (`app-hosts`, `app-host-states`), `ops.rs` (`member_sites`: `nodes`), node `apps.rs`, `apps/hosting.rs` | bc-t `hosts`, `member_sites`, e2e `phase4_apps`, `phase10_consent` | P8/T47 Z2b-1/2b-2 | Paddy-Test (Status je Host, Hosts beim Mitglied) |
| Apps | Mithost zeigt Websites, Tor weicht aus, „View“ über laufenden Knoten | fertig | node `public.rs`, gate `route.rs`, `proxy.rs`, bc `public.rs` | bc-t `hosts`, e2e `phase7_public`, gate-Tests | T47 Z1 | Paddy-Nachtest (PLAN_TEIL47) |
| Apps | Betreiber-Schlüssel: Knoten trägt seinen Betreiber ins Log (`keeper`), Anmelden am eigenen Knoten | fertig | net `keeper.rs`, `state.rs`, node `network/keeper.rs`, `network/gateway.rs`, bc `keeper.rs` (ein Schlüssel je Netz und PC) | net-t `net_keeper`, e2e `phase10_member_sites`, U | T47 Z2a | Paddy-Test (PLAN_TEIL47); Status-Anzeige im Owner-Dashboard, wer wessen Betreiber ist |
| Apps | Eigene Websites/Apps von Mitglieds-Knoten („Your websites“: hochladen, Vorlage, neue Version, Einträge, löschen) | fertig | bc `sites.rs`, `templates.rs`, `ops.rs` (`member_sites`), `ui/app.js`, bin `apps.rs` (Mitglieds-Ordner), node `names.rs`, `appserver.rs` | bc-t `member_sites`, `sites`, e2e `phase10_member_sites`, bin U | T47 Z2a/2b-2 | Paddy-Test; Adresse, Hosts und „Public“-Link bzw. Grund seit Z2b-2 (Public-Link selbst ohne Test: braucht Funnel) |
| Apps | Owner-Übersicht „Websites in the network“: alle Websites mit Adresse, Suche, Filter „nur öffentlich“, Seiten zu 20 (`net-sites`) | fertig | bc `moderation.rs` (`net_sites`, `page_by_name`), `ops.rs` (`person`), `api.rs`, `ui/app.js` | bc U (`pages_by_name_lose_nothing`), bc-t `member_sites` | T47 Z2d | Paddy-Test; Websites ohne Adresse bewusst nicht (Paddy 10.12.) |
| Apps | Owner-Regel „Mitglieds-Websites ab Stufe N“ (`apps.min_level`, neue Netze 1) | fertig | bc `sites.rs` (`apps-min-level`), `wizard.rs`, node `admin.rs` (`NetOptions`), `ui/app.js` | bc-t `member_sites` | T47 Z2a | Paddy-Test; Stufe 3 nur per Kommandozeile |
| Apps | Mithosten nur mit Zustimmung: Anfrage annehmen, ablehnen, austreten (`--host-apps asked\|anyone`) | fertig | store `consent.rs`, node `apps/hosting.rs`, `admin.rs` (`hosting_requests`), bin `lib.rs`, bc `sites.rs` (`hosting`), `ops.rs` (`hosting_view`), `ui/app.js` | store U, e2e `phase10_consent`, bc-t `member_sites` | T47 Z2b-1 | Paddy-Test; abgelehnte Apps wieder zulassen; Backup-Zahl zählt genannte statt haltende Hosts |
| Apps | Version vor Ablauf (1 Jahr) neu signieren | fertig | bin `apps.rs` (`renew`, CLI `app renew`), bc `sites.rs` (`renew_rounds`, alle 6 h, `RenewErrors` → Hinweis an der Website in beiden Dashboards) | bin U `a_version_is_renewed_before_it_ends`, bc-t `sites`, `browser`, bc U `renewal_problems_show_at_their_website_until_cleared` | (07 §8, §9) | – |
| Apps | Verwaiste/fehlende Blob-Dateien aufräumen (fehlende Datei zweimal im Abstand von 10 min → Teile neu holen; Datei ohne Zeile, 1 h unverändert → löschen; ein Schritt je Minute, begrenzt) | fertig | node `blobs.rs` (`blob_cleanup_step`, `Cleanup`), store `blobs.rs` (`blobs_with_parts_after`, `blob_file_lost`, `blobs_known`, `BlobFiles::exists`/`folder`), core `BlobId::from_hex` | e2e `blob_cleanup`, node U, store U, core U | 07 §9.1 | Paddy-Test (PLAN_TEIL47); keine Anzeige in BridgeControll (nur im Log des Knotens) |

## Öffentlich und Login
| Bereich | Feature | Status | Code | Tests | Teil | Was fehlt |
|---|---|---|---|---|---|---|
| Öffentlich | Tor (ein Funnel-Port für alle Netze) | fertig | `bridge-gate` | gate-Tests, bc-t `public` | P7 | Echttest Tailscale (Pfad `/bridge4` abgeschnitten?) |
| Öffentlich | Öffentlich/Erreichbar machen, Adresse automatisch | fertig | bc `public.rs` | bc-t `public`, `public_auto` | P7/P8.2/T38 | Echttest Tailscale |
| Öffentlich | Startseite, Hülle, Status-Seite | fertig | node `public.rs` | e2e `phase7_public` | P7/P8.6 | – |
| Öffentlich | Bridge-3-Server im Netz | fertig | bc `bridge3.rs`, `bridge3_runner.py` | bc-t `bridge3` | P7 | als Name im Netz / auf anderen PCs (geplant) |
| Login | Bridge Login (Passkeys, ID je App, Wiederherstellungs-Code) | fertig | core `login.rs`, node `login.rs`, `login.js` | e2e `phase7_login`, U | P7 | Echttest mit Passkey über Tailscale |
| Login | Anmelde-Knoten je Netz wählen | fertig | bc `public.rs` (`login-on`, `login-node`) | bc-t `login_node` | P8.6 | – |
| Login | Geräte koppeln (Code/QR, Prüfzahl) | fertig | core `login.rs`, node `devices.rs`, `login.js` | e2e `phase8_devices` | P8.3 | Standardname „Gerät 1“ ist deutsch (steht in signierten Daten) |
| Login | Angemeldet bleiben, Zustimmung je Website | fertig | node `remember.rs`, `login.rs` | e2e `phase8_remember`, `phase9_consent` | P8.6/T39 | – |
| Login | Umzug des Anmelde-Knotens | fertig | node `login_move.rs`, `move.js` | e2e `phase7_login`, bc-t `login_node` | T45 | – |
| Login | Login-Fenster: Anmelden auf der Website selbst (Hülle an anderem Knoten → Fenster des Anmelde-Knotens, Website-Schlüssel je App und Ursprung, „angemeldet bleiben“ 30 Tage) | fertig | node `login_window.rs`, `login.rs` (`app_token`), `public.rs` (`/login/window`, CSP/COOP der Hülle), `login.js`, store `login.rs` (Schema 18 `login_site_keys`), net `state.rs` (`website_entrances`) | e2e `phase10_window`, `phase7_login`, store U, net U, gate-Tests, sdk `window.test.js` (Browser) | T47 Z2e | Paddy-Test mit Passkey über Tailscale (PLAN_TEIL47); Bridge-Browser nutzt es noch nicht |
| Login | Anmelden im Bridge-Browser (Seite von BC = Hülle, Login-Fenster des Anmelde-Knotens; ein gesiegelter Knoten dieses PCs bürgt für `127.0.0.1`, docs/11 §23.7) | fertig | node `login_window.rs` (`via`, `vouched_by`), store (Schema 19 `via`), `login.js` (Fenster nimmt `127.0.0.1` mit Bürgschaft), bc `browser.rs` (`login_vouch`, `login_origins`), `http.rs` (CSP `connect-src`, COOP der Seite), `ui/app.js` (Pass + Port, Anmelden/Abmelden) | e2e `phase10_window` (Bürgschaft + Angriffe), js `window.test.js`, bc-t `login_node`, `browser`, bc `http` | T47 Z2f | Die Hülle in BC hat keinen Browser-Test (nur Paddys Test); Seiten-Speicher (`bridge:"store"`) gibt es in BC nicht |
| Login | Melden auf öffentlichen Seiten mit Bridge Login („Report“ in der Leiste; der Anmelde-Knoten nimmt die Meldung mit Sitzung an, verschlüsselt den Text an den Log-Leiter und gibt sie in eigenem Namen weiter, Melder = Pseudonym je Konto und Netz, docs/11 §25, ADR 0042) | fertig | node `reports.rs` (`login_report`, `login`-Feld nur vom Anmelde-Knoten), `login_window.rs` (`/v4/login/report`), `login.js` (Knopf, Melde-Dialog, Fenster im Melde-Modus), bc `moderation.rs`, `ui/app.js` (Anzeige „Besucher mit Bridge Login“) | e2e `phase10_public_report` (Ablauf, Grenzen, Angriffe), node U, bc U, js `window.test.js`, `browser.test.js` (Browser) | T47 | Paddy-Test (PLAN_TEIL47); Melden im Bridge-Browser geht weiter über den Mitglieds-Weg von BC; ohne Anmelde-Knoten bleibt nur die Kontakt-Adresse |

## Speicher, Rechnen, KI, SDKs
| Bereich | Feature | Status | Code | Tests | Teil | Was fehlt |
|---|---|---|---|---|---|---|
| Speicher | Speicher fürs Netz (`--storage-gib`, Siegel) | fertig | node `storage.rs`, bc `storage.rs` | bc-t `storage` | P8.6 | – |
| Speicher | Verteilter Speicher (Erasure 6+4, Proben, Reparatur) | fertig | core `erasure.rs`, sdk/rust `storage.rs`, bc `files.rs` + `ui/app.js` (Abschnitt „Files“: speichern mit Stufe 6+4 … 1+0, Save in Downloads, Check, Repair, Remove, Verlängern im Hintergrund) | e2e `phase5_storage`; U bc `files`; bc-t `files` | P5, docs/09 §4b | Karte nur auf diesem PC (keine Sicherung); ein Streifen ≤ 384 MiB; Bridge Drive (Ordner, Teilen) fehlt |
| Speicher | Bridge Drive (geteilte Ordner) | geplant | – | – | P9 | alles |
| Rechnen | WASM-Rechnen mit Stichproben | halb | `bridge-wasm`, node `compute.rs`, sdk/rust `compute.rs` | e2e `phase5_compute` | P5 | nur SDK/Siegel, keine UI |
| Plugins | Fremde Plugins (Fähigkeiten, Not-Aus) – **Beta** | halb | node `plugins.rs`, CLI `plugin`, bc `plugins.rs` + Abschnitt „Plugins“ (Beta) im Dashboard | e2e `phase5_plugins`, bc-t `plugins`, U | P5, UI 14.12. | Aufruf nur aus dem Rust-SDK; Katalog im Netz, mehrere Knoten je Plugin, Aufrufe aus allen SDKs und Websites (docs/09 §12 „Beta“); Entfernen = Ausschalten |
| KI | KI-Dienst lokal (`bridge-node ai`, Ollama) | halb | `services/ai`, bin `ai.rs` | bin `tests/ai.rs` | P6 | keine UI; nie mit echtem Ollama ausprobiert |
| Agenten | Agenten-Ausweise | halb | core `agent.rs`, node `agents.rs`, CLI `agent` | e2e `phase6_agents` | P6 | nur CLI, keine UI |
| SDK | Rust, Python, JavaScript, Java, Luau + Testvektoren | fertig | `sdk/*`, `sdk/vectors` | e2e `sdk_vectors`, je Sprache, CI `sdks` | P6 | v1 ohne LAN, Ströme, Dateien; Luau-Krypto ohne externe Prüfung |

## BridgeControll
| Bereich | Feature | Status | Code | Tests | Teil | Was fehlt |
|---|---|---|---|---|---|---|
| BC | Knoten verwalten (Start/Stop, Watchdog, Log, Einstellungen) | getestet | bc `supervisor.rs`, `ops.rs` | bc-t `control`, `supervision` | P3 | – |
| BC | Owner-Dashboard (Mitglieder, Siegel, Log-Alarm, „Was kann mein Netz?“) | fertig | bc `ops.rs`, `ui/app.js` | bc-t `control`, `smoke.py` | P3/P7 | Mitglieds-Dashboard: eigene Stufe + „Your websites“ (T47 Z2a), „Hosting requests“ in jedem Dashboard (Z2b-1), Hosts/Adresse/„Public“ für Mitglieds-Websites (Z2b-2); Mitglieder heißen nach Siegel-Karte bzw. „Operator of <Knoten>“, Betreiber-Schlüssel stehen in der Liste (Z2d) |
| BC | Bridge-Browser | fertig | bc `browser.rs` | bc-t `browser`, `security` | P4 | – (Login s. o.) |
| BC | Selbst-Update | fertig | bc `update.rs`, bin `release.rs`, `release.yml` | bc-t `update`, bin `tests/release.rs` | P8.4 | Schlüssel eingetragen (15.12., 0.2.0); aktiv, sobald `releases/bridgecontroll.json` für `bc-v0.2.0` unterschrieben ist; 0.2.0 einmal von Hand installieren |
| BC | Owner-Backup, Netz wiederherstellen | fertig | bc `backup.rs`, bin `backup.rs` | bc-t `backup`, e2e `phase8_backup`, net-t `net_backup` | P8.5 | Knoten anderer PCs halten ein neues Backup erst nach Zustimmung (T47 Z2b-1); „auf n Hosts“ zählt die genannten |
| BC | Installieren, Startmenü, Autostart | fertig | bc `startmenu.rs`, `autostart.rs` | bc-t `startmenu` | P8 | – |
| BC | Alles Sichtbare Englisch, Text-Katalog | fertig | `texts/en.json` (bc, node, gate), core `text.rs` | Katalog-Tests je Programm | T40–44 | „Gerät 1“ (s. o.) |
| BC | Windows-Benachrichtigungen (Knoten aus, Meldung, Mithost-Anfrage, Log-Alarm) | fertig | bc `notify.rs`, `powershell.rs`, Einstellungen „Notifications“ | bc-t `notify`, U (von Hand: `real_notification_arrives`) | P8.6 | Linux/macOS keine; Ausfall von Knoten anderer PCs wird nicht gemeldet |
| BC | Tray-Symbol unten rechts: „Open BridgeControll“, „Standard design“, „Quit“ (Windows, versteckte PowerShell, Klicks nur über die Ausgabe-Leitung; ADR 0043) | fertig | `tray.rs` | bc-t `tray`, U `tray` (+ echtes Symbol von Hand) | 11 §26 | Paddy-Test (PLAN_TEIL47); Linux/macOS ohne Symbol |
| BC | Tauri-Hülle | geplant | – | – | T46 E8 | alles |
| Design | Design-Pakete: Fundament, Standard, System-Schicht | fertig | `bridge-design`, bc `designs.rs`, `ui/system.*` | bc-t `designs`, U | T46 E2 | – |
| Design | Bridge Signature | halb | `apps/bridgecontroll/designs/signature` | bc-t `designs` | T46 E5 | Teil 2 (Icons, Logos, Illustrationen) braucht Etappe 3 |
| Design | Grove-Familie (9 Stile) | getestet | `apps/bridgecontroll/designs/grove*` | bc-t `designs` | T46 E6 | – |
| Design | Layouts, Import/Export, Browser-Rahmen + Vorlagen-Websites | geplant | – (design `lib.rs`: „follow in stages 3 and 4“) | – | T46 E3/4/7 | pausiert seit 09.12. |
| Betrieb | Oracle-Dauer-Knoten, Konsole `bridge` | geplant | – | – | T48/P10 | alles |

## Bekannte Fehler und Testlücken
- `phase4_attacks::manifests_types_signatures_hosts_and_rollback` lokal unter Windows rot (os error 10053), CI grün.
- UI-Rauchtest (`smoke.py`) läuft nur unter Linux (Fake-Tailscale ist ein sh-Skript).
- Dünn getestet (je 1 e2e-Test): App-Server-Code, Föderation, Owner-Backup, Records, Zustimmung je Website.
- Bewusste Grenzen der Specs (nicht als Feature geführt): docs/06 §10, 07 §9, 08 §11, 09 §9, 10 §8, 11 §12, 12 §10.6,
  14 §16.
