"""UI-Rauchtest für BridgeControll v2 (ADR 0017) mit Playwright (Python, Chromium).

Startet das gebaute Programm mit einem leeren App-Ordner, geht durch den Assistenten (Meldeweg und Kurzname, liest die
24 Wörter von der Seite, beantwortet den Test), prüft Einladungslink und QR-Code, tritt mit einem zweiten Knoten per
Link bei, siegelt ihn im Owner-Dashboard (Empfänger + Apps) und prüft, dass er Stufe 2 bekommt. Dann der
Bridge-Browser (docs/08 §12): eine kleine App wird auf dem zweiten Knoten veröffentlicht (bridge-node app …), im
Dashboard als „shop“ angemeldet, im Browser gesucht und als shop.<kurzname> geöffnet (im iframe mit Sandbox, über den
Leser des eigenen Knotens), gemeldet - und die Meldung im Owner-Dashboard erledigt. Namen, Beschreibungen und
Meldungstexte mit HTML darin müssen als Text erscheinen. Unterwegs: Bildschirmfotos (deviceScaleFactor 1) und
Prüfungen, dass das Design greift (Schriften geladen, Farben aus den Tokens, keine Knöpfe ohne Design-Klasse,
keine Fehler in der Konsole).

Aufruf:  python3 apps/bridgecontroll/tests/ui/smoke.py [--exe target/debug/bridgecontroll]
                 [--node-exe target/debug/bridge-node] [--shots <ordner>]
"""

import argparse
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

from playwright.sync_api import sync_playwright

VIEWPORT = {"width": 1280, "height": 860}

# The small app the second node hosts (it runs in the sandbox of the reader: inline styles are its own business).
APP_PAGE = """<!doctype html>
<html lang="de"><head><meta charset="utf-8"><title>Laden</title>
<style>body{font-family:system-ui,sans-serif;margin:0;padding:48px;background:#fff8ef;color:#2a1d0c}
h1{font-size:40px;margin:0 0 12px}p{font-size:18px;max-width:36em;line-height:1.5}
.box{margin-top:28px;padding:20px 24px;border-radius:16px;background:#fff;box-shadow:0 2px 10px rgba(0,0,0,.08)}</style>
</head><body><h1>Hallo aus dem Laden</h1>
<p>Diese kleine Bridge-App liegt auf dem zweiten Knoten. Dein eigener Knoten hat sie geladen und jede Datei geprüft.</p>
<div class="box"><b>Heute im Angebot:</b> Pullover, Mützen und Schals.</div></body></html>
"""


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# Stand-in for the Bridge 3 code (docs/11 §8): answers every GET with its address.
FAKE_BRIDGE = """
import http.server, json, threading

class ConnectionMode:
    UNSAFE = "unsafe"

class Bridge:
    def __init__(self, host, port, password, public_url):
        self.host, self.port, self.public_url, self.server = host, port, public_url, None

    def start_server(self, mode):
        bridge = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"url": bridge.public_url, "path": self.path}).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        self.server = http.server.ThreadingHTTPServer((self.host, self.port), Handler)
        self.server.serve_forever()

    def stop_server(self):
        if self.server:
            threading.Thread(target=self.server.shutdown, daemon=True).start()
"""

FAKE_TAILSCALE = """#!/bin/sh
# Stand-in for tailscale (docs/11 §5, §19): the PC's name, nothing served yet, Funnel always works.
case "$1" in
  status) echo '{"BackendState":"Running","Self":{"DNSName":"pc.tail1234.ts.net."}}' ;;
  serve) echo '{}' ;;
  funnel) exit 0 ;;
  *) exit 1 ;;
esac
"""


def update_server(node_exe, data):
    """A local update source (docs/12): a signed announcement of version 9.9.9 (release key made with bridge-node
    release keygen, signed with release sign from the files this server serves). Returns the test source for the app."""
    import http.server
    import json
    import threading
    root = tempfile.mkdtemp(prefix="bc-ui-update-")
    port = free_port()
    os.makedirs(os.path.join(root, "files", "bc-v9.9.9"))
    with open(os.path.join(root, "files", "bc-v9.9.9", "bridgecontroll-linux-x86_64"), "wb") as file:
        file.write(b"neue Version" * 1000)
    handler = lambda *a, **k: http.server.SimpleHTTPRequestHandler(*a, directory=root, **k)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    key = os.path.join(tempfile.mkdtemp(), "release-key.txt")
    made = subprocess.run([node_exe, "release", "keygen", "--out", key], capture_output=True, text=True, check=True)
    public = re.search(r"Programm\): (\S+)", made.stdout).group(1)
    subprocess.run([node_exe, "release", "sign", "--key", key, "--tag", "bc-v9.9.9", "--notes",
                    "Geräte für Bridge Login und Selbst-Update.", "--out", os.path.join(root, "bridgecontroll.json"),
                    "--base", f"http://127.0.0.1:{port}/files/"], capture_output=True, text=True, check=True)
    # Not automatic: the smoke test only looks at the banner and the dialog.
    with open(os.path.join(data, "update.json"), "w", encoding="utf-8") as file:
        file.write('{"auto": false, "failed": null, "last": null}')
    return json.dumps({"base": f"http://127.0.0.1:{port}", "key": public, "first_check_ms": 3600000})


def start_app(exe, data, port, update=None):
    # The start menu entry goes into a temporary place, not into this machine's menu; Tailscale is a stand-in.
    fake = os.path.join(data, "fake-tailscale.sh")
    os.makedirs(data, exist_ok=True)
    with open(fake, "w", encoding="utf-8") as script:
        script.write(FAKE_TAILSCALE)
    os.chmod(fake, 0o755)
    env = dict(os.environ, XDG_DATA_HOME=os.path.join(data, "xdg-data"), BRIDGECONTROLL_TAILSCALE=fake)
    if update:
        env["BRIDGECONTROLL_UPDATE_TEST"] = update
    process = subprocess.Popen(
        [exe, "--data", data, "--port", str(port), "--no-browser"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    deadline = time.time() + 30
    while time.time() < deadline:
        line = process.stdout.readline()
        match = re.search(r"(http://127\.0\.0\.1:\d+/login/[A-Za-z0-9_-]+)", line or "")
        if match:
            return process, match.group(1)
        if process.poll() is not None:
            break
    process.kill()
    raise SystemExit("App startet nicht")


def check_design(page, name, problems):
    """Fonts loaded, body colours from the tokens, every button styled, nothing outside the design system."""
    result = page.evaluate("""async () => {
        await document.fonts.ready;
        const css = getComputedStyle(document.body);
        const root = getComputedStyle(document.documentElement);
        const buttons = [...document.querySelectorAll('button, a.b-btn')].filter((b) => b.offsetParent !== null);
        const unstyled = buttons.filter((b) => !/(^|\\s)(b-btn|b-icon|b-go|b-copy__btn|b-toast__x|bc-link-btn)(\\s|$)/.test(b.className))
            .map((b) => b.outerHTML.slice(0, 80));
        // Inputs are b-input, or sit in a K18/K19 field (b-wrap) that draws the frame.
        const inputs = [...document.querySelectorAll('input:not([type=radio]):not([type=checkbox]), textarea, select')]
            .filter((i) => i.offsetParent !== null && !i.classList.contains('b-input') && !i.closest('.b-wrap'))
            .map((i) => i.outerHTML.slice(0, 80));
        const headings = [...document.querySelectorAll('h1, h2, .srv__name')].filter((e) => e.offsetParent !== null)
            .map((e) => getComputedStyle(e).fontFamily).filter((f) => !f.includes('Sora'));
        // Values that were never meant to be text (an array or null handed to the DOM).
        const leaks = document.body.innerText.split('\\n').map((line) => line.trim())
            .filter((line) => line.includes('[object ') || line === 'null' || line === 'undefined' || line.includes('NaN'));
        return {
            leaks,
            sora: document.fonts.check('600 20px Sora'),
            plex: document.fonts.check('400 15px "IBM Plex Sans"'),
            mono: document.fonts.check('400 13px "IBM Plex Mono"'),
            body: css.fontFamily, bg: css.backgroundColor, text: css.color,
            tokenBg: root.getPropertyValue('--bg').trim(), unstyled, inputs, headings,
        };
    }""")
    if not (result["sora"] and result["plex"] and result["mono"]):
        problems.append(f"{name}: Schriften nicht geladen {result}")
    if "IBM Plex Sans" not in result["body"]:
        problems.append(f"{name}: Textschrift {result['body']}")
    if result["bg"] != "rgb(247, 248, 251)" or result["tokenBg"].upper() != "#F7F8FB":
        problems.append(f"{name}: Hintergrund {result['bg']} / Token {result['tokenBg']}")
    if result["text"] != "rgb(14, 26, 51)":
        problems.append(f"{name}: Textfarbe {result['text']}")
    if result["leaks"]:
        problems.append(f"{name}: Werte als Text {result['leaks']}")
    if result["unstyled"]:
        problems.append(f"{name}: Knöpfe ohne Design-Klasse {result['unstyled']}")
    if result["inputs"]:
        problems.append(f"{name}: Felder ohne b-input {result['inputs']}")
    if result["headings"]:
        problems.append(f"{name}: Überschriften ohne Sora {result['headings']}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", default="target/debug/bridgecontroll")
    parser.add_argument("--node-exe", default="target/debug/bridge-node")
    parser.add_argument("--shots", default="shots")
    args = parser.parse_args()
    os.makedirs(args.shots, exist_ok=True)
    data = tempfile.mkdtemp(prefix="bc-ui-")
    port = free_port()
    update = update_server(os.path.abspath(args.node_exe), data)
    process, login = start_app(os.path.abspath(args.exe), data, port, update)
    base = f"http://127.0.0.1:{port}"
    problems = []
    console = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            page = browser.new_page(viewport=VIEWPORT, device_scale_factor=1)
            page.on("console", lambda m: console.append(f"{m.type}: {m.text}") if m.type in ("error", "warning") else None)
            page.on("pageerror", lambda e: console.append(f"pageerror: {e}"))

            def shot(name, dialog=False):
                page.wait_for_timeout(700)  # page and row animations (--dur-4)
                check_design(page, name, problems)
                # A dialog's backdrop is fixed to the viewport: only the viewport shows it right.
                page.screenshot(path=os.path.join(args.shots, name + ".png"), full_page=not dialog)

            # Without the login link: nothing but the "not logged in" page.
            page.goto(base + "/")
            assert "Nicht angemeldet" in page.content(), "ohne Sitzung muss die Anmelde-Seite kommen"

            console.clear()  # the 401 above is on purpose
            # Like the real start: the browser opens the owner-only file page, which forwards to the login link
            # (a Strict cookie is not sent along a redirect chain started by a file page - Paddy, 12.11.2026).
            login_page = os.path.join(tempfile.mkdtemp(), "login.html")
            with open(login_page, "w", encoding="utf-8") as file:
                file.write(f'<!doctype html><meta http-equiv="refresh" content="0;url={login}">')
            page.goto("file://" + login_page)
            page.wait_for_selector("text=Noch kein Netz")
            shot("01-netze-leer")

            # N02 assistant, step 1
            page.click("text=Neues BridgeNet")
            page.wait_for_selector("#wiz-name")
            page.fill("#wiz-name", "Testnetz")
            page.click("label:has-text('Mit Einladung')")
            # The short name follows the network name; without a Meldeweg the assistant does not go on.
            page.wait_for_function("document.getElementById('wiz-short').value === 'testnetz'")
            page.click("button:has-text('Weiter zu den Wörtern')")
            page.wait_for_selector("#wiz-contact-hint.b-hint--err")
            assert page.query_selector("#words") is None, "ohne Meldeweg keine Wörter"
            page.fill("#wiz-contact", "meldungen@example.org")
            shot("02-assistent-1-name")
            page.click("button:has-text('Weiter zu den Wörtern')")

            # step 2: read the words from the page, answer the quiz
            page.wait_for_selector("#words .bc-word__w")
            words = page.eval_on_selector_all("#words .bc-word__w", "els => els.map(e => e.textContent)")
            assert len(words) == 24, words
            assert page.is_disabled("button:has-text('Weiter zu Erreichbarkeit')")
            shot("03-assistent-2-woerter")
            positions = page.eval_on_selector_all("input[data-position]", "els => els.map(e => Number(e.dataset.position))")
            assert len(positions) == 3, positions
            page.fill(f"input[data-position='{positions[0]}']", "falsch")
            for position in positions[1:]:
                page.fill(f"input[data-position='{position}']", words[position - 1])
            page.click("label.b-check")
            page.click("button:has-text('Weiter zu Erreichbarkeit')")
            page.wait_for_selector(".b-toast:has-text('stimmt nicht')")
            console.clear()  # the refused answer above logs its 400 on purpose
            page.fill(f"input[data-position='{positions[0]}']", words[positions[0] - 1].upper())
            page.click("button:has-text('Weiter zu Erreichbarkeit')")

            # step 3: reachability; the words are gone from the page
            page.wait_for_selector("text=How is your network reachable?")
            # Single words can be part of any text ("tail", "label" …): check the list and the phrase.
            assert page.query_selector(".bc-word") is None, "Wortliste noch im DOM"
            assert " ".join(words) not in page.content() and "".join(words) not in page.content(), "Wörter noch im DOM"
            shot("04-assistent-3-erreichbarkeit")
            # The switch (docs/11 §19.2, off by default) shows the address BridgeControll works out - and changes
            # nothing yet. Off again here: the owner node goes public further down, with "Make public".
            assert not page.is_checked("label.b-switch:has-text('Make reachable from the internet') input")
            page.click("label.b-switch:has-text('Make reachable from the internet')")
            page.wait_for_selector("[data-tailscale='wiz'] [data-public-url='https://pc.tail1234.ts.net/bridge4/testnetz']", timeout=15000)
            page.click("[data-tailscale='wiz'] ~ .bc-row button:has-text('Advanced')")
            page.wait_for_selector("#wiz-url")
            shot("04b-assistent-3-tailscale")
            page.click("label.b-switch:has-text('Make reachable from the internet')")
            page.click("button:has-text('Create network')")

            # step 4: link + QR
            page.wait_for_selector("text=is ready", timeout=40000)
            link = page.text_content(".b-copy__val")
            assert link.startswith("bridge4://join?net=") and "&code=" in link and "&tls=" in link, link
            assert page.query_selector(".bc-qr svg path") is not None, "QR-Code fehlt"
            shot("05-assistent-4-einladen")
            page.click("a:has-text('To the dashboard')")
            page.wait_for_selector(".bc-dash .srv")
            owner_hash = page.evaluate("location.hash")
            page.wait_for_selector("text=Log bezeugt", timeout=20000)
            shot("06-dashboard")

            # N04 join with a second node (same PC, other folder)
            page.goto(base + "/#/")
            page.wait_for_selector(".srv")
            page.click("text=Netz beitreten (Link)")
            page.wait_for_selector("#join-link")
            page.fill("#join-link", link)
            page.wait_for_selector("#join-link-hint:has-text('Found: “Testnetz”')", timeout=15000)
            page.fill("#join-name", "laptop")
            # "LAN + Tailscale" shows the address the node would get (docs/11 §19.3) - joined in the LAN only here.
            page.click(".b-form label:has-text('LAN + Tailscale')")
            page.wait_for_selector("[data-tailscale='join'] [data-public-url]", timeout=15000)
            shot("07b-beitreten-tailscale", dialog=True)
            page.click(".b-form label:has-text('LAN only')")
            shot("07-beitreten", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=Knoten-Ausweis", timeout=15000)
            page.wait_for_selector("#node-id", timeout=20000)
            shot("08-knoten-wartet")

            # N03 seal the second node
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector(".b-banner:has-text('möchte Empfänger werden')", timeout=20000)
            shot("09-dashboard-wartet")
            page.click(".b-banner button:has-text('Siegeln')")
            page.wait_for_selector("#seal-confirm")
            page.click(".b-form label.b-check:has-text('Apps (web)')")
            shot("10-siegeln", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector(".srv:has-text('laptop'):has-text('Stufe 2')", timeout=30000)
            page.wait_for_selector(".srv:has-text('laptop') button:has-text('Siegel entziehen')")
            shot("11-dashboard-gesiegelt")

            page.goto(base + "/#/")
            page.wait_for_selector(".srv:has-text('Empfänger · Apps (web) · Stufe 2')", timeout=20000)
            shot("12-netze")

            # QR dialog and the narrow layout
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('QR-Code')")
            page.click("button:has-text('QR-Code')")
            page.wait_for_selector(".b-dialog .bc-qr svg")
            shot("13-qr", dialog=True)
            page.keyboard.press("Escape")
            page.set_viewport_size({"width": 390, "height": 844})
            page.goto(base + "/#/")
            page.wait_for_selector(".srv")
            shot("14-netze-schmal")
            page.set_viewport_size(VIEWPORT)

            # Bridge-Browser (docs/08 §12): a small app on the second node, published from the owner folder.
            overview = page.evaluate("fetch('/api/overview').then((r) => r.json())")
            owner_id = owner_hash.split("/")[-1]
            owner_row = next(n for n in overview["nodes"] if n["id"] == owner_id)
            laptop = next(n for n in overview["nodes"] if n["id"] != owner_id)
            owner_dir = os.path.join(data, "nodes", owner_id)
            node_exe = os.path.abspath(args.node_exe)
            made = subprocess.run([node_exe, "app", "create", "--data", owner_dir, "--name", "Laden"],
                                  capture_output=True, text=True, timeout=60, check=True).stdout
            app_id = re.search(r"App-ID:\s+([a-z0-9]{32})", made).group(1)
            site = tempfile.mkdtemp(prefix="bc-ui-app-")
            with open(os.path.join(site, "index.html"), "w", encoding="utf-8") as page_file:
                page_file.write(APP_PAGE)
            subprocess.run([node_exe, "app", "publish", "--data", owner_dir, "--app", app_id, "--folder", site,
                            "--host", laptop["node_id"], "--node", f"http://127.0.0.1:{owner_row['listen_port']}"],
                           capture_output=True, text=True, timeout=120, check=True)

            # Register the name "shop" in the owner dashboard (the description holds HTML - it must stay text).
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('Name anmelden')")
            page.click("button:has-text('Name anmelden')")
            page.wait_for_selector("#name-name")
            page.fill("#name-name", "shop")
            page.fill("#name-description", "Mein <b>Laden</b> für Kleidung")
            page.fill("#name-tags", "laden, kleidung")
            shot("15-name-anmelden", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector(".bc-name-row[data-name='shop']:has-text('Gilt')", timeout=40000)
            shot("16-dashboard-namen")

            # Browser: search, then the address.
            page.click("a:has-text('Bridge-Browser')")
            page.wait_for_selector("#browser-address")
            page.fill("#browser-address", "shop")
            page.wait_for_selector(".bc-result[data-name='shop']", timeout=20000)
            result = page.text_content(".bc-result[data-name='shop']")
            assert "Mein <b>Laden</b> für Kleidung" in result, result
            assert page.query_selector("#browser-results b") is None, "HTML aus einer Beschreibung im DOM"
            shot("17-browser-suche")
            page.fill("#browser-address", "shop.testnetz")
            page.press("#browser-address", "Enter")
            page.wait_for_selector("iframe.bc-frame", timeout=30000)
            frame = page.query_selector("iframe.bc-frame")
            assert frame.get_attribute("sandbox") == "allow-scripts allow-forms allow-popups allow-downloads", frame.get_attribute("sandbox")
            assert frame.get_attribute("src") == f"http://127.0.0.1:{owner_row['listen_port']}/app/{app_id}/", frame.get_attribute("src")
            page.frame_locator("iframe.bc-frame").locator("h1:has-text('Hallo aus dem Laden')").wait_for(timeout=30000)
            page.wait_for_selector(".bc-lock--ok:has-text('Geprüft')")
            assert "meldungen@example.org" in page.text_content(".bc-safety")
            shot("18-browser-app")

            # Review 9, finding 3: a framed app that navigates to other ports on 127.0.0.1 (each one a CSP violation of
            # the page) must not make the page reload again and again - at most once, and only for a reader of this PC.
            loads = []
            page.on("load", lambda _: loads.append(time.time()))
            for _ in range(6):
                page.evaluate("(port) => { document.querySelector('iframe.bc-frame').src = 'http://127.0.0.1:' + port + '/app/x/'; }",
                              free_port())
                page.wait_for_timeout(400)
            page.wait_for_timeout(2000)
            assert len(loads) <= 1, f"{len(loads)} Neuladungen durch fremde Ports im Rahmen"
            console.clear()  # the blocked frames above log their CSP refusals on purpose
            page.goto(base + f"/#/browser/{owner_id}/shop.testnetz")
            page.reload()  # on purpose: a fresh frame for the steps below
            page.wait_for_selector("iframe.bc-frame", timeout=30000)
            page.frame_locator("iframe.bc-frame").locator("h1:has-text('Hallo aus dem Laden')").wait_for(timeout=30000)
            # Bridge Login in the browser (docs/08 §12): the app hears "nobody" at once; asking says why not here.
            frame = page.wait_for_selector("iframe.bc-frame").content_frame()
            heard = frame.evaluate("""() => new Promise((resolve) => {
                addEventListener('message', (event) => resolve(event.data), { once: true });
                parent.postMessage({ bridge: 'login' }, '*');
            })""")
            assert heard == {"bridge": "login", "user": None}, heard
            assert page.query_selector("a:has-text('Mit Bridge Login öffnen')") is None, "not public: no login link"
            frame.evaluate("() => parent.postMessage({ bridge: 'login', ask: true }, '*')")
            page.wait_for_selector("[data-login-elsewhere]:has-text('noch nicht eingerichtet')")
            page.click("[data-login-elsewhere] button:has-text('Schließen')")

            # Report it (the text holds a script tag - it must stay text in the owner's dashboard).
            page.click("button:has-text('Melden')")
            page.wait_for_selector("text=„shop.testnetz“ melden")
            page.click(".b-form label.b-radio:has-text('Phishing oder Betrug')")
            page.fill(".b-form textarea", "<script>alert(1)</script> Sieht aus wie eine Bank")
            shot("19-melden", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector(".b-toast:has-text('Meldung gesendet')", timeout=30000)

            # The owner sees it in the dashboard and marks it done.
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector(".bc-report:has-text('shop')", timeout=40000)
            report = page.text_content(".bc-report")
            assert "<script>alert(1)</script> Sieht aus wie eine Bank" in report, report
            assert page.query_selector(".bc-report script") is None, "Skript aus einer Meldung im DOM"
            page.locator(".bc-report").first.scroll_into_view_if_needed()
            shot("20-dashboard-meldung")
            page.click(".bc-report button:has-text('Erledigt')")
            page.wait_for_selector("text=Keine offenen Meldungen.", timeout=30000)
            page.click("label:has-text('Erledigt') >> nth=0")
            page.wait_for_selector(".bc-report:has-text('Erledigt')", timeout=30000)
            shot("21-dashboard-erledigt")

            # The browser in the narrow layout.
            page.set_viewport_size({"width": 390, "height": 844})
            page.goto(base + f"/#/browser/{owner_id}/shop.testnetz")
            page.reload()
            page.wait_for_selector("iframe.bc-frame", timeout=30000)
            page.frame_locator("iframe.bc-frame").locator("h1").wait_for(timeout=30000)
            shot("22-browser-schmal")
            page.set_viewport_size(VIEWPORT)

            # "Website hochladen" (docs/07 §8a): a folder of this PC becomes a site on the owner node, with an address.
            site2 = tempfile.mkdtemp(prefix="bc-ui-site-")
            with open(os.path.join(site2, "index.html"), "w", encoding="utf-8") as page_file:
                page_file.write("<!doctype html><title>Testseite</title><h1>Hallo von der Testseite</h1>")
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('Website hochladen')")
            page.click("button:has-text('Website hochladen')")
            page.wait_for_selector("#site-folder")
            page.fill("#site-folder", '"' + site2 + '"')
            page.click("button:has-text('Ordner prüfen')")
            page.wait_for_selector(".b-form :text('Passt')", timeout=15000)
            page.fill("#site-name", "Meine Testseite")
            assert page.input_value("#site-address") == "meine-testseite", page.input_value("#site-address")
            shot("23-website-hochladen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=Website ist online", timeout=90000)
            view = page.get_attribute(".b-dialog a:has-text('Ansehen')", "href")
            assert view.startswith(f"http://127.0.0.1:{owner_row['listen_port']}/app/"), view
            assert page.query_selector(".b-dialog a:has-text('meine-testseite.testnetz')") is not None, "Adresse fehlt"
            shot("24-website-online", dialog=True)
            page.click(".b-dialog button:has-text('Fertig')")
            page.wait_for_selector(".srv:has-text('Meine Testseite') a:has-text('Ansehen')", timeout=30000)
            page.wait_for_selector(".srv:has-text('Meine Testseite') button:has-text('Neue Version')")
            shot("25-dashboard-website")
            # Any browser of this PC sees it (here: a second tab, as Brave would).
            other = browser.new_page()
            other.goto(view)
            other.wait_for_selector("h1:has-text('Hallo von der Testseite')", timeout=30000)
            other.close()

            # "Website aus Vorlage" (docs/13): a guest book from a few fields and a design - no folder, no code.
            def from_template(template, fill):
                page.goto(base + "/" + owner_hash)
                page.wait_for_selector("button:has-text('Website aus Vorlage')")
                page.click("button:has-text('Website aus Vorlage')")
                page.wait_for_selector(f".bc-tpl[data-template='{template}']")
                if template == "gaestebuch":
                    shot("42-vorlage-waehlen", dialog=True)
                page.click(f".bc-tpl[data-template='{template}']")
                page.wait_for_selector(".b-form #tpl-name")
                fill()
                page.click(".b-form button[type=submit]")
                page.wait_for_selector("text=Website ist online", timeout=90000)
                url = page.get_attribute(".b-dialog a:has-text('Ansehen')", "href")
                page.click(".b-dialog button:has-text('Fertig')")
                return url

            def fill_book():
                page.fill("#tpl-title", "Gästebuch der Testseite")
                page.fill("#tpl-welcome", "Schön, dass ihr da seid!\nSchreibt uns einen Gruß.")
                page.click("label.b-switch:has(#tpl-login_only)")
                page.click("label.bc-design:has-text('Bunt')")
                page.fill("#tpl-name", "Unser Gästebuch")
                assert page.input_value("#tpl-address") == "unser-gastebuch", page.input_value("#tpl-address")
                shot("43-vorlage-einstellen", dialog=True)

            book = from_template("gaestebuch", fill_book)
            page.wait_for_selector(".srv:has-text('Unser Gästebuch') button:has-text('Bearbeiten')", timeout=30000)

            def site_page(url):
                view_page = browser.new_page(viewport={"width": 900, "height": 760})
                view_page.on("pageerror", lambda e: console.append(f"pageerror (Vorlage): {e}"))
                view_page.goto(url)
                return view_page

            guest = site_page(book)
            guest.wait_for_selector("h1:has-text('Gästebuch der Testseite')", timeout=30000)
            guest.wait_for_selector("input[placeholder='Dein Name']", timeout=15000)
            guest.fill("input[placeholder='Dein Name']", "Ben")
            guest.fill("textarea", "Hallo aus dem Rauchtest!")
            guest.click("button:has-text('Eintragen')")
            guest.wait_for_selector("li:has-text('Hallo aus dem Rauchtest!')", timeout=15000)
            guest.wait_for_timeout(300)
            guest.screenshot(path=os.path.join(args.shots, "44-vorlage-gaestebuch.png"), full_page=True)
            guest.close()
            # Bearbeiten: the saved settings come back; a new version keeps the entries.
            page.click(".srv:has-text('Unser Gästebuch') button:has-text('Bearbeiten')")
            page.wait_for_selector(".b-form #tpl-title")
            assert page.input_value("#tpl-title") == "Gästebuch der Testseite", page.input_value("#tpl-title")
            assert page.is_checked("input[name='tpl-design'][value='bunt']")
            shot("45-vorlage-bearbeiten", dialog=True)
            page.fill("#tpl-title", "Unser Gästebuch, Version 2")
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=Neue Version ist online", timeout=90000)
            page.click(".b-dialog button:has-text('Fertig')")
            guest = site_page(book)
            deadline = time.time() + 30
            while not guest.locator("h1:has-text('Version 2')").count():
                if time.time() > deadline:
                    raise AssertionError("Version 2 der Vorlage nicht da")
                guest.wait_for_timeout(500)
                guest.reload()
            guest.wait_for_selector("li:has-text('Hallo aus dem Rauchtest!')", timeout=15000)
            guest.close()
            # Moderation (docs/13 §6): "Einträge" lists the entry, "Löschen" removes it at every host.
            page.click(".srv:has-text('Unser Gästebuch') button:has-text('Einträge')")
            page.wait_for_selector(".b-dialog .srv:has-text('Hallo aus dem Rauchtest!')", timeout=15000)
            shot("57-vorlage-eintraege", dialog=True)
            page.click(".b-dialog .srv:has-text('Hallo aus dem Rauchtest!') button:has-text('Löschen')")
            page.click(".b-dialog .srv:has-text('Hallo aus dem Rauchtest!') button:has-text('Wirklich löschen?')")
            page.wait_for_selector(".b-dialog .srv:has-text('Hallo aus dem Rauchtest!')", state="detached", timeout=15000)
            page.click(".b-dialog button:has-text('Fertig')")
            # A poll and dates: without a login the page says how to log in.
            def fill_poll():
                page.click("label.bc-design:has-text('Dunkel')")
                page.fill("#tpl-name", "Unsere Umfrage")

            poll = site_page(from_template("umfrage", fill_poll))
            poll.wait_for_selector("text=Zum Abstimmen bitte mit Bridge anmelden – öffne die Seite", timeout=30000)
            poll.screenshot(path=os.path.join(args.shots, "46-vorlage-umfrage.png"), full_page=True)
            poll.close()

            def fill_dates():
                page.fill("#tpl-name", "Unsere Termine")

            dates = site_page(from_template("termine", fill_dates))
            dates.wait_for_selector("h2:has-text('Spieleabend')", timeout=30000)
            dates.screenshot(path=os.path.join(args.shots, "47-vorlage-termine.png"), full_page=True)
            dates.close()
            # The other templates render without script errors (defaults only).
            for number, template, name, ready in (
                    (48, "anmeldung", "Sommerfest", "text=Noch niemand angemeldet"),
                    (49, "ideen", "Ideen", "text=Noch keine Ideen"),
                    (50, "countdown", "Countdown", "text=Sekunden"),
                    (51, "rezept", "Apfelkuchen", "text=Bei 180 °C 45 Minuten backen."),
                    (52, "wunschliste", "Wunschliste", "text=Ein gutes Buch"),
                    (53, "pinnwand", "Pinnwand", "text=Noch keine Zettel."),
                    (54, "faq", "Fragen", "summary:has-text('Was kostet das?')"),
                    (55, "speisekarte", "Karte", "text=Apfelkuchen"),
                    (56, "infoseite", "Verein", "text=Wann wir uns treffen")):
                def fill_name(name=name):
                    page.fill("#tpl-name", name)
                other = site_page(from_template(template, fill_name))
                other.wait_for_selector(ready, timeout=30000)
                other.wait_for_timeout(300)
                other.screenshot(path=os.path.join(args.shots, f"{number}-vorlage-{template}.png"), full_page=True)
                other.close()

            # "Make public" (docs/11 §5, §19.1): the address shown first, the gate on one Tailscale port, the website
            # public in the frame.
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('Make public')")
            page.click("button:has-text('Make public')")
            page.wait_for_selector("[data-tailscale='pub'] [data-public-url='https://pc.tail1234.ts.net/bridge4/testnetz']", timeout=15000)
            shot("26-oeffentlich-machen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=Websites public", timeout=90000)
            page.wait_for_selector("text=https://pc.tail1234.ts.net/bridge4/testnetz/")
            shot("27-dashboard-oeffentlich")
            gate = page.evaluate("fetch('/api/overview').then((r) => r.json()).then((o) => o.public.gate_port)")
            public = browser.new_page(viewport=VIEWPORT)
            public.goto(f"http://127.0.0.1:{gate}/bridge4/testnetz/")
            public.wait_for_selector("a:has-text('meine-testseite')", timeout=60000)
            shot_page = lambda name: public.screenshot(path=os.path.join(args.shots, name + ".png"), full_page=True)
            shot_page("28-oeffentlich-startseite")
            public.click("a:has-text('meine-testseite')")
            public.frame_locator("iframe").locator("h1:has-text('Hallo von der Testseite')").wait_for(timeout=30000)
            assert "Problem melden" in public.locator(".bar").inner_text(), public.locator(".bar").inner_text()
            shot_page("29-oeffentlich-huelle")
            # The website row links the public frame (with Bridge Login) besides the local view.
            page.wait_for_selector(".srv:has-text('Meine Testseite') a:has-text('Öffentlich')", timeout=30000)
            href = page.get_attribute(".srv:has-text('Meine Testseite') a:has-text('Öffentlich')", "href")
            assert href == "https://pc.tail1234.ts.net/bridge4/testnetz/web/meine-testseite/", href
            # Bridge Login (docs/11 §18): without a login node the frame warns whoever wants to log in.
            public.wait_for_selector("#bridge-login button:has-text('not set up yet')", timeout=30000)
            public.click("#bridge-login button:has-text('not set up yet')")
            public.wait_for_selector(".bl-box:has-text('Logging in is not set up in this network yet')")
            shot_page("68-huelle-ohne-anmelde-knoten")
            public.click(".bl-box button:has-text('Close')")
            # Was kann mein Netz? → "Anmelde-Knoten festlegen": the owner node becomes the one login node.
            page.wait_for_selector("#abilities button:has-text('Anmelde-Knoten festlegen')")
            page.locator("#abilities").scroll_into_view_if_needed()
            page.click("#abilities button:has-text('Anmelde-Knoten festlegen')")
            page.wait_for_selector(".b-form [data-login-choice]")
            # The laptop has no public address: greyed, with the reason and "Make reachable now" (docs/11 §19.5) - it
            # gets /bridge4/testnetz/laptop (a second public node of the network on this PC) and is sealed again.
            laptop = ".b-form [data-login-choice]:has-text('laptop')"
            page.wait_for_selector(laptop + ":has-text('Needs a public https address') input[disabled]")
            shot("69a-anmelde-knoten-ausgegraut", dialog=True)
            page.click(laptop + " button:has-text('Make reachable now')")
            page.wait_for_selector(laptop + ":has-text('https://pc.tail1234.ts.net/bridge4/testnetz/laptop') input:not([disabled])", timeout=90000)
            page.locator(".b-form [data-login-choice] label").first.click()
            shot("69-anmelde-knoten-festlegen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=Anmelde-Knoten: dieser Owner-Knoten", timeout=30000)
            page.locator("#abilities").scroll_into_view_if_needed()
            shot("34-dashboard-login", dialog=True)
            deadline = time.time() + 30
            while True:
                public.reload()
                if public.locator("#bridge-login button:text-is('Log in')").count():
                    break
                if time.time() > deadline:
                    raise AssertionError("no login in the frame")
                time.sleep(0.5)
            public.click("#bridge-login button:text-is('Log in')")
            public.wait_for_selector(".bl-box:has-text('each website asks before it may use it')")
            shot_page("35-huelle-anmelden")
            public.click(".bl-box button:has-text('Close')")
            # The Bridge-Browser leads to the public frame for the login (docs/08 §12).
            page.goto(base + f"/#/browser/{owner_id}/meine-testseite.testnetz")
            page.reload()  # the owner node got its reader port when it went public: a page with the new CSP
            link = page.wait_for_selector("a:has-text('Mit Bridge Login öffnen')", timeout=30000)
            href = link.get_attribute("href")
            assert href == "https://pc.tail1234.ts.net/bridge4/testnetz/web/meine-testseite/", href
            frame = page.wait_for_selector("iframe.bc-frame").content_frame()
            frame.wait_for_load_state()
            frame.evaluate("() => parent.postMessage({ bridge: 'login', ask: true }, '*')")
            page.wait_for_selector("[data-login-elsewhere] a:has-text('Mit Bridge Login öffnen')")
            shot("66-browser-login-oeffentlich", dialog=True)
            page.click("[data-login-elsewhere] button:has-text('Abbrechen')")
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('Websites off')", timeout=30000)
            # Mithosten (docs/07 §8a): the second node (sealed with "Apps (web)") hosts the website too.
            page.click(".srv:has-text('Meine Testseite') button:has-text('Hosts')")
            page.wait_for_selector(".b-form [data-host]:has-text('always stays a host')")
            page.locator(".b-form [data-host]:has-text('can co-host') label").first.click()
            shot("67-hosts", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector(".b-toast:has-text('Hosts saved')", timeout=30000)
            page.wait_for_selector(".srv:has-text('Meine Testseite') :text('2 Hosts')", timeout=30000)
            page.click("button:has-text('Websites off')")
            page.wait_for_selector("text=Websites off (emergency stop)", timeout=30000)
            shot("30-dashboard-not-aus")
            deadline = time.time() + 20
            while True:
                answer = public.goto(f"http://127.0.0.1:{gate}/bridge4/testnetz/web/meine-testseite/")
                if answer is not None and answer.status == 503:
                    break
                if time.time() > deadline:
                    raise AssertionError("Not-Aus wirkt nicht")
                time.sleep(0.5)
            public.close()

            # Bridge-3-Server (docs/11 §8): settings with a stand-in Bridge 3, a server, reachable through the gate.
            code = tempfile.mkdtemp(prefix="bc-ui-bridge3-")
            for folder in ("bridge/core", "bridge/server"):
                os.makedirs(os.path.join(code, folder), exist_ok=True)
            for name, text in (("main.py", ""), ("bridge/core/__init__.py", ""), ("bridge/server/__init__.py", ""),
                               ("bridge/server/base_path.py", ""),
                               ("bridge/core/protocol.py", "trust_proxy = False\ntrust_proxy_ips = '*'\n"),
                               ("bridge/__init__.py", FAKE_BRIDGE)):
                with open(os.path.join(code, name), "w", encoding="utf-8") as handle:
                    handle.write(text)
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('Bridge-3-Server hinzufügen')")
            page.click("button:has-text('Bridge-3-Server hinzufügen')")
            page.wait_for_selector("#b3-dir")
            page.fill("#b3-dir", code)
            page.fill("#b3-python", sys.executable)
            shot("31-bridge3-einstellungen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=Bridge 3 bereit", timeout=30000)
            # The dashboard shows the folder first - before that, the button still opens the settings (an old view).
            page.wait_for_selector("section[aria-label='Bridge-3-Server'] .bc-mono", timeout=30000)
            page.click("button:has-text('Bridge-3-Server hinzufügen')")
            page.wait_for_selector("#b3-name")
            page.fill("#b3-name", "Mein Spiel")
            assert page.input_value("#b3-id") == "mein-spiel", page.input_value("#b3-id")
            page.fill("#b3-pw", "geheim123")
            shot("32-bridge3-hinzufuegen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("section[aria-label='Bridge-3-Server'] :text('Läuft')", timeout=60000)
            page.wait_for_selector("text=https://pc.tail1234.ts.net/bridge4/testnetz/bridge3/mein-spiel")
            shot("33-dashboard-bridge3")
            check = browser.new_page()
            deadline = time.time() + 30
            while True:
                answer = check.goto(f"http://127.0.0.1:{gate}/bridge4/testnetz/bridge3/mein-spiel/server/status")
                if answer is not None and answer.status == 200 and "bridge3/mein-spiel" in check.content():
                    break
                if time.time() > deadline:
                    raise AssertionError("Bridge-3-Server nicht über das Tor erreichbar")
                time.sleep(0.5)
            check.close()

            # Löschen (docs/07 §10): the own website goes in the whole network, the address is free.
            page.locator(".srv:has-text('Meine Testseite')").scroll_into_view_if_needed()
            page.click(".srv:has-text('Meine Testseite') button:has-text('Löschen')")
            page.wait_for_selector(".b-dialog :text('Endgültig löschen')")
            shot("36-website-loeschen", dialog=True)
            page.click(".b-dialog button:has-text('Endgültig löschen')")
            page.wait_for_selector("text=ist im ganzen Netz weg", timeout=60000)
            page.wait_for_selector(".srv:has-text('Meine Testseite')", state="detached", timeout=60000)
            shot("37-dashboard-geloescht")

            # Owner backup (docs/12 §10): "Jetzt sichern" in the owner dashboard.
            owner_id = page.evaluate("fetch('/api/overview').then((r) => r.json()).then((d) => d.nodes.find((n) => n.role === 'owner').id)")
            page.evaluate(f"location.hash = '#/netz/{owner_id}'")
            page.wait_for_selector("#backup button:has-text('Jetzt sichern')")
            page.click("#backup button:has-text('Jetzt sichern')")
            page.wait_for_selector("#backup :text('Gesichert am')", timeout=120000)
            page.locator("#backup").scroll_into_view_if_needed()
            shot("40-owner-backup")

            # Self-update (docs/12): back on the start page, look for updates - 9.9.9 is there; the dialog.
            page.evaluate("location.hash = '#/'")
            page.wait_for_selector("button:has-text('Nach Updates suchen')")
            page.click("button:has-text('Nach Updates suchen')")
            page.wait_for_selector(".b-banner:has-text('BridgeControll 9.9.9 ist da')", timeout=30000)
            shot("38-update-da")
            page.click(".b-banner button:has-text('Jetzt aktualisieren')")
            page.wait_for_selector(".b-dialog :text('Auf 9.9.9 aktualisieren?')")
            shot("39-update-dialog", dialog=True)
            page.click(".b-dialog button:has-text('Abbrechen')")

            # "Netz wiederherstellen" (docs/12 §10.4): the dialog only.
            page.click("button:has-text('Netz wiederherstellen')")
            page.wait_for_selector(".b-form :text('Die 24 Wörter')")
            shot("41-netz-wiederherstellen", dialog=True)
            page.click(".b-form button:has-text('Abbrechen')")

            # Speicher fürs Netz (docs/09 §4a): how much the owner node gives, at least 2 GB, where the data lies.
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("#abilities button:has-text('Speicher fürs Netz')", timeout=30000)
            page.locator("#abilities [data-ability='storage']").scroll_into_view_if_needed()
            page.click("#abilities button:has-text('Speicher fürs Netz')")
            page.wait_for_selector(".b-form :text('Hier liegen die Daten')")
            # The login node is no storage node by itself (docs/11 §18): one click seals it as one (login stays).
            page.click(".b-form button:has-text('Als Speicher-Knoten siegeln')")
            page.wait_for_selector(".b-form .b-pill:has-text('Speicher-Knoten')", timeout=30000)
            assert page.locator(".b-form .b-copy").inner_text().find("blobs") >= 0, "the folder of the data"
            shot("64-speicher", dialog=True)
            seen = len(console)
            page.fill("#storage-gib", "1")
            page.click(".b-form button:has-text('Speichern')")
            page.wait_for_selector("#storage-gib-hint.b-hint--err:has-text('mindestens 2')")
            shot("65-speicher-zu-wenig", dialog=True)
            # The refused "1 GB" is a 400 on purpose; nothing else may show up in the console.
            console[seen:] = [line for line in console[seen:] if "status of 400" not in line]
            page.fill("#storage-gib", "3")
            page.click(".b-form button:has-text('Speichern')")
            page.wait_for_selector("text=Der Knoten startet mit 3 GB neu.")
            page.wait_for_selector(".b-form", state="detached")
            page.wait_for_selector("h2:has-text('Knoten')", timeout=30000)

            # Einstellungen → Aussehen (ADR 0017 Nachtrag 6): the presets change only the colors.
            page.goto(base + "/#/einstellungen")
            page.wait_for_selector("label[data-theme-id='nacht']")
            shot("58-einstellungen")
            plain = lambda name: page.screenshot(path=os.path.join(args.shots, name + ".png"), full_page=True)
            for number, theme in ((59, "nacht"), (60, "wald"), (61, "abendrot"), (62, "violett")):
                page.goto(base + "/#/einstellungen")
                page.wait_for_selector(f"label[data-theme-id='{theme}']")
                page.click(f"label[data-theme-id='{theme}']")
                page.wait_for_function(f"document.documentElement.dataset.theme === '{theme}'")
                if theme == "nacht":
                    page.wait_for_timeout(700)
                    plain("59-einstellungen-nacht")
                    number = None
                page.goto(base + "/" + owner_hash)
                page.wait_for_selector("h2:has-text('Knoten')", timeout=30000)
                page.wait_for_timeout(700)
                plain(f"{number or 63}-dashboard-{theme}")
            page.reload()
            page.wait_for_selector("h2:has-text('Knoten')", timeout=30000)
            assert page.evaluate("document.documentElement.dataset.theme") == "violett", "kept and served with the page"
            page.goto(base + "/#/einstellungen")
            page.click("label[data-theme-id='standard']")
            page.wait_for_function("document.documentElement.dataset.theme === undefined")

            page.evaluate("fetch('/api/quit', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'})")
            browser.close()
        process.wait(timeout=30)
    finally:
        if process.poll() is None:
            process.kill()
    problems.extend(console)
    if problems:
        print("PROBLEME:\n" + "\n".join(problems))
        sys.exit(1)
    print(f"UI-Rauchtest grün – Bildschirmfotos in {args.shots}")


if __name__ == "__main__":
    main()
