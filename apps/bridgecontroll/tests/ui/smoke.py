"""UI smoke test for BridgeControll v2 (ADR 0017) with Playwright (Python, Chromium).

Starts the built program with an empty app folder, goes through the wizard (report channel and short name, reads the
24 words from the page, answers the quiz), checks the invite link and the QR code, joins with a second node by link,
seals it in the owner dashboard (receiver + apps) and checks that it gets level 2. Then the Bridge Browser
(docs/08 §12): a small app is published on the second node (bridge-node app …), registered as "shop" in the
dashboard, searched in the browser and opened as shop.<short name> (in an iframe with a sandbox, through the reader of
the own node), reported - and the report is done in the owner dashboard. Names, descriptions and report texts with
HTML in them must show as text. On the way: screenshots (deviceScaleFactor 1) and checks that the design takes hold
(fonts loaded, colors from the tokens, no buttons without a design class, no errors in the console). The texts of
BridgeControll and of the template pages are English (ADR 0034); gate pages and Bridge 3 still speak German.

Design packages (docs/14): every dangerous action is confirmed in the system layer - a closed shadow root that no
selector reaches, so the test works it like a person through the DevTools protocol (see `System`). The designs are
switched in the settings with "Keep this design?", Ctrl+Alt+Shift+S brings Standard back.

Call:  python3 apps/bridgecontroll/tests/ui/smoke.py [--exe target/debug/bridgecontroll]
               [--node-exe target/debug/bridge-node] [--shots <folder>] [--channel chrome|msedge]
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
    public = re.search(r"(?:Programm|program)\): (\S+)", made.stdout).group(1)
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
    raise SystemExit("the app does not start")


def until(page, expression, timeout=30000):
    """Waits until `expression` is true in the page. (Not page.wait_for_function: it evaluates a string with eval,
    which the CSP of BridgeControll refuses - page.evaluate goes through the DevTools protocol.)"""
    deadline = time.time() + timeout / 1000
    while not page.evaluate(expression):
        if time.time() > deadline:
            raise AssertionError(f"not true in time: {expression}")
        time.sleep(0.1)


class System:
    """The system layer of BridgeControll (docs/14 §6): an open <dialog> in the closed shadow root of <bc-system>.
    Playwright's selectors do not reach into it (that is the point); the DevTools protocol sees the whole tree, and
    the clicks are real mouse clicks at the place of the button - just what the visibility check of the layer allows."""

    def __init__(self, page):
        self.page = page
        self.cdp = page.context.new_cdp_session(page)

    @staticmethod
    def _attrs(node):
        values = node.get("attributes", [])
        return dict(zip(values[0::2], values[1::2]))

    @staticmethod
    def _children(node):
        return node.get("children", []) + node.get("shadowRoots", [])

    def _text(self, node):
        if node.get("nodeType") == 3:
            return node.get("nodeValue", "")
        return "".join(self._text(child) for child in self._children(node))

    def _find(self, node, test):
        if test(node):
            yield node
        for child in self._children(node):
            yield from self._find(child, test)

    def dialog(self):
        """The open system dialog, or None."""
        root = self.cdp.send("DOM.getDocument", {"depth": -1, "pierce": True})["root"]
        for host in self._find(root, lambda n: n.get("nodeName") == "BC-SYSTEM"):
            for shadow in host.get("shadowRoots", []):
                for dialog in self._find(shadow, lambda n: n.get("nodeName") == "DIALOG" and "open" in self._attrs(n)):
                    return dialog
        return None

    def wait(self, text, timeout=30):
        """Waits for a system dialog that says `text`; returns its text."""
        deadline = time.time() + timeout
        while True:
            dialog = self.dialog()
            said = self._text(dialog) if dialog else ""
            if text in said:
                return said
            if time.time() > deadline:
                raise AssertionError(f"no system dialog with {text!r} (open: {said!r})")
            time.sleep(0.2)

    def closed(self, timeout=60):
        deadline = time.time() + timeout
        while self.dialog() is not None:
            if time.time() > deadline:
                raise AssertionError(f"the system dialog stays open: {self._text(self.dialog())!r}")
            time.sleep(0.2)

    def _center(self, node):
        quad = self.cdp.send("DOM.getBoxModel", {"backendNodeId": node["backendNodeId"]})["model"]["border"]
        return (quad[0] + quad[2] + quad[4] + quad[6]) / 4, (quad[1] + quad[3] + quad[5] + quad[7]) / 4

    def click(self, label):
        """Clicks the button `label` of the open system dialog (a real mouse click)."""
        dialog = self.dialog()
        assert dialog is not None, f"no system dialog for {label!r}"
        buttons = [b for b in self._find(dialog, lambda n: n.get("nodeName") == "BUTTON") if self._text(b).strip() == label]
        assert buttons, f"no button {label!r} in {self._text(dialog)!r}"
        self.cdp.send("DOM.scrollIntoViewIfNeeded", {"backendNodeId": buttons[0]["backendNodeId"]})
        x, y = self._center(buttons[0])
        self.page.mouse.click(x, y)

    def fill(self, label, value):
        """Types `value` into the field whose label starts with `label`."""
        dialog = self.dialog()
        assert dialog is not None, f"no system dialog for {label!r}"
        for field in self._find(dialog, lambda n: n.get("nodeName") == "LABEL" and self._text(n).startswith(label)):
            for entry in self._find(field, lambda n: n.get("nodeName") in ("INPUT", "TEXTAREA")):
                self.cdp.send("DOM.focus", {"backendNodeId": entry["backendNodeId"]})
                self.page.keyboard.insert_text(value)
                return
        raise AssertionError(f"no field {label!r} in {self._text(dialog)!r}")

    def confirm(self, text, label, timeout=60):
        """Waits for the confirmation that says `text`, clicks `label`, waits until it is done."""
        self.wait(text)
        self.click(label)
        self.closed(timeout)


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
        problems.append(f"{name}: fonts not loaded {result}")
    if "IBM Plex Sans" not in result["body"]:
        problems.append(f"{name}: Textschrift {result['body']}")
    if result["bg"] != "rgb(247, 248, 251)" or result["tokenBg"].upper() != "#F7F8FB":
        problems.append(f"{name}: Hintergrund {result['bg']} / Token {result['tokenBg']}")
    if result["text"] != "rgb(14, 26, 51)":
        problems.append(f"{name}: Textfarbe {result['text']}")
    if result["leaks"]:
        problems.append(f"{name}: Werte als Text {result['leaks']}")
    if result["unstyled"]:
        problems.append(f"{name}: buttons without a design class {result['unstyled']}")
    if result["inputs"]:
        problems.append(f"{name}: Felder ohne b-input {result['inputs']}")
    if result["headings"]:
        problems.append(f"{name}: headings without Sora {result['headings']}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", default="target/debug/bridgecontroll")
    parser.add_argument("--node-exe", default="target/debug/bridge-node")
    parser.add_argument("--shots", default="shots")
    # A browser of the PC instead of Playwright's own Chromium (e.g. chrome or msedge).
    parser.add_argument("--channel", default=None)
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
            browser = playwright.chromium.launch(channel=args.channel) if args.channel else playwright.chromium.launch()
            page = browser.new_page(viewport=VIEWPORT, device_scale_factor=1)
            system = System(page)
            page.on("console", lambda m: console.append(f"{m.type}: {m.text}") if m.type in ("error", "warning") else None)
            page.on("pageerror", lambda e: console.append(f"pageerror: {e}"))

            def shot(name, dialog=False):
                page.wait_for_timeout(700)  # page and row animations (--dur-4)
                check_design(page, name, problems)
                # A dialog's backdrop is fixed to the viewport: only the viewport shows it right.
                page.screenshot(path=os.path.join(args.shots, name + ".png"), full_page=not dialog)

            # Without the login link: nothing but the "not logged in" page.
            page.goto(base + "/")
            assert "Not logged in" in page.content(), "without a session the login page must come"

            console.clear()  # the 401 above is on purpose
            # Like the real start: the browser opens the owner-only file page, which forwards to the login link
            # (a Strict cookie is not sent along a redirect chain started by a file page - Paddy, 12.11.2026).
            login_page = os.path.join(tempfile.mkdtemp(), "login.html")
            with open(login_page, "w", encoding="utf-8") as file:
                file.write(f'<!doctype html><meta http-equiv="refresh" content="0;url={login}">')
            page.goto("file://" + login_page)
            page.wait_for_selector("text=No network yet")
            shot("01-netze-leer")

            # N02 assistant, step 1
            page.click("text=New BridgeNet")
            page.wait_for_selector("#wiz-name")
            page.fill("#wiz-name", "Testnetz")
            page.click("label:has-text('With invite')")
            # The short name follows the network name; without a Meldeweg the assistant does not go on.
            until(page, "document.getElementById('wiz-short').value === 'testnetz'")
            page.click("button:has-text('On to the words')")
            page.wait_for_selector("#wiz-contact-hint.b-hint--err")
            assert page.query_selector("#words") is None, "no words without a report channel"
            page.fill("#wiz-contact", "meldungen@example.org")
            shot("02-assistent-1-name")
            page.click("button:has-text('On to the words')")

            # step 2: read the words from the page, answer the quiz
            page.wait_for_selector("#words .bc-word__w")
            words = page.eval_on_selector_all("#words .bc-word__w", "els => els.map(e => e.textContent)")
            assert len(words) == 24, words
            assert page.is_disabled("button:has-text('On to reachability')")
            shot("03-assistent-2-woerter")
            positions = page.eval_on_selector_all("input[data-position]", "els => els.map(e => Number(e.dataset.position))")
            assert len(positions) == 3, positions
            page.fill(f"input[data-position='{positions[0]}']", "falsch")
            for position in positions[1:]:
                page.fill(f"input[data-position='{position}']", words[position - 1])
            page.click("label.b-check")
            page.click("button:has-text('On to reachability')")
            page.wait_for_selector(".b-toast:has-text('is not right')")
            console.clear()  # the refused answer above logs its 400 on purpose
            page.fill(f"input[data-position='{positions[0]}']", words[positions[0] - 1].upper())
            page.click("button:has-text('On to reachability')")

            # step 3: reachability; the words are gone from the page
            page.wait_for_selector("text=How is your network reachable?")
            # Single words can be part of any text ("tail", "label" …): check the list and the phrase.
            assert page.query_selector(".bc-word") is None, "word list still in the DOM"
            assert " ".join(words) not in page.content() and "".join(words) not in page.content(), "words still in the DOM"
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
            assert page.query_selector(".bc-qr svg path") is not None, "QR code missing"
            shot("05-assistent-4-einladen")
            page.click("a:has-text('To the dashboard')")
            page.wait_for_selector(".bc-dash .srv")
            owner_hash = page.evaluate("location.hash")
            page.wait_for_selector("text=Log witnessed", timeout=20000)
            shot("06-dashboard")

            # N04 join with a second node (same PC, other folder)
            page.goto(base + "/#/")
            page.wait_for_selector(".srv")
            page.click("text=Join a network (link)")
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
            page.wait_for_selector("text=Node card", timeout=15000)
            page.wait_for_selector("#node-id", timeout=20000)
            shot("08-knoten-wartet")

            # N03 seal the second node
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector(".b-banner:has-text('wants to become a receiver')", timeout=20000)
            shot("09-dashboard-wartet")
            page.click(".b-banner button:has-text('Seal')")
            page.wait_for_selector("#seal-confirm")
            page.click(".b-form label.b-check:has-text('Apps (web)')")
            shot("10-siegeln", dialog=True)
            page.click(".b-form button[type=submit]")
            said = system.wait("Seal this node?")
            assert "Apps (web)" in said and "Level" in said, said
            page.screenshot(path=os.path.join(args.shots, "10a-siegeln-bestaetigen.png"))
            system.click("Seal")
            system.closed()
            page.wait_for_selector(".srv:has-text('laptop'):has-text('Level 2')", timeout=30000)
            page.wait_for_selector(".srv:has-text('laptop') button:has-text('Withdraw seal')")
            shot("11-dashboard-gesiegelt")

            page.goto(base + "/#/")
            page.wait_for_selector(".srv:has-text('Receiver · Apps (web) · Level 2')", timeout=20000)
            shot("12-netze")

            # QR dialog and the narrow layout
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('QR code')")
            page.click("button:has-text('QR code')")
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
            app_id = re.search(r"App ID:\s+([a-z0-9]{32})", made).group(1)
            site = tempfile.mkdtemp(prefix="bc-ui-app-")
            with open(os.path.join(site, "index.html"), "w", encoding="utf-8") as page_file:
                page_file.write(APP_PAGE)
            subprocess.run([node_exe, "app", "publish", "--data", owner_dir, "--app", app_id, "--folder", site,
                            "--host", laptop["node_id"], "--node", f"http://127.0.0.1:{owner_row['listen_port']}"],
                           capture_output=True, text=True, timeout=120, check=True)

            # Register the name "shop" in the owner dashboard (the description holds HTML - it must stay text).
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('Register a name')")
            page.click("button:has-text('Register a name')")
            page.wait_for_selector("#name-name")
            page.fill("#name-name", "shop")
            page.fill("#name-description", "Mein <b>Laden</b> für Kleidung")
            page.fill("#name-tags", "laden, kleidung")
            shot("15-name-anmelden", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector(".bc-name-row[data-name='shop']:has-text('Valid')", timeout=40000)
            shot("16-dashboard-namen")

            # Browser: search, then the address.
            page.click("a:has-text('Bridge Browser')")
            page.wait_for_selector("#browser-address")
            page.fill("#browser-address", "shop")
            page.wait_for_selector(".bc-result[data-name='shop']", timeout=20000)
            result = page.text_content(".bc-result[data-name='shop']")
            assert "Mein <b>Laden</b> für Kleidung" in result, result
            assert page.query_selector("#browser-results b") is None, "HTML from a description in the DOM"
            shot("17-browser-suche")
            page.fill("#browser-address", "shop.testnetz")
            page.press("#browser-address", "Enter")
            page.wait_for_selector("iframe.bc-frame", timeout=30000)
            frame = page.query_selector("iframe.bc-frame")
            assert frame.get_attribute("sandbox") == "allow-scripts allow-forms allow-popups allow-downloads", frame.get_attribute("sandbox")
            assert frame.get_attribute("src") == f"http://127.0.0.1:{owner_row['listen_port']}/app/{app_id}/", frame.get_attribute("src")
            page.frame_locator("iframe.bc-frame").locator("h1:has-text('Hallo aus dem Laden')").wait_for(timeout=30000)
            page.wait_for_selector(".bc-lock--ok:has-text('Checked')")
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
            assert len(loads) <= 1, f"{len(loads)} reloads by foreign ports in the frame"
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
            assert page.query_selector("a:has-text('Open with Bridge Login')") is None, "not public: no login link"
            frame.evaluate("() => parent.postMessage({ bridge: 'login', ask: true }, '*')")
            page.wait_for_selector("[data-login-elsewhere]:has-text('not set up')")
            page.click("[data-login-elsewhere] button:has-text('Close')")

            # Report it (the text holds a script tag - it must stay text in the owner's dashboard).
            page.click("button:has-text('Report')")
            page.wait_for_selector("text=Report “shop.testnetz”")
            page.click(".b-form label.b-radio:has-text('Phishing or fraud')")
            page.fill(".b-form textarea", "<script>alert(1)</script> Sieht aus wie eine Bank")
            shot("19-melden", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector(".b-toast:has-text('Report sent')", timeout=30000)

            # The owner sees it in the dashboard and marks it done.
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector(".bc-report:has-text('shop')", timeout=40000)
            report = page.text_content(".bc-report")
            assert "<script>alert(1)</script> Sieht aus wie eine Bank" in report, report
            assert page.query_selector(".bc-report script") is None, "script from a report in the DOM"
            page.locator(".bc-report").first.scroll_into_view_if_needed()
            shot("20-dashboard-meldung")
            page.click(".bc-report button:has-text('Done')")
            page.wait_for_selector("text=No open reports.", timeout=30000)
            page.click("label:has-text('Done') >> nth=0")
            page.wait_for_selector(".bc-report:has-text('Done')", timeout=30000)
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
            page.wait_for_selector("button:has-text('Upload a website')")
            page.click("button:has-text('Upload a website')")
            page.wait_for_selector("#site-folder")
            page.fill("#site-folder", '"' + site2 + '"')
            page.click("button:has-text('Check the folder')")
            page.wait_for_selector(".b-form :text('Fits')", timeout=15000)
            page.fill("#site-name", "Meine Testseite")
            assert page.input_value("#site-address") == "meine-testseite", page.input_value("#site-address")
            shot("23-website-hochladen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=The website is online", timeout=90000)
            view = page.get_attribute(".b-dialog a:has-text('View')", "href")
            assert view.startswith(f"http://127.0.0.1:{owner_row['listen_port']}/app/"), view
            assert page.query_selector(".b-dialog a:has-text('meine-testseite.testnetz')") is not None, "address missing"
            shot("24-website-online", dialog=True)
            page.click(".b-dialog button:has-text('Done')")
            page.wait_for_selector(".srv:has-text('Meine Testseite') a:has-text('View')", timeout=30000)
            page.wait_for_selector(".srv:has-text('Meine Testseite') button:has-text('New version')")
            shot("25-dashboard-website")
            # Any browser of this PC sees it (here: a second tab, as Brave would).
            other = browser.new_page()
            other.goto(view)
            other.wait_for_selector("h1:has-text('Hallo von der Testseite')", timeout=30000)
            other.close()

            # "Website from a template" (docs/13): a guest book from a few fields and a design - no folder, no code.
            def from_template(template, fill):
                page.goto(base + "/" + owner_hash)
                page.wait_for_selector("button:has-text('Website from a template')")
                page.click("button:has-text('Website from a template')")
                page.wait_for_selector(f".bc-tpl[data-template='{template}']")
                if template == "gaestebuch":
                    shot("42-vorlage-waehlen", dialog=True)
                page.click(f".bc-tpl[data-template='{template}']")
                page.wait_for_selector(".b-form #tpl-name")
                fill()
                page.click(".b-form button[type=submit]")
                page.wait_for_selector("text=The website is online", timeout=90000)
                url = page.get_attribute(".b-dialog a:has-text('View')", "href")
                page.click(".b-dialog button:has-text('Done')")
                return url

            def fill_book():
                page.fill("#tpl-title", "Gästebuch der Testseite")
                page.fill("#tpl-welcome", "Schön, dass ihr da seid!\nSchreibt uns einen Gruß.")
                page.click("label.b-switch:has(#tpl-login_only)")
                page.click("label.bc-design:has-text('Colourful')")
                page.fill("#tpl-name", "Unser Gästebuch")
                assert page.input_value("#tpl-address") == "unser-gastebuch", page.input_value("#tpl-address")
                shot("43-vorlage-einstellen", dialog=True)

            book = from_template("gaestebuch", fill_book)
            page.wait_for_selector(".srv:has-text('Unser Gästebuch') button:has-text('Edit')", timeout=30000)

            def site_page(url):
                view_page = browser.new_page(viewport={"width": 900, "height": 760})
                view_page.on("pageerror", lambda e: console.append(f"pageerror (template): {e}"))
                view_page.goto(url)
                return view_page

            guest = site_page(book)
            guest.wait_for_selector("h1:has-text('Gästebuch der Testseite')", timeout=30000)
            guest.wait_for_selector("input[placeholder='Your name']", timeout=15000)
            guest.fill("input[placeholder='Your name']", "Ben")
            guest.fill("textarea", "Hallo aus dem Rauchtest!")
            guest.click("button:has-text('Post')")
            guest.wait_for_selector("li:has-text('Hallo aus dem Rauchtest!')", timeout=15000)
            guest.wait_for_timeout(300)
            guest.screenshot(path=os.path.join(args.shots, "44-vorlage-gaestebuch.png"), full_page=True)
            guest.close()
            # Edit: the saved settings come back; a new version keeps the entries.
            page.click(".srv:has-text('Unser Gästebuch') button:has-text('Edit')")
            page.wait_for_selector(".b-form #tpl-title")
            assert page.input_value("#tpl-title") == "Gästebuch der Testseite", page.input_value("#tpl-title")
            assert page.is_checked("input[name='tpl-design'][value='bunt']")
            shot("45-vorlage-bearbeiten", dialog=True)
            page.fill("#tpl-title", "Unser Gästebuch, Version 2")
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=The new version is online", timeout=90000)
            page.click(".b-dialog button:has-text('Done')")
            guest = site_page(book)
            deadline = time.time() + 30
            while not guest.locator("h1:has-text('Version 2')").count():
                if time.time() > deadline:
                    raise AssertionError("version 2 of the template is not there")
                guest.wait_for_timeout(500)
                guest.reload()
            guest.wait_for_selector("li:has-text('Hallo aus dem Rauchtest!')", timeout=15000)
            guest.close()
            # Moderation (docs/13 §6): "Entries" lists the entry, "Delete" removes it at every host.
            page.click(".srv:has-text('Unser Gästebuch') button:has-text('Entries')")
            page.wait_for_selector(".b-dialog .srv:has-text('Hallo aus dem Rauchtest!')", timeout=15000)
            shot("57-vorlage-eintraege", dialog=True)
            page.click(".b-dialog .srv:has-text('Hallo aus dem Rauchtest!') button:has-text('Delete')")
            system.confirm("Delete this entry?", "Delete")
            page.wait_for_selector(".b-dialog .srv:has-text('Hallo aus dem Rauchtest!')", state="detached", timeout=15000)
            page.click(".b-dialog button:has-text('Done')")
            # A poll and dates: without a login the page says how to log in.
            def fill_poll():
                page.click("label.bc-design:has-text('Dark')")
                page.fill("#tpl-name", "Unsere Umfrage")

            poll = site_page(from_template("umfrage", fill_poll))
            poll.wait_for_selector("text=To vote, please log in with Bridge – open the page", timeout=30000)
            poll.screenshot(path=os.path.join(args.shots, "46-vorlage-umfrage.png"), full_page=True)
            poll.close()

            def fill_dates():
                page.fill("#tpl-name", "Unsere Termine")

            dates = site_page(from_template("termine", fill_dates))
            dates.wait_for_selector("h2:has-text('Games night')", timeout=30000)
            dates.screenshot(path=os.path.join(args.shots, "47-vorlage-termine.png"), full_page=True)
            dates.close()
            # The other templates render without script errors (defaults only).
            for number, template, name, ready in (
                    (48, "anmeldung", "Sommerfest", "text=Nobody has signed up yet"),
                    (49, "ideen", "Ideen", "text=No ideas yet"),
                    (50, "countdown", "Countdown", "text=Seconds"),
                    (51, "rezept", "Apfelkuchen", "text=Bake at 180 °C for 45 minutes."),
                    (52, "wunschliste", "Wunschliste", "text=A good book"),
                    (53, "pinnwand", "Pinnwand", "text=No notes yet."),
                    (54, "faq", "Fragen", "summary:has-text('What does it cost?')"),
                    (55, "speisekarte", "Karte", "text=Apple cake"),
                    (56, "infoseite", "Verein", "text=When we meet")):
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
            system.wait("Make the network public?")
            page.screenshot(path=os.path.join(args.shots, "26a-oeffentlich-bestaetigen.png"))
            system.click("Make public")
            system.closed(90)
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
            assert "Report a problem" in public.locator(".bar").inner_text(), public.locator(".bar").inner_text()
            shot_page("29-oeffentlich-huelle")
            # The website row links the public frame (with Bridge Login) besides the local view.
            page.wait_for_selector(".srv:has-text('Meine Testseite') a:has-text('Public')", timeout=30000)
            href = page.get_attribute(".srv:has-text('Meine Testseite') a:has-text('Public')", "href")
            assert href == "https://pc.tail1234.ts.net/bridge4/testnetz/web/meine-testseite/", href
            # Bridge Login (docs/11 §18): without a login node the frame warns whoever wants to log in.
            public.wait_for_selector("#bridge-login button:has-text('not set up yet')", timeout=30000)
            public.click("#bridge-login button:has-text('not set up yet')")
            public.wait_for_selector(".bl-box:has-text('Logging in is not set up in this network yet')")
            shot_page("68-huelle-ohne-anmelde-knoten")
            public.click(".bl-box button:has-text('Close')")
            # What can my network do? → "Choose a login node": the owner node becomes the one login node.
            page.wait_for_selector("#abilities button:has-text('Choose a login node')")
            page.locator("#abilities").scroll_into_view_if_needed()
            page.click("#abilities button:has-text('Choose a login node')")
            page.wait_for_selector(".b-form [data-login-choice]")
            # The laptop has no public address: greyed, with the reason and "Make reachable now" (docs/11 §19.5) - it
            # gets /bridge4/testnetz/laptop (a second public node of the network on this PC) and is sealed again.
            laptop = ".b-form [data-login-choice]:has-text('laptop')"
            page.wait_for_selector(laptop + ":has-text('Needs a public https address') input[disabled]")
            shot("69a-anmelde-knoten-ausgegraut", dialog=True)
            page.click(laptop + " button:has-text('Make reachable now')")
            system.confirm("Make this node reachable now?", "Make reachable now", 90)
            page.wait_for_selector(laptop + ":has-text('https://pc.tail1234.ts.net/bridge4/testnetz/laptop') input:not([disabled])", timeout=90000)
            page.locator(".b-form [data-login-choice] label").first.click()
            shot("69-anmelde-knoten-festlegen", dialog=True)
            page.click(".b-form button[type=submit]")
            system.confirm("takes every login of the network", "Choose")
            page.wait_for_selector("text=Login node: this owner node", timeout=30000)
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
            link = page.wait_for_selector("a:has-text('Open with Bridge Login')", timeout=30000)
            href = link.get_attribute("href")
            assert href == "https://pc.tail1234.ts.net/bridge4/testnetz/web/meine-testseite/", href
            frame = page.wait_for_selector("iframe.bc-frame").content_frame()
            frame.wait_for_load_state()
            frame.evaluate("() => parent.postMessage({ bridge: 'login', ask: true }, '*')")
            page.wait_for_selector("[data-login-elsewhere] a:has-text('Open with Bridge Login')")
            shot("66-browser-login-oeffentlich", dialog=True)
            page.click("[data-login-elsewhere] button:has-text('Cancel')")
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("button:has-text('Websites off')", timeout=30000)
            # Mithosten (docs/07 §8a): the second node (sealed with "Apps (web)") hosts the website too.
            page.click(".srv:has-text('Meine Testseite') button:has-text('Hosts')")
            page.wait_for_selector(".b-form [data-host]:has-text('always stays a host')")
            page.locator(".b-form [data-host]:has-text('can co-host') label").first.click()
            shot("67-hosts", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector(".b-toast:has-text('Hosts saved')", timeout=30000)
            page.wait_for_selector(".srv:has-text('Meine Testseite') :text('2 hosts')", timeout=30000)
            page.click("button:has-text('Websites off')")
            system.confirm("Switch the websites off?", "Websites off")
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
            page.wait_for_selector("button:has-text('Add a Bridge 3 server')")
            page.click("button:has-text('Add a Bridge 3 server')")
            page.wait_for_selector("#b3-dir")
            page.fill("#b3-dir", code)
            page.fill("#b3-python", sys.executable)
            shot("31-bridge3-einstellungen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("text=Bridge 3 ready", timeout=30000)
            # The dashboard shows the folder first - before that, the button still opens the settings (an old view).
            page.wait_for_selector("section[aria-label='Bridge 3 servers'] .bc-mono", timeout=30000)
            page.click("button:has-text('Add a Bridge 3 server')")
            page.wait_for_selector("#b3-name")
            page.fill("#b3-name", "Mein Spiel")
            assert page.input_value("#b3-id") == "mein-spiel", page.input_value("#b3-id")
            page.fill("#b3-pw", "geheim123")
            shot("32-bridge3-hinzufuegen", dialog=True)
            page.click(".b-form button[type=submit]")
            page.wait_for_selector("section[aria-label='Bridge 3 servers'] :text('Running')", timeout=60000)
            page.wait_for_selector("text=https://pc.tail1234.ts.net/bridge4/testnetz/bridge3/mein-spiel")
            shot("33-dashboard-bridge3")
            check = browser.new_page()
            deadline = time.time() + 30
            while True:
                answer = check.goto(f"http://127.0.0.1:{gate}/bridge4/testnetz/bridge3/mein-spiel/server/status")
                if answer is not None and answer.status == 200 and "bridge3/mein-spiel" in check.content():
                    break
                if time.time() > deadline:
                    raise AssertionError("Bridge 3 server not reachable through the gate")
                time.sleep(0.5)
            check.close()

            # Delete (docs/07 §10): the own website goes in the whole network, the address is free.
            page.locator(".srv:has-text('Meine Testseite')").scroll_into_view_if_needed()
            page.click(".srv:has-text('Meine Testseite') button:has-text('Delete')")
            system.wait("Delete “Meine Testseite”?")
            page.screenshot(path=os.path.join(args.shots, "36-website-loeschen.png"))
            system.click("Delete for good")
            system.closed()
            page.wait_for_selector("text=is gone in the whole network", timeout=60000)
            page.wait_for_selector(".srv:has-text('Meine Testseite')", state="detached", timeout=60000)
            shot("37-dashboard-geloescht")

            # Owner backup (docs/12 §10): "Jetzt sichern" in the owner dashboard.
            owner_id = page.evaluate("fetch('/api/overview').then((r) => r.json()).then((d) => d.nodes.find((n) => n.role === 'owner').id)")
            page.evaluate(f"location.hash = '#/netz/{owner_id}'")
            page.wait_for_selector("#backup button:has-text('Back up now')")
            page.click("#backup button:has-text('Back up now')")
            page.wait_for_selector("#backup :text('Saved on')", timeout=120000)
            page.locator("#backup").scroll_into_view_if_needed()
            shot("40-owner-backup")

            # Self-update (docs/12): back on the start page, look for updates - 9.9.9 is there; the dialog.
            page.evaluate("location.hash = '#/'")
            page.wait_for_selector("button:has-text('Check for updates')")
            page.click("button:has-text('Check for updates')")
            page.wait_for_selector(".b-banner:has-text('BridgeControll 9.9.9 is here')", timeout=30000)
            shot("38-update-da")
            page.click(".b-banner button:has-text('Update now')")
            system.wait("Update to 9.9.9?")
            page.screenshot(path=os.path.join(args.shots, "39-update-dialog.png"))
            system.click("Cancel")
            system.closed()

            # "Netz wiederherstellen" (docs/12 §10.4): the dialog only.
            page.click("button:has-text('Restore a network')")
            system.wait("The 24 words")
            # The words go only into the system layer: no field of the page has them.
            system.fill("The 24 words", "word " * 23 + "word")
            assert page.evaluate("[...document.querySelectorAll('textarea, input')].every((e) => !e.value.includes('word word'))")
            page.screenshot(path=os.path.join(args.shots, "41-netz-wiederherstellen.png"))
            system.click("Cancel")
            system.closed()

            # Storage for the network (docs/09 §4a): how much the owner node gives, at least 2 GB, where the data lies.
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("#abilities button:has-text('Storage for the network')", timeout=30000)
            page.locator("#abilities [data-ability='storage']").scroll_into_view_if_needed()
            page.click("#abilities button:has-text('Storage for the network')")
            page.wait_for_selector(".b-form :text('The data is here')")
            # The login node is no storage node by itself (docs/11 §18): one click seals it as one (login stays).
            page.click(".b-form button:has-text('Seal as storage node')")
            page.wait_for_selector(".b-form .b-pill:has-text('Storage node')", timeout=30000)
            assert page.locator(".b-form .b-copy").inner_text().find("blobs") >= 0, "the folder of the data"
            shot("64-speicher", dialog=True)
            seen = len(console)
            page.fill("#storage-gib", "1")
            page.click(".b-form button:has-text('Save')")
            page.wait_for_selector("#storage-gib-hint.b-hint--err:has-text('at least 2')")
            shot("65-speicher-zu-wenig", dialog=True)
            # The refused "1 GB" is a 400 on purpose; nothing else may show up in the console.
            console[seen:] = [line for line in console[seen:] if "status of 400" not in line]
            page.fill("#storage-gib", "3")
            page.click(".b-form button:has-text('Save')")
            page.wait_for_selector("text=The node restarts with 3 GB.")
            page.wait_for_selector(".b-form", state="detached")
            page.wait_for_selector("h2:has-text('Nodes')", timeout=30000)

            # Settings → designs (docs/14): a switch asks "Keep this design?" in the system layer; without "Keep" the
            # design before comes back; Ctrl+Alt+Shift+S brings Standard back at once.
            page.goto(base + "/#/einstellungen")
            page.wait_for_selector("label[data-design-id='nacht']")
            shot("58-einstellungen")
            plain = lambda name: page.screenshot(path=os.path.join(args.shots, name + ".png"), full_page=True)
            for number, design in ((70, "signature"), (59, "nacht"), (60, "wald"), (61, "abendrot"), (62, "violett")):
                page.goto(base + "/#/einstellungen")
                page.wait_for_selector(f"label[data-design-id='{design}']")
                page.click(f"label[data-design-id='{design}']")
                until(page, f"document.documentElement.dataset.design === '{design}'")
                system.wait("Keep this design?")
                if design == "nacht":
                    page.wait_for_timeout(700)
                    plain("59-einstellungen-nacht")
                    number = None
                system.click("Keep")
                system.closed()
                page.goto(base + "/" + owner_hash)
                page.wait_for_selector("h2:has-text('Nodes')", timeout=30000)
                page.wait_for_timeout(700)
                if design == "signature":
                    # Its page background comes through body[data-page] (docs/14 §5.6).
                    assert page.evaluate("document.body.dataset.page") == "network-owner"
                    assert "bg-network.svg" in page.evaluate("getComputedStyle(document.body, '::before').backgroundImage")
                plain(f"{number or 63}-dashboard-{design}")
            page.reload()
            page.wait_for_selector("h2:has-text('Nodes')", timeout=30000)
            assert page.evaluate("document.documentElement.dataset.design") == "violett", "kept and served with the page"
            # "Go back": the kept design comes back.
            page.goto(base + "/#/einstellungen")
            page.click("label[data-design-id='wald']")
            system.wait("Keep this design?")
            system.click("Go back")
            system.closed()
            until(page, "document.documentElement.dataset.design === 'violett'")
            # A family (docs/14 §4.2): the card "Grove" opens the list of its nine styles; one of them is chosen there.
            page.click("label[data-family-id='grove']")
            page.wait_for_selector(".bc-family label[data-design-id='grove-herbstlaub']")
            assert page.locator(".bc-family .bc-family__item").count() == 9
            page.wait_for_timeout(400)
            page.screenshot(path=os.path.join(args.shots, "71-grove-auswahl.png"))
            page.click(".bc-family label[data-design-id='grove-herbstlaub']")
            system.wait("Keep this design?")
            system.click("Keep")
            system.closed()
            until(page, "document.documentElement.dataset.design === 'grove-herbstlaub'")
            assert page.is_checked("label[data-family-id='grove'] input"), "the family card shows the chosen style"
            page.goto(base + "/" + owner_hash)
            page.wait_for_selector("h2:has-text('Nodes')", timeout=30000)
            page.wait_for_timeout(1200)
            grove = page.evaluate("""async () => {
                await document.fonts.ready;
                const icon = document.querySelector('svg[data-icon="plus"]');
                return {
                    display: document.fonts.check('400 30px "Playfair Display"'),
                    body: document.fonts.check('400 15px "Instrument Sans"'),
                    heading: getComputedStyle(document.querySelector('h1')).fontFamily,
                    mask: icon ? getComputedStyle(icon).maskImage : 'no icon',
                };
            }""")
            assert grove["display"] and grove["body"], grove
            assert "Playfair Display" in grove["heading"], grove
            assert "icons/plus.svg" in grove["mask"], grove
            plain("72-dashboard-grove-herbstlaub")
            page.goto(base + "/#/einstellungen")
            page.wait_for_selector("label[data-motion-id='off']")
            # Motion: Off is on <html> at once.
            page.click("label[data-motion-id='off']")
            until(page, "document.documentElement.dataset.motion === 'off'")
            page.click("label[data-motion-id='auto']")
            # The way out: Ctrl+Alt+Shift+S.
            page.keyboard.press("Control+Alt+Shift+KeyS")
            until(page, "document.documentElement.dataset.design === 'standard'", timeout=10000)
            assert page.evaluate("fetch('/api/designs/state').then((r) => r.json()).then((s) => s.design)") == "standard"
            # A dangerous call without the system confirmation is refused by the page itself (docs/14 §6.3).
            refused = page.evaluate("""() => new Promise((resolve) => {
                const before = performance.getEntriesByType('resource').length;
                window.BridgeSystem.confirm.length;  // the layer is there
                resolve(window.BridgeSystem.dangerous('/api/quit') && window.BridgeSystem.dangerous('/api/nodes/x/delete')
                    && !window.BridgeSystem.dangerous('/api/nodes/x/start') && !window.BridgeSystem.allows({}, '/api/quit')
                    && performance.getEntriesByType('resource').length === before);
            })""")
            assert refused, "danger list or one-time pass"

            page.evaluate("fetch('/api/quit', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'})")
            browser.close()
        process.wait(timeout=30)
    finally:
        if process.poll() is None:
            process.kill()
    problems.extend(console)
    if problems:
        print("PROBLEMS:\n" + "\n".join(problems))
        sys.exit(1)
    print(f"UI smoke test green – screenshots in {args.shots}")


if __name__ == "__main__":
    main()
