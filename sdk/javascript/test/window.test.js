// The login window in a real browser (docs/11 §23, ADR 0039): three origins on localhost - H (a node whose frame shows
// the website), L (the login node with its window) and E (a stranger). Like browser.test.js it starts the installed
// Chrome or Edge headless (BRIDGE_TEST_BROWSER names another) against small servers with Bridge's own login.js; without
// a browser it is skipped - except in CI (`CI` set), where it fails. Pop-ups are allowed here (`--disable-popup-blocking`):
// the test is about who gets the key, not about the browser's blocker.
//
// 1. H's frame opens L's window, the window logs in (remembered at L) and hands the key to H only; the website in the
//    frame gets the token; after a reload H is still logged in ("stay logged in", no second window); "Log out" ends the
//    key at L and forgets it.
// 2. ATTACK: E opens L's window and claims H's origin - the window names E's real origin to L, and E gets nothing.
// 3. ATTACK: a false window at L's origin: a wrong nonce, a key out of form, and the right nonce sent from another origin
//    after the window navigated away - H takes none of them.
// 4. The Bridge-Browser (docs/11 §23.7): a page at http://127.0.0.1:<port> sends a node's vouch (`via`); the window
//    names that origin, hands the vouch to L and the key back to the page.
// 5. ATTACK: a vouch out of form - the window ignores the page (it asks L for nothing).
// 6. Reporting (docs/11 §25): H's "Report" opens L's window in report mode; the window logs in (remembered), shows the
//    report dialog and sends the report with H's real origin to L only - no key, nothing to H or the website.
// 7. Reporting with a fresh login in the window (a stand-in passkey): the report dialog follows the login; a session that
//    ended meanwhile (NO_SESSION) brings the login back, then the report goes out.
// 8. ATTACK: report mode with a vouch - the window does not take the page.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const repo = (p) => readFileSync(new URL(`../../../${p}`, import.meta.url));
const CATALOG = JSON.parse(repo('crates/bridge-node/texts/en.json'));
const LOGIN_TEXTS = Object.fromEntries(Object.entries(CATALOG).filter(([key]) => key.startsWith('login.')));
const SHELL = `window.BRIDGE_TEXTS = Object.freeze(${JSON.stringify(LOGIN_TEXTS)});\n${repo('crates/bridge-node/src/login.js')}`;
const SDK_LOGIN = repo('sdk/javascript/src/login.js');

const A = 'a'.repeat(52);
const PASS = 'AbCdEfGhIjKlMnOpQrStUv';
const KEY = 'K'.repeat(43);
const USER_ID = 'abcdefghijklmnopqrstuvwxyz234567';
const PREFIX = '/bridge4/testnetz';
// The node's LOGIN_CSP and APP_CSP (crates/bridge-node/src/public.rs, apps.rs).
const FRAME_CSP =
  "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const APP_CSP = 'sandbox allow-scripts allow-forms allow-popups allow-downloads';
const SANDBOX = APP_CSP.replace('sandbox ', '');

function findBrowser() {
  if (process.env.BRIDGE_TEST_BROWSER) return process.env.BRIDGE_TEST_BROWSER;
  const env = process.env;
  const candidates =
    process.platform === 'win32'
      ? [
          `${env['PROGRAMFILES(X86)']}\\Microsoft\\Edge\\Application\\msedge.exe`,
          `${env.PROGRAMFILES}\\Microsoft\\Edge\\Application\\msedge.exe`,
          `${env.PROGRAMFILES}\\Google\\Chrome\\Application\\chrome.exe`,
          `${env['PROGRAMFILES(X86)']}\\Google\\Chrome\\Application\\chrome.exe`,
          `${env.LOCALAPPDATA}\\Google\\Chrome\\Application\\chrome.exe`,
        ]
      : process.platform === 'darwin'
        ? ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge']
        : ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge'];
  return candidates.find((candidate) => candidate && existsSync(candidate)) || null;
}

const BROWSER = findBrowser();
const SKIP = !BROWSER && !process.env.CI ? 'no Chrome or Edge found (set BRIDGE_TEST_BROWSER)' : false;

/** A server whose answers `route(req, body, send)` gives; listening on 127.0.0.1 (reached as localhost). */
async function serve(route) {
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const send = (status, type, text, headers = {}) => {
        res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...headers });
        res.end(text);
      };
      route(req.method, req.url.split('?')[0], body, send);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  server.origin = `http://localhost:${server.address().port}`;
  return server;
}

/** Starts the browser on `url`, waits for `finished` (at most a minute), then stops browser and servers. */
async function browse(url, servers, finished, late) {
  const profile = mkdtempSync(path.join(os.tmpdir(), 'bridge-window-test-'));
  const args = [
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-popup-blocking',
    `--user-data-dir=${profile}`,
  ];
  if (process.platform === 'linux') args.push('--no-sandbox'); // see browser.test.js
  args.push(url);
  const browser = spawn(BROWSER, args, { stdio: 'ignore', detached: process.platform !== 'win32' });
  let timer;
  try {
    await Promise.race([
      finished,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(late())), 60000);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    try {
      if (process.platform === 'win32') execFileSync('taskkill', ['/PID', String(browser.pid), '/T', '/F'], { stdio: 'ignore' });
      else process.kill(-browser.pid, 'SIGKILL');
    } catch {}
    for (const server of servers) server.close();
    await new Promise((r) => setTimeout(r, 300));
    try {
      rmSync(profile, { recursive: true, force: true });
    } catch {}
  }
}

/** Reports of the pages: `report(page, what, data)` posts to H's `/report`. */
const reporter = (origin, page) =>
  `const report = (what, data) => fetch('${origin}/report', { method: 'POST', mode: 'no-cors', body: JSON.stringify({ page: '${page}', what, data }) });\n`;

/** H's frame page for app A, with a test script (`/test.js`) of the visitor. */
const framePage = `<!doctype html><html><head><meta charset="utf-8"><title>shop</title></head><body>
<div class="frame"><div class="bar"><span id="bridge-login" class="bl" data-app="${A}" data-name="shop" data-net="Testnetz"></span></div>
<iframe src="../../app/${A}/#bridge=${PASS}" sandbox="${SANDBOX}" referrerpolicy="no-referrer"></iframe></div>
<script src="../../login.js"></script><script src="../../test.js"></script></body></html>`;

/** L's window page as the node serves it (crates/bridge-node/src/public.rs, `window_page`). */
const windowPage = (script) => `<!doctype html><html><head><meta charset="utf-8"><title>Bridge Login</title></head><body>
<main><h1>Bridge Login</h1><div id="bridge-login" data-window="" data-net="Testnetz"><p class="muted">One moment …</p></div></main>
<script src="${script}"></script></body></html>`;

/** The website in H's frame (an opaque origin): reports every user it gets (the token) to H. */
const appScript = `
import { bridgeLogin } from './login.js';
${reporter('', 'app')}
bridgeLogin({ timeout: 3000, onChange: (user) => report('user', user ? user.token : null) });
`;

/**
 * H: the frame (login node elsewhere, at `login`), the website and `/test.js`; `onReport(report)` for every report.
 * Every request of H's frame to H's `/v4/login/…` other than `info` is recorded in `seen`.
 */
async function nodeH(login, testScript, onReport, seen) {
  return serve((method, url, body, send) => {
    const appHeaders = { 'content-security-policy': APP_CSP, 'access-control-allow-origin': '*' };
    if (url === '/report' && method === 'POST') {
      onReport(JSON.parse(body));
      return send(204, 'text/plain', '', { 'access-control-allow-origin': '*' });
    }
    if (url === '/web/a/') {
      const csp = FRAME_CSP.replace("connect-src 'self'", `connect-src 'self' ${login.origin}`);
      return send(200, 'text/html; charset=utf-8', framePage, {
        'content-security-policy': csp,
        'cross-origin-opener-policy': 'same-origin-allow-popups',
      });
    }
    if (url === '/login.js') return send(200, 'text/javascript', SHELL);
    if (url === '/test.js') return send(200, 'text/javascript', testScript);
    if (url === '/v4/login/info') {
      const info = { enabled: false, login_node: 'elsewhere', login_url: `${login.origin}${PREFIX}` };
      return send(200, 'application/json', JSON.stringify(info));
    }
    if (url.startsWith('/v4/login/')) {
      seen.push(url);
      return send(403, 'application/json', '{"error":"FORBIDDEN"}');
    }
    if (url === `/app/${A}/`) return send(200, 'text/html; charset=utf-8', '<!doctype html><script type="module" src="index.js"></script>', appHeaders);
    if (url === `/app/${A}/index.js`) return send(200, 'text/javascript', appScript, appHeaders);
    if (url === `/app/${A}/login.js`) return send(200, 'text/javascript', SDK_LOGIN, appHeaders);
    send(404, 'text/plain', 'not found');
  });
}

/**
 * L: the window page and script, `info`/`resume` (remembered), and `window`/`site`/`site/end`, which check like the node:
 * the key only for `allowed` (H's origin). Every call lands in `calls` with its body. `script`: the window page's script
 * (Bridge's own, or a false one for the attack).
 */
async function nodeL(calls, { allowed, script = 'window.js', extra = {}, fresh = false, reportEnded = 0 }) {
  let ended = reportEnded;
  const cors = { 'access-control-allow-origin': '*' };
  return serve((method, url, body, send) => {
    const json = (status, value) => send(status, 'application/json', JSON.stringify(value), cors);
    if (!url.startsWith(PREFIX)) return send(404, 'text/plain', 'not found');
    const rest = url.slice(PREFIX.length);
    if (method === 'OPTIONS' && rest.startsWith('/v4/')) {
      return send(204, 'text/plain', '', { ...cors, 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'Authorization, Content-Type' });
    }
    if (rest === '/login/window') {
      return send(200, 'text/html; charset=utf-8', windowPage(script), { 'content-security-policy': FRAME_CSP, 'cross-origin-opener-policy': 'unsafe-none' });
    }
    if (rest === '/login/window.js') return send(200, 'text/javascript', SHELL);
    if (extra[rest]) return send(200, 'text/javascript', extra[rest]);
    if (!rest.startsWith('/v4/login/')) return send(404, 'text/plain', 'not found');
    const call = rest.slice('/v4/login/'.length);
    const given = body ? JSON.parse(body) : null;
    calls.push({ call, body: given });
    if (call === 'info') return json(200, { enabled: true, login_node: 'here', rp_id: 'localhost' });
    if (call === 'resume') {
      if (fresh) return json(401, { error: 'NO_SESSION' });
      return json(200, { session: 'S'.repeat(40), account: 'acct', name: 'Paddy', credential_id: 'cred' });
    }
    if (call === 'challenge') return json(200, { challenge: 'Q'.repeat(43) });
    if (call === 'assert') return json(200, { session: 'F'.repeat(40), account: 'acct', name: 'Paddy' });
    if (call === 'window') {
      if (given.origin !== allowed() || given.app !== A || given.name !== 'shop') {
        return json(403, { error: 'ORIGIN_NOT_ALLOWED', message: 'this page may not use the login of this network' });
      }
      return json(200, { key: KEY, key_exp: Date.now() + 30 * 864e5, token: 'TOKEN_WINDOW', user: USER_ID, name: 'Paddy', exp: Date.now() + 3600e3 });
    }
    if (call === 'site') {
      if (given.key !== KEY || given.app !== A) return json(401, { error: 'NO_SESSION' });
      return json(200, { token: 'TOKEN_SITE', user: USER_ID, name: 'Paddy', exp: Date.now() + 3600e3 });
    }
    if (call === 'site/end') return json(200, { ok: true });
    if (call === 'report') {
      if (ended > 0) {
        ended--;
        return json(401, { error: 'NO_SESSION', message: 'no session' });
      }
      return json(200, { ok: true, id: 'R'.repeat(43), duplicate: false });
    }
    json(404, { error: 'NOT_FOUND' });
  });
}

const of = (reports, page, what) => reports.filter((r) => r.page === page && r.what === what).map((r) => r.data);

/** Resolves once `check()` holds - or after 70 s, when `browse` has given up already (a red test never hangs). */
async function until(check) {
  const end = Date.now() + 70000;
  while (!check() && Date.now() < end) await new Promise((r) => setTimeout(r, 100));
}

test('the frame at another node logs in through the login window and stays on its page', { skip: SKIP, timeout: 90000 }, async () => {
  assert.ok(BROWSER, 'CI needs Chrome or Edge for this test (or BRIDGE_TEST_BROWSER)');
  const reports = [];
  const calls = [];
  const seen = [];
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  let h;
  const l = await nodeL(calls, { allowed: () => h.origin });
  // The visitor: clicks "Log in" once; logged in, reloads once; logged in again, clicks "Log out".
  const visitor = `
${reporter('', 'visitor')}
const KEYNAME = 'bridge4.login.${A}';
const bar = () => document.getElementById('bridge-login');
const button = (text) => [...bar().querySelectorAll('button')].find((b) => b.textContent === text);
const until = async (check) => { for (let i = 0; i < 100; i++) { if (check()) return true; await new Promise((r) => setTimeout(r, 100)); } return false; };
(async () => {
  const again = sessionStorage.getItem('reloaded') === '1';
  if (!again) {
    await until(() => button('Log in'));
    button('Log in').click();
  }
  const ok = await until(() => bar().textContent.includes('Paddy') && localStorage.getItem(KEYNAME));
  await report(again ? 'resumed' : 'logged', { ok, bar: bar().textContent, kept: localStorage.getItem(KEYNAME) });
  if (!again) {
    await new Promise((r) => setTimeout(r, 600)); // the website hears it first
    sessionStorage.setItem('reloaded', '1');
    location.reload();
    return;
  }
  await new Promise((r) => setTimeout(r, 600));
  button('Log out').click();
  await until(() => !localStorage.getItem(KEYNAME) && button('Log in'));
  await new Promise((r) => setTimeout(r, 800)); // the website hears it first
  await report('out', { kept: localStorage.getItem(KEYNAME), bar: bar().textContent });
})();`;
  h = await nodeH(l, visitor, (report) => {
    reports.push(report);
    if (report.page === 'visitor' && report.what === 'out') done();
  }, seen);
  await browse(`${h.origin}/web/a/`, [h, l], finished, () => `no logout in time: ${JSON.stringify({ reports, calls })}`);

  const [logged] = of(reports, 'visitor', 'logged');
  assert.ok(logged.ok, JSON.stringify({ reports, calls }));
  assert.equal(logged.kept, JSON.stringify({ key: KEY, exp: JSON.parse(logged.kept).exp }), 'kept: stay logged in');
  const windows = calls.filter((c) => c.call === 'window');
  assert.equal(windows.length, 1, `one window: ${JSON.stringify(calls)}`);
  // The window named the frame's real origin and its website; remembered at L, so "stay logged in".
  assert.deepEqual(windows[0].body, {
    session: 'S'.repeat(40),
    app: A,
    name: 'shop',
    origin: h.origin,
    credential_id: 'cred',
    remember: true,
  });
  const tokens = of(reports, 'app', 'user');
  assert.ok(tokens.includes('TOKEN_WINDOW'), `the website got the token: ${JSON.stringify(tokens)}`);
  const [resumed] = of(reports, 'visitor', 'resumed');
  assert.ok(resumed.ok && resumed.bar.includes('Paddy'), JSON.stringify(resumed));
  assert.ok(tokens.includes('TOKEN_SITE'), `after the reload the key brought a token: ${JSON.stringify(tokens)}`);
  const sites = calls.filter((c) => c.call === 'site');
  assert.ok(sites.length >= 1 && sites.every((c) => c.body.key === KEY && c.body.app === A), JSON.stringify(sites));
  const ends = calls.filter((c) => c.call === 'site/end');
  assert.deepEqual(ends.map((c) => c.body), [{ key: KEY }], 'logging out ends the key at L');
  const [out] = of(reports, 'visitor', 'out');
  assert.equal(out.kept, null, 'forgotten');
  assert.equal(tokens[tokens.length - 1], null, 'the website hears "nobody"');
  assert.deepEqual(seen, [], "H's own node was never asked for a login");
});

test("ATTACK: a stranger opens the login window and claims the website's origin - it gets nothing", { skip: SKIP, timeout: 90000 }, async () => {
  const calls = [];
  const got = [];
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  const h = await serve((method, url, body, send) => send(404, 'text/plain', 'not found')); // the real website's origin
  const l = await nodeL(calls, { allowed: () => h.origin });
  const e = await serve((method, url, body, send) => {
    if (url === '/report' && method === 'POST') {
      got.push(JSON.parse(body));
      send(204, 'text/plain', '', { 'access-control-allow-origin': '*' });
      return done();
    }
    if (url === '/') return send(200, 'text/html; charset=utf-8', '<!doctype html><script src="/evil.js"></script>');
    if (url === '/evil.js') {
      return send(
        200,
        'text/javascript',
        `${reporter('', 'stranger')}
const heard = [];
const win = window.open('${l.origin}${PREFIX}/login/window', '_blank', 'popup');
addEventListener('message', (event) => {
  if (event.source !== win) return;
  heard.push(event.data);
  if (event.data && event.data.ready) {
    win.postMessage({ bridge: 'login-window', app: '${A}', name: 'shop', nonce: 'NnNnNnNnNnNnNnNnNnNnNn', origin: '${h.origin}' }, '*');
  }
});
setTimeout(() => report('heard', heard), 6000);`,
      );
    }
    send(404, 'text/plain', 'not found');
  });
  await browse(`${e.origin}/`, [h, l, e], finished, () => `no report of the stranger: ${JSON.stringify(calls)}`);
  const windows = calls.filter((c) => c.call === 'window');
  assert.equal(windows.length, 1, JSON.stringify(calls));
  assert.equal(windows[0].body.origin, e.origin, "the window names the stranger's real origin, not the one it claims");
  const heard = got[0].data;
  assert.ok(heard.some((m) => m && m.ready === true), JSON.stringify(heard));
  assert.ok(!heard.some((m) => m && (m.key || m.token)), `no key, no token: ${JSON.stringify(heard)}`);
});

test("ATTACK: the frame takes a key only from its window, at the login node's origin, with its nonce", { skip: SKIP, timeout: 90000 }, async () => {
  const reports = [];
  const calls = [];
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  const good = {
    bridge: 'login-window',
    key: KEY,
    key_exp: Date.now() + 864e5,
    token: 'TOKEN_FALSE',
    user: USER_ID,
    name: 'Mallory',
    exp: Date.now() + 3600e3,
    remember: true,
  };
  // E: a page the false window goes on to - it sends the right nonce, from E's origin.
  const e = await serve((method, url, body, send) => {
    if (url === '/relay.html') return send(200, 'text/html; charset=utf-8', '<!doctype html><script src="/relay.js"></script>');
    if (url === '/relay.js') {
      return send(200, 'text/javascript', `window.opener.postMessage({ ...${JSON.stringify(good)}, nonce: location.hash.slice(1) }, '*');`);
    }
    send(404, 'text/plain', 'not found');
  });
  // A false window at L's origin: a wrong nonce, a key out of form, a user out of form - then away to E.
  const falseWindow = `
addEventListener('message', (event) => {
  if (event.source !== window.opener || !event.data || !event.data.nonce) return;
  const to = event.origin;
  const message = ${JSON.stringify(good)};
  window.opener.postMessage({ ...message, nonce: 'X'.repeat(22) }, to);
  window.opener.postMessage({ ...message, nonce: event.data.nonce, key: 'short' }, to);
  window.opener.postMessage({ ...message, nonce: event.data.nonce, user: 'NOT BASE32' }, to);
  setTimeout(() => { location.href = '${e.origin}/relay.html#' + event.data.nonce; }, 300);
});
window.opener.postMessage({ bridge: 'login-window', ready: true }, '*');`;
  let h;
  const l = await nodeL(calls, { allowed: () => h.origin, script: 'false.js', extra: { '/login/false.js': falseWindow } });
  const visitor = `
${reporter('', 'visitor')}
const bar = () => document.getElementById('bridge-login');
const button = (text) => [...bar().querySelectorAll('button')].find((b) => b.textContent === text);
(async () => {
  for (let i = 0; i < 100 && !button('Log in'); i++) await new Promise((r) => setTimeout(r, 100));
  button('Log in').click();
  await new Promise((r) => setTimeout(r, 4000));
  await report('after', { bar: bar().textContent, kept: localStorage.getItem('bridge4.login.${A}') });
})();`;
  h = await nodeH(l, visitor, (report) => {
    reports.push(report);
    if (report.page === 'visitor' && report.what === 'after') done();
  }, []);
  await browse(`${h.origin}/web/a/`, [h, l, e], finished, () => `no report in time: ${JSON.stringify(reports)}`);
  const [after] = of(reports, 'visitor', 'after');
  assert.ok(!after.bar.includes('Mallory') && after.bar.includes('Log in'), JSON.stringify(after));
  assert.equal(after.kept, null, 'nothing kept');
  assert.ok(!of(reports, 'app', 'user').includes('TOKEN_FALSE'), JSON.stringify(reports));
});

/** The Bridge-Browser's page on 127.0.0.1: opens L's window, answers "ready" with `via`, reports what it heard. */
const browserPage = (l, via, report = false) => `${reporter('', 'browser')}
const heard = [];
const NONCE = 'BbBbBbBbBbBbBbBbBbBbBb';
const win = window.open('${l.origin}${PREFIX}/login/window', '_blank', 'popup');
let sent = false;
addEventListener('message', (event) => {
  if (event.source !== win || event.origin !== '${l.origin}') return;
  heard.push(event.data);
  if (event.data && event.data.ready && !sent) {
    sent = true;
    win.postMessage({ bridge: 'login-window', app: '${A}', name: 'shop', nonce: NONCE, via: ${JSON.stringify(via)}${report ? ', report: true' : ''} }, '${l.origin}');
  }
  if (event.data && event.data.key) report('heard', heard);
});
setTimeout(() => report('heard', heard), 7000);`;

/** Serves `page` as the Bridge-Browser at http://127.0.0.1:<port>; `done(report)` gets its first report. */
async function bridgeBrowser(page, done) {
  const b = await serve((method, url, body, send) => {
    if (url === '/report' && method === 'POST') {
      send(204, 'text/plain', '', { 'access-control-allow-origin': '*' });
      return done(JSON.parse(body));
    }
    if (url === '/') {
      return send(200, 'text/html; charset=utf-8', '<!doctype html><script src="/page.js"></script>', {
        'cross-origin-opener-policy': 'same-origin-allow-popups',
      });
    }
    if (url === '/page.js') return send(200, 'text/javascript', page());
    send(404, 'text/plain', 'not found');
  });
  b.local = `http://127.0.0.1:${b.address().port}`;
  return b;
}

test("the Bridge-Browser on 127.0.0.1 logs in with its node's vouch", { skip: SKIP, timeout: 90000 }, async () => {
  const calls = [];
  const VIA = { v: 4, t: 'rq', op: 'browser-login', n: 'vouch-nonce', body: { app: A, origin: 'checked by L' } };
  let got = null;
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  let b;
  const l = await nodeL(calls, { allowed: () => b.local });
  b = await bridgeBrowser(() => browserPage(l, VIA), (report) => {
    got = got || report;
    done();
  });
  await browse(`${b.local}/`, [b, l], finished, () => `no report of the page: ${JSON.stringify(calls)}`);
  const windows = calls.filter((c) => c.call === 'window');
  assert.equal(windows.length, 1, JSON.stringify(calls));
  assert.deepEqual(windows[0].body, {
    session: 'S'.repeat(40),
    app: A,
    name: 'shop',
    origin: b.local,
    credential_id: 'cred',
    remember: true,
    via: VIA,
  });
  const heard = got.data;
  assert.ok(heard.some((m) => m && m.key === KEY && m.nonce === 'BbBbBbBbBbBbBbBbBbBbBb'), JSON.stringify(heard));
});

test('ATTACK: a vouch out of form - the window does not take the page', { skip: SKIP, timeout: 90000 }, async () => {
  const calls = [];
  let got = null;
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  let b;
  const l = await nodeL(calls, { allowed: () => b.local });
  const huge = { v: 4, pad: 'x'.repeat(5000) };
  b = await bridgeBrowser(() => browserPage(l, huge), (report) => {
    got = got || report;
    done();
  });
  await browse(`${b.local}/`, [b, l], finished, () => `no report of the page: ${JSON.stringify(calls)}`);
  assert.equal(calls.filter((c) => c.call === 'window').length, 0, `L was asked for nothing: ${JSON.stringify(calls)}`);
  assert.ok(!got.data.some((m) => m && (m.key || m.token)), JSON.stringify(got.data));
});

/** In L's window (report mode): picks a reason, writes a text and sends - as the visitor would. */
const reportClicker = `
(async () => {
  const until = async (check) => { for (let i = 0; i < 150; i++) { const found = check(); if (found) return found; await new Promise((r) => setTimeout(r, 100)); } return null; };
  const box = await until(() => document.querySelector('[data-report]'));
  if (!box) return;
  box.querySelector("input[value='phishing']").click();
  box.querySelector('textarea').value = 'Sieht aus wie\\r\\neine Bank';
  [...box.querySelectorAll('button')].find((b) => b.textContent === 'Send report').click();
})();`;

test('the frame at another node reports through the login window - only the login node hears it', { skip: SKIP, timeout: 90000 }, async () => {
  assert.ok(BROWSER, 'CI needs Chrome or Edge for this test (or BRIDGE_TEST_BROWSER)');
  const reports = [];
  const calls = [];
  const seen = [];
  let h;
  const l = await nodeL(calls, {
    allowed: () => h.origin,
    script: 'window-report.js',
    extra: { '/login/window-report.js': `${SHELL}\n${reportClicker}` },
  });
  const visitor = `
const bar = () => document.getElementById('bridge-login');
const button = (text) => [...bar().querySelectorAll('button')].find((b) => b.textContent === text);
(async () => {
  for (let i = 0; i < 100 && !button('Report'); i++) await new Promise((r) => setTimeout(r, 100));
  button('Report').click();
})();`;
  h = await nodeH(l, visitor, (report) => reports.push(report), seen);
  const finished = (async () => {
    await until(() => calls.some((c) => c.call === 'report'));
    await new Promise((r) => setTimeout(r, 1000)); // anything that would follow (a key, a token) has time to come
  })();
  await browse(`${h.origin}/web/a/`, [h, l], finished, () => `no report in time: ${JSON.stringify({ reports, calls })}`);

  const sent = calls.filter((c) => c.call === 'report');
  assert.equal(sent.length, 1, JSON.stringify(calls));
  // The window named the frame's real origin; the text with a plain line break; the session of L.
  assert.deepEqual(sent[0].body, {
    session: 'S'.repeat(40),
    app: A,
    name: 'shop',
    reason: 'phishing',
    text: 'Sieht aus wie\neine Bank',
    origin: h.origin,
  });
  assert.equal(calls.filter((c) => c.call === 'window').length, 0, 'no website key for a report');
  assert.deepEqual(seen, [], "H's own node heard nothing of the report");
  assert.ok(!of(reports, 'app', 'user').some(Boolean), `the website got no token: ${JSON.stringify(reports)}`);
});

/** A stand-in passkey for the window (headless Chrome has none): `get` answers with fixed bytes. */
const fakePasskey = `
navigator.credentials.get = async () => {
  const bytes = (n) => new Uint8Array(n).fill(7).buffer;
  return { rawId: bytes(16), response: { clientDataJSON: bytes(8), authenticatorData: bytes(37), signature: bytes(64) } };
};`;

/** In L's window: logs in whenever the login dialog shows ("Log in with passkey"), sends every report dialog. */
const loginAndReport = `
(async () => {
  const sent = new Set();
  for (let i = 0; i < 300; i++) {
    const login = [...document.querySelectorAll('.bl-box button')].find((b) => b.textContent === 'Log in with passkey');
    if (login && !login.disabled) login.click();
    const box = document.querySelector('[data-report]');
    if (box && !sent.has(box)) {
      sent.add(box);
      box.querySelector("input[value='spam']").click();
      [...box.querySelectorAll('button')].find((b) => b.textContent === 'Send report').click();
    }
    if (document.querySelector('[data-report-done]')) {
      fetch('${PREFIX}/v4/login/probe', { method: 'POST', body: JSON.stringify({ done: true }) });
      return;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
})();`;

test('reporting through the window with a fresh login - the report dialog follows, also after the session ended', { skip: SKIP, timeout: 90000 }, async () => {
  assert.ok(BROWSER, 'CI needs Chrome or Edge for this test (or BRIDGE_TEST_BROWSER)');
  const reports = [];
  const calls = [];
  const seen = [];
  let h;
  const l = await nodeL(calls, {
    allowed: () => h.origin,
    script: 'window-fresh.js',
    extra: { '/login/window-fresh.js': `${fakePasskey}\n${SHELL}\n${loginAndReport}` },
    fresh: true,
    reportEnded: 1,
  });
  const visitor = `
const bar = () => document.getElementById('bridge-login');
const button = (text) => [...bar().querySelectorAll('button')].find((b) => b.textContent === text);
(async () => {
  for (let i = 0; i < 100 && !button('Report'); i++) await new Promise((r) => setTimeout(r, 100));
  button('Report').click();
})();`;
  h = await nodeH(l, visitor, (report) => reports.push(report), seen);
  const finished = until(() => calls.some((c) => c.call === 'probe'));
  await browse(`${h.origin}/web/a/`, [h, l], finished, () => `no report in time: ${JSON.stringify({ reports, calls })}`);

  const order = calls.map((c) => c.call).filter((call) => call === 'assert' || call === 'report' || call === 'probe');
  assert.deepEqual(order, ['assert', 'report', 'assert', 'report', 'probe'], JSON.stringify(calls));
  const sent = calls.filter((c) => c.call === 'report');
  assert.ok(sent.every((c) => c.body.session === 'F'.repeat(40) && c.body.origin === h.origin && c.body.reason === 'spam'), JSON.stringify(sent));
  assert.equal(calls.filter((c) => c.call === 'window').length, 0, 'no website key for a report');
  assert.deepEqual(seen, [], "H's own node heard nothing of the report");
});

test('ATTACK: report mode with a vouch - the window does not take the page', { skip: SKIP, timeout: 90000 }, async () => {
  const calls = [];
  let got = null;
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  let b;
  // The window would even click "Send report" - it must never show the dialog for this page.
  const l = await nodeL(calls, {
    allowed: () => b.local,
    script: 'window-report.js',
    extra: { '/login/window-report.js': `${SHELL}\n${reportClicker}` },
  });
  const VIA = { v: 4, t: 'rq', op: 'browser-login', n: 'vouch-nonce', body: { app: A, origin: 'checked by L' } };
  b = await bridgeBrowser(() => browserPage(l, VIA, true), (report) => {
    got = got || report;
    done();
  });
  await browse(`${b.local}/`, [b, l], finished, () => `no report of the page: ${JSON.stringify(calls)}`);
  const asked = calls.filter((c) => c.call === 'window' || c.call === 'report');
  assert.deepEqual(asked, [], `L was asked for nothing: ${JSON.stringify(calls)}`);
  assert.ok(!got.data.some((m) => m && (m.key || m.token)), JSON.stringify(got.data));
});
