// In a real browser (docs/07 §5a): the frame's pass, its ports and `carryPass()` checked where they matter - sandboxed
// iframes, real `MessageChannel`s, real navigation. No dependencies: it starts the installed Chrome or Edge headless
// (BRIDGE_TEST_BROWSER names another) against a small server with Bridge's own files (the frame's login.js, the SDK
// helpers, the templates' bridge.js). Without a browser it is skipped - except in CI (`CI` set), where it fails.
//
// Attack tests:
// 1. App A navigates its own frame to app B (a plain link): B hears only "changed" - no token, no value of A.
// 2. A multi-page site: page 1 → link → page 2 → form → page 3 of A keep the login; a link to B carries nothing.
// 3. Consent (docs/11 §20): logged in (remembered), but the account has not allowed A - A gets no token, not after a
//    reload either, and no question pops up until A asks; "Allow" in the frame's dialog → token; B, navigated into
//    the frame afterwards, still gets nothing.
// 4. Reporting at the login node (docs/11 §25): "Report" without a session asks for the login first, then the report
//    dialog follows; a second report goes straight to the dialog. Only the login node hears it, with no origin.
//
// The frame page below copies the shape of the node's (crates/bridge-node/src/public.rs, checked by
// tests/e2e/tests/phase7_public.rs): the app's iframe with `#bridge=<pass>`, the sandbox, the frame's CSP.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const repo = (p) => readFileSync(new URL(`../../../${p}`, import.meta.url));
// The frame's script as the node serves it (`login_script` in crates/bridge-node/src/texts.rs): its `login.*` texts of
// the node's catalog first, frozen, then the script.
const CATALOG = JSON.parse(repo('crates/bridge-node/texts/en.json'));
const LOGIN_TEXTS = Object.fromEntries(Object.entries(CATALOG).filter(([key]) => key.startsWith('login.')));
const SHELL = `window.BRIDGE_TEXTS = Object.freeze(${JSON.stringify(LOGIN_TEXTS)});\n${repo('crates/bridge-node/src/login.js')}`;
const SDK_LOGIN = repo('sdk/javascript/src/login.js');
const SDK_STORE = repo('sdk/javascript/src/store.js');
const BRIDGE = repo('apps/bridgecontroll/templates/bridge.js');
// The templates' catalog as each template site gets it (`texts.js`, apps/bridgecontroll/src/templates.rs): bridge.js
// imports it.
const TEMPLATE_TEXTS = `export default Object.freeze(${repo('apps/bridgecontroll/templates/texts/en.json')});\n`;

const A = 'a'.repeat(52);
const B = 'b'.repeat(52);
const PASS = 'AbCdEfGhIjKlMnOpQrStUv';
const TOKEN = 'TOKEN_OF_A';
// The same as LOGIN_CSP and APP_CSP of the node (crates/bridge-node/src/public.rs, apps.rs).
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

/** The frame page of the node for app A, with the pass in the iframe's address (`extra`: a script of the test). */
const framePage = (extra = '') => `<!doctype html><html><head><meta charset="utf-8"><title>A</title></head><body>
<div class="frame"><div class="bar"><span id="bridge-login" class="bl" data-app="${A}" data-name="shop" data-net="Testnetz"></span></div>
<iframe src="../../app/${A}/#bridge=${PASS}" sandbox="${SANDBOX}" referrerpolicy="no-referrer"></iframe></div>
<script src="../../login.js"></script>${extra}</body></html>`;

/** The user in the frame page: reports the consent question when it shows and clicks "Allow". */
const USER = `
const timer = setInterval(() => {
  const box = document.querySelector('[data-consent]');
  const allow = box && [...box.querySelectorAll('button')].find((b) => b.textContent === 'Allow' && !b.disabled);
  if (!allow) return;
  clearInterval(timer);
  fetch('/report', { method: 'POST', body: JSON.stringify({ page: 'user', what: 'question', data: box.textContent }) })
    .then(() => allow.click());
}, 100);`;

/** Script lines every test page shares: `report(what, data)` and `token()` (the login of this page, or null). */
const common = (name) => `
import { bridgeLogin } from './login.js';
export const report = (what, data) =>
  fetch('/report', { method: 'POST', body: JSON.stringify({ page: '${name}', what, data }) });
export async function token() {
  const login = bridgeLogin({ timeout: 3000 });
  await login.ready;
  for (let i = 0; i < 50 && !login.user; i++) await new Promise((r) => setTimeout(r, 100));
  return login.user ? login.user.token : null;
}
`;

/** App B: what it hears and what it can get, once it is in A's frame. */
const appB = `
const seen = [];
addEventListener('message', (event) => seen.push(event.data));
import { pageStore } from './store.js';
${common('B')}
const ask = (message) => new Promise((resolve) => {
  const channel = new MessageChannel();
  const timer = setTimeout(() => resolve('none'), 1500);
  channel.port1.onmessage = (event) => { clearTimeout(timer); resolve(event.data); };
  parent.postMessage(message, '*', [channel.port2]);
});
const out = { hash: location.hash };
out.loginNoPass = await ask({ bridge: 'login' });
out.loginGuess = await ask({ bridge: 'login', pass: 'ZZZZZZZZZZZZZZZZZZZZZZ' });
out.storeNoPass = await ask({ bridge: 'store', id: 1, op: 'get', key: 'diary' });
out.token = await token();
out.store = await pageStore({ timeout: 500 }).get('diary');
await new Promise((r) => setTimeout(r, 800));
out.seen = seen;
await report('result', out);
`;

/**
 * Serves the frame and `apps` (`{path: [html, script]}` - the script is served as `<dir>/<page>.js`; a function gets how
 * often it was served before), starts the browser on the frame and resolves with the reports once app B has reported
 * (or rejects after a while). `consent`: whether the account allowed A already (else the node says CONSENT_NEEDED until
 * `allow/prepare`); `user`: the frame page clicks "Allow". Every report and `allow/prepare` is in `reports.events`.
 */
async function run(apps, { consent = true, user = false } = {}) {
  const reports = [];
  const events = [];
  reports.events = events;
  const served = {};
  let allowed = consent;
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  const appHeaders = { 'content-security-policy': APP_CSP, 'access-control-allow-origin': '*', 'referrer-policy': 'no-referrer' };
  const server = http.createServer((req, res) => {
    const url = req.url.split('?')[0];
    const send = (status, type, body, headers = {}) => {
      res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...headers });
      res.end(body);
    };
    if (url === '/report' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        const report = JSON.parse(body);
        reports.push(report);
        events.push(`${report.page}:${report.what}`);
        send(204, 'text/plain', '', { 'access-control-allow-origin': '*' });
        if (reports.some((r) => r.page === 'B')) done();
      });
      return;
    }
    if (url === '/web/a/') {
      const page = framePage(user ? '<script src="../../user.js"></script>' : '');
      return send(200, 'text/html; charset=utf-8', page, { 'content-security-policy': FRAME_CSP, 'cross-origin-opener-policy': 'same-origin-allow-popups' });
    }
    if (url === '/login.js') return send(200, 'text/javascript', SHELL);
    if (url === '/user.js' && user) return send(200, 'text/javascript', USER);
    if (url === '/v4/login/allow/prepare' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        events.push(`allow:${body}`);
        allowed = true; // the account had allowed it meanwhile: no passkey needed (the e2e tests sign for real)
        send(200, 'application/json', JSON.stringify({ allowed: true }));
      });
      return;
    }
    if (url === '/v4/login/app' && !allowed) {
      return send(403, 'application/json', JSON.stringify({ error: 'CONSENT_NEEDED', message: 'this website is not allowed to use the login yet' }));
    }
    const answers = {
      '/v4/login/info': { enabled: true, login_node: 'here' },
      '/v4/login/resume': { session: 'S'.repeat(40), account: 'acct', name: 'Paddy', credential_id: 'cred' },
      '/v4/login/app': { user: 'abcdefghijklmnopqrstuvwxyz234567', name: 'Paddy', token: TOKEN, exp: Date.now() + 3600e3 },
    };
    if (answers[url]) return send(200, 'application/json', JSON.stringify(answers[url]));
    if (apps[url]) return send(200, 'text/html; charset=utf-8', apps[url][0], appHeaders);
    for (const [page, [, script]] of Object.entries(apps)) {
      const dir = page.replace(/[^/]*$/, '');
      const name = page.slice(dir.length).replace(/\.html$/, '') || 'index';
      if (url === `${dir}${name}.js`) {
        served[url] = (served[url] || 0) + 1;
        const text = typeof script === 'function' ? script(served[url] - 1) : script;
        return send(200, 'text/javascript', text, appHeaders);
      }
      if (url === `${dir}bridge.js`) return send(200, 'text/javascript', BRIDGE, appHeaders);
      if (url === `${dir}login.js`) return send(200, 'text/javascript', SDK_LOGIN, appHeaders);
      if (url === `${dir}store.js`) return send(200, 'text/javascript', SDK_STORE, appHeaders);
      if (url === `${dir}texts.js`) return send(200, 'text/javascript', TEMPLATE_TEXTS, appHeaders);
    }
    send(404, 'text/plain', 'not found');
  });
  await browse(server, '/web/a/', finished, () => `no answer of app B in time: ${JSON.stringify(reports)}`);
  return reports;
}

/**
 * Starts the browser on `start` (a path of `server`, which is not listening yet), waits for `finished` (at most a minute,
 * then fails with `late()`), then stops the browser and the server.
 */
async function browse(server, start, finished, late) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const profile = mkdtempSync(path.join(os.tmpdir(), 'bridge-browser-test-'));
  const args = ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--user-data-dir=${profile}`];
  // On Linux runners Chrome's process sandbox may need user namespaces the runner forbids. The iframe sandbox, the CSP
  // and the origins this test is about are the renderer's own rules and stay in force.
  if (process.platform === 'linux') args.push('--no-sandbox');
  args.push(`http://127.0.0.1:${server.address().port}${start}`);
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
    server.close();
    await new Promise((r) => setTimeout(r, 300));
    try {
      rmSync(profile, { recursive: true, force: true });
    } catch {}
  }
}

const of = (reports, page, what) => reports.find((r) => r.page === page && r.what === what)?.data;

test('ATTACK: app A navigates its frame to app B - B gets no token and no value of A', { skip: SKIP, timeout: 90000 }, async () => {
  assert.ok(BROWSER, 'CI needs Chrome or Edge for this test (or BRIDGE_TEST_BROWSER)');
  const reports = await run({
    [`/app/${A}/`]: [
      '<!doctype html><script type="module" src="index.js"></script>',
      `
import { pageStore } from './store.js';
${common('A')}
await report('token', await token());
const store = pageStore();
await store.set('diary', 'secret-of-a');
await report('stored', await store.get('diary'));
location.href = '../${B}/';`,
    ],
    [`/app/${B}/`]: ['<!doctype html><script type="module" src="index.js"></script>', appB],
  });
  const all = JSON.stringify(reports);
  assert.equal(of(reports, 'A', 'token'), TOKEN, `A has its login: ${all}`);
  assert.equal(of(reports, 'A', 'stored'), 'secret-of-a', `A has its storage: ${all}`);
  const b = of(reports, 'B', 'result');
  assert.ok(b, all);
  assert.equal(b.hash, '', 'no pass in B');
  assert.equal(b.loginNoPass, 'none');
  assert.equal(b.loginGuess, 'none');
  assert.equal(b.storeNoPass, 'none');
  assert.equal(b.token, null);
  assert.equal(b.store, null);
  assert.ok(b.seen.length >= 1, `B hears that something changed: ${all}`);
  for (const message of b.seen) assert.deepEqual(message, { bridge: 'login', changed: true }, all);
  assert.ok(!JSON.stringify(b).includes(TOKEN) && !JSON.stringify(b).includes('secret-of-a'), all);
});

test('ATTACK: a multi-page site keeps its login on its own pages - a link to another app carries nothing', { skip: SKIP, timeout: 90000 }, async () => {
  assert.ok(BROWSER, 'CI needs Chrome or Edge for this test (or BRIDGE_TEST_BROWSER)');
  const reports = await run({
    [`/app/${A}/`]: [
      '<!doctype html><a id="next" href="seite2.html">2</a><script type="module" src="index.js"></script>',
      `
import './bridge.js';
${common('A1')}
await report('token', await token());
document.getElementById('next').click();`,
    ],
    [`/app/${A}/seite2.html`]: [
      '<!doctype html><form id="f" action="seite3.html" method="get"><input name="q" value="x"></form>' +
        '<script type="module" src="seite2.js"></script>',
      `
import './bridge.js';
${common('A2')}
await report('token', { token: await token(), hash: location.hash });
document.getElementById('f').requestSubmit();`,
    ],
    [`/app/${A}/seite3.html`]: [
      `<!doctype html><a id="b" href="../${B}/">B</a><script type="module" src="seite3.js"></script>`,
      `
import './bridge.js';
${common('A3')}
await report('token', { token: await token(), search: location.search, hash: location.hash });
document.getElementById('b').click();`,
    ],
    [`/app/${B}/`]: ['<!doctype html><script type="module" src="index.js"></script>', appB],
  });
  const all = JSON.stringify(reports);
  assert.equal(of(reports, 'A1', 'token'), TOKEN, all);
  assert.deepEqual(of(reports, 'A2', 'token'), { token: TOKEN, hash: `#bridge=${PASS}` }, `a link: ${all}`);
  assert.deepEqual(of(reports, 'A3', 'token'), { token: TOKEN, search: '?q=x', hash: `#bridge=${PASS}` }, `a form: ${all}`);
  const b = of(reports, 'B', 'result');
  assert.ok(b, all);
  assert.equal(b.hash, '', 'the link to B carried no pass');
  assert.equal(b.token, null);
  assert.ok(!JSON.stringify(b).includes(TOKEN) && !JSON.stringify(b).includes(PASS), all);
});

test('ATTACK: a website the account has not allowed gets no token - not after a reload, not without asking', { skip: SKIP, timeout: 120000 }, async () => {
  assert.ok(BROWSER, 'CI needs Chrome or Edge for this test (or BRIDGE_TEST_BROWSER)');
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const reports = await run(
    {
      [`/app/${A}/`]: [
        '<!doctype html><script type="module" src="index.js"></script>',
        (before) =>
          before === 0
            ? `
${common('A1')}
await report('silent', await token());
location.reload();`
            : `
${common('A2')}
const login = bridgeLogin({ timeout: 3000 });
await login.ready;
await (${sleep.toString()})(1500);
await report('silent', login.user);
await report('asking', true);
login.ask();
for (let i = 0; i < 150 && !login.user; i++) await new Promise((r) => setTimeout(r, 100));
await report('allowed', login.user && login.user.token);
location.href = '../${B}/';`,
      ],
      [`/app/${B}/`]: ['<!doctype html><script type="module" src="index.js"></script>', appB],
    },
    { consent: false, user: true },
  );
  const all = JSON.stringify(reports);
  const events = reports.events;
  assert.equal(of(reports, 'A1', 'silent'), null, `logged in, but A is not allowed: ${all}`);
  assert.equal(of(reports, 'A2', 'silent'), null, `not after a reload either: ${all}`);
  const asking = events.indexOf('A2:asking');
  const question = events.indexOf('user:question');
  const allow = events.findIndex((e) => e.startsWith('allow:'));
  assert.ok(asking >= 0 && question > asking && allow > question, `the question only after A asked: ${events}`);
  const shown = of(reports, 'user', 'question');
  assert.match(shown, /shop wants to use your Bridge Login/, shown);
  assert.match(shown, /Testnetz/, shown);
  assert.deepEqual(JSON.parse(events[allow].slice(6)), { session: 'S'.repeat(40), app: A, name: 'shop' });
  assert.equal(of(reports, 'A2', 'allowed'), TOKEN, `after "Allow" A has its login: ${all}`);
  const b = of(reports, 'B', 'result');
  assert.ok(b, all);
  assert.equal(b.token, null, 'B in the frame afterwards gets nothing');
  assert.ok(!JSON.stringify(b).includes(TOKEN), all);
});

// The move page of Bridge Login (docs/11 §21): the shape of `move_page` in crates/bridge-node/src/public.rs, the node's
// move.js without its texts (so `t()` answers with the keys), and a probe of the test that reports what the page shows.
const MOVE = repo('crates/bridge-node/src/move.js');
const MOVE_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Move</title></head><body>
<main id="bridge-move"><h1>Move this device</h1><p id="move-text">One moment</p><div id="move-actions"></div>
<p id="move-error" role="alert"></p></main><script src="../move.js"></script><script src="../probe.js"></script></body></html>`;
const PROBE = `setTimeout(() => {
  const buttons = [...document.querySelectorAll('#move-actions button')].map((b) => b.textContent);
  const text = document.getElementById('move-text').textContent;
  fetch('/report', { method: 'POST', body: JSON.stringify({ href: location.href, hash: location.hash, text, buttons }) });
}, 1500);`;

/** Opens `/login/move<rest>` while the node's `login/info` says `info`; resolves with the probe's report. */
async function movePage(rest, info) {
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  let report = null;
  const server = http.createServer((req, res) => {
    const url = req.url.split('?')[0];
    const send = (status, type, body, headers = {}) => {
      res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...headers });
      res.end(body);
    };
    if (url === '/login/move') {
      const headers = { 'content-security-policy': FRAME_CSP, 'cross-origin-opener-policy': 'same-origin' };
      return send(200, 'text/html; charset=utf-8', MOVE_PAGE, headers);
    }
    if (url === '/move.js') return send(200, 'text/javascript', MOVE);
    if (url === '/probe.js') return send(200, 'text/javascript', PROBE);
    if (url === '/v4/login/info') return send(200, 'application/json', JSON.stringify(info));
    if (url === '/report' && req.method === 'POST') {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        report = JSON.parse(body);
        send(204, 'text/plain', '');
        done();
      });
      return;
    }
    send(404, 'text/plain', 'not found');
  });
  await browse(server, `/login/move${rest}`, finished, () => 'no report of the move page in time');
  return report;
}

test('ATTACK: the move confirmation leaves the address at once - and only the login node finishes a move', { skip: SKIP, timeout: 240000 }, async () => {
  const here = { enabled: true, login_node: 'here', rp_id: '127.0.0.1' };
  const grant = Buffer.from(
    JSON.stringify({ to: 'https://b.example', nonce: 'n'.repeat(22), exp: Date.now() + 60000, credential_id: 'c', site: 'shop' }),
  ).toString('base64url');

  // At the login node with a confirmation: gone from the address (the query stays), the last step offered.
  const finish = await movePage(`?site=shop#${grant}`, here);
  assert.equal(finish.hash, '', JSON.stringify(finish));
  assert.ok(finish.href.endsWith('/login/move?site=shop'), finish.href);
  assert.deepEqual([finish.text, finish.buttons], ['move.finish', ['move.new_passkey']]);

  // A confirmation brought to a node that is not the login node: gone too, and nothing to click.
  const notHere = await movePage(`#${grant}`, { enabled: false, login_node: 'elsewhere', login_url: 'https://b.example/x' });
  assert.equal(notHere.hash, '');
  assert.deepEqual([notHere.text, notHere.buttons], ['move.not_here', []]);

  // Something else after `#` (no Base64url JSON object): dropped, no confirmation - the login node says where to start.
  const junk = await movePage('#%3Cscript%3Ealert(1)%3C/script%3E', here);
  assert.equal(junk.hash, '');
  assert.deepEqual([junk.text, junk.buttons], ['move.here', []]);

  // At the old address without a confirmation: the start, to the login node named by the node.
  const start = await movePage('', { enabled: false, login_node: 'elsewhere', login_url: 'https://b.example/bridge4/testnetz' });
  assert.deepEqual([start.text, start.buttons], ['move.start', ['move.confirm']]);
});

test('the frame at the login node reports - the login first, then the report dialog', { skip: SKIP, timeout: 90000 }, async () => {
  assert.ok(BROWSER, 'CI needs Chrome or Edge for this test (or BRIDGE_TEST_BROWSER)');
  const calls = [];
  let result = null;
  let done;
  const finished = new Promise((resolve) => (done = resolve));
  // The visitor: "Report" (no session yet) → logs in with a stand-in passkey → sends; then reports again, logged in.
  const visitor = `
navigator.credentials.get = async () => {
  const bytes = (n) => new Uint8Array(n).fill(7).buffer;
  return { rawId: bytes(16), response: { clientDataJSON: bytes(8), authenticatorData: bytes(37), signature: bytes(64) } };
};
const until = async (check) => { for (let i = 0; i < 150; i++) { const found = check(); if (found) return found; await new Promise((r) => setTimeout(r, 100)); } return null; };
const button = (scope, text) => scope && [...scope.querySelectorAll('button')].find((b) => b.textContent === text && !b.disabled);
const bar = () => document.getElementById('bridge-login');
const send = async (reason) => {
  const box = await until(() => document.querySelector('[data-report]'));
  if (!box) return null;
  box.querySelector("input[value='" + reason + "']").click();
  box.querySelector('textarea').value = 'Hier stimmt was nicht';
  button(box, 'Send report').click();
  const doneBox = await until(() => document.querySelector('[data-report-done]'));
  const text = doneBox ? doneBox.textContent : null;
  if (doneBox) button(doneBox, 'Close').click();
  await until(() => !document.querySelector('[data-report-done]'));
  return text;
};
(async () => {
  (await until(() => button(bar(), 'Report'))).click();
  const login = await until(() => button(document.querySelector('.bl-box'), 'Log in with passkey'));
  const before = !!document.querySelector('[data-report]');
  if (login) login.click();
  const first = await send('illegal');
  (await until(() => button(bar(), 'Report'))).click();
  const second = await send('spam');
  fetch('/done', { method: 'POST', body: JSON.stringify({ login: !!login, before, first, second, bar: bar().textContent }) });
})();`;
  let reported = 0;
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const send = (status, type, text, headers = {}) => {
        res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store', ...headers });
        res.end(text);
      };
      const json = (status, value) => send(status, 'application/json', JSON.stringify(value));
      const url = req.url.split('?')[0];
      if (url === '/done') {
        result = JSON.parse(body);
        send(204, 'text/plain', '');
        return done();
      }
      if (url === '/web/a/') {
        const page = framePage('<script src="../../visitor.js"></script>');
        return send(200, 'text/html; charset=utf-8', page, { 'content-security-policy': FRAME_CSP });
      }
      if (url === '/login.js') return send(200, 'text/javascript', SHELL);
      if (url === '/visitor.js') return send(200, 'text/javascript', visitor);
      if (url === `/app/${A}/`) return send(200, 'text/html; charset=utf-8', '<!doctype html><p>shop</p>', { 'content-security-policy': APP_CSP });
      if (!url.startsWith('/v4/login/')) return send(404, 'text/plain', 'not found');
      const call = url.slice('/v4/login/'.length);
      calls.push({ call, body: body ? JSON.parse(body) : null });
      if (call === 'info') return json(200, { enabled: true, login_node: 'here', rp_id: 'localhost' });
      if (call === 'resume') return json(401, { error: 'NO_SESSION' });
      if (call === 'challenge') return json(200, { challenge: 'Q'.repeat(43) });
      if (call === 'assert') return json(200, { session: 'F'.repeat(40), account: 'acct', name: 'Paddy' });
      if (call === 'report') return json(200, { ok: true, id: 'R'.repeat(43), duplicate: reported++ > 0 });
      json(403, { error: 'FORBIDDEN' });
    });
  });
  await browse(server, '/web/a/', finished, () => `no result in time: ${JSON.stringify(calls)}`);

  assert.ok(result.login, `"Report" without a session asked for the login: ${JSON.stringify(result)}`);
  assert.equal(result.before, false, 'no report dialog before the login');
  assert.match(result.first, /Thank you/, JSON.stringify(result));
  assert.match(result.second, /reported this website already/, JSON.stringify(result));
  assert.ok(result.bar.includes('Paddy'), 'logged in');
  const sent = calls.filter((c) => c.call === 'report').map((c) => c.body);
  assert.deepEqual(sent, [
    { session: 'F'.repeat(40), app: A, name: 'shop', reason: 'illegal', text: 'Hier stimmt was nicht' },
    { session: 'F'.repeat(40), app: A, name: 'shop', reason: 'spam', text: 'Hier stimmt was nicht' },
  ], 'no origin at the login node itself');
  assert.equal(calls.filter((c) => c.call === 'assert').length, 1, 'one login');
});
