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
const SHELL = repo('crates/bridge-node/src/login.js');
const SDK_LOGIN = repo('sdk/javascript/src/login.js');
const SDK_STORE = repo('sdk/javascript/src/store.js');
const BRIDGE = repo('apps/bridgecontroll/templates/bridge.js');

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
      return send(200, 'text/html; charset=utf-8', page, { 'content-security-policy': FRAME_CSP, 'cross-origin-opener-policy': 'same-origin' });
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
    }
    send(404, 'text/plain', 'not found');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const profile = mkdtempSync(path.join(os.tmpdir(), 'bridge-browser-test-'));
  const args = ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', `--user-data-dir=${profile}`];
  // On Linux runners Chrome's process sandbox may need user namespaces the runner forbids. The iframe sandbox, the CSP
  // and the origins this test is about are the renderer's own rules and stay in force.
  if (process.platform === 'linux') args.push('--no-sandbox');
  args.push(`http://127.0.0.1:${server.address().port}/web/a/`);
  const browser = spawn(BROWSER, args, { stdio: 'ignore', detached: process.platform !== 'win32' });
  let timer;
  try {
    await Promise.race([
      finished,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`no answer of app B in time: ${JSON.stringify(reports)}`)), 60000);
      }),
    ]);
    return reports;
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
