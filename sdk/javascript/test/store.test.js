// Page storage and the frame's answers (docs/07 §5a): the app helpers (src/store.js, src/login.js) and the frame's
// side (crates/bridge-node/src/login.js, run here in a stand-in browser). Attack tests: an app reaches only the storage
// of its own frame, and a page loaded into the frame later (another app, another page of the origin) gets nothing -
// no token, no value - because it has neither the frame's pass nor the port of the question.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

import { bridgeLogin } from '../src/login.js';
import { STORE_LIMITS, pageStore, storeAnswer, storeProblem } from '../src/store.js';

const SHELL = readFileSync(new URL('../../../crates/bridge-node/src/login.js', import.meta.url), 'utf8');
const PASS = 'AbCdEfGhIjKlMnOpQrStUv'; // 22 characters, as the node makes them
const OTHER_PASS = 'ZZZZZZZZZZZZZZZZZZZZZZ';

/** A `localStorage` of a stand-in browser (one per origin: shared by every frame of the entrance). */
function memoryStorage() {
  const map = new Map();
  return {
    map,
    get length() {
      return map.size;
    },
    key: (i) => [...map.keys()][i] ?? null,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => void map.set(k, String(v)),
    removeItem: (k) => void map.delete(k),
  };
}

/** A tiny stand-in DOM element (the frame's login bar builds a few). */
function element() {
  return {
    textContent: '',
    className: '',
    appendChild() {},
    addEventListener() {},
    setAttribute() {},
    remove() {},
  };
}

/**
 * The frame's script (`login.js`) for `app`, in a stand-in page. `src`: the iframe's address as the node wrote it.
 * `answers`: what the entrance answers (`/v4/login/<path>`); without, the entrance is unreachable.
 */
function frame(app, storage, { src = `../../app/${app}/#bridge=${PASS}`, answers = null } = {}) {
  let handler;
  const unasked = []; // everything the frame posts to whatever document is in the iframe
  const appWindow = { postMessage: (message) => unasked.push(JSON.parse(JSON.stringify(message))) };
  const iframe = { contentWindow: appWindow, addEventListener() {}, getAttribute: (name) => (name === 'src' ? src : null) };
  const root = Object.assign(element(), {
    getAttribute: (name) => (name === 'data-app' ? app : null),
    hasAttribute: (name) => name === 'data-app',
  });
  const fetch = (url) => {
    const path = String(url).split('/v4/login/')[1];
    if (!answers || !(path in answers)) return Promise.reject(new Error('offline'));
    const answer = answers[path];
    return Promise.resolve({ ok: !!answer, status: answer ? 200 : 401, json: async () => answer || {} });
  };
  const context = {
    window: { localStorage: storage, addEventListener: (type, fn) => type === 'message' && (handler = fn) },
    document: {
      getElementById: () => root,
      querySelector: () => iframe,
      createElement: element,
      body: element(),
    },
    location: { hash: '', pathname: '/', search: '' },
    history: {},
    fetch,
    Date,
  };
  vm.runInNewContext(SHELL, context);
  assert.ok(handler, 'the frame listens for messages');
  return {
    appWindow,
    unasked,
    /** Plays `data` as sent by `from` (default: whatever is in the own iframe) with `ports`. */
    post: (data, ports = [], from = appWindow) => handler({ source: from, data, ports }),
    /** Asks like a helper: with a port; resolves with the answer, or `'none'` when none comes. */
    ask(data, { from = appWindow, ports = null } = {}) {
      const channel = new MessageChannel();
      return new Promise((resolve) => {
        const timer = setTimeout(() => {
          channel.port1.close();
          resolve('none');
        }, 80);
        channel.port1.onmessage = (event) => {
          clearTimeout(timer);
          channel.port1.close();
          resolve(event.data);
        };
        handler({ source: from, data, ports: ports || [channel.port2] });
      });
    },
  };
}

/** An app window wired to a frame: what the app posts to its parent reaches the frame, and back. */
function wired(app, storage, { hash = `#bridge=${PASS}`, answers } = {}) {
  const listeners = new Set();
  const shell = frame(app, storage, { answers });
  const win = {
    location: { hash },
    parent: { postMessage: (message, target, ports) => shell.post(message, ports || []) },
    addEventListener: (type, fn) => type === 'message' && listeners.add(fn),
    removeEventListener: (type, fn) => listeners.delete(fn),
  };
  const record = shell.appWindow.postMessage;
  shell.appWindow.postMessage = (message) => {
    record(message); // also kept in `shell.unasked`
    const copy = JSON.parse(JSON.stringify(message));
    queueMicrotask(() => {
      for (const fn of listeners) fn({ source: win.parent, data: copy });
    });
  };
  return { win, shell, store: pageStore({ window: win, timeout: 300 }) };
}

const APP_A = 'a'.repeat(52);
const APP_B = 'b'.repeat(52);
const later = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** A logged-in visitor, as the entrance answers. */
const LOGGED_IN = {
  info: { enabled: true, login_node: 'here' },
  resume: { session: 'S'.repeat(40), account: 'acct', name: 'Paddy', credential_id: 'cred' },
  app: { user: 'abcdefghijklmnopqrstuvwxyz234567', name: 'Paddy', token: 'tok-of-a_x', exp: Date.now() + 3600e3 },
};

test('values go to the frame and back, per key', async () => {
  const { store } = wired(APP_A, memoryStorage());
  assert.equal(await store.get('name'), null);
  await store.set('name', 'Anna');
  await store.set('note', 'ä ö ü 😀');
  assert.equal(await store.get('name'), 'Anna');
  assert.equal(await store.get('note'), 'ä ö ü 😀');
  assert.deepEqual(await store.keys(), ['name', 'note']);
  await store.remove('name');
  assert.equal(await store.get('name'), null);
  assert.deepEqual(await store.keys(), ['note']);
  store.stop();
});

test('ATTACK: the app of one frame never reaches the values of another app', async () => {
  const storage = memoryStorage();
  const a = wired(APP_A, storage);
  const b = wired(APP_B, storage);
  await a.store.set('token', 'secret-of-a');
  assert.equal(await b.store.get('token'), null);
  assert.deepEqual(await b.store.keys(), []);
  // B names the entry of A directly, or tries to climb out of its key space: every key that is not a plain name fails.
  for (const key of ['../token', '/', 'a/b', 'x y', '', 'k'.repeat(65), null, 5, { toString: () => 'token' }]) {
    const answer = await b.shell.ask({ bridge: 'store', id: 7, op: 'get', key, pass: PASS });
    assert.deepEqual(answer, { bridge: 'store', id: 7, ok: false, error: 'bad key' }, String(key));
  }
  // The name of A's entry is too long for a key; a short one is only a plain key inside B's own entry - it finds nothing.
  const long = await b.shell.ask({ bridge: 'store', id: 6, op: 'get', key: `bridge4.site.${APP_A}`, pass: PASS });
  assert.equal(long.error, 'bad key');
  const short = await b.shell.ask({ bridge: 'store', id: 5, op: 'get', key: 'bridge4.site.a', pass: PASS });
  assert.deepEqual(short, { bridge: 'store', id: 5, ok: true, value: null });
  // A field of its own ("app", "frame") changes nothing: the frame uses the app it was served for.
  const named = await b.shell.ask({ bridge: 'store', id: 8, op: 'get', key: 'token', app: APP_A, frame: APP_A, pass: PASS });
  assert.deepEqual(named, { bridge: 'store', id: 8, ok: true, value: null });
  assert.equal(await a.store.get('token'), 'secret-of-a');
  assert.deepEqual([...storage.map.keys()].sort(), [`bridge4.site.${APP_A}`]);
  a.store.stop();
  b.store.stop();
});

test('ATTACK: a page loaded into the frame later gets no value - no pass, wrong pass, no port, two ports', async () => {
  const storage = memoryStorage();
  const a = wired(APP_A, storage);
  await a.store.set('diary', 'secret-of-a');
  const get = { bridge: 'store', id: 1, op: 'get', key: 'diary' };
  // The page that is in A's iframe now (navigated there by a link) knows no pass.
  assert.equal(await a.shell.ask(get), 'none', 'no pass');
  assert.equal(await a.shell.ask({ ...get, pass: OTHER_PASS }), 'none', 'a wrong pass');
  assert.equal(await a.shell.ask({ ...get, pass: PASS.slice(0, 21) }), 'none', 'a shorter pass');
  assert.equal(await a.shell.ask({ ...get, pass: PASS + 'x' }), 'none', 'a longer pass');
  assert.equal(await a.shell.ask({ ...get, pass: { toString: () => PASS } }), 'none', 'not a text');
  assert.equal(await a.shell.ask({ ...get, pass: PASS }, { ports: [] }), 'none', 'no port');
  const one = new MessageChannel();
  const two = new MessageChannel();
  assert.equal(await a.shell.ask({ ...get, pass: PASS }, { ports: [one.port2, two.port2] }), 'none', 'two ports');
  one.port1.close();
  two.port1.close();
  assert.equal(await a.shell.ask({ ...get, pass: PASS }, { from: {} }), 'none', 'another window, even with the pass');
  // Nothing unasked ever carries a value: only "something changed".
  const plain = (m) => JSON.stringify(m) === '{"bridge":"login","changed":true}';
  assert.ok(a.shell.unasked.every(plain), JSON.stringify(a.shell.unasked));
  assert.equal((await a.shell.ask({ ...get, pass: PASS })).value, 'secret-of-a', 'the own page still can');
  a.store.stop();
});

test('ATTACK: a frame without a valid pass in its address answers nobody', async () => {
  for (const src of [`../../app/${APP_A}/`, `../../app/${APP_A}/#bridge=short`, `../../app/${APP_A}/#bridge=${PASS}"x`, '']) {
    const shell = frame(APP_A, memoryStorage(), { src });
    assert.equal(await shell.ask({ bridge: 'store', id: 1, op: 'keys', pass: PASS }), 'none', src);
    assert.equal(await shell.ask({ bridge: 'store', id: 1, op: 'keys', pass: '' }), 'none', src);
    assert.equal(await shell.ask({ bridge: 'login', pass: '' }), 'none', src);
  }
});

test('ATTACK: the token goes only to the asking page with the pass - never unasked, never to a page loaded later', async () => {
  const shell = frame(APP_A, memoryStorage(), { answers: LOGGED_IN });
  await later(30); // info, resume, the login bar
  const own = await shell.ask({ bridge: 'login', pass: PASS });
  assert.equal(own.token, 'tok-of-a_x', JSON.stringify(own));
  assert.equal(own.user, LOGGED_IN.app.user);
  // Another page in the frame (navigated there): no pass → nothing; it cannot even open the dialog.
  assert.equal(await shell.ask({ bridge: 'login' }), 'none');
  assert.equal(await shell.ask({ bridge: 'login', ask: true }), 'none');
  assert.equal(await shell.ask({ bridge: 'login', pass: OTHER_PASS }), 'none');
  assert.equal(await shell.ask({ bridge: 'login', pass: PASS }, { ports: [] }), 'none');
  // Whatever the frame said unasked (at the start, after the login): only "something changed".
  assert.ok(shell.unasked.length >= 2, 'it says so at the start and after the login');
  const plain = (m) => JSON.stringify(m) === '{"bridge":"login","changed":true}';
  assert.ok(shell.unasked.every(plain), JSON.stringify(shell.unasked));
});

test('the login helper asks with the pass and its port, and asks again on "changed"', async () => {
  const { win, store } = wired(APP_A, memoryStorage(), { answers: LOGGED_IN });
  const seen = [];
  const login = bridgeLogin({ window: win, onChange: (user) => seen.push(user && user.name), timeout: 1000 });
  await login.ready;
  await later(60); // resume → "changed" → asked again
  assert.equal(login.user && login.user.token, 'tok-of-a_x');
  assert.equal(seen.at(-1), 'Paddy');
  login.stop();
  store.stop();
  // A page without the pass (opened directly, or loaded into the frame later) asks nothing and hears nobody.
  const stranger = wired(APP_A, memoryStorage(), { hash: '', answers: LOGGED_IN });
  const sent = [];
  const post = stranger.win.parent.postMessage;
  stranger.win.parent.postMessage = (m, t, p) => {
    sent.push(m);
    post(m, t, p);
  };
  const nobody = bridgeLogin({ window: stranger.win, timeout: 200 });
  assert.equal(await nobody.ready, null);
  await later(60);
  assert.equal(nobody.user, null, 'no token without the pass');
  assert.deepEqual(sent, [], 'it did not even ask');
  nobody.stop();
  stranger.store.stop();
});

test('ATTACK: odd keys and damaged storage do no harm', async () => {
  const storage = memoryStorage();
  const { store } = wired(APP_A, storage);
  await store.set('__proto__', 'x');
  await store.set('constructor', 'y');
  assert.equal(await store.get('__proto__'), 'x');
  assert.equal(await store.get('hasOwnProperty'), null, 'a name of Object.prototype is no value');
  assert.equal(await store.get('toString'), null);
  assert.deepEqual(await store.keys(), ['__proto__', 'constructor']);
  assert.equal({}.x, undefined, 'no prototype was changed');
  const damaged = { good: 'ok', num: 5, 'bad key': 'x', big: 'x'.repeat(STORE_LIMITS.value + 1) };
  storage.map.set(`bridge4.site.${APP_A}`, JSON.stringify(damaged));
  assert.deepEqual(await store.keys(), ['good']);
  for (const junk of ['[1,2]', '"text"', '5', 'null', '{']) {
    storage.map.set(`bridge4.site.${APP_A}`, junk);
    // Not an object: nothing kept; broken JSON: "unavailable" - the app goes on in memory.
    assert.deepEqual(await store.keys(), [], junk);
    await store.set('after', 'x');
    assert.equal(await store.get('after'), 'x', junk);
  }
  store.stop();
});

test('ATTACK: only well-formed requests are answered', async () => {
  const shell = frame(APP_A, memoryStorage());
  for (const bad of [
    { bridge: 'store', pass: PASS },
    { bridge: 'store', id: '1', op: 'keys', pass: PASS },
    { bridge: 'store', id: -1, op: 'keys', pass: PASS },
    { bridge: 'store', id: 1.5, op: 'keys', pass: PASS },
    { bridge: 'store', id: NaN, op: 'keys', pass: PASS },
  ]) {
    assert.equal(await shell.ask(bad), 'none', JSON.stringify(bad));
  }
  for (const bad of [null, 'text', 5, { bridge: 'other', pass: PASS }]) shell.post(bad, []);
  const answers = [];
  for (const [id, extra] of [
    [1, { op: 'delete-everything' }],
    [2, { op: 'set', key: 'k', value: { a: 1 } }],
    [3, { op: 'set', key: 'k', value: 5 }],
  ]) {
    const answer = await shell.ask({ bridge: 'store', id, pass: PASS, ...extra });
    answers.push([answer.id, answer.ok, answer.error]);
  }
  assert.deepEqual(answers, [
    [1, false, 'bad request'],
    [2, false, 'value is not a text'],
    [3, false, 'value is not a text'],
  ]);
});

test('ATTACK: a frame whose app name is not a plain ID keeps nothing', async () => {
  for (const app of ['', 'a b', 'x"y', '../x', 'a'.repeat(129)]) {
    const storage = memoryStorage();
    const shell = frame(app, storage, { src: `../../app/x/#bridge=${PASS}` });
    const answer = await shell.ask({ bridge: 'store', id: 1, op: 'set', key: 'k', value: 'v', pass: PASS });
    assert.deepEqual(answer, { bridge: 'store', id: 1, ok: false, error: 'unavailable' }, JSON.stringify(app));
    assert.equal(storage.map.size, 0);
  }
});

test('limits: keys, size of a value, total, and the number of apps', async () => {
  const storage = memoryStorage();
  const { store, shell } = wired(APP_A, storage);
  await assert.rejects(store.set('k', 'x'.repeat(STORE_LIMITS.value + 1)), /value too large/);
  await store.set('k', 'x'.repeat(STORE_LIMITS.value));
  await assert.rejects(store.set('k'.repeat(65), 'x'), /bad key/);
  await assert.rejects(store.set('k', 5), /not a text/);
  // The total of keys and values: 4 values of the largest size fill it.
  for (const k of ['k1', 'k2', 'k3']) await store.set(k, 'y'.repeat(STORE_LIMITS.value - 8));
  await assert.rejects(store.set('k4', 'z'.repeat(STORE_LIMITS.value)), /storage full/);
  await store.set('k3', 'short'); // replacing frees room
  await store.set('k4', 'z'.repeat(STORE_LIMITS.value - 8));
  for (const k of ['k', 'k1', 'k2', 'k3', 'k4']) await store.remove(k);
  assert.equal(storage.map.size, 0, 'an empty entry is removed');
  for (let i = 0; i < STORE_LIMITS.keys; i++) await store.set(`n${i}`, 'v');
  await assert.rejects(store.set('one-more', 'v'), /too many keys/);
  await store.set('n0', 'changed'); // an existing key is no new key
  // The frame refuses too, without the helper's own checks (a hand-made message).
  const answer = await shell.ask({ bridge: 'store', id: 9, op: 'set', key: 'one-more', value: 'v', pass: PASS });
  assert.deepEqual(answer, { bridge: 'store', id: 9, ok: false, error: 'too many keys' });
  store.stop();
  // Many apps: the 101st finds no room for its first value.
  const many = memoryStorage();
  for (let i = 0; i < 100; i++) many.setItem(`bridge4.site.app${i}`, '{"k":"v"}');
  const late = wired('late-app', many);
  await assert.rejects(late.store.set('k', 'v'), /storage full/);
  const known = wired('app7', many);
  await known.store.set('k2', 'v'); // an app that is kept already may write
  late.store.stop();
  known.store.stop();
});

test('a frame without storage: the values stay in memory', async () => {
  const storage = memoryStorage();
  storage.getItem = () => {
    throw new Error('blocked');
  };
  const { store } = wired(APP_A, storage);
  await store.set('k', 'v'); // "unavailable" from the frame → memory
  assert.equal(await store.get('k'), 'v');
  assert.deepEqual(await store.keys(), ['k']);
  store.stop();
});

test('outside a frame, without a pass, or without an answer: memory, with the same limits', async () => {
  const alone = { addEventListener() {}, removeEventListener() {} };
  alone.parent = alone;
  const store = pageStore({ window: alone });
  await store.set('a', '1');
  assert.equal(await store.get('a'), '1');
  await assert.rejects(store.set('bad key', 'x'), /bad key/);
  await assert.rejects(store.set('a', 'x'.repeat(STORE_LIMITS.value + 1)), /too large/);
  for (let i = 0; i < STORE_LIMITS.keys - 1; i++) await store.set(`k${i}`, 'v');
  await assert.rejects(store.set('extra', 'v'), /too many keys/);
  store.stop();

  // In a frame but without a pass: it never asks.
  const sent = [];
  const nopass = { location: { hash: '' }, parent: { postMessage: (m) => sent.push(m) } };
  const unpassed = pageStore({ window: nopass, timeout: 20 });
  await unpassed.set('k', 'v');
  assert.equal(await unpassed.get('k'), 'v');
  assert.deepEqual(sent, []);
  unpassed.stop();

  // A parent that never answers: one wait, then memory.
  const mute = { location: { hash: `#bridge=${PASS}` }, parent: { postMessage: (m) => sent.push(m) } };
  const quiet = pageStore({ window: mute, timeout: 20 });
  await quiet.set('k', 'v');
  assert.equal(sent.length, 1);
  assert.equal(sent[0].pass, PASS, 'the pass goes with the question');
  assert.equal(await quiet.get('k'), 'v');
  assert.equal(sent.length, 1, 'it does not wait again');
  quiet.stop();
});

test('the store helper takes only checked answers on its own port', async () => {
  const sent = [];
  const win = { location: { hash: `#bridge=${PASS}` }, parent: { postMessage: (m, t, p) => sent.push([m, p]) } };
  const store = pageStore({ window: win, timeout: 200 });
  const pending = store.get('k');
  const [[message, ports]] = sent;
  assert.deepEqual(message, { bridge: 'store', id: 1, op: 'get', key: 'k', value: undefined, pass: PASS });
  assert.equal(ports.length, 1);
  const port = ports[0];
  port.postMessage({ bridge: 'store', id: 2, ok: true, value: 'wrong id' });
  port.postMessage({ bridge: 'store', id: 1, ok: true, value: { not: 'a text' } });
  port.postMessage({ bridge: 'store', id: 1, ok: true, value: 'x'.repeat(STORE_LIMITS.value + 1) });
  port.postMessage({ bridge: 'store', id: 1, ok: true, value: 'fine' });
  assert.equal(await pending, 'fine');
  store.stop();
});

test('storeProblem and storeAnswer refuse what does not look right', () => {
  assert.equal(storeProblem('keys'), null);
  assert.equal(storeProblem('get', 'ok-key_1.2'), null);
  assert.equal(storeProblem('set', 'k', 'v', 0, 0), null);
  for (const key of ['', 'a b', 'ä', 'k'.repeat(65), 5, undefined]) assert.equal(storeProblem('get', key), 'bad key');
  assert.equal(storeProblem('set', 'k', 'v', 0, STORE_LIMITS.keys), 'too many keys');
  assert.equal(storeProblem('set', 'k', 'v', STORE_LIMITS.total, 0), 'storage full');
  assert.equal(storeAnswer(null, 1), null);
  assert.equal(storeAnswer({ bridge: 'store', id: 2, ok: true }, 1), null);
  assert.equal(storeAnswer({ bridge: 'store', id: 1, ok: true, keys: ['a b'] }, 1), null);
  assert.equal(storeAnswer({ bridge: 'store', id: 1, ok: true, keys: Array(65).fill('a') }, 1), null);
  const long = storeAnswer({ bridge: 'store', id: 1, ok: false, error: 'x'.repeat(200) }, 1);
  assert.deepEqual(long, { ok: false, error: 'x'.repeat(80) });
});
