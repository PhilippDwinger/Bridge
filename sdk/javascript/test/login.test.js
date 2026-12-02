// Bridge Login helper for apps (docs/11 §17, docs/07 §5a): asks its parent frame with the frame's pass and a port of
// its own, checks every answer, adds the token. Without the pass it asks nothing.
import assert from 'node:assert/strict';
import test from 'node:test';

import { bridgeLogin, passOf, userOf } from '../src/login.js';

const PASS = 'AbCdEfGhIjKlMnOpQrStUv';
const USER = { bridge: 'login', user: 'abcdefghijklmnopqrstuvwxyz234567', name: 'Paddy', token: 'eyJ0Ijoi_-x', exp: Date.now() + 3600e3 };

function fakeWindow(hash = `#bridge=${PASS}`) {
  const listeners = new Set();
  const parent = {
    sent: [],
    postMessage(message, target, ports) {
      this.sent.push({ message, target, port: ports && ports[0] });
    },
  };
  const win = {
    parent,
    location: { hash },
    calls: [],
    addEventListener: (type, fn) => type === 'message' && listeners.add(fn),
    removeEventListener: (type, fn) => listeners.delete(fn),
    fetch(path, init) {
      this.calls.push([path, init]);
      return Promise.resolve(new Response(JSON.stringify({ ok: true, user: init.headers.get('X-Bridge-Login') }), { status: 200 }));
    },
    emit(source, data) {
      for (const fn of listeners) fn({ source, data });
    },
  };
  return win;
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 10));

test('asks the frame with the pass and a port; takes only checked answers on that port', async () => {
  const win = fakeWindow();
  const changes = [];
  const login = bridgeLogin({ window: win, onChange: (user) => changes.push(user && user.name) });
  const first = win.parent.sent[0];
  assert.deepEqual([first.message, first.target], [{ bridge: 'login', pass: PASS }, '*']);
  assert.ok(first.port, 'a port of its own goes with the question');
  // Answers on the window (from anybody, also the parent) count no more: only the port.
  win.emit(win.parent, USER);
  win.emit({}, USER);
  await tick();
  assert.equal(login.user, null);
  first.port.postMessage({ ...USER, user: 'X<script>' }); // does not check out: ignored, the port waits on
  await tick();
  assert.equal(login.user, null);
  first.port.close();
  // "Something changed" from the parent: it asks again, and takes the checked answer.
  win.emit(win.parent, { bridge: 'login', changed: true });
  const again = win.parent.sent[1];
  assert.deepEqual(again.message, { bridge: 'login', pass: PASS });
  again.port.postMessage(USER);
  assert.equal((await login.ready).name, 'Paddy');
  await tick();
  assert.deepEqual(changes, ['Paddy']);
  const answer = await login.api('api/notes', { text: 'Hallo' });
  assert.equal(answer.user, USER.token, 'the token goes in X-Bridge-Login');
  assert.equal(win.calls[0][1].method, 'POST');
  login.ask();
  assert.deepEqual(win.parent.sent[2].message, { bridge: 'login', ask: true, pass: PASS });
  win.parent.sent[2].port.postMessage({ bridge: 'login', user: null });
  await tick();
  assert.equal(login.user, null);
  assert.deepEqual(changes, ['Paddy', null]);
  // "changed" from another window: nothing.
  win.emit({}, { bridge: 'login', changed: true });
  assert.equal(win.parent.sent.length, 3);
  login.stop();
});

test('a token near its end is asked for again before a call', async () => {
  const win = fakeWindow();
  const login = bridgeLogin({ window: win });
  win.parent.sent[0].port.postMessage({ ...USER, exp: Date.now() + 60e3 });
  await login.ready;
  const call = login.api('api/x', {});
  await tick();
  const refresh = win.parent.sent[1];
  assert.deepEqual(refresh.message, { bridge: 'login', pass: PASS });
  refresh.port.postMessage({ ...USER, token: 'fresh_token' });
  assert.equal((await call).user, 'fresh_token');
  login.stop();
});

test('without a pass (opened directly, or loaded into the frame later): asks nothing, only the dialog hint', async () => {
  const win = fakeWindow('');
  const login = bridgeLogin({ window: win });
  assert.equal(await login.ready, null);
  assert.deepEqual(win.parent.sent, []);
  win.emit(win.parent, USER);
  win.emit(win.parent, { bridge: 'login', changed: true });
  assert.equal(login.user, null);
  assert.deepEqual(win.parent.sent, [], '"changed" without a pass asks nothing');
  login.ask(); // a hint only (BridgeControll's browser shows the way to the public address)
  assert.deepEqual(win.parent.sent.map((s) => [s.message, s.port]), [[{ bridge: 'login', ask: true }, undefined]]);
  login.stop();
});

test('outside a frame: nobody, at once', async () => {
  const win = fakeWindow();
  win.parent = win;
  const login = bridgeLogin({ window: win });
  assert.equal(await login.ready, null);
  login.stop();
});

test('passOf takes only a well-formed pass', () => {
  assert.equal(passOf(`#bridge=${PASS}`), PASS);
  assert.equal(passOf(`#bridge=${PASS}&x=1`), PASS);
  assert.equal(passOf(`#x=1&bridge=${PASS}`), PASS);
  for (const bad of ['', '#', `bridge=${PASS}`, '#bridge=short', `#bridge=${PASS}"`, `#bridge=${'a'.repeat(65)}`, `#xbridge=${PASS}`, null, 5]) {
    assert.equal(passOf(bad), '', String(bad));
  }
});

test('userOf refuses what does not look right', () => {
  assert.equal(userOf(USER).id, USER.user);
  for (const bad of [null, {}, { ...USER, bridge: 'x' }, { ...USER, exp: 'soon' }, { ...USER, name: 'x'.repeat(41) },
    { ...USER, token: 'x'.repeat(4097) }, { ...USER, user: '' }]) {
    assert.equal(userOf(bad), null, JSON.stringify(bad).slice(0, 60));
  }
});
