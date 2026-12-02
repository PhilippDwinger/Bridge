// Taking the frame's pass along to the other pages of the same app (docs/07 §5a): links and forms of the same app get
// `#bridge=<pass>`; another app, another address, a new window, a jump on the page never do (attack tests).
import assert from 'node:assert/strict';
import test from 'node:test';

import { appRoot, carryPass, passLink } from '../src/login.js';

const PASS = 'AbCdEfGhIjKlMnOpQrStUv';
const A = 'a'.repeat(52);
const B = 'b'.repeat(52);
const HERE = `https://pc.tail1234.ts.net/bridge4/testnetz/app/${A}/index.html#bridge=${PASS}`;
const ROOT = `https://pc.tail1234.ts.net/bridge4/testnetz/app/${A}/`;

test('appRoot finds the app of a path', () => {
  assert.equal(appRoot(`/bridge4/testnetz/app/${A}/index.html`), `/bridge4/testnetz/app/${A}/`);
  assert.equal(appRoot(`/app/${A}/`), `/app/${A}/`);
  assert.equal(appRoot(`/app/${A}/sub/app/${B}/x`), `/app/${A}/`, 'the first app is the one');
  for (const none of ['/', '/web/shop/', `/app/${A}`, '/apps/x/', null]) assert.equal(appRoot(none), '', String(none));
});

test('a page of the same app gets the pass', () => {
  for (const [href, expected] of [
    ['seite2.html', `${ROOT}seite2.html#bridge=${PASS}`],
    ['./sub/x.html?y=1', `${ROOT}sub/x.html?y=1#bridge=${PASS}`],
    ['index.html', `${ROOT}index.html#bridge=${PASS}`],
    ['', `${ROOT}index.html#bridge=${PASS}`], // the page itself, loaded again
    ['?page=2', `${ROOT}index.html?page=2#bridge=${PASS}`],
    ['seite2.html#oben', `${ROOT}seite2.html#bridge=${PASS}&oben`],
    [`/bridge4/testnetz/app/${A}/x.html`, `${ROOT}x.html#bridge=${PASS}`],
    [`${ROOT}x.html`, `${ROOT}x.html#bridge=${PASS}`],
    [`seite2.html#bridge=${'Z'.repeat(22)}`, `${ROOT}seite2.html#bridge=${PASS}`],
  ]) {
    assert.equal(passLink(href, HERE, PASS), expected, href);
  }
});

test('ATTACK: another app, another address, odd schemes and tricks never get the pass', () => {
  for (const href of [
    `../${B}/`,
    `../${B}/index.html`,
    `/bridge4/testnetz/app/${B}/`,
    `${ROOT}../${B}/`,
    `${ROOT.replace(A, `${A}x`)}`,
    `/bridge4/testnetz/app/${A}x/`,
    `/bridge4/anderesnetz/app/${A}/`,
    '../../',
    '/',
    '/bridge4/testnetz/web/shop/',
    'https://evil.example/',
    `https://evil.example/bridge4/testnetz/app/${A}/`,
    `http://pc.tail1234.ts.net/bridge4/testnetz/app/${A}/`,
    `https://pc.tail1234.ts.net:8443/bridge4/testnetz/app/${A}/`,
    `https://pc.tail1234.ts.net.evil.example/bridge4/testnetz/app/${A}/`,
    `//evil.example/app/${A}/`,
    `%2e%2e/${B}/`,
    `.%2e/${B}/`,
    'javascript:alert(1)',
    'mailto:a@b.example',
    'data:text/html,x',
    'blob:https://pc.tail1234.ts.net/x',
    '#oben',
    null,
  ]) {
    assert.equal(passLink(href, HERE, PASS), null, String(href));
  }
  assert.equal(passLink('seite2.html', HERE, ''), null, 'no pass, nothing to carry');
  assert.equal(passLink('seite2.html', 'https://pc.tail1234.ts.net/web/shop/', PASS), null, 'not on an app page');
  assert.equal(passLink(`index.html#bridge=${PASS}`, HERE, PASS), null, 'has it already');
});

/** A stand-in page: links and forms with attributes, a click and a submit as the browser sends them. */
function page(hash = `#bridge=${PASS}`) {
  const listeners = {};
  const assigned = [];
  const doc = {
    addEventListener: (type, fn) => (listeners[type] = fn),
    removeEventListener: (type) => delete listeners[type],
  };
  const win = { document: doc, location: { href: HERE.replace(/#.*/, hash), hash, assign: (url) => assigned.push(url) } };
  const element = (attributes) => {
    const node = {
      attributes: { ...attributes },
      getAttribute: (name) => (name in node.attributes ? node.attributes[name] : null),
      hasAttribute: (name) => name in node.attributes,
      setAttribute: (name, value) => (node.attributes[name] = value),
      closest: (selector) => (selector.includes('[href]') && 'href' in node.attributes ? node : null),
    };
    return node;
  };
  const click = (link, extra = {}) => {
    const event = { target: link, button: 0, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...extra };
    listeners.click?.(event);
    return event.defaultPrevented;
  };
  const submit = (form, submitter = null) => listeners.submit?.({ target: form, submitter, defaultPrevented: false });
  return { win, doc, assigned, element, click, submit, listeners };
}

test('a click on a link of the same app goes there with the pass', () => {
  const p = page();
  carryPass({ window: p.win });
  assert.equal(p.click(p.element({ href: 'seite2.html' })), true, 'the click is taken over');
  assert.deepEqual(p.assigned, [`${ROOT}seite2.html#bridge=${PASS}`]);
  // A click on something inside the link (an image, a span) counts too.
  const link = p.element({ href: 'seite3.html' });
  p.click({ closest: () => link });
  assert.equal(p.assigned.at(-1), `${ROOT}seite3.html#bridge=${PASS}`);
});

test('ATTACK: clicks that must stay as they are', () => {
  const p = page();
  carryPass({ window: p.win });
  for (const [what, link, extra] of [
    ['another app', p.element({ href: `../${B}/` }), {}],
    ['another address', p.element({ href: 'https://evil.example/' }), {}],
    ['a new window', p.element({ href: 'seite2.html', target: '_blank' }), {}],
    ['a named window', p.element({ href: 'seite2.html', target: 'fenster' }), {}],
    ['the top window', p.element({ href: 'seite2.html', target: '_top' }), {}],
    ['a download', p.element({ href: 'datei.pdf', download: '' }), {}],
    ['ctrl+click', p.element({ href: 'seite2.html' }), { ctrlKey: true }],
    ['cmd+click', p.element({ href: 'seite2.html' }), { metaKey: true }],
    ['shift+click', p.element({ href: 'seite2.html' }), { shiftKey: true }],
    ['middle button', p.element({ href: 'seite2.html' }), { button: 1 }],
    ['the app handled it', p.element({ href: 'seite2.html' }), { defaultPrevented: true }],
    ['no link', p.element({}), {}],
    ['a jump', p.element({ href: '#unten' }), {}],
  ]) {
    const before = p.assigned.length;
    const taken = p.click(link, extra);
    assert.equal(p.assigned.length, before, what);
    assert.equal(taken, !!extra.defaultPrevented, what);
  }
});

test('forms of the same app send with the pass; others stay as they are', () => {
  const p = page();
  carryPass({ window: p.win });
  const own = p.element({ action: 'suche.html', method: 'get' });
  p.submit(own);
  assert.equal(own.getAttribute('action'), `${ROOT}suche.html#bridge=${PASS}`);
  const button = p.element({ formaction: 'andere.html' });
  const withButton = p.element({ action: 'suche.html' });
  p.submit(withButton, button);
  assert.equal(button.getAttribute('formaction'), `${ROOT}andere.html#bridge=${PASS}`, 'the button\'s own address');
  assert.equal(withButton.getAttribute('action'), 'suche.html');
  const noAction = p.element({});
  p.submit(noAction); // the page itself - it keeps its pass anyway
  assert.equal(noAction.getAttribute('action'), null);
  for (const attributes of [
    { action: `../${B}/` },
    { action: 'https://evil.example/collect' },
    { action: 'suche.html', target: '_blank' },
  ]) {
    const form = p.element(attributes);
    p.submit(form);
    assert.equal(form.getAttribute('action'), attributes.action, JSON.stringify(attributes));
  }
  const elsewhere = p.element({ formaction: `../${B}/` });
  const form = p.element({ action: 'suche.html' });
  p.submit(form, elsewhere);
  assert.equal(elsewhere.getAttribute('formaction'), `../${B}/`);
});

test('without a pass: nothing is listened to; stop() ends it', () => {
  const none = page('');
  carryPass({ window: none.win });
  assert.deepEqual(Object.keys(none.listeners), []);
  const p = page();
  const stop = carryPass({ window: p.win });
  assert.deepEqual(Object.keys(p.listeners).sort(), ['click', 'submit']);
  stop();
  assert.deepEqual(Object.keys(p.listeners), []);
});
