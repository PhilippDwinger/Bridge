// Bridge Login for apps (docs/11 §9.4, §17): an app runs in Bridge's frame (`/web/<name>/`) and asks the frame
// who is logged in. This helper does the `postMessage` talk, checks every answer, keeps the app token fresh and calls
// the app's server code with it (`X-Bridge-Login`).
//
// The frame answers only the page it loaded itself (docs/07 §5a): its address carries a pass (`#bridge=…`) that this
// helper sends back with every question, together with a port of its own; the answer comes only through that port.
// A page the frame was navigated to later has no pass and hears nothing but "something changed".
//
// No dependencies - an app (or a template, docs/13) can copy this one file next to its index.html:
//
//   import { bridgeLogin } from './login.js';
//   const login = bridgeLogin({ onChange: (user) => render(user) });
//   const user = await login.ready;             // null when nobody is logged in (or not inside Bridge)
//   button.onclick = () => login.ask();         // login dialog of the frame (then: may this website use it?)
//   const answer = await login.api('api/notes', { text: 'Hallo' }); // POST with the app token
//
// A site of several pages takes the pass along to its own pages with `carryPass()` (links and forms of the same app;
// never to another app or address); a page without it is treated as foreign.

/** Longest values taken from the frame (it is trusted, but checked anyway). */
const MAX_USER = 64;
const MAX_NAME = 40;
const MAX_TOKEN = 4096;
/** Ask again for a token this long before it ends. */
const REFRESH_MS = 5 * 60 * 1000;
/** How long a question waits for its answer. */
const ANSWER_MS = 5000;

/** The pass in an address' hash (`#bridge=<22-64 characters>`, maybe among other `&` parts), or `''`. */
export function passOf(hash) {
  const match = /(?:^#|&)bridge=([A-Za-z0-9_-]{22,64})(?:&|$)/.exec(typeof hash === 'string' ? hash : '');
  return match ? match[1] : '';
}

/** The pass of the page as it was loaded (a router may change the hash later). */
const LOADED_PASS = passOf(globalThis.location && globalThis.location.hash);

/** The root of the app a page belongs to: the path up to and with `/app/<id>/`, or `''` when it is none. */
export function appRoot(pathname) {
  const match = /^((?:\/[^/]+)*?\/app\/[^/]+\/)/.exec(typeof pathname === 'string' ? pathname : '');
  return match ? match[1] : '';
}

/**
 * Where a link or a form of this page may take the pass along (docs/07 §5a): the address with `#bridge=<pass>` for a
 * page of the SAME app (same scheme, host and port, below the same `/app/<id>/`), else `null` - never another app,
 * never another address, never a same-page jump (`#top`). `here`: this page's address; `pass`: the pass.
 */
export function passLink(href, here, pass) {
  if (!pass || typeof href !== 'string') return null;
  let url;
  let base;
  try {
    base = new URL(here);
    url = new URL(href, base);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (url.protocol !== base.protocol || url.host !== base.host) return null;
  const root = appRoot(base.pathname);
  if (!root || !url.pathname.startsWith(root)) return null;
  if (url.pathname === base.pathname && url.search === base.search && url.hash !== '') return null; // a jump
  if (passOf(url.hash) === pass) return null; // carries it already
  const rest = url.hash.replace(/^#/, '').split('&').filter((part) => part && !part.startsWith('bridge='));
  url.hash = ['bridge=' + pass, ...rest].join('&');
  return url.href;
}

/**
 * Takes the pass along to the other pages of the same app (docs/07 §5a): a click on a link (only the plain click that
 * opens it in this frame) and the sending of a form whose address is a page of this app get `#bridge=<pass>`; links and
 * forms to anywhere else stay as they are. Navigating from code (`location.href = …`) is not covered - use
 * `passLink`. Options: `window`, `document` (for tests). Returns a function that stops it.
 */
export function carryPass(options = {}) {
  const win = options.window || globalThis;
  const doc = options.document || win.document;
  const pass = passOf(win.location && win.location.hash) || (win === globalThis ? LOADED_PASS : '');
  if (!pass || !doc || typeof doc.addEventListener !== 'function') return () => {};
  const here = () => String(win.location.href);
  const selfTarget = (target) => !target || target === '_self';

  function onClick(event) {
    if (event.defaultPrevented || event.button !== 0) return;
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return; // a new tab or window
    const start = event.target;
    const link = start && typeof start.closest === 'function' ? start.closest('a[href], area[href]') : null;
    if (!link || link.hasAttribute('download') || !selfTarget(link.getAttribute('target'))) return;
    const next = passLink(link.getAttribute('href'), here(), pass);
    if (!next) return;
    event.preventDefault();
    win.location.assign(next);
  }

  function onSubmit(event) {
    if (event.defaultPrevented) return;
    const form = event.target;
    if (!form || typeof form.getAttribute !== 'function') return;
    const submitter = event.submitter && event.submitter.hasAttribute && event.submitter.hasAttribute('formaction')
      ? event.submitter
      : null;
    const holder = submitter || form;
    const attribute = submitter ? 'formaction' : 'action';
    const target = (submitter && submitter.getAttribute('formtarget')) || form.getAttribute('target');
    if (!selfTarget(target)) return;
    const next = passLink(holder.getAttribute(attribute) || here(), here(), pass);
    if (next) holder.setAttribute(attribute, next);
  }

  doc.addEventListener('click', onClick);
  doc.addEventListener('submit', onSubmit);
  return () => {
    doc.removeEventListener('click', onClick);
    doc.removeEventListener('submit', onSubmit);
  };
}

/** A checked user from a frame message, or `null`. */
export function userOf(data) {
  if (!data || typeof data !== 'object' || data.bridge !== 'login' || !data.user) return null;
  const { user, name, token, exp } = data;
  if (typeof user !== 'string' || user.length === 0 || user.length > MAX_USER || !/^[a-z2-7]+$/.test(user)) return null;
  if (typeof name !== 'string' || [...name].length > MAX_NAME) return null;
  if (typeof token !== 'string' || token.length === 0 || token.length > MAX_TOKEN || !/^[A-Za-z0-9_-]+$/.test(token)) {
    return null;
  }
  if (typeof exp !== 'number' || !Number.isFinite(exp)) return null;
  return Object.freeze({ id: user, name, token, exp });
}

/**
 * Starts talking to the frame. Options: `window` (for tests), `onChange(user)` (on every change), `timeout` (ms until
 * `ready` gives up with `null` when no frame answers; default 3000), `pass` (instead of the one in the address).
 */
export function bridgeLogin(options = {}) {
  const win = options.window || globalThis;
  const onChange = typeof options.onChange === 'function' ? options.onChange : () => {};
  const Channel = options.MessageChannel || globalThis.MessageChannel;
  const parent = win.parent;
  const inFrame = !!parent && parent !== win;
  const pass =
    typeof options.pass === 'string'
      ? passOf('#bridge=' + options.pass)
      : passOf(win.location && win.location.hash) || (win === globalThis ? LOADED_PASS : '');
  let user = null;
  let stopped = false;
  const open = new Set(); // questions without an answer yet (closed by `stop`)
  let settle;
  const ready = new Promise((resolve) => {
    settle = resolve;
  });
  const timer = setTimeout(() => settle(null), options.timeout ?? 3000);

  function take(data) {
    if (!data || data.bridge !== 'login') return;
    const next = userOf(data);
    if (!next && data.user) return; // a user that does not check out: ignored, not "logged out"
    const changed = (next && next.id) !== (user && user.id) || (next && next.token) !== (user && user.token);
    user = next;
    clearTimeout(timer);
    settle(user);
    if (changed) onChange(user);
  }

  // One question with a port of its own; resolves when the answer is taken (or after a while without one).
  function question(message) {
    if (stopped || !inFrame || !pass || typeof Channel !== 'function') return Promise.resolve();
    const channel = new Channel();
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(wait);
        open.delete(done);
        channel.port1.close();
        resolve();
      };
      open.add(done);
      const wait = setTimeout(done, ANSWER_MS);
      channel.port1.onmessage = (event) => {
        if (!stopped) take(event.data);
        done();
      };
      parent.postMessage({ ...message, pass }, '*', [channel.port2]);
    });
  }

  // The frame says only "something changed": ask again.
  function listener(event) {
    if (!inFrame || event.source !== parent || !event.data || event.data.bridge !== 'login') return;
    if (event.data.changed === true) question({ bridge: 'login' });
  }

  win.addEventListener('message', listener);
  if (inFrame && pass) question({ bridge: 'login' });
  else settle(null);

  return {
    /** Resolves with the first answer (a user or `null`). */
    ready,
    /** The user now (`{id, name, token, exp}`) or `null`. */
    get user() {
      return user;
    },
    /**
     * Opens the frame's login dialog - or, when logged in, its question whether this website may use the login (once
     * per account, docs/11 §20). Without a pass only a hint - the frame tells who is logged in only with it.
     */
    ask() {
      if (!inFrame) return;
      if (pass) question({ bridge: 'login', ask: true });
      else parent.postMessage({ bridge: 'login', ask: true }, '*');
    },
    /** `fetch` with the app token (if logged in, fetched again shortly before it ends) in `X-Bridge-Login`. */
    async fetch(path, init = {}) {
      if (user && user.exp - REFRESH_MS < Date.now()) await question({ bridge: 'login' });
      const headers = new Headers(init.headers || {});
      if (user && user.exp > Date.now()) headers.set('X-Bridge-Login', user.token);
      return (options.fetch || win.fetch).call(win, path, { ...init, headers });
    },
    /** POST JSON to the app's server code (`api/...`) and return the JSON answer; throws on an error status. */
    async api(path, body) {
      const response = await this.fetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body ?? {}),
      });
      const text = await response.text();
      let answer = null;
      try {
        answer = text ? JSON.parse(text) : null;
      } catch {
        answer = text;
      }
      if (!response.ok) {
        const message = answer && answer.message ? answer.message : `HTTP ${response.status}`;
        throw new Error(message);
      }
      return answer;
    },
    /** Stops listening. */
    stop() {
      stopped = true;
      clearTimeout(timer);
      for (const done of [...open]) done();
      win.removeEventListener('message', listener);
    },
  };
}
