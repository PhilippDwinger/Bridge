// Page storage for apps (docs/07 §5a): an app in Bridge's sandbox has no localStorage and no cookies (it has no origin
// of its own). It asks Bridge's frame (`/web/<name>/`), which keeps a small set of text values for THIS app only - the
// frame decides whose storage it is from its own address, never from what the app says. Every request carries the
// frame's pass (`#bridge=…` in this page's address) and a port of its own; the answer comes only through that port, so
// a page the frame was navigated to later gets nothing. Outside Bridge's frame, without a pass, or when the frame does
// not answer, the values live in memory until the page is closed.
//
// No dependencies - an app (or a template, docs/13) can copy this one file next to its index.html:
//
//   import { pageStore } from './store.js';
//   const store = pageStore();
//   await store.set('name', 'Anna');       // a text; throws on a bad key, a too large value or a full storage
//   const name = await store.get('name');  // the text, or null
//   await store.remove('name');
//   const keys = await store.keys();       // the keys, sorted
//
// Never keep secrets here: the storage is plain text in the visitor's browser.

/** The limits (the frame applies the same ones). */
export const STORE_LIMITS = Object.freeze({ keys: 64, key: 64, value: 16384, total: 65536 });

const KEY = /^[A-Za-z0-9._-]{1,64}$/;

/** The frame's pass in an address' hash (as in login.js), or `''`. */
function passOf(hash) {
  const match = /(?:^#|&)bridge=([A-Za-z0-9_-]{22,64})(?:&|$)/.exec(typeof hash === 'string' ? hash : '');
  return match ? match[1] : '';
}

/** The pass of the page as it was loaded (a router may change the hash later). */
const LOADED_PASS = passOf(globalThis.location && globalThis.location.hash);

/** Checks one request and returns an error text, or `null` when it is fine. `used`: characters kept now without `key`. */
export function storeProblem(op, key, value, used, count) {
  if (op === 'keys') return null;
  if (typeof key !== 'string' || !KEY.test(key)) return 'bad key';
  if (op !== 'set') return null;
  if (typeof value !== 'string') return 'value is not a text';
  if (value.length > STORE_LIMITS.value) return 'value too large';
  if (count >= STORE_LIMITS.keys) return 'too many keys';
  if (used + key.length + value.length > STORE_LIMITS.total) return 'storage full';
  return null;
}

/** A checked answer of the frame to request `id`, or `null`. */
export function storeAnswer(data, id) {
  if (!data || typeof data !== 'object' || data.bridge !== 'store' || data.id !== id) return null;
  if (data.ok !== true) {
    const message = typeof data.error === 'string' ? data.error.slice(0, 80) : 'refused';
    return { ok: false, error: message };
  }
  if (data.value !== undefined && data.value !== null && typeof data.value !== 'string') return null;
  if (data.value && data.value.length > STORE_LIMITS.value) return null;
  if (data.keys !== undefined) {
    if (!Array.isArray(data.keys) || data.keys.length > STORE_LIMITS.keys) return null;
    if (!data.keys.every((key) => typeof key === 'string' && KEY.test(key))) return null;
  }
  return { ok: true, value: data.value ?? null, keys: data.keys ?? [] };
}

/**
 * Opens the page storage. Options: `window` (for tests), `timeout` (ms to wait for the frame before the values stay in
 * memory; default 2000), `pass` (instead of the one in the address).
 */
export function pageStore(options = {}) {
  const win = options.window || globalThis;
  const parent = win.parent;
  const inFrame = !!parent && parent !== win;
  const Channel = options.MessageChannel || globalThis.MessageChannel;
  const pass =
    typeof options.pass === 'string'
      ? passOf('#bridge=' + options.pass)
      : passOf(win.location && win.location.hash) || (win === globalThis ? LOADED_PASS : '');
  const timeout = options.timeout ?? 2000;
  const memory = new Map();
  const waiting = new Set(); // requests without an answer yet (closed by `stop`)
  let next = 1;
  // false without a pass, or once the frame did not answer in time: from then on memory only
  let framed = inFrame && !!pass && typeof Channel === 'function';

  function local(op, key, value) {
    let used = 0;
    for (const [k, v] of memory) if (k !== key) used += k.length + v.length;
    const count = memory.size - (memory.has(key) ? 1 : 0);
    const problem = storeProblem(op, key, value, used, count);
    if (problem) throw new Error(problem);
    if (op === 'set') memory.set(key, value);
    if (op === 'remove') memory.delete(key);
    return { ok: true, value: op === 'get' ? (memory.get(key) ?? null) : null, keys: [...memory.keys()].sort() };
  }

  function ask(op, key, value) {
    const problem = storeProblem(op, key, value, 0, 0);
    // Checked here too: a bad request never leaves the page (the totals are the frame's to count).
    if (problem) return Promise.reject(new Error(problem));
    if (!framed) return Promise.resolve().then(() => local(op, key, value));
    const id = next++;
    const channel = new Channel();
    const asked = new Promise((resolve, reject) => {
      const finish = () => {
        clearTimeout(timer);
        waiting.delete(finish);
        channel.port1.close();
      };
      const timer = setTimeout(() => {
        finish();
        framed = false;
        try {
          resolve(local(op, key, value));
        } catch (error) {
          reject(error);
        }
      }, timeout);
      waiting.add(finish);
      channel.port1.onmessage = (event) => {
        const answer = storeAnswer(event.data, id);
        if (!answer) return; // an answer that does not check out is ignored (the request times out)
        finish();
        if (answer.ok) resolve(answer);
        else reject(new Error(answer.error));
      };
      parent.postMessage({ bridge: 'store', id, op, key, value, pass }, '*', [channel.port2]);
    });
    // A frame without browser storage says "unavailable": from then on the values stay in memory.
    return asked.catch((error) => {
      if (error.message !== 'unavailable') throw error;
      framed = false;
      return local(op, key, value);
    });
  }

  return {
    /** The text kept under `key`, or `null`. */
    async get(key) {
      return (await ask('get', key)).value;
    },
    /** Keeps a text under `key`. */
    async set(key, value) {
      await ask('set', key, value);
    },
    /** Forgets `key`. */
    async remove(key) {
      await ask('remove', key);
    },
    /** The keys kept now, sorted. */
    async keys() {
      return (await ask('keys')).keys;
    },
    /** Stops listening. */
    stop() {
      for (const finish of [...waiting]) finish();
    },
  };
}
