// BridgeControll – the system layer (docs/14 §6, ADR 0035): what no design package can touch. Confirmations of
// dangerous actions, the words of "Restore", "Keep this design?", the notices about the design, the ways back to
// Standard. Everything lives in the closed shadow root of <bc-system> with its own CSS (/ui/system.css: no
// variables, no rem, only the reserved fonts) as top-layer <dialog> and popover; no selector of a package reaches it.
// Its texts come only from the built-in catalog (a screen passes keys, never finished texts). Before it opens and
// before a click is carried out, it checks that it really is visible - if not, Standard comes back at once (fail
// closed). Bridge's api() sends a dangerous route (ui/danger.json) only with the one-time pass handed out here.
'use strict';

(() => {
  const TEXTS = window.BridgeTexts || {};
  const DANGER = Object.freeze(((window.BridgeDanger || {}).danger || []).slice());
  const html = document.documentElement;

  function t(key, values) {
    if (!Object.prototype.hasOwnProperty.call(TEXTS, key)) {
      console.error('missing text: ' + key);
      return key;
    }
    const filled = values || {};
    return TEXTS[key].replace(/\{([a-z_]+)\}/g, (all, name) => (Object.prototype.hasOwnProperty.call(filled, name) ? String(filled[name]) : all));
  }

  // A text of a screen: only a reference { key, values } into the built-in catalog counts.
  function text(ref) {
    return ref && typeof ref === 'object' && typeof ref.key === 'string' ? t(ref.key, ref.values) : '';
  }

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (name === 'text') el.textContent = value;
      else if (name.startsWith('on')) el.addEventListener(name.slice(2), value);
      else el.setAttribute(name, value === true ? '' : value);
    }
    put(el, children);
    return el;
  }

  // Appends `children` (nested lists allowed; null, undefined and false are left out) to `el`.
  function put(el, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      el.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return el;
  }

  // ---------- The host ----------

  const host = document.createElement('bc-system');
  const root = host.attachShadow({ mode: 'closed' });
  const sheet = h('link', { rel: 'stylesheet', href: '/ui/system.css' });
  const ready = new Promise((resolve) => {
    sheet.addEventListener('load', resolve);
    sheet.addEventListener('error', resolve);
  });
  root.append(sheet);
  const attach = () => { if (!host.isConnected) document.body.append(host); };
  attach();

  // ---------- Visibility check (docs/14 §6.2 no. 4) ----------

  function shown(el) {
    const style = getComputedStyle(el);
    return style.display !== 'none' && style.visibility === 'visible' && Number(style.opacity) >= 0.99
      && style.transform === 'none' && style.filter === 'none' && style.clipPath === 'none'
      && (style.maskImage || 'none') === 'none' && (style.webkitMaskImage || 'none') === 'none'
      && (style.contentVisibility || 'visible') === 'visible' && (style.zoom || '1') === '1';
  }

  // Whether `point` of `el` really is `el` (or inside it) for the user: the document sees the host there, the shadow
  // root the element itself.
  function hits(el) {
    const box = el.getBoundingClientRect();
    const x = box.left + box.width / 2;
    const y = box.top + box.height / 2;
    if (box.width < 1 || box.height < 1 || x < 0 || y < 0 || x > window.innerWidth || y > window.innerHeight) return false;
    if (document.elementFromPoint(x, y) !== host) return false;
    const inner = root.elementFromPoint(x, y);
    return inner === el || el.contains(inner);
  }

  function check(dialog, targets) {
    if (!host.isConnected || !dialog.isConnected || !dialog.open) return false;
    if (![html, document.body, host, dialog].every(shown)) return false;
    const box = dialog.getBoundingClientRect();
    if (box.width < 200 || box.height < 80) return false;
    if (!hits(dialog)) return false;
    return targets.every((el) => {
      el.scrollIntoView({ block: 'nearest' });
      return hits(el);
    });
  }

  // ---------- Notices (top layer, popover) ----------

  let openDialogs = 0;
  const queued = [];
  let noticeTimer = null;
  const noticeEl = h('div', { popover: 'manual', role: 'status' });
  root.append(noticeEl);

  function notice(message) {
    if (!message) return;
    if (openDialogs > 0) { queued.push(message); return; }
    ready.then(() => {
      attach();
      noticeEl.replaceChildren(h('b', { text: message }));
      try { noticeEl.showPopover(); } catch (_) { /* already open */ }
      clearTimeout(noticeTimer);
      noticeTimer = setTimeout(() => { try { noticeEl.hidePopover(); } catch (_) { /* closed */ } }, 7000);
    });
  }

  // ---------- The one-time pass for dangerous calls (docs/14 §6.3) ----------

  let livePass = null;

  function routeOf(path) { return String(path).replace(/^\/api\//, '').split('?')[0]; }
  function matches(pattern, route) {
    const want = pattern.split('/');
    const got = route.split('/');
    return want.length === got.length && want.every((part, index) => part === '*' || part === got[index]);
  }
  function dangerous(path) {
    const route = routeOf(path);
    return DANGER.some((pattern) => matches(pattern, route));
  }
  // The pass works once, for exactly the path it was made for, while its confirmation runs.
  function allows(pass, path) {
    if (!livePass || pass !== livePass.token || livePass.used || livePass.path !== path) return false;
    livePass.used = true;
    return true;
  }

  // ---------- Dialogs ----------

  let failing = false;

  async function post(path, body) {
    const response = await fetch(path, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}),
    });
    let data = {};
    try { data = await response.json(); } catch (_) { data = {}; }
    if (!response.ok) throw new Error(data.error || t('common.error_status', { status: response.status }));
    return data;
  }

  // A design hid or covered the system layer: Standard at once, for good (fail closed, Z8).
  async function failClosed() {
    if (failing) return;
    failing = true;
    console.warn('system layer not visible - back to the standard design');
    try { apply(await post('/api/designs/standard', { reason: 'hidden' })); } catch (_) { /* the page reload below still helps */ }
    failing = false;
  }

  // A warning: one reference, or [bold lead, text].
  function warning(ref) {
    if (!ref) return null;
    if (Array.isArray(ref)) return h('p', { class: 'warn' }, h('b', { text: text(ref[0]) }), ref[1] ? ' ' + text(ref[1]) : null);
    return h('p', { class: 'warn', text: text(ref) });
  }

  function badge() {
    return h('p', { class: 'badge' }, h('img', { src: '/ui/logo/bridge4-bildmarke.svg', alt: '' }), t('system.badge'));
  }

  // Opens a system dialog. `build(dialog)` fills it and returns { buttons, first }; `close(value)` ends it.
  function openDialog(build, wide) {
    return new Promise((resolve) => {
      ready.then(() => {
        attach();
        try { noticeEl.hidePopover(); } catch (_) { /* closed */ }
        const previous = document.activeElement;
        const dialog = h('dialog', { class: wide ? 'is-wide' : null, 'aria-modal': 'true' });
        let done = false;
        const close = (value) => {
          if (done) return;
          done = true;
          if (dialog.open) dialog.close();
          dialog.remove();
          openDialogs -= 1;
          if (previous && previous.focus) previous.focus();
          resolve(value);
          if (openDialogs === 0 && queued.length) notice(queued.shift());
        };
        const parts = build(dialog, close);
        dialog.addEventListener('cancel', (event) => {
          event.preventDefault();
          if (parts.busy()) return;
          if (parts.onCancel) parts.onCancel(); else close(null);
        });
        root.append(dialog);
        openDialogs += 1;
        dialog.showModal();
        if (parts.first) parts.first.focus();
        window.requestAnimationFrame(() => {
          if (!done && !check(dialog, parts.buttons)) { close(null); failClosed(); }
        });
      });
    });
  }

  // The confirmation of a dangerous action. `opts`: title, text, ok (catalog references), details ([label reference,
  // value as data]), warn (reference or [lead, text]), fields ([{ name, label, hint, multiline, placeholder (references), expect,
  // secret }] - `expect`: the value that must be typed, `secret`: hidden like a password, emptied after an error), danger
  // (default true), wide, path (the API path of the action) and run(pass, values) - it gets the one-time pass for `path`
  // (without `path` no pass: a dialog over another one, like the Bridge PIN, leaves that one's pass alone). Resolves with
  // { value } after run succeeded, null if cancelled. An error of run stays in the dialog.
  function confirm(opts) {
    return openDialog((dialog, close) => {
      const fields = (opts.fields || []).map((field) => {
        const input = h(field.multiline ? 'textarea' : 'input', {
          type: field.secret && !field.multiline ? 'password' : null,
          autocomplete: field.secret ? 'new-password' : 'off', spellcheck: 'false', autocapitalize: 'off',
          placeholder: field.placeholder ? text(field.placeholder) : null, rows: field.multiline ? '3' : null,
        });
        return { field, input };
      });
      const error = h('p', { class: 'error', role: 'alert' });
      const cancel = h('button', { type: 'button', text: t('common.cancel') });
      const ok = h('button', { type: 'button', class: opts.danger === false ? 'primary' : 'danger', text: text(opts.ok) });
      let busy = false;
      const sync = () => {
        ok.disabled = busy || !fields.every(({ field, input }) => (field.expect === undefined ? true : input.value.trim() === field.expect));
      };
      fields.forEach(({ field, input }) => {
        input.addEventListener('input', sync);
        if (!field.multiline) input.addEventListener('keydown', (event) => { if (event.key === 'Enter') { event.preventDefault(); ok.click(); } });
      });
      sync();
      cancel.addEventListener('click', () => { if (!busy) close(null); });
      ok.addEventListener('click', async () => {
        if (ok.disabled || busy) return;
        if (!check(dialog, [ok])) { close(null); failClosed(); return; }
        busy = true;
        sync();
        ok.setAttribute('aria-busy', 'true');
        error.textContent = '';
        const pass = Object.freeze({});
        if (opts.path) livePass = { token: pass, path: opts.path, used: false };
        const values = {};
        fields.forEach(({ field, input }) => { values[field.name] = input.value; });
        try {
          const value = await opts.run(pass, values);
          fields.forEach(({ input }) => { input.value = ''; });
          close({ value });
        } catch (failure) {
          error.textContent = failure && failure.message ? failure.message : t('common.failed');
          fields.forEach(({ field, input }) => { if (field.secret) input.value = ''; });
          const again = fields.find(({ field }) => field.secret);
          if (again) again.input.focus();
        } finally {
          if (opts.path) livePass = null;
          busy = false;
          ok.removeAttribute('aria-busy');
          sync();
        }
      });
      const details = (opts.details || []).filter((row) => row && row[1] !== undefined && row[1] !== null && row[1] !== '');
      put(dialog, [
        badge(),
        h('h2', { text: text(opts.title) }),
        opts.text ? h('p', { text: text(opts.text) }) : null,
        details.length ? h('dl', {}, details.map(([label, value]) => [h('dt', { text: text(label) }), h('dd', { class: 'mono', text: String(value) })])) : null,
        warning(opts.warn),
        fields.map(({ field, input }) => h('label', {}, text(field.label), input, field.hint ? h('span', { class: 'hint', text: text(field.hint) }) : null)),
        error,
        h('div', { class: 'buttons' }, cancel, ok)]);
      return { buttons: [cancel, ok], first: fields.length ? fields[0].input : cancel, busy: () => busy };
    }, opts.wide);
  }

  // ---------- Design and motion (docs/14 §5.5, §7, §9) ----------

  const look = {
    epoch: 0,
    design: html.dataset.design || 'standard',
    pending: null,
    listeners: [],
  };
  let keep = null;

  function reloadLook(epoch) {
    const old = document.getElementById('bc-look');
    const link = h('link', { rel: 'stylesheet', id: 'bc-look', href: '/designs/look.css?e=' + epoch });
    // The old one goes once the new one is there - no flash of an unstyled page.
    link.addEventListener('load', () => { if (old) old.remove(); });
    link.addEventListener('error', () => { if (old) old.remove(); });
    if (old) old.removeAttribute('id');
    document.head.append(link);
  }

  function apply(state) {
    if (!state || typeof state.epoch !== 'number') return;
    const fresh = state.epoch !== look.epoch;
    if (state.design !== look.design) {
      look.design = state.design;
      html.dataset.design = state.design;
      reloadLook(state.epoch);
    }
    look.epoch = state.epoch;
    if (window.BridgeMotion) window.BridgeMotion.set(state.motion);
    if (state.notice) {
      const seen = state.notice.epoch + ':' + state.notice.text;
      let last = '';
      try { last = sessionStorage.getItem('bc-notice') || ''; } catch (_) { /* no storage */ }
      if (seen !== last) {
        try { sessionStorage.setItem('bc-notice', seen); } catch (_) { /* no storage */ }
        notice(state.notice.text);
      }
    }
    look.pending = state.pending || null;
    if (look.pending) showKeep(look.pending);
    else if (keep) keep.close();
    if (fresh) look.listeners.forEach((listener) => { try { listener(state); } catch (_) { /* a screen's problem */ } });
  }

  async function refresh() {
    try {
      const response = await fetch('/api/designs/state', { credentials: 'same-origin', cache: 'no-store' });
      if (response.ok) apply(await response.json());
    } catch (_) { /* the app may be gone - the screens say so */ }
  }

  // "Keep this design?" (docs/14 §7 no. 5): 15 s, then back to the design before - the server counts along.
  function showKeep(pending) {
    const until = Date.now() + Math.max(0, Number(pending.left_ms) || 0);
    if (keep) { keep.until = until; return; }
    const state = { until, close: () => {} };
    keep = state;
    openDialog((dialog, close) => {
      const count = h('p', { class: 'count', 'aria-live': 'polite' });
      const back = h('button', { type: 'button', text: t('system.keep_back') });
      const ok = h('button', { type: 'button', class: 'primary', text: t('system.keep_ok') });
      let busy = false;
      let timer = null;
      const end = () => { clearInterval(timer); close(null); };
      const finish = async (path) => {
        if (busy) return;
        busy = true;
        clearInterval(timer);
        try { apply(await post(path, {})); } catch (_) { refresh(); }
        end();
      };
      const tick = () => {
        const left = Math.max(0, Math.ceil((state.until - Date.now()) / 1000));
        count.textContent = String(left);
        if (left === 0) finish('/api/designs/revert');
      };
      timer = setInterval(tick, 250);
      state.close = end;
      back.addEventListener('click', () => finish('/api/designs/revert'));
      ok.addEventListener('click', () => {
        if (!check(dialog, [ok])) { end(); failClosed(); return; }
        finish('/api/designs/keep');
      });
      dialog.append(badge(), h('h2', { text: t('system.keep_title') }),
        h('p', { text: t('system.keep_text', { name: pending.previous_name }) }), count,
        h('div', { class: 'buttons' }, back, ok));
      tick();
      return { buttons: [back, ok], first: ok, busy: () => busy, onCancel: () => finish('/api/designs/revert') };
    }).then(() => { if (keep === state) keep = null; });
  }

  // Way out no. 1 (docs/14 §7): Ctrl+Alt+Shift+S - caught first (capture), before anything else of the page.
  window.addEventListener('keydown', (event) => {
    if (event.ctrlKey && event.altKey && event.shiftKey && event.code === 'KeyS') {
      event.preventDefault();
      event.stopImmediatePropagation();
      post('/api/designs/standard', { reason: 'hotkey' }).then(apply).catch(refresh);
    }
  }, true);

  if (window.BridgeMotion) window.BridgeMotion.set(html.dataset.motion);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  // Open pages notice a switch from elsewhere (start menu, server count, another tab) within 2 s.
  setInterval(() => { if (!document.hidden) refresh(); }, 2000);
  refresh();

  Object.defineProperty(window, 'BridgeSystem', {
    value: Object.freeze({
      confirm,
      dangerous,
      allows,
      notice: (ref) => notice(text(ref)),
      look: Object.freeze({
        design: () => look.design,
        use: async (id) => { const state = await post('/api/designs/use', { design: id }); apply(state); return state; },
        motion: async (value) => { const state = await post('/api/designs/motion', { motion: value }); apply(state); return state; },
        onChange: (listener) => { if (look.listeners.length < 16) look.listeners.push(listener); },
        offChange: (listener) => { look.listeners = look.listeners.filter((item) => item !== listener); },
      }),
    }),
    writable: false,
    configurable: false,
  });
})();
