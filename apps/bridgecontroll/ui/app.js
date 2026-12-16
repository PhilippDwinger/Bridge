// BridgeControll v2 – the screens (ADR 0017). No framework, no HTML from data: everything that comes from nodes
// (names, descriptions, reports, IDs, addresses) only lands as text in the DOM (textContent). The 24 words exist only in
// the answer of a POST and only while step 2 of the wizard is open; afterwards they are removed from the DOM and from
// memory. The Bridge Browser shows apps only in an iframe with sandbox="allow-scripts allow-forms allow-popups
// allow-downloads" (never allow-same-origin), loaded from the reader of the own node (docs/08 §8, §12). Every visible
// text comes from the catalog (t(), ADR 0034). Dangerous actions (docs/14 §6.3) go only through the system layer
// (ui/system.js): it shows the real action from the built-in catalog (sys() passes only keys) and hands out the
// one-time pass without which api() refuses the call.
'use strict';

(() => {
  const app = document.getElementById('app');
  const dialogs = document.getElementById('dialogs');
  const toasts = document.getElementById('toasts');
  const SYS = window.BridgeSystem;
  let timer = null;
  let lastRoute = '';
  // Counts the screens shown: an answer that arrives after the screen changed is dropped (it would cover the new one).
  let routeGen = 0;
  let lastKey = '';
  let overviewData = null;
  // The page's CSP lists the node readers it may frame as they were when it loaded (docs/08 §12): after this page
  // made, joined or changed a node, the browser screen loads the page again first.
  let framesStale = false;

  // ---------- Texts (docs/03 §7a, ADR 0034) ----------

  // Every visible text comes from the catalog (/ui/texts.js, built from texts/en.json). `values` fill `{name}` once,
  // as text. A missing key shows itself and is reported in the console (the UI test fails on console errors).
  const TEXTS = window.BridgeTexts || {};
  function t(key, values) {
    if (!Object.prototype.hasOwnProperty.call(TEXTS, key)) {
      console.error('missing text: ' + key);
      return key;
    }
    const text = TEXTS[key];
    if (!values) return text;
    return text.replace(/\{([a-z_]{1,32})\}/g, (whole, name) =>
      Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : whole);
  }

  // ---------- Building blocks ----------

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [name, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (name === 'class') el.className = value;
      else if (name === 'text') el.textContent = value;
      else if (name.startsWith('on')) el.addEventListener(name.slice(2), value);
      else if (name === 'value') el.value = value;
      else if (name === 'checked') el.checked = Boolean(value);
      else if (name === 'disabled') el.disabled = Boolean(value);
      else el.setAttribute(name, value === true ? '' : String(value));
    }
    append(el, children);
    return el;
  }

  function append(el, children) {
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      el.append(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
    }
    return el;
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const ICONS = {
    plus: { stroke: 2.6, paths: ['M12 5v14M5 12h14'] },
    link: { stroke: 2, paths: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'] },
    arrow: { stroke: 2, paths: ['M5 12h14M13 6l6 6-6 6'] },
    back: { stroke: 2, paths: ['M19 12H5M11 18l-6-6 6-6'] },
    check: { stroke: 2.6, paths: ['M5 12.5l4.5 4.5L19 7.5'] },
    check3: { stroke: 3, paths: ['M5 12.5l4.5 4.5L19 7.5'] },
    warn: { stroke: 2, paths: ['M12 9v4M12 17h.01', 'M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z'] },
    info: { stroke: 2, paths: ['M12 8h.01M11 12h1v4h1'], circle: true },
    copy: { stroke: 2, paths: ['M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3'], rect: [8, 8, 12, 12, 2] },
    x: { stroke: 2.4, paths: ['M6 6l12 12M18 6 6 18'] },
    err: { stroke: 2.6, paths: ['M12 7v6M12 16.5v.5'] },
    screen: { stroke: 2, paths: ['M8 21h8'], rect: [3, 5, 18, 12, 2] },
    globe: { stroke: 2, paths: ['M3 12h18', 'M12 3a14 14 0 0 1 0 18', 'M12 3a14 14 0 0 0 0 18'], circle: true },
    search: { stroke: 2, paths: ['M20 20l-3.5-3.5', 'M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14z'] },
    lock: { stroke: 2, paths: ['M8 11V8a4 4 0 0 1 8 0v3'], rect: [5, 11, 14, 10, 2] },
    unlock: { stroke: 2, paths: ['M8 11V8a4 4 0 0 1 7.5-2'], rect: [5, 11, 14, 10, 2] },
    flag: { stroke: 2, paths: ['M5 21V4', 'M5 4h11l-2 4 2 4H5'] },
    external: { stroke: 2, paths: ['M14 4h6v6', 'M20 4l-9 9', 'M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5'] },
    chevron: { stroke: 2, paths: ['M6 9l6 6 6-6'] },
  };

  function icon(name) {
    const spec = ICONS[name];
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    // The icon slot (docs/14 §5.3): a design can draw its own icon for this name.
    svg.setAttribute('data-icon', name);
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', String(spec.stroke));
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    if (spec.circle) {
      const c = document.createElementNS(SVG_NS, 'circle');
      c.setAttribute('cx', '12'); c.setAttribute('cy', '12'); c.setAttribute('r', '9');
      svg.append(c);
    }
    if (spec.rect) {
      const [x, y, w, hh, r] = spec.rect;
      const rect = document.createElementNS(SVG_NS, 'rect');
      rect.setAttribute('x', x); rect.setAttribute('y', y); rect.setAttribute('width', w);
      rect.setAttribute('height', hh); rect.setAttribute('rx', r);
      svg.append(rect);
    }
    for (const d of spec.paths) {
      const path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', d);
      svg.append(path);
    }
    return svg;
  }

  function filledIcon(kind) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'currentColor');
    svg.setAttribute('aria-hidden', 'true');
    if (kind === 'stop') {
      const rect = document.createElementNS(SVG_NS, 'rect');
      rect.setAttribute('x', '6'); rect.setAttribute('y', '6'); rect.setAttribute('width', '12');
      rect.setAttribute('height', '12'); rect.setAttribute('rx', '2');
      svg.append(rect);
    } else if (kind === 'play') {
      const path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', 'M8 5v14l11-7z');
      svg.append(path);
    } else {
      for (const cx of [5, 12, 19]) {
        const c = document.createElementNS(SVG_NS, 'circle');
        c.setAttribute('cx', cx); c.setAttribute('cy', '12'); c.setAttribute('r', '1.8');
        svg.append(c);
      }
    }
    return svg;
  }

  function checkBox(label, attrs) {
    return h('label', { class: 'b-check' }, h('input', Object.assign({ type: 'checkbox' }, attrs)),
      h('span', { class: 'b-check__box' }, icon('check3')), label);
  }

  function switchBox(label, attrs) {
    return h('label', { class: 'b-switch' }, h('input', Object.assign({ type: 'checkbox' }, attrs)),
      h('span', { class: 'b-switch__track' }, h('span', { class: 'b-switch__knob' })), label);
  }

  function field(id, label, input, hint) {
    input.id = id;
    const hintEl = h('span', { class: 'b-hint', id: id + '-hint' }, hint || '');
    if (!hint) hintEl.hidden = true;
    return h('div', { class: 'b-field' }, h('label', { for: id, text: label }), input, hintEl);
  }

  function setFieldError(id, message) {
    const input = document.getElementById(id);
    const hint = document.getElementById(id + '-hint');
    if (!input || !hint) return;
    if (message) {
      input.setAttribute('aria-invalid', 'true');
      hint.className = 'b-hint b-hint--err';
      hint.replaceChildren(icon('err'), message);
      hint.hidden = false;
    } else {
      input.removeAttribute('aria-invalid');
      if (hint.classList.contains('b-hint--err')) { hint.hidden = true; hint.replaceChildren(); }
    }
  }

  function pill(kind, text, extra) {
    const children = [];
    if (extra === 'live') children.push(h('span', { class: 'b-pill__dot b-pill__dot--live' }));
    else if (extra === 'hollow') children.push(h('span', { class: 'b-pill__dot b-pill__dot--hollow' }));
    else if (extra === 'spin') children.push(h('span', { class: 'b-pill__spin' }));
    else if (extra === 'check') children.push(icon('check'));
    return h('span', { class: 'b-pill b-pill--' + kind }, children, text);
  }

  const chip = (text) => h('span', { class: 'b-chip' }, text);
  const short = (id) => (id && id.length > 16 ? id.slice(0, 8) + '…' + id.slice(-4) : id || '');
  const nr = (index) => String(index + 1).padStart(2, '0');
  // `one`/`many`: catalog texts with `{count}`.
  const plural = (n, one, many) => (n === 1 ? one : many).replace('{count}', n.toLocaleString('en-GB'));

  function shortUrl(url) {
    const text = url.replace(/^https?:\/\//, '');
    return text.length > 34 ? text.slice(0, 18) + '…' + text.slice(-12) : text;
  }

  function age(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 120) return s + ' s';
    if (s < 7200) return Math.round(s / 60) + ' min';
    if (s < 172800) return Math.round(s / 3600) + ' h';
    return t('time.days', { count: Math.round(s / 86400) });
  }

  // A text of the system layer: only its key and values - the system layer takes the text from the built-in catalog
  // itself (docs/14 §5.7), never one a design could have changed.
  function sys(key, values) { return { key, values: values || {} }; }

  async function api(method, path, body, pass) {
    // A dangerous route only with the pass of the system layer's confirmation (docs/14 §6.3); without the system
    // layer nothing is changed at all (fail closed).
    if (method !== 'GET' && (!SYS || (SYS.dangerous(path) && !SYS.allows(pass, path)))) {
      console.error('refused without the system confirmation: ' + path);
      throw new Error(t('system.blocked'));
    }
    const options = { method, credentials: 'same-origin', cache: 'no-store', headers: {} };
    if (method !== 'GET') {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body || {});
    }
    let response = await fetch(path, options);
    let data = {};
    try { data = await response.json(); } catch (_) { data = {}; }
    // The owner node's admin key is locked with the Bridge PIN (docs/11 §27.4): the PIN in the system layer, then the
    // same request once more (its confirmation was checked above; the PIN dialog gets no pass of its own).
    if (response.status === 423 && typeof data.pin === 'string' && method !== 'GET') {
      if (!(await pinPrompt(data.pin))) throw new Error(data.error || t('pin.locked'));
      response = await fetch(path, options);
      try { data = await response.json(); } catch (_) { data = {}; }
    }
    if (response.status === 401) {
      showLoggedOut();
      throw new Error(data.error || t('page.not_logged_in'));
    }
    if (!response.ok) {
      const error = new Error(data.error || t('common.error_status', { status: response.status }));
      error.field = typeof data.field === 'string' ? data.field : null;
      error.pin = response.status === 423 && typeof data.pin === 'string' ? data.pin : null;
      throw error;
    }
    return data;
  }

  // The Bridge PIN of owner node `node`, typed only into the system layer (docs/14 §6.1). True once unlocked.
  async function pinPrompt(node) {
    const done = await SYS.confirm({
      title: sys('pin.unlock_title'), text: sys('pin.unlock_text'),
      fields: [{ name: 'pin', label: sys('pin.field'), secret: true }],
      ok: sys('pin.unlock'), danger: false,
      run: (_, values) => api('POST', '/api/nodes/' + node + '/pin-unlock', { pin: values.pin }),
    });
    return Boolean(done);
  }

  function showLoggedOut() {
    stopTimer();
    app.replaceChildren(h('main', { class: 'bc-login' }, h('div', { class: 'b-empty' },
      h('img', { class: 'bc-login__mark', src: '/ui/logo/bridge4-bildmarke.svg', alt: '' }),
      h('h3', { text: t('page.not_logged_in') }),
      h('p', { text: t('page.open_again') }))));
  }

  function toast(kind, title, text) {
    const icons = { ok: 'check3', err: 'err', warn: 'warn', info: 'info' };
    const el = h('div', { class: 'b-toast is-in', role: kind === 'err' ? 'alert' : 'status' },
      h('span', { class: 'b-toast__ic b-toast__ic--' + kind }, icon(icons[kind] || 'info')),
      h('span', { class: 'b-toast__body' }, h('span', { class: 'b-toast__title', text: title }),
        text ? h('span', { class: 'b-toast__text', text }) : null),
      h('button', { class: 'b-toast__x', type: 'button', 'aria-label': t('common.close'), onclick: () => el.remove() }, icon('x')));
    toasts.append(el);
    setTimeout(() => { el.classList.add('is-out'); setTimeout(() => el.remove(), 400); }, kind === 'err' ? 9000 : 4500);
  }

  function busy(button, on) {
    if (!button) return;
    button.disabled = on;
    if (on) {
      button.setAttribute('aria-busy', 'true');
      button.prepend(h('span', { class: 'b-spin' }));
    } else {
      button.removeAttribute('aria-busy');
      const spin = button.querySelector('.b-spin');
      if (spin) spin.remove();
    }
  }

  async function act(button, work, okTitle) {
    busy(button, true);
    try {
      const result = await work();
      if (okTitle) toast('ok', okTitle);
      return result;
    } catch (error) {
      toast('err', t('common.failed'), error.message);
      return null;
    } finally {
      busy(button, false);
    }
  }

  function copyField(value, label) {
    const button = h('button', { class: 'b-copy__btn', type: 'button' }, icon('copy'), t('common.copy'));
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(value);
      } catch (_) {
        const range = document.createRange();
        range.selectNodeContents(valueEl);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        document.execCommand('copy');
      }
      button.classList.add('is-done');
      button.replaceChildren(icon('check'), t('common.copied'));
      setTimeout(() => { button.classList.remove('is-done'); button.replaceChildren(icon('copy'), t('common.copy')); }, 1600);
    });
    const valueEl = h('span', { class: 'b-copy__val', title: value, 'aria-label': label || null }, value);
    return h('div', { class: 'b-copy' }, valueEl, button);
  }

  function qrBox(svgText, small) {
    const box = h('div', { class: small ? 'bc-qr bc-qr--sm' : 'bc-qr' });
    if (!svgText) return box;
    const doc = new DOMParser().parseFromString(svgText, 'image/svg+xml');
    const svg = doc.documentElement;
    if (svg && svg.nodeName === 'svg' && !doc.querySelector('parsererror')) box.append(document.importNode(svg, true));
    return box;
  }

  // The last automatic renewal of a website did not work (docs/07 §9): why, at its row - until a round renews it.
  function renewProblem(key) {
    if (!key || typeof key.renew_error !== 'string' || !key.renew_error) return null;
    return h('span', { class: 'b-hint b-hint--err', 'data-renew-error': '' }, icon('warn'), t('app.renew_error', { error: key.renew_error }));
  }

  // ---------- Dialogs ----------

  function openDialog(content, options) {
    const opts = options || {};
    const backdrop = h('div', { class: 'b-backdrop' }, content);
    const previous = document.activeElement;
    const close = () => {
      backdrop.remove();
      document.removeEventListener('keydown', onKey);
      if (opts.onclose) opts.onclose();
      if (previous && previous.focus) previous.focus();
    };
    const onKey = (event) => { if (event.key === 'Escape') close(); };
    backdrop.addEventListener('mousedown', (event) => { if (event.target === backdrop) close(); });
    document.addEventListener('keydown', onKey);
    dialogs.append(backdrop);
    const first = content.querySelector('input:not([type=hidden]):not([disabled]), textarea, button.b-btn--primary, button.b-btn--danger-solid');
    if (first) first.focus();
    return close;
  }

  function confirmDialog(title, text, okLabel, onOk, danger) {
    const ok = h('button', { class: danger === false ? 'b-btn b-btn--primary' : 'b-btn b-btn--danger-solid', type: 'button', text: okLabel });
    const dialog = h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlg-title' },
      h('h3', { id: 'dlg-title', text: title }), h('p', { text }),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.cancel'), onclick: () => close() }), ok));
    const close = openDialog(dialog);
    ok.addEventListener('click', async () => {
      const done = await act(ok, onOk);
      if (done !== null) close();
    });
  }

  function formDialog(title, lead, body, okLabel, onOk, options) {
    const opts = options || {};
    const ok = h('button', { class: 'b-btn b-btn--primary', type: 'submit', text: okLabel });
    const form = h('form', { class: 'b-form bc-dialog-form' + (opts.wide ? ' bc-dialog-wide' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'form-title', novalidate: true },
      h('div', { class: 'b-form__head' }, h('h2', { id: 'form-title', text: title }), lead ? h('p', { text: lead }) : null),
      h('div', { class: 'b-form__body' }, body),
      h('div', { class: 'b-form__foot' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.cancel'), onclick: () => close() }), ok));
    const close = openDialog(form, { onclose: opts.onclose });
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const done = await act(ok, onOk);
      if (done !== null && done !== false) close();
    });
    return { form, ok, close };
  }

  // ---------- Routes ----------

  function stopTimer() { if (timer) { clearInterval(timer); timer = null; } }

  // Which page is shown (docs/14 §5.6): body[data-page] for the CSS of a design (backgrounds and the like).
  function setPage(name) {
    if (name) document.body.dataset.page = name;
    else delete document.body.dataset.page;
  }

  function route() {
    const hash = location.hash || '#/';
    const changed = hash !== lastRoute;
    lastRoute = hash;
    lastKey = '';
    routeGen += 1;
    stopTimer();
    if (hash === '#/neu') { setPage('wizard'); return wizardStart(changed); }
    if (hash === '#/einstellungen') { setPage('settings'); return settingsScreen(); }
    const dash = hash.match(/^#\/netz\/([0-9a-f]{8})$/);
    // The dashboard says owner or member once it knows (until then: no page background change).
    if (dash) return dashboard(dash[1]);
    const browse = hash.match(/^#\/browser(?:\/([0-9a-f]{8})(?:\/([a-z0-9.-]{1,80}))?)?$/);
    if (browse) { setPage('browser'); return browserScreen(browse[1] || null, browse[2] || null); }
    setPage('home');
    startPage(hash === '#/beitreten');
  }

  window.addEventListener('hashchange', route);

  // ---------- N01 Your networks ----------

  function runPill(run) {
    switch (run.state) {
      case 'ready': return pill('ok', t('run.ready'), 'live');
      case 'starting': return pill('info', t('run.starting'), 'spin');
      case 'stopping': return pill('neutral', t('run.stopping'), 'spin');
      case 'waiting': return pill('warn', run.restarts
        ? t('run.waiting_again', { time: age(run.retry_in_ms || 0), count: run.restarts })
        : t('run.waiting', { time: age(run.retry_in_ms || 0) }));
      case 'failed': return pill('err', t('run.failed'));
      default: return pill('neutral', t('run.off'), 'hollow');
    }
  }

  function rolePills(node) {
    const out = [];
    const me = node.me;
    if (node.role === 'owner') out.push(pill('info', t('role.owner')));
    else if (node.joining && !node.net) out.push(pill('info', t('role.joining'), 'spin'));
    else if (me) {
      const level = me.level === null || me.level === undefined ? null : me.level;
      const roles = me.roles.length ? me.roles.join(' · ') + ' · ' : '';
      if (level === null) out.push(pill('neutral', t('role.mine_following')));
      else out.push(pill('neutral', t('role.mine_level', { roles, level })));
      if (node.offer_gateway && (level === null || level < 2)) out.push(pill('warn', t('role.waiting_for_seal')));
    } else if (node.role === 'member') out.push(pill('neutral', t('role.mine_new')));
    if (node.net) {
      if (node.net.evidence > 0) out.push(pill('err', t('log.evidence')));
      else if (node.net.witnessed) out.push(pill('ok', t('log.witnessed'), 'check'));
      else if (node.run.state === 'ready') out.push(pill('info', t('log.witnessing'), 'spin'));
    }
    return out;
  }

  function nodeChips(node) {
    const out = [];
    if (node.role === 'owner' && node.net) {
      out.push(chip(plural(node.net.gateways, t('chip.gateways_one'), t('chip.gateways_many'))));
      out.push(chip(plural(node.net.members, t('chip.members_one'), t('chip.members_many'))));
      if (node.apps !== null && node.apps !== undefined) out.push(chip(plural(node.apps, t('chip.apps_one'), t('chip.apps_many'))));
    } else if (node.net) {
      out.push(chip(t('chip.log', { count: node.net.log_size.toLocaleString('en-GB') })));
    }
    out.push(chip(t('chip.node', { name: node.name })));
    out.push(node.lan_port ? chip(t('chip.lan', { port: node.lan_port })) : chip(node.public_url ? t('chip.no_lan') : t('chip.this_pc_only')));
    if (node.public_url) out.push(chip(shortUrl(node.public_url)));
    out.push(chip(t('chip.port', { port: node.listen_port })));
    return out;
  }

  function startPage(openJoin) {
    const render = (data) => {
      overviewData = data;
      const key = JSON.stringify(data, (k, v) => (k === 'retry_in_ms' ? undefined : v));
      if (key === lastKey) return;
      lastKey = key;
      const nets = new Set(data.nodes.map((n) => (n.net ? n.net.id : n.id)));
      const running = data.nodes.filter((n) => n.run.state === 'ready').length;
      const waiting = data.nodes.filter((n) => (n.offer_gateway && n.me && (n.me.level === null || n.me.level < 2)) || n.run.state === 'starting' || n.run.state === 'waiting').length;
      const first = !app.querySelector('.hs');
      // Entries of the settings file that were skipped at the start (review 8) - the app runs without them.
      const warnings = (data.warnings || []).map((text) => h('div', { class: 'b-banner b-banner--warn', role: 'alert' },
        icon('warn'), h('span', { class: 'b-banner__text' }, h('b', { text: t('home.settings_warning') }), ' ', text)));
      const list = h('section', { class: 'hs__list', 'aria-label': t('home.networks') }, warnings, updateBanners(data.update),
        data.nodes.length ? data.nodes.map((node, index) => nodeRow(node, index)) : emptyState());
      const autostart = autostartSwitch(data);
      const main = h('main', { class: 'hs' + (first ? ' b-page-in' : '') },
        h('aside', { class: 'hs__aside' },
          h('div', { class: 'bc-stack' },
            h('img', { class: 'start__wordmark bc-wordmark', src: '/ui/logo/bridge4-wortmarke.svg', alt: 'Bridge 4' }),
            h('p', { class: 'start__lead bc-p0' }, t('home.lead_before'), ' ', h('strong', { text: data.host }), t('home.lead_after')),
            h('div', { class: 'b-stats' },
              h('div', { class: 'b-stat' }, h('span', { class: 'b-stat__val', text: String(data.nodes.length ? nets.size : 0) }), h('span', { class: 'b-stat__lbl', text: t('home.networks') })),
              h('div', { class: 'b-stat' }, h('span', { class: 'b-stat__val b-stat__val--ok', text: String(running) }), h('span', { class: 'b-stat__lbl', text: t('home.nodes_running') })),
              h('div', { class: 'b-stat' }, h('span', { class: 'b-stat__val' + (waiting ? ' b-stat__val--warn' : ''), text: String(waiting) }), h('span', { class: 'b-stat__lbl', text: t('home.waiting') }))),
            h('div', { class: 'hs__actions' },
              h('a', { class: 'b-btn b-btn--sticker', href: '#/neu' }, icon('plus'), t('home.new_network')),
              h('a', { class: 'b-btn b-btn--ghost', href: '#/beitreten' }, icon('link'), t('home.join')),
              h('button', { class: 'b-btn b-btn--ghost', type: 'button', onclick: restoreDialog }, icon('back'), t('home.restore')),
              data.nodes.some((n) => n.net) ? h('a', { class: 'b-btn b-btn--ghost', href: '#/browser' }, icon('globe'), t('home.browser')) : null)),
          h('div', { class: 'bc-foot' },
            h('div', { class: 'start__foot' },
              h('img', { class: 'start__mark', src: '/ui/logo/bridge4-bildmarke.svg', alt: '' }),
              h('span', { class: 'start__version' }, h('span', { text: 'BridgeControll v2 · ' + data.version }), h('span', { text: 'Bridge 4 · bridge-node ' + data.version }))),
            updateRow(data.update),
            h('div', { class: 'bc-foot__row' }, autostart,
              data.startmenu && data.startmenu.supported ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button',
                text: data.startmenu.exists ? t('home.startmenu') : t('home.startmenu_add'), title: t('home.startmenu_hint'),
                onclick: () => startmenuDialog(data.autostart.windows) }) : null,
              h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/einstellungen' }, t('home.settings')),
              h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('home.quit'), onclick: quitDialog })))),
        list);
      app.replaceChildren(main);
    };
    const gen = routeGen;
    const load = async () => {
      try {
        const data = await api('GET', '/api/overview');
        if (gen === routeGen) render(data);
      } catch (error) { if (gen === routeGen && !lastKey) toast('err', t('home.status_failed'), error.message); }
    };
    load().then(() => { if (openJoin) joinDialog(); });
    timer = setInterval(load, 2000);
  }

  function autostartSwitch(data) {
    if (!data.autostart.supported) return null;
    return switchBox(data.autostart.windows ? t('autostart.windows') : t('autostart.pc'), {
      checked: data.autostart.enabled,
      onchange: async (event) => {
        const on = event.target.checked;
        try {
          await api('POST', '/api/settings', { login_autostart: on });
          toast('ok', on ? t('autostart.on') : t('autostart.off'));
        } catch (error) { event.target.checked = !on; toast('err', t('common.failed'), error.message); }
      },
    });
  }

  // ---------- Settings (docs/14: designs and motion) ----------

  // A small picture of a design from its four preview colours, set by CSSOM (the CSP forbids style attributes).
  function designSwatch(preview, cls) {
    const [bg, card, fg, accent] = preview;
    const swatch = h('span', { class: cls, 'aria-hidden': 'true' });
    swatch.style.background = bg;
    const inner = h('span', { class: 'bc-design__card' });
    inner.style.background = card;
    inner.style.borderColor = accent;
    const line = h('span', { class: 'bc-design__line' });
    line.style.background = fg;
    const dot = h('span', { class: 'bc-design__dot' });
    dot.style.background = accent;
    inner.append(line, dot);
    swatch.append(inner);
    return swatch;
  }

  async function useDesign(id, cards) {
    try {
      await SYS.look.use(id);
    } catch (error) {
      toast('err', t('common.failed'), error.message);
    }
    markDesign(cards, SYS.look.design());
  }

  // The cards of the designs. A family (docs/14 §4.2, e.g. Grove) is one card that opens the list of its styles.
  function designCards(look) {
    const families = new Map();
    const items = [];
    for (const design of look.designs) {
      if (!design.family) { items.push(design); continue; }
      if (!families.has(design.family)) { families.set(design.family, []); items.push({ family: design.family, name: design.family_name }); }
      families.get(design.family).push(design);
    }
    const cards = h('div', { class: 'bc-designs', role: 'radiogroup', 'aria-labelledby': 'set-theme-label' }, items.map((item) => {
      if (item.family) return familyCard(item, families.get(item.family), look, () => cards);
      const radio = h('input', { type: 'radio', name: 'set-design', value: item.id, checked: item.id === look.design });
      radio.addEventListener('change', () => useDesign(item.id, cards));
      return h('label', { class: 'bc-design', 'data-design-id': item.id, title: item.description }, radio,
        designSwatch(item.preview, 'bc-design__swatch'), h('span', { class: 'bc-design__name', text: item.name }));
    }));
    return cards;
  }

  // The card of a family: its swatch shows the colours of all its styles; choosing it opens the list.
  function familyCard(family, members, look, cards) {
    const ids = members.map((d) => d.id);
    const radio = h('input', { type: 'radio', name: 'set-design', value: 'family:' + family.family, checked: ids.includes(look.design) });
    radio.dataset.members = ids.join(' ');
    // A click (mouse, Space) or the arrow keys of the radio group: the list opens once.
    const open = () => { if (!dialogs.querySelector('.bc-family')) familyPicker(family, members, cards()); };
    radio.addEventListener('click', open);
    radio.addEventListener('change', open);
    // Up to nine small tiles: the ground of each style with its accent as a dot.
    const swatch = h('span', { class: 'bc-design__swatch bc-design__swatch--family', 'aria-hidden': 'true' }, members.slice(0, 9).map((d) => {
      const tile = h('span', { class: 'bc-design__tile' });
      tile.style.background = d.preview[0];
      tile.style.color = d.preview[3];
      return tile;
    }));
    return h('label', { class: 'bc-design bc-design--family', 'data-family-id': family.family, 'aria-haspopup': 'dialog' }, radio, swatch,
      h('span', { class: 'bc-design__name', text: family.name }),
      h('span', { class: 'bc-design__note', text: t('design.family_count', { count: members.length }) }));
  }

  // The list of a family's styles in a dialog; choosing one switches (and Bridge asks "Keep this design?").
  function familyPicker(family, members, cards) {
    const current = SYS.look.design();
    const prefix = family.name + ' ';
    const list = h('div', { class: 'bc-family__list', role: 'radiogroup', 'aria-labelledby': 'family-title' }, members.map((d) => {
      const radio = h('input', { type: 'radio', name: 'family-design', value: d.id, checked: d.id === current });
      radio.addEventListener('change', () => { close(); useDesign(d.id, cards); });
      const name = d.name.startsWith(prefix) ? d.name.slice(prefix.length) : d.name;
      return h('label', { class: 'bc-family__item', 'data-design-id': d.id }, radio, designSwatch(d.preview, 'bc-family__swatch'),
        h('span', { class: 'bc-family__name', text: name }), h('span', { class: 'bc-family__desc', text: d.description }));
    }));
    const dialog = h('div', { class: 'b-dialog bc-dialog-wide bc-family', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'family-title' },
      h('h3', { id: 'family-title', text: family.name }), h('p', { text: t('design.family_lead') }), list,
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.cancel'), onclick: () => close() })));
    const close = openDialog(dialog, { onclose: () => markDesign(cards, SYS.look.design()) });
    const chosen = list.querySelector('input:checked') || list.querySelector('input');
    if (chosen) chosen.focus();
  }

  function markDesign(cards, id) {
    cards.querySelectorAll('input[name="set-design"]').forEach((input) => {
      input.checked = input.value === id || (input.dataset.members || '').split(' ').includes(id);
    });
  }

  function motionChoice(look) {
    const options = [['auto', t('motion.auto')], ['full', t('motion.full')], ['subtle', t('motion.subtle')], ['off', t('motion.off')]];
    const seg = h('div', { class: 'b-seg', role: 'radiogroup', 'aria-labelledby': 'set-motion-label' }, options.map(([value, label]) =>
      h('label', { 'data-motion-id': value }, h('input', { type: 'radio', name: 'set-motion', value, checked: value === look.motion,
        onchange: async () => {
          try {
            await SYS.look.motion(value);
          } catch (error) {
            toast('err', t('common.failed'), error.message);
          }
        } }), h('span', { text: label }))));
    return h('div', { class: 'bc-motion' }, seg, h('p', { class: 'bc-muted bc-p0', text: t('motion.hint') }));
  }

  async function settingsScreen() {
    const main = h('main', { class: 'bc-dash b-page-in' });
    app.replaceChildren(main);
    let data;
    let look;
    try {
      [data, look] = await Promise.all([api('GET', '/api/overview'), api('GET', '/api/designs')]);
    } catch (error) {
      toast('err', t('settings.load_failed'), error.message);
      return;
    }
    const cards = designCards(look);
    const motion = motionChoice(look);
    // A switch from elsewhere (hotkey, start menu, the countdown ran out, another tab) shows here at once.
    const follow = (state) => {
      if (!main.isConnected) { SYS.look.offChange(follow); return; }
      markDesign(cards, state.design);
      motion.querySelectorAll('input[name="set-motion"]').forEach((input) => { input.checked = input.value === state.motion; });
    };
    SYS.look.onChange(follow);
    const u = data.update;
    const updates = u && u.enabled ? updateRow(u)
      : h('p', { class: 'bc-muted bc-p0', text: t('settings.update_off') });
    main.replaceChildren(
      h('div', { class: 'bc-dash__head' },
        h('div', { class: 'bc-dash__title' },
          h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), t('common.all_networks')),
          h('h1', { class: 'bc-hero', text: t('settings.title') }),
          h('p', { class: 'bc-lead', text: t('settings.lead') }))),
      h('section', { class: 'bc-card', 'aria-labelledby': 'set-theme-label' },
        h('h2', { class: 'bc-card__title', id: 'set-theme-label', text: t('settings.look') }),
        h('p', { class: 'bc-muted bc-p0', text: t('settings.look_hint') }),
        cards,
        h('p', { class: 'bc-muted bc-p0', text: t('settings.look_way_back') })),
      h('section', { class: 'bc-card', 'aria-labelledby': 'set-motion-label' },
        h('h2', { class: 'bc-card__title', id: 'set-motion-label', text: t('motion.title') }),
        motion),
      h('section', { class: 'bc-card' },
        h('h2', { class: 'bc-card__title', text: t('settings.startup') }),
        h('div', { class: 'bc-foot__row' }, autostartSwitch(data),
          data.startmenu && data.startmenu.supported ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button',
            text: data.startmenu.exists ? t('settings.startmenu_renew') : t('home.startmenu_add'), onclick: () => startmenuDialog(data.autostart.windows) }) : null)),
      notifyCard(data.notify),
      h('section', { class: 'bc-card' }, h('h2', { class: 'bc-card__title', text: t('settings.updates') }), updates),
      h('section', { class: 'bc-card' },
        h('h2', { class: 'bc-card__title', text: t('settings.about') }),
        h('p', { class: 'bc-text bc-p0', text: t('settings.about_line', { version: data.version, host: data.host }) }),
        data.app_dir ? copyField(data.app_dir, t('settings.app_folder')) : null,
        h('p', { class: 'bc-muted bc-p0', text: t('settings.app_folder_hint') }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('settings.quit'), onclick: quitDialog }))));
  }

  function emptyState() {
    return h('div', { class: 'b-empty' },
      h('img', { class: 'bc-login__mark', src: '/ui/logo/bridge4-bildmarke.svg', alt: '' }),
      h('h3', { text: t('home.empty_title') }),
      h('p', { text: t('home.empty_text') }),
      h('a', { class: 'b-btn b-btn--primary', href: '#/neu' }, icon('plus'), t('home.empty_create')));
  }

  function nodeRow(node, index) {
    const title = node.net ? node.net.name : (node.net_name || node.name);
    const running = ['ready', 'starting', 'waiting'].includes(node.run.state);
    const power = running
      ? h('button', { class: 'b-btn b-btn--secondary', type: 'button', onclick: () => stopDialog(node) }, filledIcon('stop'), t('node.stop'))
      : h('button', { class: 'b-btn b-btn--primary', type: 'button', disabled: node.run.state === 'stopping',
        onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + node.id + '/start')).then(refresh) }, filledIcon('play'), t('node.start'));
    const meta = [runPill(node.run), rolePills(node), nodeChips(node)];
    if (node.run.state === 'failed' && node.run.last_exit) meta.push(h('span', { class: 'srv__step', text: node.run.last_exit }));
    return h('div', { class: 'srv', 'data-node': node.id },
      h('span', { class: 'srv__nr', text: nr(index) }),
      h('div', { class: 'srv__body' },
        h('a', { class: 'srv__name', href: '#/netz/' + node.id, text: title }),
        h('div', { class: 'srv__meta' }, meta)),
      h('div', { class: 'srv__actions' }, power,
        h('button', { class: 'b-icon', type: 'button', 'aria-label': t('node.more', { name: title }), onclick: () => nodeMenu(node) }, filledIcon('more')),
        h('a', { class: 'b-go', href: '#/netz/' + node.id, 'aria-label': t('node.open', { name: title }) }, icon('arrow'))));
  }

  function refresh() { lastKey = ''; route(); }

  function stopDialog(node) {
    const path = '/api/nodes/' + node.id + '/stop';
    SYS.confirm({ title: sys('node.stop_title', { name: node.name }), text: node.role === 'owner' ? sys('node.stop_owner') : sys('node.stop_other'),
      ok: sys('node.stop'), path, run: (pass) => api('POST', path, {}, pass).then(refresh) });
  }

  // Self-update (docs/12): banners above the networks, the switch and "Nach Updates suchen" in the footer.
  function updateBanners(u) {
    if (!u || !u.enabled) return null;
    const out = [];
    const banner = (kind, text, button) => h('div', { class: 'b-banner b-banner--' + kind, role: 'status' }, icon(kind === 'warn' ? 'warn' : 'info'),
      h('span', { class: 'b-banner__text' }, ...text), button || null);
    const now = h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: t('update.now'), onclick: () => updateDialog(u) });
    if (u.installing) {
      out.push(banner('info', [h('b', { text: t('update.installing') }), ' ', t('update.restarting_soon')]));
    } else if (u.available && u.failed === u.available.version) {
      out.push(banner('warn', [h('b', { text: t('update.failed', { version: u.failed }) }), ' ', t('update.still_running', { version: u.version })], now));
    } else if (u.available) {
      out.push(banner('info', [h('b', { text: t('update.available', { version: u.available.version }) }), ' ', u.available.notes || ''], now));
    }
    if (u.last && u.last.ok && Date.now() - u.last.at < 24 * 3600 * 1000) {
      out.push(banner('info', [h('b', { text: t('update.done') }), ' ', t('update.done_from_to', { from: u.last.from, to: u.last.to })]));
    }
    return out;
  }

  // Windows notifications (docs/11 §24): the switch, a test notification and what Windows says about them.
  function notifyCard(n) {
    if (!n || !n.supported) {
      return h('section', { class: 'bc-card' }, h('h2', { class: 'bc-card__title', text: t('notify.title') }),
        h('p', { class: 'bc-muted bc-p0', text: t('notify.unsupported') }));
    }
    const sw = switchBox(t('notify.switch'), {
      checked: n.on,
      onchange: async (event) => {
        const on = event.target.checked;
        try {
          await api('POST', '/api/notify', { on });
          toast('ok', on ? t('notify.on') : t('notify.off'));
        } catch (error) { event.target.checked = !on; toast('err', t('common.failed'), error.message); }
      },
    });
    const off = h('p', { class: 'b-hint b-hint--err bc-p0', 'data-notify-off': '' }, icon('warn'), t('notify.windows_off'));
    off.hidden = true;
    const test = h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('notify.test') });
    test.addEventListener('click', () => act(test, async () => {
      const answer = await api('POST', '/api/notify/test', {});
      off.hidden = answer.enabled !== false;
      if (answer.enabled !== false) toast('ok', t('notify.test_sent'));
    }));
    return h('section', { class: 'bc-card', 'data-notify': n.on ? 'on' : 'off' },
      h('h2', { class: 'bc-card__title', text: t('notify.title') }),
      h('p', { class: 'bc-muted bc-p0', text: t('notify.hint') }),
      h('div', { class: 'bc-foot__row' }, sw, test), off);
  }

  function updateRow(u) {
    if (!u || !u.enabled) return null;
    const auto = switchBox(t('update.auto'), {
      checked: u.auto,
      onchange: async (event) => {
        const on = event.target.checked;
        try {
          await api('POST', '/api/update/auto', { on });
          toast('ok', on ? t('update.auto_on') : t('update.auto_off'));
        } catch (error) { event.target.checked = !on; toast('err', t('common.failed'), error.message); }
      },
    });
    const search = h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('update.check') });
    search.addEventListener('click', () => act(search, async () => {
      const state = await api('POST', '/api/update/check', {});
      refresh();
      if (state.available) toast('info', t('update.available', { version: state.available.version }));
      else toast('ok', t('update.current'), t('update.version', { version: state.version }));
    }));
    return h('div', { class: 'bc-foot__row' }, auto, search);
  }

  function updateDialog(u) {
    const size = u.available.size >= 1048576 ? ' ' + t('update.size', { mb: Math.round(u.available.size / 1048576) }) : '';
    const path = '/api/update/install';
    SYS.confirm({ title: sys('update.confirm_title', { version: u.available.version }), text: sys('update.confirm', { size }),
      ok: sys('update.button'), danger: false, path,
      run: async (pass) => {
        await api('POST', path, {}, pass);
        stopTimer();
        app.replaceChildren(h('main', { class: 'bc-login' }, h('div', { class: 'b-empty' }, h('h3', { text: t('update.restarting') }),
          h('p', { text: t('update.restarting_text') }))));
      } });
  }

  function quitDialog() {
    const path = '/api/quit';
    SYS.confirm({ title: sys('quit.title'), text: sys('quit.text'), ok: sys('home.quit'), path,
      run: async (pass) => {
        await api('POST', path, {}, pass);
        stopTimer();
        app.replaceChildren(h('main', { class: 'bc-login' }, h('div', { class: 'b-empty' }, h('h3', { text: t('quit.done') }), h('p', { text: t('quit.done_text') }))));
      } });
  }

  function nodeMenu(node) {
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'menu-title' },
      h('h3', { id: 'menu-title', text: node.name }),
      h('p', { text: (node.net ? node.net.name : node.net_name || t('common.network')) + ' · ' + (node.role === 'owner' ? t('node.owner_node') : t('node.node')) }),
      h('div', { class: 'bc-stack--tight' },
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('home.settings'), onclick: () => { close(); settingsDialog(node); } }),
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('storage.title'), onclick: (event) => storageDialog(node, event.currentTarget, close) }),
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('log.file'), onclick: () => { close(); logDialog(node); } }),
        h('button', { class: 'b-btn b-btn--danger', type: 'button', text: t('common.delete'), onclick: () => { close(); deleteDialog(node); } })),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--ghost', type: 'button', text: t('common.close'), onclick: () => close() }))));
  }

  // "Make reachable from the internet" (docs/11 §19): the address BridgeControll works out with Tailscale - shown
  // before anything changes - and "Advanced" for an own address, which wins over Tailscale. One block for the
  // assistant, "Join network" and "Make public"/"Make reachable"; the server side is one function too.
  //   label    the switch (none: the caller turns the block on and off with setActive)
  //   body     () => the request of /api/public/preview, or null while something is missing (then `waiting`)
  //   blocked  a reason the switch stays off (18+ networks are never public)
  //   ownUrl   false: no own address under "Advanced"; advanced: more fields there (e.g. the port)
  //   port     () => a Funnel port chosen under "Advanced", or null (automatic)
  function tailscaleBlock(prefix, opts) {
    const o = opts || {};
    const input = o.label ? h('input', { type: 'checkbox', checked: !!o.on && !o.blocked, disabled: !!o.blocked }) : null;
    const toggle = input ? h('label', { class: 'b-switch' }, input, h('span', { class: 'b-switch__track' }, h('span', { class: 'b-switch__knob' })), o.label) : null;
    const line = h('div', { class: 'bc-stack--tight', id: prefix + '-ts', 'aria-live': 'polite', 'data-tailscale': prefix });
    const own = h('input', { class: 'b-input b-input--mono', placeholder: 'https://bridge.example.org/mynet', value: o.url || '', autocomplete: 'off', spellcheck: 'false' });
    const ownField = o.ownUrl === false ? null
      : field(prefix + '-url', t('public.own_address'), own, t('public.own_address_hint'));
    const extra = h('div', { class: 'bc-stack--tight', hidden: !o.url }, ownField, o.advanced || null);
    const more = h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', 'aria-expanded': o.url ? 'true' : 'false', text: o.url ? t('common.advanced_hide') : t('common.advanced') });
    let active = !!o.on;
    let gen = 0;
    let lastKey = null;
    const on = () => !o.blocked && (input ? input.checked : active);
    const ownValue = () => (ownField ? own.value.trim() : '') || null;
    const note = (kind, children) => h('div', { class: 'b-banner b-banner--' + kind, role: 'status' }, icon(kind === 'warn' ? 'warn' : 'globe'),
      h('span', { class: 'b-banner__text' }, children));
    const show = async (force) => {
      const mine = ++gen;
      if (o.blocked) { line.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: o.blocked })); return; }
      if (ownValue()) {
        lastKey = null;
        line.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: t('public.own_used') }));
        return;
      }
      if (!on()) { lastKey = null; line.replaceChildren(); return; }
      const body = o.body ? o.body() : null;
      if (!body) { lastKey = null; line.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: o.waiting || '' })); return; }
      const port = o.port ? o.port() : null;
      if (port) body.funnel_port = port;
      const key = JSON.stringify(body);
      if (!force && key === lastKey) return;
      lastKey = key;
      line.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: t('public.asking') }));
      let result;
      try { result = await api('POST', '/api/public/preview', body); } catch (error) { result = { ok: false, error: error.message }; }
      if (mine !== gen) return;
      if (result.ok) {
        line.replaceChildren(note('info', [h('b', { text: t('public.address') }), ' ', h('span', { class: 'bc-mono', 'data-public-url': result.url, text: result.url + '/' }),
          h('br'), result.shared ? t('public.funnel_shared', { port: result.port }) : t('public.funnel', { port: result.port })]));
      } else {
        lastKey = null;
        line.replaceChildren(note('warn', [h('b', { text: t('public.not_reachable') }), ' ', result.error || '',
          o.fallback ? h('br') : null, o.fallback || null]));
      }
    };
    more.addEventListener('click', () => {
      extra.hidden = !extra.hidden;
      more.setAttribute('aria-expanded', String(!extra.hidden));
      more.textContent = extra.hidden ? t('common.advanced') : t('common.advanced_hide');
    });
    if (input) input.addEventListener('change', () => show());
    let ownTimer = null;
    own.addEventListener('input', () => { clearTimeout(ownTimer); ownTimer = setTimeout(() => show(), 300); });
    setTimeout(() => show(), 0);
    const hasMore = ownField || o.advanced;
    return {
      nodes: [toggle, line, hasMore ? h('div', { class: 'bc-row' }, more) : null, hasMore ? extra : null],
      // What the server is asked for: `tailscale` (work the address out) unless an own address is given.
      value: () => ({ tailscale: on() && !ownValue(), public_url: ownValue() }),
      setActive: (value) => { active = value; show(); },
      refresh: (force) => show(force),
    };
  }

  function reachFields(prefix, values, options) {
    const opts = options || {};
    const listen = h('input', { class: 'b-input b-input--mono', inputmode: 'numeric', value: String(values.listen_port) });
    const lanOn = h('input', { type: 'checkbox', checked: values.lan_port !== null && values.lan_port !== undefined });
    const lan = h('input', { class: 'b-input b-input--mono', inputmode: 'numeric', value: String(values.lan_port || values.suggested_lan || 7443) });
    const url = h('input', { class: 'b-input b-input--mono', placeholder: 'https://bridge.example.org/node1', value: values.public_url || '', autocomplete: 'off', spellcheck: 'false', disabled: !!opts.urlLocked });
    const lanField = field(prefix + '-lan', t('reach.lan_port'), lan, opts.compact ? null : t('reach.lan_port_hint'));
    const sync = () => { lanField.hidden = !lanOn.checked; };
    lanOn.addEventListener('change', sync);
    sync();
    const lanSwitch = h('label', { class: 'b-switch' }, lanOn, h('span', { class: 'b-switch__track' }, h('span', { class: 'b-switch__knob' })), t('reach.lan_switch'));
    // With `tailscale` the address is worked out (the block above); otherwise a field, e.g. in the settings.
    const block = opts.tailscale ? tailscaleBlock(prefix, Object.assign({ url: values.public_url }, opts.tailscale)) : null;
    const urlField = block ? null : field(prefix + '-url', t('reach.url'), url,
      opts.urlLocked || t('reach.url_hint'));
    return {
      nodes: [lanSwitch, h('div', { class: 'bc-fieldrow' }, field(prefix + '-listen', t('reach.listen'), listen, opts.compact ? null : t('reach.listen_hint')), lanField),
        block ? block.nodes : urlField],
      block,
      lanSwitchInput: lanOn,
      value: () => Object.assign({
        listen_port: Number(listen.value.trim()),
        lan_port: lanOn.checked ? Number(lan.value.trim()) : null,
        public_url: opts.urlLocked ? (values.public_url || null) : (url.value.trim() || null),
      }, block ? block.value() : {}),
      setLan: (on) => { lanOn.checked = on; sync(); },
      showErrors: (errors) => {
        setFieldError(prefix + '-listen', errors.listen_port);
        setFieldError(prefix + '-lan', errors.lan_port);
        setFieldError(prefix + '-url', errors.public_url);
      },
    };
  }

  function settingsDialog(node) {
    const name = h('input', { class: 'b-input', value: node.name, maxlength: '64', autocomplete: 'off' });
    const reach = reachFields('set', node, { urlLocked: node.public ? t('settings.url_locked') : null });
    const autostart = switchBox(t('settings.node_autostart'), { checked: node.autostart });
    // Which addresses other nodes chose this node calls (docs/06 §2 "Adress-Schutz").
    const rules = [['public', t('peers.public')], ['tailnet', t('peers.tailnet')], ['any', t('peers.any')]];
    let rule = node.peer_addresses || 'tailnet';
    const peers = h('div', { class: 'b-field' },
      h('span', { class: 'b-flabel', id: 'set-peers-label', text: t('peers.label') }),
      h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-labelledby': 'set-peers-label' },
        rules.map(([value, label]) => h('label', {}, h('input', { type: 'radio', name: 'set-peers', value, checked: value === rule,
          onchange: () => { rule = value; } }), h('span', { text: label })))),
      h('span', { class: 'b-hint', text: t('peers.hint') }));
    // The reader serves the Bridge-Browser (docs/08 §8).
    const readers = [['off', t('reader.off')], ['local', t('reader.local')], ['lan', t('reader.lan')], ['tailnet', t('reader.tailnet')]];
    let reader = node.reader || 'local';
    const readerField = h('div', { class: 'b-field' },
      h('span', { class: 'b-flabel', id: 'set-reader-label', text: t('reader.label') }),
      h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-labelledby': 'set-reader-label' },
        readers.map(([value, label]) => h('label', {}, h('input', { type: 'radio', name: 'set-reader', value, checked: value === reader,
          onchange: () => { reader = value; } }), h('span', { text: label })))),
      h('span', { class: 'b-hint', text: t('reader.hint') }));
    const body = [field('set-name', t('settings.node_name'), name), reach.nodes, peers, readerField, autostart,
      h('p', { class: 'bc-muted bc-p0', text: t('settings.node_hint') })];
    formDialog(t('settings.node_title', { name: node.name }), null, body, t('common.save'), async () => {
      const values = Object.assign({ name: name.value.trim(), autostart: autostart.querySelector('input').checked, peer_addresses: rule, reader }, reach.value());
      const result = await api('POST', '/api/nodes/' + node.id + '/settings', values);
      framesStale = true;
      toast('ok', t('common.saved'), result.restarted ? t('settings.node_restarts') : null);
      refresh();
      return true;
    });
  }

  // ---------- Storage for the network (docs/09 §4a) ----------

  function gbText(bytes) {
    const gb = bytes / 1073741824;
    return (gb >= 10 ? Math.round(gb).toString() : gb.toFixed(1)) + ' GB';
  }

  async function storageDialog(node, button, closeMenu) {
    const info = await act(button, () => api('GET', '/api/nodes/' + node.id + '/storage'));
    if (!info) return;
    if (closeMenu) closeMenu();
    const tooFull = info.max_gib < info.min_gib;
    const amount = h('input', { class: 'b-input b-input--mono', type: 'number', inputmode: 'numeric', min: String(info.min_gib),
      max: String(Math.max(info.min_gib, info.max_gib)), step: '1', value: String(info.limit_gib), disabled: tooFull });
    let usage;
    if (typeof info.used === 'number') {
      const fill = h('span', { class: 'b-bar__fill' });
      fill.style.width = Math.min(100, Math.round((info.used / (info.limit_gib * 1073741824)) * 100)) + '%';
      usage = h('div', { class: 'bc-stack--tight', id: 'storage-usage' },
        h('div', { class: 'b-barhead' }, h('span', { text: t('storage.used') }), h('b', { text: t('storage.used_of', { used: gbText(info.used), limit: info.limit_gib }) })),
        h('div', { class: 'b-bar', role: 'img', 'aria-label': t('storage.used_of_aria', { used: gbText(info.used), limit: info.limit_gib }) }, fill));
    } else {
      usage = h('p', { class: 'bc-muted bc-p0', text: t('storage.not_running') });
    }
    const services = (node.me && node.me.services) || [];
    const statusBox = h('div', { class: 'bc-stack--tight' });
    const showStatus = (isStorage) => {
      if (isStorage) {
        statusBox.replaceChildren(h('p', { class: 'bc-p0' }, pill('ok', t('storage.node')), ' ', t('storage.is_storage')));
      } else if (node.role === 'owner') {
        const seal = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('storage.seal') });
        seal.addEventListener('click', async () => {
          const done = await act(seal, () => api('POST', '/api/nodes/' + node.id + '/storage-seal', {}), t('storage.sealed'));
          if (done) { showStatus(true); refresh(); }
        });
        statusBox.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: t('storage.not_yet_owner') }),
          h('div', { class: 'bc-row' }, seal));
      } else {
        statusBox.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: t('storage.not_yet_member') }));
      }
    };
    showStatus(services.includes('storage'));
    const hint = tooFull
      ? t('storage.too_full', { free: gbText(info.disk_free || 0), min: info.min_gib })
      : t('storage.range', { min: info.min_gib, max: info.max_gib }) +
        (typeof info.disk_free === 'number' ? ' ' + t('storage.free', { free: gbText(info.disk_free) }) : '') +
        (info.limit_gib > info.max_gib ? ' ' + t('storage.over') : '');
    const body = [
      h('p', { class: 'bc-muted bc-p0', text: t('storage.lead', { name: node.name }) }),
      usage,
      field('storage-gib', t('storage.amount'), amount, hint),
      h('div', { class: 'bc-stack--tight' }, h('span', { class: 'b-flabel', text: t('storage.folder') }), copyField(info.folder, t('storage.folder_label'))),
      statusBox,
    ];
    formDialog(t('storage.title'), null, body, t('common.save'), async () => {
      setFieldError('storage-gib', null);
      const gib = Number(amount.value);
      if (!Number.isInteger(gib)) {
        setFieldError('storage-gib', t('storage.whole_number'));
        return false;
      }
      if (gib === info.limit_gib) return true;
      try {
        const result = await api('POST', '/api/nodes/' + node.id + '/storage', { gib });
        toast('ok', t('common.saved'), result.restarted ? t('storage.restarts', { gib }) : null);
        refresh();
        return true;
      } catch (error) {
        setFieldError('storage-gib', error.message);
        return false;
      }
    }, { wide: true });
  }

  function logDialog(node, path) {
    const box = h('div', { class: 'b-log bc-log', role: 'log', 'aria-label': t('log.file') });
    const load = async () => {
      try {
        const data = await api('GET', (path || '/api/nodes/' + node.id + '/log') + '?lines=300');
        box.replaceChildren(...(data.lines.length ? data.lines : [t('log.empty')]).map((line) => h('div', { class: 'b-log__line', text: line })));
        box.scrollTop = box.scrollHeight;
      } catch (error) { toast('err', t('log.failed'), error.message); }
    };
    const close = openDialog(h('div', { class: 'b-dialog bc-dialog-log', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'log-title' },
      h('h3', { id: 'log-title', text: t('log.title', { name: node.name }) }), box,
      h('div', { class: 'b-dialog__btns' },
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.reload'), onclick: load }),
        h('button', { class: 'b-btn b-btn--primary', type: 'button', text: t('common.close'), onclick: () => close() }))));
    load();
  }

  function deleteDialog(node) {
    const path = '/api/nodes/' + node.id + '/delete';
    SYS.confirm({
      title: sys('node.delete_title', { name: node.name }),
      text: node.role === 'owner' ? sys('node.delete_owner') : sys('node.delete_other'),
      fields: [{ name: 'confirm', label: sys('node.delete_type_name', { name: node.name }), expect: node.name }],
      ok: sys('common.delete'), path,
      run: async (pass, values) => {
        await api('POST', path, { confirm: values.confirm }, pass);
        toast('ok', t('node.deleted'));
        location.hash = '#/';
        refresh();
      },
    });
  }

  // ---------- N04 Join a network ----------

  function joinDialog() {
    const suggested = (overviewData && overviewData.suggested) || { listen_port: 7401, lan_port: 7443 };
    const link = h('input', { class: 'b-input b-input--mono', placeholder: 'bridge4://join?net=…', autocomplete: 'off', spellcheck: 'false' });
    const name = h('input', { class: 'b-input', value: (overviewData && overviewData.host) || 'this-pc', maxlength: '64', autocomplete: 'off' });
    // What the link's network says about itself (read from its genesis, checked up to the network ID).
    let found = null;
    const reach = reachFields('join', { listen_port: suggested.listen_port, lan_port: suggested.lan_port, suggested_lan: suggested.lan_port }, {
      compact: true,
      tailscale: {
        body: () => (found ? { net: found.net, short: found.short, adult: found.adult, name: name.value.trim() || 'node' } : null),
        waiting: t('join.waiting'),
        fallback: t('join.fallback'),
      },
    });
    const modes = [['lan', t('reach.lan')], ['both', t('reach.both')], ['public', t('reach.public')]];
    let mode = 'lan';
    const seg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': t('reach.label') },
      modes.map(([value, label]) => h('label', {}, h('input', { type: 'radio', name: 'join-reach', value, checked: value === mode,
        onchange: () => { mode = value; syncMode(); } }), h('span', { text: label }))));
    const tailscaleNodes = h('div', { class: 'bc-stack--tight' }, reach.nodes[2]);
    const syncMode = () => {
      reach.setLan(mode !== 'public');
      tailscaleNodes.hidden = mode === 'lan';
      reach.block.setActive(mode !== 'lan');
      reach.lanSwitchInput.closest('label').hidden = true;
    };
    const offer = switchBox(t('join.offer'), { checked: true });
    const host = switchBox(t('join.host'), {});
    const auto = overviewData && overviewData.autostart.supported
      ? switchBox(overviewData.autostart.windows ? t('autostart.windows') : t('autostart.pc'), { checked: overviewData.autostart.enabled }) : null;
    const linkField = field('join-link', t('join.link'), link, t('join.link_hint'));
    let checkTimer = null;
    let lastLink = '';
    const check = async () => {
      const value = link.value.trim();
      if (!value || value === lastLink) return;
      lastLink = value;
      found = null;
      reach.block.refresh();
      const hint = document.getElementById('join-link-hint');
      hint.hidden = false;
      hint.className = 'b-hint';
      hint.replaceChildren(t('join.checking'));
      try {
        const result = await api('POST', '/api/join/check', { link: value });
        if (!result.ok) { setFieldError('join-link', result.error); return; }
        setFieldError('join-link', null);
        hint.hidden = false;
        hint.className = 'b-hint';
        const parts = [];
        parts.push(result.name
          ? (result.mode ? t('join.found_mode', { name: result.name, mode: result.mode }) : t('join.found', { name: result.name }))
          : t('join.found_id', { id: short(result.net) }));
        parts.push(result.reachable ? t('join.reachable') : (result.lan ? t('join.lan_only') : t('join.unreachable')));
        if (result.code) parts.push(t('join.with_code'));
        hint.replaceChildren(parts.join(' · '));
        // Short name and 18+ policy only from a network that answered (not known: the server keeps the node private).
        found = { net: result.net, short: result.short || null, adult: result.adult || null };
        reach.block.refresh();
      } catch (error) { setFieldError('join-link', error.message); }
    };
    link.addEventListener('input', () => { clearTimeout(checkTimer); checkTimer = setTimeout(check, 400); });
    let nameTimer = null;
    name.addEventListener('input', () => { clearTimeout(nameTimer); nameTimer = setTimeout(() => reach.block.refresh(), 400); });
    const body = [linkField, field('join-name', t('settings.node_name'), name),
      h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('reach.label') }), seg), reach.nodes[0], reach.nodes[1], tailscaleNodes, offer, host, auto];
    const dlg = formDialog(t('join.title'), t('join.lead'), body, t('join.button'), async () => {
      const values = reach.value();
      if (mode === 'lan') { values.public_url = null; values.tailscale = false; }
      const request = Object.assign({
        link: link.value.trim(), name: name.value.trim(),
        offer_gateway: offer.querySelector('input').checked, host_apps: host.querySelector('input').checked,
        autostart_login: auto ? auto.querySelector('input').checked : false,
      }, values);
      const result = await api('POST', '/api/join', request);
      framesStale = true;
      if (result.public_error) {
        toast('warn', t('join.created_lan'), result.public_error);
      } else {
        toast('ok', t('join.created'), result.public ? t('join.created_public', { url: result.public + '/' }) : t('join.loading'));
      }
      joined = result.node;
      return true;
    }, {
      onclose: () => {
        // Leave "#/beitreten" so the button opens the dialog again; after a join go to the new node.
        if (joined) location.hash = '#/netz/' + joined;
        else if (location.hash === '#/beitreten') history.replaceState(null, '', '#/');
        lastRoute = location.hash || '#/';
      },
    });
    let joined = null;
    syncMode();
    return dlg.close;
  }

  // ---------- N02 Assistant ----------

  const wizardState = { step: 1, name: '', template: 'invite', contact: '', short: '', shortTouched: false, adult: 'forbidden',
    id: null, words: null, quiz: null, result: null, reach: null, uses: 5 };

  function wizardStart(changed) {
    if (changed && wizardState.step !== 4) {
      // A fresh visit starts at step 1 (words are never kept across visits).
      if (wizardState.id) api('POST', '/api/wizard/cancel', { wizard: wizardState.id }).catch(() => {});
      Object.assign(wizardState, { step: 1, id: null, words: null, quiz: null, result: null, reach: null });
    }
    if (changed && wizardState.step === 4) Object.assign(wizardState, { step: 1, result: null });
    renderWizard();
  }

  function steps(now) {
    const labels = [t('wizard.step_name'), t('wizard.step_words'), t('reach.label'), t('wizard.step_invite')];
    return h('div', { class: 'b-steps' }, labels.map((label, index) => {
      const n = index + 1;
      const state = n < now ? ' is-done' : (n === now ? ' is-now' : '');
      return h('div', { class: 'b-step-i' + state, 'aria-current': n === now ? 'step' : null },
        h('span', { class: 'b-step-i__dot' }, n < now ? icon('check3') : String(n)), label);
    }));
  }

  function wipeWords() {
    if (wizardState.words) wizardState.words.fill('');
    wizardState.words = null;
    const list = document.getElementById('words');
    if (list) list.replaceChildren();
  }

  function cancelWizard() {
    if (wizardState.id && wizardState.step < 4) api('POST', '/api/wizard/cancel', { wizard: wizardState.id }).catch(() => {});
    wipeWords();
    Object.assign(wizardState, { step: 1, id: null, quiz: null, result: null, reach: null });
    location.hash = '#/';
  }

  function renderWizard() {
    const s = wizardState;
    const top = h('div', { class: 'bc-top' },
      h('button', { class: 'b-btn b-btn--ghost', type: 'button', onclick: cancelWizard }, icon('back'), s.step === 4 ? t('common.all_networks') : t('common.cancel')),
      steps(s.step));
    let content;
    if (s.step === 1) content = wizardStep1();
    else if (s.step === 2) content = wizardStep2();
    else if (s.step === 3) content = wizardStep3();
    else content = wizardStep4();
    app.replaceChildren(h('main', { class: 'bc-main b-page-in' }, top, content));
    const first = app.querySelector('main input:not([type=radio]):not([type=checkbox])');
    if (first) first.focus();
  }

  function wizardStep1() {
    const s = wizardState;
    const name = h('input', { class: 'b-input', value: s.name, maxlength: '64', autocomplete: 'off', placeholder: t('wizard.name_example') });
    const templates = [
      ['open', t('wizard.open'), t('wizard.open_hint')],
      ['invite', t('wizard.invite'), t('wizard.invite_hint')],
      ['closed', t('wizard.closed'), t('wizard.closed_hint')],
    ];
    const hint = h('span', { class: 'b-hint' }, templates.find((entry) => entry[0] === s.template)[2]);
    const seg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': t('wizard.kind_aria') },
      templates.map(([value, label, text]) => h('label', {}, h('input', { type: 'radio', name: 'template', value, checked: s.template === value,
        onchange: () => { s.template = value; hint.replaceChildren(text); } }), h('span', { text: label }))));
    // Operator rules (docs/08 §2, ADR 0018): Meldeweg (required), short name for addresses, 18+ policy.
    const contact = h('input', { class: 'b-input', value: s.contact, maxlength: '200', autocomplete: 'email', placeholder: t('wizard.contact_example') });
    const short = h('input', { class: 'mono', id: 'wiz-short', value: s.short, maxlength: '24', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', 'aria-describedby': 'wiz-short-hint' });
    const shortHint = h('span', { class: 'b-hint', id: 'wiz-short-hint' }, t('wizard.short_hint', { short: s.short || t('wizard.short_example') }));
    const shortField = h('div', { class: 'b-field' }, h('label', { for: 'wiz-short', text: t('wizard.short') }),
      h('div', { class: 'b-wrap' }, h('span', { class: 'b-affix', text: 'shop.' }), short), shortHint);
    const syncShortHint = () => shortHint.replaceChildren(t('wizard.short_hint', { short: short.value.trim() || t('wizard.short_example') }));
    let shortTimer = null;
    const suggest = () => {
      clearTimeout(shortTimer);
      if (s.shortTouched) return;
      shortTimer = setTimeout(async () => {
        try {
          const result = await api('POST', '/api/wizard/short', { name: name.value });
          if (!s.shortTouched) { short.value = result.short; s.short = result.short; syncShortHint(); }
        } catch (_) { /* the field stays as it is */ }
      }, 250);
    };
    name.addEventListener('input', suggest);
    contact.addEventListener('input', () => setFieldError('wiz-contact', null));
    short.addEventListener('input', () => { s.shortTouched = true; s.short = short.value.trim(); syncShortHint(); });
    const adultHint = h('span', { class: 'b-hint' });
    const adultTexts = {
      forbidden: t('wizard.adult_forbidden_hint'),
      allowed: t('wizard.adult_allowed_hint'),
    };
    adultHint.replaceChildren(adultTexts[s.adult]);
    const adultSeg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': t('wizard.adult') },
      [['forbidden', t('wizard.adult_forbidden')], ['allowed', t('wizard.adult_allowed')]].map(([value, label]) => h('label', {},
        h('input', { type: 'radio', name: 'adult', value, checked: s.adult === value, onchange: () => { s.adult = value; adultHint.replaceChildren(adultTexts[value]); } }),
        h('span', { text: label }))));
    const next = h('button', { class: 'b-btn b-btn--primary', type: 'submit', text: t('wizard.to_words') });
    const form = h('form', { class: 'bc-stack', novalidate: true },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: t('home.new_network') }),
        h('p', { class: 'bc-lead', text: t('wizard.lead') })),
      h('div', { class: 'bc-card' }, field('wiz-name', t('wizard.name'), name), h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('wizard.kind') }), seg, hint)),
      h('div', { class: 'bc-card' },
        h('strong', { class: 'bc-card__title', text: t('wizard.operator') }),
        h('p', { class: 'bc-text', text: t('wizard.operator_text') }),
        field('wiz-contact', t('wizard.contact'), contact, t('wizard.contact_hint')),
        shortField,
        h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('wizard.adult') }), adultSeg, adultHint)),
      h('div', { class: 'bc-row bc-row--end' }, next));
    if (!s.short && !s.shortTouched && s.name) suggest();
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      s.name = name.value.trim();
      s.contact = contact.value.trim();
      s.short = short.value.trim();
      ['wiz-name', 'wiz-contact', 'wiz-short'].forEach((id) => setFieldError(id, null));
      if (!s.name) { setFieldError('wiz-name', t('wizard.name_missing')); return; }
      if (!s.contact) { setFieldError('wiz-contact', t('wizard.contact_missing')); return; }
      busy(next, true);
      let result = null;
      try {
        result = await api('POST', '/api/wizard/start', { name: s.name, template: s.template, contact: s.contact, short: s.short, adult: s.adult });
      } catch (error) {
        const fields = { name: 'wiz-name', contact: 'wiz-contact', short: 'wiz-short' };
        if (error.field && fields[error.field]) setFieldError(fields[error.field], error.message);
        else toast('err', t('common.failed'), error.message);
      } finally { busy(next, false); }
      if (!result) return;
      s.id = result.wizard;
      s.words = result.words;
      s.quiz = result.quiz;
      s.step = 2;
      renderWizard();
    });
    return form;
  }

  function wizardStep2() {
    const s = wizardState;
    const words = h('ol', { class: 'bc-words', id: 'words', 'aria-label': t('wizard.words_aria') },
      (s.words || []).map((word, index) => h('li', { class: 'bc-word' }, h('span', { class: 'bc-word__nr', text: String(index + 1) }), h('span', { class: 'bc-word__w', text: word }))));
    const inputs = s.quiz.map((position) => h('input', { class: 'b-input', placeholder: t('wizard.type_in'), autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'data-position': String(position) }));
    const written = h('input', { type: 'checkbox' });
    const next = h('button', { class: 'b-btn b-btn--primary', type: 'submit', text: t('wizard.to_reach'), disabled: true });
    const sync = () => { next.disabled = !(written.checked && inputs.every((input) => input.value.trim())); };
    inputs.forEach((input) => input.addEventListener('input', sync));
    written.addEventListener('change', sync);
    const back = h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.back'), onclick: () => {
      api('POST', '/api/wizard/cancel', { wizard: s.id }).catch(() => {});
      wipeWords();
      Object.assign(s, { step: 1, id: null, quiz: null });
      renderWizard();
    } });
    const form = h('form', { class: 'bc-stack', novalidate: true, autocomplete: 'off' },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: t('wizard.words_title') }),
        h('p', { class: 'bc-lead', text: t('wizard.words_lead', { name: s.name }) })),
      h('div', { class: 'b-banner b-banner--warn', role: 'status' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: t('wizard.words_warn') }), ' ', t('wizard.words_warn_text'))),
      words,
      h('div', { class: 'bc-card' }, h('strong', { class: 'bc-card__title', text: t('wizard.quiz') }),
        h('div', { class: 'bc-grid3' }, inputs.map((input, index) => field('quiz-' + s.quiz[index], t('wizard.word_nr', { nr: s.quiz[index] }), input))),
        h('label', { class: 'b-check' }, written, h('span', { class: 'b-check__box' }, icon('check3')), t('wizard.written'))),
      h('div', { class: 'bc-row bc-row--end' }, back, next));
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const answers = inputs.map((input) => ({ position: Number(input.dataset.position), word: input.value.trim() }));
      const ok = await act(next, () => api('POST', '/api/wizard/confirm', { wizard: s.id, answers, written: written.checked }));
      if (!ok) return;
      inputs.forEach((input) => { input.value = ''; });
      wipeWords();
      try { overviewData = await api('GET', '/api/overview'); } catch (_) { /* defaults below */ }
      s.step = 3;
      renderWizard();
    });
    return form;
  }

  function wizardStep3() {
    const s = wizardState;
    const suggested = (overviewData && overviewData.suggested) || { listen_port: 7401, lan_port: 7443 };
    const values = s.reach || { listen_port: suggested.listen_port, lan_port: suggested.lan_port, suggested_lan: suggested.lan_port, public_url: null, tailscale: false };
    const reach = reachFields('wiz', values, {
      tailscale: {
        label: t('wizard.tailscale'),
        on: values.tailscale,
        blocked: s.adult === 'allowed' ? t('wizard.adult_never_public') : null,
        body: () => (s.id ? { wizard: s.id } : null),
        fallback: t('wizard.fallback'),
      },
    });
    const uses = h('input', { class: 'b-input b-input--mono', inputmode: 'numeric', value: String(s.uses) });
    const create = h('button', { class: 'b-btn b-btn--primary', type: 'submit', text: t('wizard.create') });
    const form = h('form', { class: 'bc-stack', novalidate: true },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: t('wizard.reach_title') }),
        h('p', { class: 'bc-lead', text: t('wizard.reach_lead') })),
      h('div', { class: 'bc-card' }, reach.nodes,
        s.template === 'invite' ? field('wiz-uses', t('wizard.uses'), uses, t('wizard.uses_hint')) : null),
      h('div', { class: 'bc-row bc-row--end' }, create));
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const value = reach.value();
      s.reach = Object.assign({ suggested_lan: values.suggested_lan }, value);
      s.uses = Number(uses.value.trim()) || 5;
      busy(create, true);
      try {
        const check = await api('POST', '/api/wizard/check', Object.assign({ wizard: s.id }, value));
        reach.showErrors(check.errors || {});
        if (!check.ok) return;
        const result = await api('POST', '/api/wizard/create', Object.assign({ wizard: s.id, uses: s.uses }, value));
        framesStale = true;
        s.result = result;
        s.id = null;
        s.step = 4;
        renderWizard();
      } catch (error) {
        toast('err', t('wizard.not_created'), error.message);
      } finally {
        busy(create, false);
      }
    });
    return form;
  }

  function wizardStep4() {
    const s = wizardState;
    const r = s.result || {};
    const modeText = {
      invite: t('wizard.done_invite', { uses: r.uses || 1 }),
      open: t('wizard.done_open'),
      closed: t('wizard.done_closed'),
    }[s.template];
    const text = [h('p', { class: 'bc-lead', text: modeText })];
    if (r.public) {
      text.push(h('div', { class: 'b-banner b-banner--info', role: 'status', 'data-public': r.public }, icon('globe'), h('span', { class: 'b-banner__text' },
        h('b', { text: t('wizard.done_public') }), ' ', h('span', { class: 'bc-mono', text: r.public + '/' }), ' ', t('wizard.done_public_link'))));
    }
    if (r.public_error) {
      text.push(h('div', { class: 'b-banner b-banner--warn', role: 'status', 'data-public-error': '' }, icon('warn'), h('span', { class: 'b-banner__text' },
        h('b', { text: t('public.not_reachable') }), ' ', r.public_error, h('br'),
        r.lan_port ? t('wizard.done_lan_port', { port: r.lan_port }) : t('wizard.done_lan'))));
    }
    if (r.lan) text.push(h('p', { class: 'bc-text', text: t('wizard.done_fingerprint') }));
    if (r.link && r.link.includes('gw=http%3A%2F%2F127.0.0.1')) {
      text.push(h('p', { class: 'bc-muted bc-p0', text: t('wizard.done_local') }));
    }
    if (s.short) text.push(h('p', { class: 'bc-text', text: t('wizard.done_short', { short: s.short, contact: s.contact }) }));
    if (r.warning) text.push(h('div', { class: 'b-banner b-banner--warn', role: 'status' }, icon('warn'), h('span', { class: 'b-banner__text', text: r.warning })));
    return h('div', { class: 'bc-stack' },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: t('wizard.done_title', { name: s.name }) }),
        h('p', { class: 'bc-lead', text: t('wizard.done_lead') })),
      h('div', { class: 'bc-result' },
        h('div', { class: 'bc-result__text' }, r.link ? copyField(r.link, t('join.link')) : null, text),
        r.qr ? qrBox(r.qr) : null),
      h('div', { class: 'bc-row bc-row--end' },
        h('a', { class: 'b-btn b-btn--secondary', href: '#/', text: t('common.done') }),
        r.node ? h('a', { class: 'b-btn b-btn--primary', href: '#/netz/' + r.node }, t('wizard.to_dashboard'), icon('arrow')) : null));
  }

  // ---------- N03 Dashboard ----------

  // Reports of an owner node: loaded every 15 s and after each action (a signed admin request each time).
  const reportState = { node: null, status: 'open', data: null, at: 0 };

  async function loadReports(id, force) {
    if (reportState.node !== id) Object.assign(reportState, { node: id, status: 'open', data: null, at: 0 });
    if (!force && reportState.data && Date.now() - reportState.at < 15000) return;
    reportState.at = Date.now();
    try {
      reportState.data = await api('GET', '/api/nodes/' + id + '/reports?status=' + reportState.status);
    } catch (error) {
      reportState.data = { status: reportState.status, reports: [], error: error.message, pin: error.pin || null };
    }
  }

  function dashboard(id) {
    let search = '';
    const gen = routeGen;
    const load = async () => {
      try {
        const data = await api('GET', '/api/nodes/' + id + '/dashboard' + (search ? '?q=' + encodeURIComponent(search) : ''));
        if (data.node.role === 'owner' && data.net) {
          await loadReports(id, false);
          data.reports = reportState.data;
        }
        if (gen !== routeGen) return;
        const key = JSON.stringify(data, (k, v) => (k === 'age_ms' || k === 'retry_in_ms' ? undefined : v));
        if (key !== lastKey) {
          lastKey = key;
          const searches = ['member-search', 'site-search'];
          const focused = document.activeElement && searches.includes(document.activeElement.id) ? document.activeElement.id : null;
          const caret = focused ? document.activeElement.selectionStart : null;
          setPage(data.node.role === 'owner' ? 'network-owner' : 'network-member');
          app.replaceChildren(data.node.role === 'owner' ? ownerView(data, id, (value) => { search = value; load(); }, search)
            : memberView(data));
          if (focused) {
            const input = document.getElementById(focused);
            if (input) { input.focus(); input.setSelectionRange(caret, caret); }
          }
        }
        const ageEl = document.getElementById('head-age');
        if (ageEl && data.net && data.net.head) ageEl.textContent = t('log.head_age', { age: age(data.net.head.age_ms) });
      } catch (error) {
        if (gen === routeGen && !lastKey) {
          app.replaceChildren(h('main', { class: 'bc-dash' }, h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), t('common.all_networks')),
            h('div', { class: 'b-empty' }, h('h3', { text: t('common.not_found') }), h('p', { text: error.message }))));
          lastKey = 'error';
        }
      }
    };
    load();
    timer = setInterval(load, 3000);
  }

  function header(data, stats) {
    const node = data.node;
    const net = data.net || node.net;
    const title = net ? net.name : (node.net_name || node.name);
    const pills = [runPill(node.run)];
    if (net && net.witnesses !== undefined) {
      if (net.evidence > 0) pills.push(pill('err', t('log.evidence')));
      else if (net.head) pills.push(pill('ok', t('log.witnessed_by', { cosigns: net.head.cosigns, witnesses: net.witnesses })));
      else pills.push(pill('info', t('log.witnessing'), 'spin'));
      pills.push(pill('neutral', net.mode_name));
    } else rolePills(node).forEach((p) => pills.push(p));
    if (net) pills.push(chip(t('chip.net_id', { id: short(net.id) })));
    const browserLink = net ? h('a', { class: 'b-btn b-btn--secondary b-btn--sm', href: '#/browser/' + node.id }, icon('globe'), t('home.browser')) : null;
    return h('div', { class: 'bc-dash__head' },
      h('div', { class: 'bc-dash__title' },
        h('div', { class: 'bc-row' }, h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), t('common.all_networks')), browserLink,
          h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/einstellungen' }, t('home.settings'))),
        h('h1', { class: 'bc-hero', text: title }),
        h('div', { class: 'bc-row' }, pills)),
      stats ? h('div', { class: 'b-stats' }, stats.map(([value, label, kind]) =>
        h('div', { class: 'b-stat' }, h('span', { class: 'b-stat__val' + (kind ? ' b-stat__val--' + kind : ''), text: String(value) }), h('span', { class: 'b-stat__lbl', text: label })))) : null);
  }

  function ownerView(data, id, onSearch, search) {
    const net = data.net;
    if (!net) {
      return h('main', { class: 'bc-dash' }, header(data, null),
        h('div', { class: 'b-banner b-banner--info', role: 'status' }, icon('info'),
          h('span', { class: 'b-banner__text', text: data.node.run.state === 'off' ? t('dash.owner_off') : t('dash.owner_starting') })));
    }
    const sealedNodes = data.nodes.filter((n) => n.standing.level !== null && n.standing.level >= 1);
    const loginAt = data.login && data.login.node ? data.nodes.find((n) => n.id === data.login.node) : null;
    dashLogin = { node: data.login ? data.login.node : null, name: loginAt ? (loginAt.name || short(loginAt.id)) : (data.login && data.login.node ? short(data.login.node) : '') };
    const openReports = data.reports && data.reports.status === 'open' && !data.reports.error ? data.reports.reports.length : null;
    const stats = [
      [sealedNodes.length, t('dash.nodes')],
      [net.members, t('dash.members')],
      [data.names.total, t('dash.names')],
      openReports === null ? [data.candidates.length, t('dash.waiting_seal'), data.candidates.length ? 'warn' : null]
        : [openReports, t('dash.open_reports'), openReports ? 'warn' : null],
    ];
    const banners = [];
    if (data.login && data.login.takeover) {
      // Networks from before docs/11 §18: the owner node holds the accounts, but nobody is the login node yet.
      banners.push(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: t('dash.login_off') }), ' ', t('dash.login_off_text')),
        h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: t('dash.login_keep'),
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/login-on', {}), t('dash.login_kept')).then(refresh) })));
    }
    if (!net.contact) {
      banners.push(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: t('dash.contact_missing') }), ' ', t('dash.contact_missing_text')),
        h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: t('dash.contact_enter'), onclick: () => contactDialog(id) })));
    }
    if (net.evidence > 0) {
      banners.push(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: t('dash.evidence') }), ' ', t('dash.evidence_text'))));
    }
    if (data.candidates.length) {
      const c = data.candidates[0];
      banners.push(h('div', { class: 'b-banner b-banner--info', role: 'status' }, icon('info'),
        h('span', { class: 'b-banner__text' }, h('b', { text: c.offer_gateway ? t('dash.candidate_offer', { name: c.name || short(c.id) }) : t('dash.candidate_wait', { name: c.name || short(c.id) }) }), ' ', t('dash.candidate_check')),
        h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: t('seal.button'), onclick: () => sealDialog(id, { local: c.local, id: c.id, name: c.name, offer: c.offer_gateway, urls: (data.nodes.find((n) => n.id === c.id) || {}).urls }) })));
    }
    const rank = (n) => (n.self ? 9 : (n.standing.level === null ? -1 : n.standing.level));
    const sorted = data.nodes.slice().sort((a, b) => rank(b) - rank(a) || (a.name || a.id).localeCompare(b.name || b.id));
    const nodeRows = sorted.map((n, index) => dashNodeRow(id, n, index, net));
    const appRows = data.apps.length ? data.apps.map((a, index) => {
      const key = data.app_keys.find((k) => k.id === a.id) || {};
      const own = !!key.id;
      const serving = !a.banned && a.state === 'serving';
      return h('div', { class: 'srv', 'data-app': a.id },
        h('span', { class: 'srv__nr', text: nr(index) }),
        h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: a.name || short(a.id) }),
          h('div', { class: 'srv__meta' }, a.banned ? pill('err', t('ban.banned')) : (a.state === 'serving' ? pill('ok', t('update.version', { version: a.version })) : pill('info', t('app.fetching', { version: a.version }), 'spin')),
            a.address ? chip(a.address) : null, chip(plural(a.hosts, t('chip.hosts_one'), t('chip.hosts_many'))), chip(t('chip.app', { id: short(a.id) })), chip(t('chip.owner', { id: short(a.owner) }))),
          renewProblem(key)),
        h('div', { class: 'srv__actions' },
          serving && a.public ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.public, target: '_blank', rel: 'noopener noreferrer', title: t('app.public_hint') }, icon('globe'), t('app.public')) : null,
          serving && a.view ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.view, target: '_blank', rel: 'noopener noreferrer', title: t('app.view_hint') }, icon('external'), t('app.view')) : null,
          !a.banned && own && key.records ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('app.entries'),
            onclick: (event) => entriesDialog(id, key, event.currentTarget) }) : null,
          !a.banned && own && key.template ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('app.edit'),
            onclick: (event) => templateEdit(id, data, key, event.currentTarget) }) : null,
          !a.banned && own && !key.template ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('app.new_version'),
            onclick: () => siteDialog(id, data, key) }) : null,
          !a.banned && own && a.state === 'serving' ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('app.hosts'),
            onclick: () => hostsDialog(id, data, a) }) : null,
          own ? h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('common.delete'), onclick: () => deleteSiteDialog(id, a) })
            : (a.banned ? null : h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('ban.button'),
              onclick: () => banDialog(id, a.id, a.name || t('app.this_app'), true) })))); }) : [h('p', { class: 'bc-empty-line', text: data.app_keys.length
      ? t('dash.apps_elsewhere', { names: data.app_keys.map((a) => a.name).join(', ') })
      : t('dash.apps_none') })];

    const searchInput = h('input', { class: 'b-input', id: 'member-search', placeholder: t('dash.search_placeholder'), value: search, autocomplete: 'off', spellcheck: 'false' });
    let searchTimer = null;
    searchInput.addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => onSearch(searchInput.value.trim()), 300); });
    const operatorId = data.operator ? data.operator.id : null;
    const members = data.members.list.length ? data.members.list.map((m) => h('div', { class: 'bc-member' },
      h('span', { class: 'bc-member__name', title: m.id }, m.id === operatorId ? t('dash.you_operator') : personName(m), ' ', h('span', { class: 'bc-member__id', text: short(m.id) })),
      m.standing.banned ? pill('err', t('ban.banned')) : pill(m.standing.level >= 1 ? 'info' : 'neutral', t('dash.level', { level: m.standing.level === null ? '–' : m.standing.level })),
      m.id === operatorId ? null : m.standing.banned
        ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('ban.unban'), onclick: () => SYS.confirm({ title: sys('ban.lift_title'), text: sys('ban.lift_text', { name: m.name || short(m.id) }), ok: sys('ban.lift'), danger: false,
          path: '/api/nodes/' + id + '/unban', run: (pass) => api('POST', '/api/nodes/' + id + '/unban', { subject: m.id }, pass).then(refresh) }) })
        : h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('ban.button'), onclick: () => banDialog(id, m.id, m.name || short(m.id), false) })))
      : [h('p', { class: 'bc-empty-line', text: search ? t('dash.nobody') : t('dash.no_members') })];
    if (data.members.more && !search) members.push(h('p', { class: 'bc-muted bc-p0', text: t('dash.members_shown', { shown: data.members.list.length, total: net.members }) }));

    const link = data.link;
    const invite = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: t('dash.invite') }),
      link ? copyField(link.link, t('join.link')) : h('p', { class: 'bc-muted bc-p0', text: net.mode === 'invite' ? t('dash.invite_create_code') : t('dash.invite_create') }),
      h('div', { class: 'bc-row' },
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: net.mode === 'invite' ? t('dash.invite_new') : t('dash.invite_button'),
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/invite', { uses: 5, days: 30 }), t('dash.invite_created')).then((r) => { if (r) refresh(); }) }),
        link ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('dash.qr'), onclick: () => qrDialog(link) }) : null,
      ),
      data.invites.length ? h('p', { class: 'bc-muted bc-p0', text: data.invites.map((i) => t('dash.invite_left', { left: i.left, uses: i.uses })).slice(0, 3).join(' · ') + ' ' + t('dash.invites_open') }) : null);

    const logBox = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: t('log.transparency') }),
      h('p', { class: 'bc-text' }, t('log.entries', { count: net.log_size.toLocaleString('en-GB') }) + ' · ',
        h('span', { id: 'head-age', text: net.head ? t('log.head_age', { age: age(net.head.age_ms) }) : t('log.no_head') }),
        ' · ' + (net.evidence ? t('log.evidence_count', { count: net.evidence }) : t('log.evidence_none'))),
      h('p', { class: 'bc-muted bc-p0', text: t('log.manifest', { version: net.manifest_version, witnesses: net.witnesses, threshold: net.threshold }) + (net.truncated ? ' · ' + t('log.truncated') : '') }));
    const rules = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: t('dash.rules') }),
      h('p', { class: 'bc-text', text: t('dash.rules_line', { short: net.short || '–', adult: net.adult === 'allowed' ? t('dash.adult_allowed') : t('dash.adult_forbidden') }) }),
      h('p', { class: 'bc-muted bc-p0' }, t('dash.contact'), ' ', net.contact ? h('span', { class: 'bc-mono', text: net.contact }) : h('b', { text: t('dash.contact_none') }),
        net.contact ? ' · ' : null,
        net.contact ? h('button', { class: 'bc-link-btn', type: 'button', text: t('common.change'), onclick: () => contactDialog(id, net.contact) }) : null));
    const watch = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: t('dash.watcher') }),
      h('p', { class: 'bc-text', text: data.watch
        ? t('dash.watch', { nodes: data.watch.nodes, seals: data.watch.seals, used: data.watch.used_today, per_day: data.watch.per_day })
        : t('dash.watch_none') }));

    return h('main', { class: 'bc-dash' },
      header(data, stats), banners,
      h('div', { class: 'bc-cols' },
        h('section', { class: 'bc-cols__main', 'aria-label': t('dash.nodes') },
          h('h2', { class: 'bc-h2 bc-list-title', text: t('dash.nodes') }), h('div', { class: 'bc-list' }, nodeRows),
          h('div', { class: 'bc-row bc-list-after' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', onclick: () => sealDialog(id, null) }, icon('plus'), t('seal.other_pc'))),
          h('div', { class: 'bc-row bc-row--between bc-section-gap' }, h('h2', { class: 'bc-h2 bc-list-title', text: t('dash.apps') }),
            h('div', { class: 'bc-row' },
              h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', onclick: () => siteDialog(id, data, null) }, icon('plus'), t('site.upload')),
              h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', onclick: (event) => templateChooser(id, data, event.currentTarget) }, icon('plus'), t('template.title')))),
          h('div', { class: 'bc-list' }, appRows),
          cohostRow(net, id),
          minLevelRow(net, id),
          netSitesSection(data, id),
          hostingSection(data, id),
          pluginsSection(data, id),
          bridge3Section(data, id),
          reportsSection(data, id),
          namesSection(data, id),
          filesSection(data, id)),
        h('aside', { class: 'bc-cols__side', 'aria-label': t('dash.side_aria') },
          publicSection(data, id),
          abilitiesSection(data, id),
          backupSection(data, id),
          pinSection(data, id),
          invite,
          h('div', { class: 'bc-stack--tight' }, h('h2', { class: 'bc-h2', text: t('dash.members') }), field('member-search', t('common.search'), searchInput), members),
          rules, logBox, watch)));
  }

  function dashNodeRow(ownerId, n, index, net) {
    const level = n.standing.level;
    const meta = [];
    if (n.running === true) meta.push(pill('ok', t('run.ready'), 'live'));
    else if (n.running === false) meta.push(pill('neutral', t('run.off'), 'hollow'));
    if (n.standing.banned) meta.push(pill('err', t('ban.banned')));
    else if (level !== null && level >= 1) meta.push(pill('info', t('dash.level', { level })));
    else meta.push(pill('warn', t('role.waiting_for_seal')));
    n.standing.roles.forEach((role) => meta.push(chip(role)));
    if (n.lan) meta.push(chip('LAN'));
    if (n.card_stale) meta.push(pill('warn', t('seal.card_stale')));
    meta.push(chip(t('chip.id', { id: short(n.id) })));
    const actions = [];
    if (!n.self && (level === null || level < 2) && n.local) {
      actions.push(h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: t('seal.button'), onclick: () => sealDialog(ownerId, { local: n.local, id: n.id, name: n.name, urls: n.urls }) }));
    }
    if (n.card_stale && n.local) {
      actions.push(h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('seal.again'),
        onclick: () => sealDialog(ownerId, { local: n.local, id: n.id, name: n.name, level, services: n.standing.services, urls: n.urls }) }));
    }
    const infra = n.standing.roles.includes(t('role.log_leader')) || n.standing.roles.includes(t('role.witness'));
    if (!n.self && !infra && level !== null && level >= 1) {
      const path = '/api/nodes/' + ownerId + '/unseal';
      actions.push(h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('seal.withdraw'), onclick: () => SYS.confirm({
        title: sys('seal.withdraw_title', { name: n.name || short(n.id) }), text: sys('seal.withdraw_text'),
        warn: dashLogin.node === n.id ? sys('seal.withdraw_login') : null, details: [[sys('seal.confirm_node'), n.id]],
        ok: sys('seal.withdraw_button'), path,
        run: (pass) => api('POST', path, { node: n.id }, pass).then(() => { toast('ok', t('seal.withdrawn')); refresh(); }) }) }));
    }
    return h('div', { class: 'srv', 'data-id': n.id },
      h('span', { class: 'srv__nr', text: nr(index) }),
      h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: n.name || short(n.id) }), h('div', { class: 'srv__meta' }, meta)),
      h('div', { class: 'srv__actions' }, actions));
  }

  function memberView(data) {
    const node = data.node;
    const me = node.me;
    const stats = node.net ? [[node.net.log_size, t('member.log_entries')], [node.net.gateways, t('member.receivers')], [node.net.members, t('dash.members')]] : null;
    const level = me && me.level !== null && me.level !== undefined ? me.level : null;
    const status = !node.net ? t('member.loading')
      : level !== null && level >= 2 ? t('member.sealed', { level, roles: me.roles.join(', ') || t('member.no_services') })
        : t('member.following');
    return h('main', { class: 'bc-dash' }, header(data, stats),
      h('div', { class: 'b-banner b-banner--info', role: 'status' }, icon('info'), h('span', { class: 'b-banner__text', text: status })),
      h('div', { class: 'bc-cols' },
        h('section', { class: 'bc-cols__main bc-stack', 'aria-label': t('member.aria') },
          h('h2', { class: 'bc-h2', text: t('member.card') }),
          h('p', { class: 'bc-text', text: t('member.card_text') }),
          node.ausweis ? copyField(node.ausweis, t('member.card')) : h('p', { class: 'bc-muted bc-p0', text: t('member.card_later') }),
          h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('member.node_id') }),
            node.node_id ? h('span', { class: 'bc-mono', id: 'node-id', text: node.node_id }) : h('span', { class: 'bc-muted', text: '–' })),
          memberSites(data),
          filesSection(data, node.id),
          hostingSection(data, node.id),
          pluginsSection(data, node.id)),
        h('aside', { class: 'bc-cols__side' },
          publicSection(data, node.id),
          h('div', { class: 'bc-stack--tight' }, h('h2', { class: 'bc-h2', text: t('reach.label') }),
            h('div', { class: 'bc-row' }, nodeChips(node))),
          node.net ? h('div', { class: 'bc-stack--tight' }, h('h2', { class: 'bc-h2', text: t('common.network') }),
            h('p', { class: 'bc-text', text: node.net.name + ' · ' + node.net.mode + ' · ' + (node.net.witnessed ? t('log.witnessed') : t('log.witnessing_plain')) }),
            h('p', { class: 'bc-mono', text: node.net.id })) : null)));
  }

  // "Your websites" at a member's node (docs/07 §11.4): the websites of its keeper - the same dialogs as the owner's,
  // without addresses; while the node cannot host them yet, the reason in words.
  function memberSites(data) {
    const s = data.sites;
    if (!s) return null;
    const id = data.node.id;
    const site = { net: { short: s.short }, member: true, app_keys: s.app_keys };
    // Why a website has no public link yet (docs/07 §11.6 step 2b-2).
    const publicWhy = {
      address: () => t('msite.public_address'), adult: () => t('msite.public_adult'),
      level: () => t('msite.public_level'), entrance: () => t('msite.public_entrance'),
    };
    const rows = s.apps.length ? s.apps.map((a, index) => {
      const key = s.app_keys.find((k) => k.id === a.id) || { id: a.id, name: a.name };
      const serving = !a.banned && a.state === 'serving';
      const state = a.banned ? pill('err', t('ban.banned'))
        : (a.state === 'serving' ? pill('ok', t('update.version', { version: a.version }))
          : (a.state === 'missing' ? pill('neutral', t('msite.missing')) : pill('info', t('app.fetching', { version: a.version }), 'spin')));
      const why = serving && !a.public && publicWhy[a.public_reason] ? publicWhy[a.public_reason]() : null;
      return h('div', { class: 'srv', 'data-app': a.id },
        h('span', { class: 'srv__nr', text: nr(index) }),
        h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: a.name || short(a.id) }),
          h('div', { class: 'srv__meta' }, state, a.address ? chip(a.address) : null,
            a.hosts ? chip(plural(a.hosts, t('chip.hosts_one'), t('chip.hosts_many'))) : null, chip(t('chip.app', { id: short(a.id) }))),
          why ? h('span', { class: 'bc-muted', 'data-public-why': a.public_reason, text: why }) : null,
          renewProblem(key)),
        h('div', { class: 'srv__actions' },
          serving && a.public ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.public, target: '_blank', rel: 'noopener noreferrer', title: t('app.public_hint') }, icon('globe'), t('app.public')) : null,
          serving && a.view ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.view, target: '_blank', rel: 'noopener noreferrer', title: t('app.view_hint') }, icon('external'), t('app.view')) : null,
          serving && s.ready && !a.address ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('msite.address'),
            onclick: () => addressDialog(id, s, a) }) : null,
          serving && s.ready ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('app.hosts'),
            onclick: () => hostsDialog(id, { nodes: s.nodes }, a, true) }) : null,
          !a.banned && key.records ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('app.entries'),
            onclick: (event) => entriesDialog(id, key, event.currentTarget) }) : null,
          !a.banned && s.ready && key.template ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('app.edit'),
            onclick: (event) => templateEdit(id, site, key, event.currentTarget) }) : null,
          !a.banned && s.ready && !key.template ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('app.new_version'),
            onclick: () => siteDialog(id, site, key) }) : null,
          h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('common.delete'), onclick: () => deleteSiteDialog(id, a) })));
    }) : [h('p', { class: 'bc-empty-line', text: t('msite.none') })];
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('msite.title'), 'data-sites': s.ready ? 'ready' : s.reason },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: t('msite.title') }),
        h('div', { class: 'bc-row' },
          h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', disabled: !s.ready, onclick: () => siteDialog(id, site, null) }, icon('plus'), t('site.upload')),
          h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', disabled: !s.ready, onclick: (event) => templateChooser(id, site, event.currentTarget) }, icon('plus'), t('template.title')))),
      h('p', { class: s.ready ? 'bc-muted bc-p0' : 'bc-text bc-p0', text: s.ready ? t('msite.ready') : s.reason_text }),
      h('div', { class: 'bc-list' }, rows));
  }

  // What the owner dashboard calls a member (docs/07 §11.8): its address or card name, else "Operator of <nodes>".
  function personName(m) {
    if (m.name) return m.name;
    if (m.operator_of && m.operator_of.length) return t('dash.operator_of', { nodes: m.operator_of.join(', ') });
    return m.node ? t('node.node') : t('dash.member');
  }

  // "Websites in the network" (docs/07 §11.8): every website with an address, 20 at a time, with search and the filter
  // "Only public". The list survives the dashboard's refreshes; it loads again when the search, the filter, the names
  // or the bans change.
  let netSites = null;

  async function loadNetSites(more) {
    const s = netSites;
    if (!s) return;
    const params = new URLSearchParams();
    if (s.q) params.set('q', s.q);
    if (s.pub) params.set('public', '1');
    if (more && s.next) params.set('after', s.next);
    s.ticket += 1;
    const ticket = s.ticket;
    s.busy = true;
    try {
      const query = params.toString();
      const result = await api('GET', '/api/nodes/' + s.id + '/net-sites' + (query ? '?' + query : ''));
      if (netSites !== s || ticket !== s.ticket) return;
      s.list = more ? s.list.concat(result.list) : result.list;
      s.next = result.next;
      s.error = null;
    } catch (error) {
      if (netSites !== s || ticket !== s.ticket) return;
      s.error = error.message;
    }
    s.busy = false;
    s.loaded = true;
    const slot = document.getElementById('net-sites-list');
    if (slot) slot.replaceWith(netSitesList(s));
  }

  function netSitesList(s) {
    const rows = s.list.map((a, index) => {
      const owner = a.owner.id === s.operator ? t('dash.you_operator')
        : (a.owner.name || (a.owner.operator_of.length ? t('dash.operator_of', { nodes: a.owner.operator_of.join(', ') }) : short(a.owner.id)));
      const state = a.banned ? pill('err', t('ban.banned'))
        : (!a.resolves ? pill('warn', t('names.unresolved'))
          : (a.public ? pill('ok', t('netsites.public')) : pill('neutral', t('netsites.network_only'))));
      return h('div', { class: 'srv', 'data-net-site': a.app },
        h('span', { class: 'srv__nr', text: nr(index) }),
        h('div', { class: 'srv__body' }, h('span', { class: 'srv__name bc-name', text: a.address }),
          h('div', { class: 'srv__meta' }, state,
            chip(t('netsites.owner', { name: owner, level: typeof a.owner.level === 'number' ? a.owner.level : '–' })),
            chip(plural(a.hosts, t('chip.hosts_one'), t('chip.hosts_many'))), a.here ? chip(t('netsites.here')) : null),
          a.description ? h('p', { class: 'bc-text bc-p0', text: a.description }) : null,
          a.why ? h('p', { class: 'bc-muted bc-p0', text: t('names.why', { why: a.why }) }) : null),
        h('div', { class: 'srv__actions' },
          a.public_url ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.public_url, target: '_blank', rel: 'noopener noreferrer', title: t('app.public_hint') }, icon('globe'), t('app.public')) : null,
          a.view ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.view, target: '_blank', rel: 'noopener noreferrer', title: t('app.view_hint') }, icon('external'), t('app.view')) : null,
          a.banned ? null : h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('ban.button'),
            onclick: () => banDialog(s.id, a.app, a.address, true) })));
    });
    const empty = !s.loaded ? t('netsites.loading') : (s.error || (s.q || s.pub ? t('netsites.nothing') : t('netsites.none')));
    const more = s.next ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('netsites.more'),
      onclick: (event) => { event.currentTarget.disabled = true; loadNetSites(true); } }) : null;
    return h('div', { class: 'bc-stack--tight', id: 'net-sites-list' },
      h('div', { class: 'bc-list' }, rows.length ? rows : [h('p', { class: 'bc-empty-line', text: empty })]),
      more ? h('div', { class: 'bc-row' }, more) : null);
  }

  function netSitesSection(data, id) {
    const stamp = (data.names ? data.names.total : 0) + ':' + (data.bans ? data.bans.length : 0);
    if (!netSites || netSites.id !== id) {
      netSites = { id, q: '', pub: false, list: [], next: null, loaded: false, busy: false, error: null, ticket: 0, stamp };
      loadNetSites(false);
    } else if (netSites.stamp !== stamp) {
      netSites.stamp = stamp;
      loadNetSites(false);
    }
    const s = netSites;
    s.operator = data.operator ? data.operator.id : null;
    const input = h('input', { class: 'b-input', placeholder: t('netsites.search_placeholder'), value: s.q, maxlength: '64', autocomplete: 'off', spellcheck: 'false' });
    let typing = null;
    input.addEventListener('input', () => {
      clearTimeout(typing);
      typing = setTimeout(() => { s.q = input.value.trim(); loadNetSites(false); }, 300);
    });
    const only = switchBox(t('netsites.public_only'), { checked: s.pub, onchange: (event) => { s.pub = event.currentTarget.checked; loadNetSites(false); } });
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('netsites.title') },
      h('h2', { class: 'bc-h2', text: t('netsites.title') }),
      h('p', { class: 'bc-muted bc-p0', text: t('netsites.lead') }),
      field('site-search', t('common.search'), input), only,
      netSitesList(s));
  }

  // Plugins of this node (docs/09 §12): what is installed and its state, the kill switch (one click and a plain
  // question), switching on again and installing only through the system layer's confirmation.
  function pluginsSection(data, id) {
    const list = Array.isArray(data.plugins) ? data.plugins : [];
    const base = '/api/nodes/' + id + '/';
    const rows = list.map((p) => {
      const state = p.banned ? pill('err', t('plugins.banned')) : (p.off ? pill('neutral', t('plugins.state_off')) : pill('ok', t('plugins.state_on')));
      const off = () => confirmDialog(t('plugins.off_title', { name: p.name }), t('plugins.off_text'), t('plugins.switch_off'), async () => {
        await api('POST', base + 'plugin-off', { plugin: p.id });
        toast('ok', t('plugins.switched_off'));
        refresh();
      });
      const on = () => SYS.confirm({ title: sys('plugins.on_title', { name: p.name }), text: sys('plugins.on_text'), ok: sys('plugins.switch_on'),
        danger: false, path: base + 'plugin-on',
        run: (pass) => api('POST', base + 'plugin-on', { plugin: p.id }, pass).then(() => { toast('ok', t('plugins.switched_on')); refresh(); }) });
      return h('div', { class: 'srv', 'data-plugin': p.id },
        h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: p.name }),
          h('div', { class: 'srv__meta' }, state, chip(t('update.version', { version: p.version })), chip(t('plugins.id', { id: short(p.id) })),
            h('span', { class: 'bc-muted', text: capabilityText(p.capabilities) + ' · ' + t('plugins.limits', { memory: bytesText(p.memory), kv: bytesText(p.kv) }) }))),
        h('div', { class: 'srv__actions' },
          p.off
            ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('plugins.switch_on'), onclick: on })
            : h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('plugins.switch_off'), onclick: off })));
    });
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('plugins.title'), 'data-plugins': String(list.length) },
      h('div', { class: 'bc-row bc-row--between' },
        h('div', { class: 'bc-row' }, h('h2', { class: 'bc-h2 bc-list-title', text: t('plugins.title') }), pill('info', t('plugins.beta'))),
        h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', onclick: () => pluginDialog(id) }, icon('plus'), t('plugins.install'))),
      h('p', { class: 'bc-muted bc-p0', text: t('plugins.beta_text') }),
      list.length ? h('div', { class: 'bc-list' }, rows) : h('p', { class: 'bc-muted bc-p0', text: t('plugins.none') }));
  }

  // The capabilities of a plugin in words.
  function capabilityText(capabilities) {
    const words = { kv: t('plugins.cap_kv'), log: t('plugins.cap_log'), caller: t('plugins.cap_caller') };
    const known = (capabilities || []).filter((c) => Object.prototype.hasOwnProperty.call(words, c)).map((c) => words[c]);
    return known.length ? known.join(', ') : t('plugins.cap_none');
  }

  // Install or update a plugin (docs/09 §12): the paths of its two files, a check that writes nothing, then the system
  // layer's confirmation with what the check found - it installs only the statement checked.
  function pluginDialog(id) {
    const base = '/api/nodes/' + id + '/';
    const manifest = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', maxlength: '1100', placeholder: t('plugins.manifest_example') });
    const wasm = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', maxlength: '1100', placeholder: t('plugins.wasm_example') });
    const out = h('div', { class: 'bc-stack--tight', 'aria-live': 'polite' });
    let checked = null;
    const forget = () => { checked = null; out.replaceChildren(); };
    manifest.addEventListener('input', forget);
    wasm.addEventListener('input', forget);
    const paths = () => ({ manifest: manifest.value, wasm: wasm.value });
    const show = (result) => {
      const p = result.plugin;
      const line = result.previous
        ? t('plugins.checked_update', { name: p.name, old: result.previous.version, version: p.version })
        : t('plugins.checked_new', { name: p.name, version: p.version });
      out.replaceChildren(
        h('p', { class: 'bc-p0' }, pill('ok', t('plugins.check_ok')), ' ', line),
        h('p', { class: 'bc-muted bc-p0', text: capabilityText(p.capabilities) }),
        result.more ? h('p', { class: 'b-hint b-hint--err bc-p0' }, icon('warn'), t('plugins.checked_more')) : null);
    };
    const check = async () => {
      const result = await api('POST', base + 'plugin-check', paths());
      checked = { request: paths(), result };
      show(result);
      return result;
    };
    const checkBtn = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('plugins.check') });
    checkBtn.addEventListener('click', () => act(checkBtn, check));
    const body = [
      field('plugin-manifest', t('plugins.manifest'), manifest, t('plugins.path_hint')),
      field('plugin-wasm', t('plugins.wasm'), wasm),
      h('div', { class: 'bc-row' }, checkBtn), out,
    ];
    const dialog = formDialog(t('plugins.dialog_title'), t('plugins.dialog_lead') + ' ' + t('plugins.beta_text'), body, t('plugins.next'), async () => {
      if (!checked) await check();
      const { request, result } = checked;
      const p = result.plugin;
      const path = base + 'plugin-install';
      const done = await SYS.confirm({
        title: sys('plugins.install_title', { name: p.name }), text: sys('plugins.install_text'), ok: sys('plugins.install_ok'), danger: false, wide: true, path,
        details: [[sys('plugins.detail_version'), result.previous ? result.previous.version + ' → ' + p.version : String(p.version)],
          [sys('plugins.detail_id'), p.id], [sys('plugins.detail_capabilities'), (p.capabilities || []).join(', ') || '–']],
        warn: result.more ? [sys('plugins.more_lead'), sys('plugins.more_text')] : null,
        run: (pass) => api('POST', path, { manifest: request.manifest, wasm: request.wasm, statement: result.statement, allow_new: !!result.more }, pass),
      });
      if (!done) return false;
      toast('ok', t('plugins.installed', { name: p.name, version: p.version }));
      refresh();
      return true;
    }, { wide: true });
    return dialog;
  }

  // Hosting for others (docs/07 §11.6): requests to host the websites of other PCs (accept/decline) and the ones this
  // node hosts for others (leave). Each decision goes through the system layer's confirmation.
  function hostingSection(data, id) {
    const hs = data.hosting;
    if (!hs || (!hs.requests.length && !hs.others.length)) return null;
    const path = '/api/nodes/' + id + '/hosting';
    const who = (o) => t('hosting.owner', { owner: short(o.id), level: typeof o.level === 'number' ? o.level : '–' });
    const decide = (a, action) => {
      const name = a.name || short(a.app);
      const texts = {
        accept: [sys('hosting.accept_title', { name }), sys('hosting.accept_text', { size: bytesText(a.bytes || 0), owner: short(a.owner.id) }), sys('hosting.accept'), t('hosting.accepted')],
        decline: [sys('hosting.decline_title', { name }), sys('hosting.decline_text'), sys('hosting.decline'), t('hosting.declined')],
        leave: [sys('hosting.leave_title', { name }), sys('hosting.leave_text'), sys('hosting.leave'), t('hosting.left')],
      }[action];
      SYS.confirm({ title: texts[0], text: texts[1], ok: texts[2], danger: action !== 'accept', path,
        run: (pass) => api('POST', path, { app: a.app, do: action }, pass).then(() => { toast('ok', texts[3]); refresh(); }) });
    };
    const requests = hs.requests.map((a) => h('div', { class: 'srv', 'data-request': a.app },
      h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: a.name || short(a.app) }),
        h('div', { class: 'srv__meta' }, pill('warn', t('hosting.asked')),
          h('span', { class: 'bc-muted', text: who(a.owner) + ' · ' + t('update.version', { version: a.version }) + ' · '
            + plural(a.files, t('site.files_one'), t('site.files_many')) + ', ' + bytesText(a.bytes) }))),
      h('div', { class: 'srv__actions' },
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('hosting.accept'), onclick: () => decide(a, 'accept') }),
        h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('hosting.decline'), onclick: () => decide(a, 'decline') }))));
    const others = hs.others.map((a) => h('div', { class: 'srv', 'data-hosted-for': a.app },
      h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: a.name || short(a.app) }),
        h('div', { class: 'srv__meta' },
          a.state === 'serving' ? pill('ok', t('update.version', { version: a.version })) : pill('info', t('app.fetching', { version: a.version }), 'spin'),
          h('span', { class: 'bc-muted', text: who(a.owner) }))),
      h('div', { class: 'srv__actions' },
        h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('hosting.leave'), onclick: () => decide(a, 'leave') }))));
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('hosting.title'), 'data-hosting': String(hs.requests.length) },
      hs.requests.length ? h('h2', { class: 'bc-h2', text: t('hosting.title') }) : null,
      hs.requests.length ? h('p', { class: 'bc-muted bc-p0', text: t('hosting.lead') }) : null,
      hs.requests.length ? h('div', { class: 'bc-list' }, requests) : null,
      hs.others.length ? h('h2', { class: 'bc-h2', text: t('hosting.others_title') }) : null,
      hs.others.length ? h('div', { class: 'bc-list' }, others) : null);
  }

  // ---------- Bridge 3 servers (docs/11 §8) ----------

  function bridge3Section(data, id) {
    const b3 = data.bridge3;
    if (!b3) return null;
    const states = { running: ['ok', t('run.ready'), 'live'], waiting: ['warn', t('run.restarting')], failed: ['err', t('run.failed')], stopping: ['info', t('run.stopping'), 'spin'], off: ['neutral', t('run.off'), 'hollow'] };
    const setup = !b3.code_dir
      ? h('p', { class: 'bc-muted bc-p0' }, t('b3.setup'), ' ',
        h('button', { class: 'bc-link-btn', type: 'button', text: t('b3.set_up'), onclick: () => bridge3SettingsDialog(b3) }))
      : h('p', { class: 'bc-muted bc-p0' }, t('b3.folder'), ' ', h('span', { class: 'bc-mono', text: b3.code_dir }),
        b3.check && b3.check.ok ? ' · ' + t('b3.python_found', { python: b3.check.python }) : '',
        b3.check && !b3.check.ok ? h('span', { class: 'bc-err-text', text: ' · ' + b3.check.problem }) : '',
        ' · ', h('button', { class: 'bc-link-btn', type: 'button', text: t('common.change'), onclick: () => bridge3SettingsDialog(b3) }));
    const rows = b3.servers.length ? b3.servers.map((server, index) => {
      const state = states[server.state] || states.off;
      const running = server.state === 'running' || server.state === 'waiting';
      return h('div', { class: 'srv' },
        h('span', { class: 'srv__nr', text: nr(index) }),
        h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: server.name }),
          h('div', { class: 'srv__meta' }, pill(state[0], state[1], state[2]), chip(t('chip.id', { id: server.id })), chip(t('chip.port', { port: server.port })),
            server.last_exit && server.state !== 'running' ? h('span', { class: 'bc-muted', text: server.last_exit }) : null),
          copyField(server.url, t('b3.address_of', { name: server.name }))),
        h('div', { class: 'srv__actions' },
          running
            ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('node.stop'),
              onclick: () => SYS.confirm({ title: sys('b3.stop_title', { name: server.name }), text: sys('b3.stop_text'), ok: sys('node.stop'),
                path: '/api/bridge3/' + server.id + '/stop',
                run: (pass) => api('POST', '/api/bridge3/' + server.id + '/stop', {}, pass).then(() => { toast('ok', t('b3.stopped')); refresh(); }) }) })
            : h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: t('node.start'),
              onclick: (event) => act(event.currentTarget, () => api('POST', '/api/bridge3/' + server.id + '/start', {}), t('b3.starting')).then(refresh) }),
          h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('log.file'), onclick: () => logDialog({ name: server.name }, '/api/bridge3/' + server.id + '/log') }),
          h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('common.delete'), onclick: () => bridge3DeleteDialog(server) })));
    }) : [h('p', { class: 'bc-empty-line', text: t('b3.none') })];
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('b3.title') },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: t('b3.title') }),
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', onclick: () => (b3.code_dir ? bridge3AddDialog(id) : bridge3SettingsDialog(b3)) }, icon('plus'), t('b3.add'))),
      setup, h('div', { class: 'bc-list' }, rows));
  }

  function bridge3SettingsDialog(b3) {
    const dir = h('input', { class: 'b-input b-input--mono', id: 'b3-dir', autocomplete: 'off', spellcheck: 'false', value: b3.code_dir || '', placeholder: 'C:\\Users\\name\\Documents\\Programmieren\\Projekte\\Bridge' });
    const python = h('input', { class: 'b-input b-input--mono', id: 'b3-python', autocomplete: 'off', spellcheck: 'false', value: b3.python || '', placeholder: t('b3.python_auto') });
    const body = [
      field('b3-dir', t('b3.dir'), dir, t('b3.dir_hint')),
      field('b3-python', t('b3.python'), python, t('b3.python_hint'))];
    formDialog(t('b3.settings'), null, body, t('b3.save_check'), async () => {
      const result = await api('POST', '/api/bridge3/settings', { code_dir: dir.value, python: python.value });
      if (result.ok) toast('ok', t('b3.ready'), t('b3.python_found', { python: result.python }));
      else toast('warn', t('b3.saved_but'), result.problem);
      refresh();
      return true;
    });
  }

  function bridge3AddDialog(id) {
    const sid = h('input', { class: 'b-input b-input--mono', id: 'b3-id', autocomplete: 'off', spellcheck: 'false', maxlength: '40', placeholder: t('b3.id_example') });
    const name = h('input', { class: 'b-input', id: 'b3-name', autocomplete: 'off', maxlength: '64', placeholder: t('b3.name_example') });
    const password = h('input', { class: 'b-input', id: 'b3-pw', type: 'password', autocomplete: 'new-password', maxlength: '200' });
    const body = [
      field('b3-name', t('common.name'), name),
      field('b3-id', t('b3.id'), sid, t('b3.id_hint')),
      field('b3-pw', t('b3.password'), password, t('b3.password_hint')),
      h('p', { class: 'bc-muted bc-p0', text: t('b3.add_text') })];
    name.addEventListener('input', () => {
      if (!sid.dataset.touched) sid.value = name.value.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ß/g, 'ss').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
    });
    sid.addEventListener('input', () => { sid.dataset.touched = '1'; });
    formDialog(t('b3.add'), null, body, t('b3.add_button'), async () => {
      const result = await api('POST', '/api/nodes/' + id + '/bridge3-add', { id: sid.value, name: name.value, password: password.value, autostart: true });
      if (result.started) toast('ok', t('b3.started'), result.url);
      else toast('warn', t('b3.not_started'), result.problem || '');
      refresh();
      return true;
    });
  }

  function bridge3DeleteDialog(server) {
    const path = '/api/bridge3/' + server.id + '/delete';
    SYS.confirm({
      title: sys('node.delete_title', { name: server.name }), text: sys('b3.delete_text', { id: server.id }),
      fields: [{ name: 'confirm', label: sys('b3.id'), expect: server.id }], ok: sys('common.delete'), path,
      run: async (pass, values) => {
        await api('POST', path, { confirm: values.confirm }, pass);
        toast('ok', t('common.deleted'));
        refresh();
      },
    });
  }

  // ---------- Public (docs/11 §5) ----------

  function publicSection(data, id) {
    const node = data.node;
    const pub = node.public;
    const summary = data.public || {};
    const owner = node.role === 'owner';
    const title = h('h2', { class: 'bc-h2', text: owner ? t('public.title') : t('public.title_member') });
    if (!pub) {
      const adult = node.net && node.net.adult === 'allowed';
      return h('div', { class: 'bc-stack--tight' }, title,
        h('p', { class: 'bc-text', text: owner ? t('public.lead_owner') : t('public.lead_member') }),
        adult ? h('p', { class: 'bc-muted bc-p0', text: t('wizard.adult_never_public') })
          : h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: owner ? t('public.make') : t('public.make_member'), onclick: () => publicDialog(id, summary, owner) })));
    }
    const base = pub.url + '/';
    const offPath = '/api/nodes/' + id + '/public-off';
    const stop = (title, text) => SYS.confirm({ title, text, ok: sys('node.stop'), path: offPath,
      run: (pass) => api('POST', offPath, {}, pass).then((r) => { if (r && r.warning) toast('warn', t('common.note'), r.warning); refresh(); }) });
    if (!owner) {
      return h('div', { class: 'bc-stack--tight' }, title,
        h('div', { class: 'bc-row' }, pill('ok', t('public.reachable'), 'live')),
        copyField(base, t('public.address_label')),
        h('p', { class: 'bc-muted bc-p0', text: t('public.member_text') }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('public.off_member'),
          onclick: () => stop(sys('public.off_member_title'), sys('public.off_member_text')) })));
    }
    const parts = [title,
      h('div', { class: 'bc-row' }, pub.web ? pill('ok', t('public.web_on'), 'live') : pill('warn', t('public.web_stopped'))),
      copyField(base, t('public.address_label')),
      h('p', { class: 'bc-muted bc-p0' }, h('a', { href: base, target: '_blank', rel: 'noopener noreferrer', text: t('public.open_start') }), ' · ',
        h('a', { href: base.replace(/\/$/, '') + '/status', target: '_blank', rel: 'noopener noreferrer', text: t('public.status') }),
        summary.funnel_port && summary.funnel_port !== 443 ? ' · ' + t('chip.port', { port: summary.funnel_port }) : '')];
    const webPath = '/api/nodes/' + id + '/public-web';
    const web = (on) => SYS.confirm({
      title: on ? sys('public.web_on_title') : sys('public.web_off_title'), text: on ? sys('public.web_on_text') : sys('public.web_off_text'),
      ok: on ? sys('public.web_on_button') : sys('public.web_off'), danger: !on, path: webPath,
      run: (pass) => api('POST', webPath, { on }, pass).then(() => { toast('ok', on ? t('public.web_on_done') : t('public.web_off_done')); refresh(); }) });
    parts.push(h('div', { class: 'bc-row' },
      pub.web
        ? h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('public.web_off'), onclick: () => web(false) })
        : h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('public.web_on_button'), onclick: () => web(true) }),
      h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('public.off'),
        onclick: () => stop(sys('public.off_title'), sys('public.off_text')) })));
    return h('div', { class: 'bc-stack--tight' }, parts);
  }

  // "Make reachable now" next to an option that needs a public https address (docs/11 §19.5): the same function as
  // "Make public"/"Make reachable" (address worked out, Funnel, sealed again). `done(url)` once it worked.
  function reachNowButton(localId, done) {
    const button = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('public.reach_now'), 'data-reach-now': localId });
    button.addEventListener('click', async () => {
      const path = '/api/nodes/' + localId + '/public';
      const confirmed = await SYS.confirm({ title: sys('public.reach_title'), text: sys('public.dialog_member'), warn: sys('public.needs'),
        ok: sys('public.reach_now'), danger: false, wide: true, path, run: (pass) => api('POST', path, {}, pass) });
      if (!confirmed) return;
      const result = confirmed.value;
      toast('ok', t('public.reachable'), result.url + '/');
      button.remove();
      done(result.url);
      refresh();
    });
    return button;
  }

  // ---------- What can my network do? (docs/11 §9) ----------

  function abilitiesSection(data, id) {
    const list = data.abilities;
    if (!list || !list.length) return null;
    const looks = { green: ['ok', t('ability.green')], yellow: ['warn', t('ability.yellow')], red: ['err', t('ability.red')] };
    const rows = list.map((a) => {
      const [kind, text] = looks[a.status] || looks.red;
      return h('div', { class: 'bc-stack--tight', 'data-ability': a.key },
        h('div', { class: 'bc-row bc-row--between' }, h('b', { text: a.name }), pill(kind, text)),
        h('p', { class: 'bc-muted bc-p0', text: t('ability.count', { have: a.have, green: a.green, needs: a.needs }) }),
        a.key === 'storage' && data.node ? h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button',
          text: t('storage.title'), onclick: (event) => storageDialog(data.node, event.currentTarget) })) : null);
    });
    const login = data.login || {};
    const loginNode = login.node ? (data.nodes.find((n) => n.id === login.node) || { id: login.node }) : null;
    const copies = Math.max(0, (login.holders || 0) - (loginNode ? 1 : 0));
    let action;
    if (loginNode) {
      const address = (loginNode.urls || []).find((url) => /^https:\/\//.test(url));
      const where = (loginNode.self ? t('login.this_owner') : t('login.named', { name: loginNode.name || short(loginNode.id) })) + (address ? ' (' + address + ')' : '');
      const count = typeof login.accounts === 'number' ? ' ' + plural(login.accounts, t('login.accounts_one'), t('login.accounts_many')) : '';
      const backup = ' ' + (copies ? plural(copies, t('login.copies_one'), t('login.copies_many')) : t('login.copies_none'));
      action = h('div', { class: 'bc-stack--tight', id: 'login-node' },
        h('p', { class: 'bc-muted bc-p0', text: t('login.node_line', { where }) + backup + count }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('login.change'),
          onclick: () => loginNodeDialog(data, id, loginNode) })));
    } else if (login.takeover) {
      action = h('div', { class: 'bc-stack--tight', id: 'login-node' },
        h('p', { class: 'bc-muted bc-p0', text: t('login.takeover') }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: t('dash.login_keep'),
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/login-on', {}), t('dash.login_kept')).then(refresh) })));
    } else {
      action = h('div', { class: 'bc-stack--tight', id: 'login-node' },
        h('p', { class: 'bc-muted bc-p0', text: t('login.none') }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('login.choose'),
          onclick: () => loginNodeDialog(data, id, null) })));
    }
    return h('div', { class: 'bc-stack--tight', id: 'abilities' }, h('h2', { class: 'bc-h2', text: t('ability.title') }), rows, action);
  }

  // The login node as the last owner dashboard showed it (for the seal dialog: only one, docs/11 §18).
  let dashLogin = { node: null, name: '' };

  // Choose / change the login node (docs/11 §18.4): one node takes every login, at its public address. A node
  // without one stays in the list, greyed, with the reason and - on this PC - "Make reachable now" (docs/11 §19.5).
  function loginNodeDialog(data, ownerId, current) {
    const plain = (url) => typeof url === 'string' && /^https:\/\/[^\s"'<>\\`]+$/.test(url);
    // The owner node's public address also right after "Make public", while it restarts with its new card.
    const https = (n) => (n.urls || []).find(plain) || (n.self && data.login && data.login.public && plain(data.node.public_url) ? data.node.public_url : null);
    const choices = data.nodes.filter((n) => (n.self || (n.standing && typeof n.standing.level === 'number' && n.standing.level >= 1)) && !(n.standing && n.standing.banned))
      .sort((a, b) => (b.self ? 1 : 0) - (a.self ? 1 : 0) || (https(b) ? 1 : 0) - (https(a) ? 1 : 0));
    let chosen = null;
    const radios = choices.map((n) => {
      const now = current && current.id === n.id;
      const address = https(n);
      const hint = now ? t('login.choice_now') : (n.self ? t('login.choice_self') : t('login.choice_level', { level: n.standing.level }));
      const input = h('input', { type: 'radio', name: 'login-node', value: n.id, disabled: now || !address, onchange: () => { chosen = n.id; } });
      const detail = h('span', { class: 'bc-muted bc-mono', text: address ? address + ' · ' + hint : t('login.needs_https') });
      const local = n.local || (n.self ? ownerId : null);
      const fix = address ? null
        : local ? reachNowButton(local, (url) => {
          input.disabled = false;
          input.checked = true;
          chosen = n.id;
          detail.textContent = url + ' · ' + hint;
          row.classList.remove('is-disabled');
        })
          : h('span', { class: 'bc-muted', text: t('login.fix_other') });
      const row = h('div', { class: 'bc-stack--tight' + (address ? '' : ' is-disabled'), 'data-login-choice': n.id },
        h('label', { class: 'b-radio' }, input, h('span', { class: 'b-radio__dot' }),
          h('span', { class: 'bc-stack--tight' }, h('b', { text: n.name || short(n.id) }), detail)),
        fix ? h('div', { class: 'bc-row' }, fix, n.self && local ? h('span', { class: 'bc-muted', text: t('login.fix_self') }) : null) : null);
      return row;
    });
    const understood = checkBox(t('login.understood'), { value: 'ok' });
    const body = [
      h('p', { class: 'bc-muted bc-p0', text: t('login.dialog_lead') }),
      h('div', { class: 'bc-stack--tight', role: 'radiogroup', 'aria-label': t('login.node') }, radios),
      current ? h('div', { class: 'b-banner b-banner--warn', role: 'note' }, icon('warn'), h('span', { class: 'b-banner__text' },
        h('b', { text: t('login.switch_warn') }), ' ', t('login.switch_warn_text'))) : null,
      current ? understood : null];
    formDialog(current ? t('login.switch_title') : t('login.set_title'), null, body, current ? t('login.switch_button') : t('login.set_button'), async () => {
      if (!chosen) throw new Error(t('login.choose_missing'));
      if (current && !understood.querySelector('input').checked) throw new Error(t('login.confirm_missing'));
      const path = '/api/nodes/' + ownerId + '/login-node';
      const node = choices.find((n) => n.id === chosen) || { id: chosen };
      const confirmed = await SYS.confirm({ title: current ? sys('login.switch_title') : sys('login.set_title'),
        text: sys('login.confirm_text', { name: node.name || short(node.id) }), warn: current ? [sys('login.switch_warn'), sys('login.switch_warn_text')] : null,
        details: [[sys('seal.confirm_node'), node.id]], ok: current ? sys('login.switch_button') : sys('login.set_button'), danger: Boolean(current), wide: true, path,
        run: (pass) => api('POST', path, { node: chosen }, pass) });
      if (!confirmed) return false;
      const result = confirmed.value;
      toast('ok', t('login.set_done'), result.address);
      refresh();
      return true;
    }, { wide: true });
  }

  // Mithosten (docs/07 §8a): which nodes of the network serve this website; the owner node always stays a host. A node
  // that cannot (no seal with "Apps (web)") says why and offers "Seal now" (docs/11 §19.5).
  // An address for a member's website (docs/07 §11.6 step 2b-2): a name for the app, signed by the member key.
  function addressDialog(nodeId, s, a) {
    const address = h('input', { class: 'mono', id: 'member-address', maxlength: '40', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: t('site.address_example') });
    const body = [h('div', { class: 'b-field' }, h('label', { for: 'member-address', text: t('common.name') }),
      h('div', { class: 'b-wrap' }, address, s.short ? h('span', { class: 'b-affix', text: '.' + s.short }) : null),
      h('span', { class: 'b-hint', id: 'member-address-hint', text: t('site.address_hint') })),
      h('p', { class: 'bc-muted bc-p0', text: t('msite.address_lead') })];
    formDialog(t('msite.address_title', { name: a.name || short(a.id) }), null, body, t('names.register_button'), async () => {
      setFieldError('member-address', null);
      try {
        const result = await api('POST', '/api/nodes/' + nodeId + '/name-register',
          { name: address.value.trim().toLowerCase(), target: 'app', app: a.id, description: '' });
        toast('ok', t('names.registered'), result.address);
      } catch (error) {
        setFieldError('member-address', error.message);
        return false;
      }
      refresh();
      return true;
    });
  }

  // `member`: the hosts of a website at a member's node - this node stays, the others are the web hosts of the network.
  function hostsDialog(ownerId, data, a, member) {
    const current = a.host_ids || [];
    const boxes = [];
    let dlg = null;
    const order = (n) => (n.self ? 0 : current.includes(n.id) ? 1 : 2);
    const rows = data.nodes.slice().sort((x, y) => order(x) - order(y) || (x.name || x.id).localeCompare(y.name || y.id)).map((n) => {
      const st = n.standing || {};
      const web = !st.banned && typeof st.level === 'number' && st.level >= 1 && (st.services || []).includes('web');
      const now = n.self || current.includes(n.id);
      const box = checkBox(n.name || short(n.id), { value: n.id, checked: now, disabled: n.self || (!web && !now) });
      boxes.push(box);
      const hint = n.self ? (member ? t('hosts.this_node') : t('hosts.owner'))
        : !web ? (now ? t('hosts.no_web_now') : t('hosts.no_web'))
          : (now ? t('hosts.host') : t('hosts.can'));
      const seal = !member && !n.self && !web && !st.banned
        ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('hosts.seal_now'), 'data-seal-now': n.id, onclick: () => {
          if (dlg) dlg.close();
          const services = Array.from(new Set((st.services && st.services.length ? st.services : ['gateway']).concat(['web'])));
          sealDialog(ownerId, { local: n.local, id: n.id, name: n.name, level: typeof st.level === 'number' && st.level >= 1 ? st.level : 2, services, urls: n.urls });
        } }) : null;
      const state = h('span', { class: 'bc-muted', 'data-host-state': n.id });
      return h('div', { class: 'bc-row bc-row--between', 'data-host': n.id }, box, h('span', { class: 'bc-row' }, h('span', { class: 'bc-muted', text: hint }), state, seal));
    });
    const body = [h('div', { class: 'bc-stack--tight' }, rows),
      h('p', { class: 'bc-muted bc-p0', text: member ? t('hosts.hint_member') : t('hosts.hint') }),
      h('p', { class: 'bc-muted bc-p0', text: t('hosts.consent') })];
    // What each chosen host does with it now (docs/07 §11.6) - asked by the owner node, filled in when it answers.
    const stateText = {
      serving: () => t('hosts.state_serving'), fetching: () => t('hosts.state_fetching'), asked: () => t('hosts.state_asked'),
      declined: () => t('hosts.state_declined'), none: () => t('hosts.state_none'), unreachable: () => t('hosts.state_unreachable'),
      no_web: () => t('hosts.state_no_web'),
    };
    api('POST', '/api/nodes/' + ownerId + '/app-host-states', { app: a.id }).then((result) => {
      (result.hosts || []).forEach((entry) => {
        const slot = rows.map((row) => row.querySelector('[data-host-state]')).find((el) => el && el.getAttribute('data-host-state') === entry.id);
        if (slot && stateText[entry.state]) slot.textContent = '· ' + stateText[entry.state]();
      });
    }).catch(() => {});
    dlg = formDialog(t('hosts.title', { name: a.name || short(a.id) }), t('hosts.lead'), body, t('common.save'), async () => {
      const hosts = boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => i.value);
      const result = await api('POST', '/api/nodes/' + ownerId + '/app-hosts', { app: a.id, hosts });
      toast('ok', result.changed ? t('hosts.saved') : t('common.unchanged'),
        result.changed ? t('hosts.saved_text', { version: result.version }) : null);
      refresh();
      return true;
    }, { wide: true });
  }

  // Owner backup (docs/12 §10): when it was last saved, on how many hosts; "Back up now".
  function backupSection(data, id) {
    const b = data.backup;
    if (!b) return null;
    const when = b.at ? new Date(b.at).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' }) : null;
    const text = when
      ? t('backup.done', { when, hosts: plural(b.hosts || 1, t('chip.hosts_one'), t('chip.hosts_many')) })
      : t('backup.none');
    const now = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('backup.now') });
    now.addEventListener('click', () => act(now, () => api('POST', '/api/nodes/' + id + '/backup', {}), t('backup.now_done')).then(refresh));
    return h('div', { class: 'bc-stack--tight', id: 'backup' },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: t('backup.title') }), when ? pill('ok', t('backup.saved')) : pill('warn', t('backup.open'))),
      h('p', { class: 'bc-muted bc-p0', text }),
      b.error ? h('p', { class: 'bc-muted bc-p0', text: t('backup.error', { error: b.error }) }) : null,
      h('div', { class: 'bc-row' }, now));
  }

  // Files in the network (docs/09 §4b): a file of this PC goes encrypted onto the storage nodes; Save brings it back
  // into Downloads, Check probes every piece, Repair moves lost ones, Remove forgets it (system layer).
  function fileLevelName(l) {
    const names = { '6+4': t('files.level_strong'), '4+2': t('files.level_good'), '2+1': t('files.level_small'),
      '1+1': t('files.level_two'), '1+0': t('files.level_one') };
    return names[l.k + '+' + l.m] || l.k + '+' + l.m;
  }

  function filesSection(data, id) {
    const f = data.files;
    if (!f) return null;
    const base = '/api/nodes/' + id + '/';
    const when = (ms) => new Date(ms).toLocaleDateString('en-GB', { dateStyle: 'medium' });
    const button = (label, kind, onclick) => h('button', { class: 'b-btn b-btn--' + kind + ' b-btn--sm', type: 'button', text: label, onclick });
    const rows = f.files.map((file) => {
      const meta = file.damaged ? [pill('err', t('files.damaged_pill'))]
        : [chip(fileLevelName(file)), h('span', { class: 'bc-muted', text: bytesText(file.size) + ' · ' + t('files.stored_on', { when: when(file.created) }) })];
      if (file.error) meta.push(h('span', { class: 'b-hint b-hint--err', text: file.error }));
      const save = (event) => act(event.currentTarget, () => api('POST', base + 'file-save', { file: file.id }))
        .then((result) => { if (result) toast('ok', t('files.saved'), result.path); });
      const check = (event) => act(event.currentTarget, () => api('POST', base + 'file-check', { file: file.id })).then((result) => {
        if (!result) return;
        if (result.ok === result.all) toast('ok', t('files.check_ok', { all: result.all }));
        else toast('warn', t('files.check_some', { ok: result.ok, all: result.all }), result.readable ? t('files.check_repair') : t('files.check_lost'));
        refresh();
      });
      const repair = (event) => act(event.currentTarget, () => api('POST', base + 'file-repair', { file: file.id })).then((result) => {
        if (result) { toast('ok', result.moved ? t('files.repaired', { n: result.moved }) : t('files.nothing_to_repair')); refresh(); }
      });
      const remove = () => SYS.confirm({ title: sys('files.remove_title', { name: file.name }), text: sys('files.remove_text'),
        ok: sys('files.remove'), path: base + 'file-remove',
        run: (pass) => api('POST', base + 'file-remove', { file: file.id }, pass).then(() => { toast('ok', t('files.removed')); refresh(); }) });
      const actions = file.damaged ? [button(t('files.remove'), 'ghost', remove)]
        : [button(t('files.save'), 'secondary', save), button(t('files.check'), 'ghost', check), button(t('files.repair'), 'ghost', repair),
          button(t('files.remove'), 'ghost', remove)];
      return h('div', { class: 'srv', 'data-file': file.id },
        h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: file.name }), h('div', { class: 'srv__meta' }, meta)),
        h('div', { class: 'srv__actions' }, actions));
    });
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('files.title'), id: 'files' },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2 bc-list-title', text: t('files.title') }),
        h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', disabled: !f.computers, onclick: () => storeFileDialog(id, f) }, icon('plus'), t('files.store'))),
      h('p', { class: 'bc-muted bc-p0', text: f.computers ? t('files.lead', { n: f.computers }) : t('files.no_storage') }),
      rows.length ? h('div', { class: 'bc-list' }, rows) : h('p', { class: 'bc-muted bc-p0', text: t('files.none') }));
  }

  function storeFileDialog(id, f) {
    const path = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', placeholder: t('files.path_example') });
    const best = f.levels.find((l) => l.ok);
    const level = h('select', { class: 'b-input', id: 'file-level' }, f.levels.map((l) => h('option', {
      value: l.k + '+' + l.m, disabled: !l.ok, selected: l === best,
      text: fileLevelName(l) + ' – ' + (l.ok
        ? (l.m ? t('files.level_text', { needs: l.needs, fail: l.m }) : t('files.level_one_text'))
        : t('files.level_needs', { needs: l.needs, have: f.computers })),
    })));
    const warn = h('p', { class: 'b-hint b-hint--err bc-p0', text: t('files.one_copy_warn') });
    const sync = () => { warn.hidden = level.value !== '1+0'; };
    level.addEventListener('change', sync);
    sync();
    const body = [
      field('file-path', t('files.path'), path, t('files.path_hint', { max: bytesText(f.max_bytes) })),
      h('div', { class: 'b-field' }, h('label', { for: 'file-level', text: t('files.level') }), h('div', { class: 'b-selectwrap' }, level, icon('chevron'))),
      warn,
      h('p', { class: 'bc-muted bc-p0', text: t('files.store_note') }),
    ];
    formDialog(t('files.store_title'), t('files.store_lead'), body, t('files.store_button'), async () => {
      setFieldError('file-path', null);
      const [k, m] = level.value.split('+').map(Number);
      const result = await api('POST', '/api/nodes/' + id + '/file-store', { path: path.value, k, m });
      toast('ok', t('files.stored'), result.file.name);
      refresh();
      return true;
    }, { wide: true });
  }

  // The Bridge PIN of the admin key (docs/11 §27): set, change, remove, forgotten (24 words), lock now, lock after.
  // Every PIN and the words go only into the system layer.
  function pinSection(data, id) {
    const p = data.pin;
    if (!p) return null;
    const base = '/api/nodes/' + id + '/';
    const done = (title) => { toast('ok', title); refresh(); };
    const button = (label, kind, onclick) => h('button', { class: 'b-btn b-btn--' + kind + ' b-btn--sm', type: 'button', text: label, onclick });
    const setPin = () => SYS.confirm({
      title: p.set ? sys('pin.change_title') : sys('pin.set_title'), text: p.set ? sys('pin.change_text') : sys('pin.set_text'),
      warn: p.set ? null : [sys('pin.set_warn'), sys('pin.set_warn_text')],
      fields: [
        p.set ? { name: 'old', label: sys('pin.old'), secret: true } : null,
        { name: 'pin', label: sys('pin.new'), hint: sys('pin.rules'), secret: true },
        { name: 'again', label: sys('pin.again'), secret: true }].filter(Boolean),
      ok: p.set ? sys('pin.change') : sys('pin.set'), danger: false,
      run: async (_, values) => {
        if (values.pin !== values.again) throw new Error(t('pin.mismatch'));
        await api('POST', base + 'pin-set', { pin: values.pin, old: values.old || '' });
        done(p.set ? t('pin.changed') : t('pin.set_done'));
      },
    });
    const removePin = () => SYS.confirm({
      title: sys('pin.remove_title'), text: sys('pin.remove_text'),
      fields: [{ name: 'pin', label: sys('pin.field'), secret: true }],
      ok: sys('pin.remove'), path: base + 'pin-remove',
      run: async (pass, values) => { await api('POST', base + 'pin-remove', { pin: values.pin }, pass); done(t('pin.removed')); },
    });
    const forgotPin = () => SYS.confirm({
      title: sys('pin.forgot_title'), text: sys('pin.forgot_text'),
      fields: [
        { name: 'words', label: sys('wizard.words_aria'), hint: sys('restore.words_hint'), placeholder: sys('restore.words_example'), multiline: true },
        { name: 'pin', label: sys('pin.new'), hint: sys('pin.rules'), secret: true },
        { name: 'again', label: sys('pin.again'), secret: true }],
      ok: sys('pin.forgot_button'), danger: false, wide: true, path: base + 'pin-forgot',
      run: async (pass, values) => {
        if (values.pin !== values.again) throw new Error(t('pin.mismatch'));
        await api('POST', base + 'pin-forgot', { words: values.words, pin: values.pin }, pass);
        done(t('pin.changed'));
      },
    });
    const lockNow = (event) => act(event.currentTarget, () => api('POST', base + 'pin-lock', {}), t('pin.locked_now')).then(refresh);
    const unlockNow = () => pinPrompt(id).then((ok) => { if (ok) refresh(); });
    const minutes = h('select', { class: 'b-input', id: 'pin-minutes' },
      (p.choices || []).map((m) => h('option', { value: String(m), selected: m === p.minutes, text: m < 60 ? t('pin.minutes_n', { n: m }) : t('pin.hours_n', { n: m / 60 }) })));
    minutes.addEventListener('change', () => api('POST', '/api/pin/minutes', { minutes: Number(minutes.value) })
      .then(() => toast('ok', t('common.saved'))).catch((error) => toast('err', t('common.failed'), error.message)));
    const state = !p.set ? pill('warn', t('pin.none')) : p.unlocked ? pill('ok', t('pin.unlocked')) : pill('neutral', t('pin.locked_pill'));
    const lines = [];
    if (!p.set) lines.push(h('p', { class: 'bc-muted bc-p0', text: t('pin.none_text') }));
    else if (p.unlocked) lines.push(h('p', { class: 'bc-muted bc-p0', text: t('pin.unlocked_text', { minutes: Math.max(1, p.until || 0) }) }));
    else lines.push(h('p', { class: 'bc-muted bc-p0', text: t('pin.locked_text') }));
    if (p.wait) lines.push(h('p', { class: 'bc-muted bc-p0', text: t('pin.wait_text', { seconds: p.wait }) }));
    const actions = !p.set ? [button(t('pin.set'), 'secondary', setPin)]
      : [p.unlocked ? button(t('pin.lock_now'), 'secondary', lockNow) : button(t('pin.unlock'), 'primary', unlockNow),
        button(t('pin.change'), 'ghost', setPin), button(t('pin.forgot'), 'ghost', forgotPin), button(t('pin.remove'), 'ghost', removePin)];
    return h('div', { class: 'bc-stack--tight', id: 'pin' },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: t('pin.title') }), state),
      lines,
      h('div', { class: 'bc-row' }, actions),
      p.set ? h('div', { class: 'b-field' }, h('label', { for: 'pin-minutes', text: t('pin.lock_after') }), h('div', { class: 'b-selectwrap' }, minutes, icon('chevron'))) : null);
  }

  // The 24 words are typed only into the system layer (docs/14 §6.1) - no design sees or styles that field.
  function restoreDialog() {
    const path = '/api/restore';
    SYS.confirm({
      title: sys('home.restore'), text: sys('restore.lead'), warn: [sys('restore.warn'), sys('restore.warn_text')],
      fields: [
        { name: 'words', label: sys('wizard.words_aria'), hint: sys('restore.words_hint'), placeholder: sys('restore.words_example'), multiline: true },
        { name: 'address', label: sys('restore.address'), hint: sys('restore.address_hint'), placeholder: sys('restore.address_example') }],
      ok: sys('restore.button'), danger: false, wide: true, path,
      run: async (pass, values) => {
        const result = await api('POST', path, { words: values.words, address: values.address }, pass);
        toast('ok', t('restore.done'), t('restore.done_text'));
        location.hash = '#/netz/' + result.node;
      },
    });
  }

  function deleteSiteDialog(ownerId, a) {
    const name = a.name || short(a.id);
    const path = '/api/nodes/' + ownerId + '/site-delete';
    SYS.confirm({ title: sys('site.delete_title', { name }),
      text: a.address ? sys('site.delete_text_address', { address: a.address }) : sys('site.delete_text'),
      ok: sys('site.delete_button'), path,
      run: (pass) => api('POST', path, { app: a.id }, pass).then(() => { toast('ok', t('common.deleted'), t('site.deleted', { name })); refresh(); }) });
  }

  // "Make public" (owner node) / "Make reachable" (a member's node): the address shown first (docs/11 §19.1); the port
  // is chosen by itself, "Advanced" lets you pick one while no network of this PC is public yet.
  function publicDialog(id, summary, owner) {
    const ports = summary.ports || [443, 8443, 10000];
    const select = h('select', { class: 'b-input', id: 'pub-port', 'aria-label': t('common.port') },
      h('option', { value: '', text: t('public.port_auto'), selected: true }),
      ports.map((port) => h('option', { value: String(port), text: port === 443 ? t('public.port_443') : String(port) })));
    const portField = summary.funnel_on ? null : field('pub-port', t('public.port'), h('div', { class: 'b-selectwrap' }, select, icon('chevron')),
      t('public.port_hint'));
    const block = tailscaleBlock('pub', {
      on: true,
      ownUrl: false,
      advanced: portField,
      body: () => ({ node: id }),
      port: () => (summary.funnel_on || !select.value ? null : Number(select.value)),
    });
    select.addEventListener('change', () => block.refresh());
    const body = [
      h('p', { class: 'bc-text', text: owner ? t('public.dialog_owner') : t('public.dialog_member') }),
      h('p', { class: 'bc-muted bc-p0', text: t('public.needs') }),
      block.nodes];
    const label = owner ? t('public.make') : t('public.make_member');
    formDialog(label, null, body, label, async () => {
      const port = summary.funnel_on || !select.value ? null : Number(select.value);
      const path = '/api/nodes/' + id + '/public';
      const confirmed = await SYS.confirm({ title: owner ? sys('public.confirm_owner') : sys('public.confirm_member'),
        text: owner ? sys('public.dialog_owner') : sys('public.dialog_member'), details: [[sys('public.port'), port || t('public.port_auto')]],
        ok: owner ? sys('public.make') : sys('public.make_member'), danger: false, wide: true, path,
        run: (pass) => api('POST', path, { funnel_port: port }, pass) });
      if (!confirmed) return false;
      const result = confirmed.value;
      toast('ok', owner ? t('public.title') : t('public.reachable'), result.url + '/' + (result.sealed ? '' : ' ' + t('public.send_card')));
      refresh();
      return true;
    });
  }

  function sealDialog(ownerId, target) {
    const local = target && target.local;
    const ausweis = h('textarea', { class: 'b-input bc-textarea', placeholder: 'bridge4://node?card=…', autocomplete: 'off', spellcheck: 'false' });
    const confirm = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', value: local ? target.id : '' });
    let level = target && target.level ? target.level : 2;
    const levels = h('div', { class: 'b-seg b-seg--sm', role: 'radiogroup', 'aria-label': t('seal.level') },
      [1, 2, 3].map((n) => h('label', {}, h('input', { type: 'radio', name: 'seal-level', value: String(n), checked: n === level, onchange: () => { level = n; } }), h('span', { text: t('dash.level', { level: n }) }))));
    const given = target && target.services ? target.services : ['gateway'];
    const serviceList = [['gateway', t('service.gateway')], ['web', t('service.web')], ['storage', t('service.storage')], ['login', t('service.login')], ['compute', t('service.compute')], ['watch', t('service.watch')], ['witness', t('service.witness')], ['log', t('service.log')]];
    // The one login node (docs/11 §18): while another node is it, the box is off.
    const loginElsewhere = dashLogin.node && !(target && target.id === dashLogin.node);
    // ... and it needs a public https address (the passkeys live there) - known for nodes of the dashboard.
    const noAddress = target && Array.isArray(target.urls) && !target.urls.some((url) => /^https:\/\//.test(url));
    let why = null;
    const boxes = serviceList.map(([value, label]) => {
      const taken = value === 'login' && (loginElsewhere || noAddress);
      const box = checkBox(label, { value, checked: !taken && given.includes(value), disabled: taken });
      if (value === 'login') {
        box.querySelector('input').addEventListener('change', (event) => {
          if (!event.target.checked) return;
          level = 3; // only trusted nodes
          levels.querySelectorAll('input').forEach((input) => { input.checked = input.value === '3'; });
        });
        if (taken) {
          // Why it is greyed - and, for a node of this PC without an address, the fix right here (docs/11 §19.5).
          const text = loginElsewhere ? t('seal.login_elsewhere', { name: dashLogin.name }) : t('seal.login_needs_https');
          why = h('div', { class: 'bc-row', 'data-login-why': '' }, h('span', { class: 'bc-muted', text }),
            !loginElsewhere && local ? reachNowButton(local, () => {
              box.querySelector('input').disabled = false;
              why.remove();
            }) : null,
            !loginElsewhere && !local ? h('span', { class: 'bc-muted', text: t('seal.fix_other') }) : null);
        }
      }
      return box;
    });
    const body = [];
    if (local) {
      body.push(h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('seal.local') }), h('span', { class: 'bc-text', text: target.name || t('node.node') })));
      body.push(field('seal-confirm', t('seal.local_id'), confirm, t('seal.local_id_hint')));
    } else {
      body.push(field('seal-ausweis', t('seal.card'), ausweis, t('seal.card_hint')));
      body.push(field('seal-confirm', t('seal.confirm'), confirm, t('seal.confirm_hint')));
    }
    body.push(h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('seal.level') }), levels));
    body.push(h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('seal.services') }), h('div', { class: 'bc-checks' }, boxes), why));
    formDialog(target && target.level ? t('seal.again') : t('seal.title'), t('seal.lead'), body, t('seal.button'), async () => {
      const services = boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => i.value);
      const request = { confirm: confirm.value.trim(), level, services };
      if (local) request.local = target.local; else request.ausweis = ausweis.value.trim();
      if (services.includes('login') && level !== 3) throw new Error(t('seal.login_level'));
      const path = '/api/nodes/' + ownerId + '/seal';
      const confirmed = await SYS.confirm({ title: sys('seal.confirm_title'),
        details: [[sys('seal.confirm_node'), (target && target.name) ? target.name + ' · ' + request.confirm : request.confirm],
          [sys('seal.level'), String(level)],
          [sys('seal.services'), services.map((value) => (serviceList.find(([id]) => id === value) || [value, value])[1]).join(', ') || '–']],
        ok: sys('seal.button'), danger: false, path, run: (pass) => api('POST', path, request, pass) });
      if (!confirmed) return false;
      toast('ok', t('seal.done'), t('dash.level', { level }) + (services.length ? ' · ' + services.join(', ') : ''));
      refresh();
      return true;
    }, { wide: true });
  }

  function banDialog(ownerId, subject, name, isApp) {
    const days = h('input', { class: 'b-input b-input--mono', inputmode: 'numeric', value: '30' });
    const reason = h('input', { class: 'b-input', maxlength: '200', autocomplete: 'off', placeholder: t('common.optional') });
    const body = [h('p', { class: 'bc-text', text: isApp ? t('ban.app_text') : t('ban.member_text') }),
      h('div', { class: 'bc-fieldrow' }, field('ban-days', t('ban.days'), days), field('ban-reason', t('ban.reason'), reason))];
    const dlg = formDialog(t('ban.title', { name }), null, body, t('ban.button'), async () => {
      const path = '/api/nodes/' + ownerId + '/ban';
      const request = { subject, days: Number(days.value.trim()), reason: reason.value.trim() };
      const confirmed = await SYS.confirm({ title: sys('ban.title', { name }), text: isApp ? sys('ban.app_text') : sys('ban.member_text'),
        details: [[sys('seal.confirm_node'), subject], [sys('ban.confirm_days'), days.value.trim()], [sys('ban.reason'), request.reason]],
        ok: sys('ban.button'), path, run: (pass) => api('POST', path, request, pass) });
      if (!confirmed) return false;
      toast('ok', t('ban.banned'));
      refresh();
      return true;
    });
    dlg.ok.className = 'b-btn b-btn--danger-solid';
  }

  function qrDialog(link) {
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'qr-title' },
      h('h3', { id: 'qr-title', text: t('dash.qr_title') }),
      h('p', { text: t('dash.qr_text') }),
      qrBox(link.qr), copyField(link.link, t('join.link')),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--primary', type: 'button', text: t('common.close'), onclick: () => close() }))));
  }

  // ---------- Names, reports, report channel (owner dashboard, docs/08 §12) ----------

  const KIND_TEXT = { app: t('kind.app'), node: t('node.node'), member: t('dash.member') };
  const days = (ms) => Math.max(0, Math.round(ms / 86400000));

  function namesSection(data, ownerId) {
    const names = data.names;
    const net = data.net;
    const rows = names.list.length ? names.list.map((n, index) => {
      const meta = [pill(n.resolves ? 'ok' : 'warn', n.resolves ? t('names.valid') : t('names.unresolved')), chip(KIND_TEXT[n.kind] || n.kind)];
      if (n.category === 'adult') meta.push(pill('warn', '18+'));
      if (n.owner_level !== null && n.owner_level !== undefined) meta.push(chip(t('names.owner_level', { level: n.owner_level })));
      meta.push(chip(plural(days(n.expires - Date.now()), t('names.days_left_one'), t('names.days_left_many'))));
      return h('div', { class: 'srv bc-name-row', 'data-name': n.name },
        h('span', { class: 'srv__nr', text: nr(index) }),
        h('div', { class: 'srv__body' },
          h('span', { class: 'srv__name bc-name', text: n.address }),
          h('div', { class: 'srv__meta' }, meta),
          n.description ? h('p', { class: 'bc-text bc-p0', text: n.description }) : null,
          n.why ? h('p', { class: 'bc-muted bc-p0', text: t('names.why', { why: n.why }) }) : null),
        h('div', { class: 'srv__actions' },
          h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('names.revoke'), onclick: () => revokeNameDialog(ownerId, n) })));
    }) : [h('p', { class: 'bc-empty-line', text: t('names.none', { short: net.short || t('wizard.short_example') }) })];
    if (names.more) rows.push(h('p', { class: 'bc-muted bc-p0', text: t('names.shown', { shown: names.list.length, total: names.total }) }));
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('dash.names') },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: t('dash.names') }),
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', onclick: () => nameDialog(ownerId, data) }, icon('plus'), t('names.register'))),
      h('div', { class: 'bc-list' }, rows));
  }

  function startmenuDialog(windows) {
    const text = windows ? t('startmenu.text_windows') : t('startmenu.text');
    confirmDialog(t('startmenu.title'), text, t('startmenu.button'), async () => {
      const result = await api('POST', '/api/startmenu', {});
      toast('ok', t('startmenu.done'), result.renamed_old ? t('startmenu.renamed') : t('startmenu.search'));
      refresh();
      return true;
    }, false);
  }

  // ---------- Upload a website (docs/07 §8a) ----------

  function bytesText(bytes) {
    if (bytes < 1024) return t('size.bytes', { count: bytes });
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / 1024 / 1024).toFixed(1) + ' MB';
  }

  function siteDialog(ownerId, data, appKey) {
    const net = data.net;
    const folder = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', placeholder: t('site.folder_example') });
    const checkBtn = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('site.check') });
    const checkOut = h('div', { class: 'bc-stack--tight', 'aria-live': 'polite' });
    const name = h('input', { class: 'b-input', maxlength: '64', autocomplete: 'off', placeholder: t('site.name_example'), value: appKey ? appKey.name : '' });
    const entry = h('input', { class: 'b-input b-input--mono', maxlength: '200', autocomplete: 'off', spellcheck: 'false', value: 'index.html' });
    const description = h('input', { class: 'b-input', maxlength: '500', autocomplete: 'off', placeholder: t('site.description_example') });
    const address = h('input', { class: 'mono', id: 'site-address', maxlength: '40', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: t('site.address_example') });
    const addressField = h('div', { class: 'b-field' }, h('label', { for: 'site-address', text: t('site.address') }),
      h('div', { class: 'b-wrap' }, address, net.short ? h('span', { class: 'b-affix', text: '.' + net.short }) : null),
      h('span', { class: 'b-hint', id: 'site-address-hint', text: t('site.address_hint') }));
    let suggested = '';
    name.addEventListener('input', () => {
      const next = name.value.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ß/g, 'ss')
        .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
      if (address.value === suggested) address.value = next;
      suggested = next;
    });
    const request = () => ({ folder: folder.value, entry: entry.value.trim() || 'index.html' });
    const showCheck = (result) => {
      const lines = [h('p', { class: 'bc-p0' }, pill(result.ok ? 'ok' : 'err', result.ok ? t('site.check_ok') : t('site.check_bad')), ' ',
        plural(result.files, t('site.files_one'), t('site.files_many')) + ', ' + bytesText(result.bytes))];
      result.problems.forEach((problem) => lines.push(h('p', { class: 'b-hint b-hint--err bc-p0' }, icon('err'), problem)));
      checkOut.replaceChildren(...lines);
    };
    checkBtn.addEventListener('click', async () => {
      setFieldError('site-folder', null);
      const result = await act(checkBtn, () => api('POST', '/api/nodes/' + ownerId + '/site-check', request()));
      if (result) showCheck(result);
    });
    const body = [
      field('site-folder', t('site.folder'), folder, t('site.folder_hint')),
      h('div', { class: 'bc-row' }, checkBtn), checkOut,
      appKey ? h('p', { class: 'bc-muted bc-p0', text: t('site.new_version_of', { name: appKey.name }) }) : field('site-name', t('site.name'), name),
      field('site-entry', t('site.entry'), entry, t('site.entry_hint')),
      field('site-description', t('site.description'), description),
      appKey ? null : addressField,
      h('p', { class: 'bc-muted bc-p0', text: data.member ? t('msite.upload_text') : t('site.upload_text') }),
    ];
    formDialog(appKey ? t('site.upload_version') : t('site.upload'), null, body, t('site.upload_button'), async () => {
      setFieldError('site-folder', null);
      setFieldError('site-name', null);
      setFieldError('site-address', null);
      const payload = Object.assign(request(), { description: description.value.trim() });
      if (appKey) payload.app = appKey.id;
      else Object.assign(payload, { name: name.value.trim(), address: address.value.trim().toLowerCase() });
      let result;
      try {
        result = await api('POST', '/api/nodes/' + ownerId + '/site-publish', payload);
      } catch (error) {
        const message = error.message || '';
        if (/^Address/.test(message)) setFieldError('site-address', message);
        else if (/^Name of the website/.test(message)) setFieldError('site-name', message);
        else setFieldError('site-folder', message);
        return false;
      }
      refresh();
      siteDone(ownerId, result);
      return true;
    }, { wide: true });
  }

  function siteDone(ownerId, result) {
    const facts = { version: result.version, files: plural(result.files, t('site.files_one'), t('site.files_many')), size: bytesText(result.bytes) };
    const lines = [h('p', { text: result.active ? t('site.done_active', facts) : t('site.done_fetching', facts) })];
    if (result.resealed) lines.push(h('p', { class: 'bc-muted', text: t('site.done_resealed') }));
    let close = () => {};
    if (result.address) lines.push(h('p', {}, t('site.done_address'), ' ', h('a', { href: '#/browser/' + ownerId + '/' + result.address, text: result.address, onclick: () => close() })));
    if (result.address_error) lines.push(h('p', { class: 'b-hint b-hint--err' }, icon('err'), t('site.done_address_error', { error: result.address_error })));
    if (result.view) lines.push(h('div', { class: 'bc-stack--tight' }, h('p', { class: 'bc-p0', text: t('site.done_view') }), copyField(result.view, t('site.view_label'))));
    const ok = h('button', { class: 'b-btn b-btn--primary', type: 'button', text: t('common.done') });
    const view = result.view ? h('a', { class: 'b-btn b-btn--secondary', href: result.view, target: '_blank', rel: 'noopener noreferrer' }, icon('external'), t('app.view')) : null;
    const dialog = h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'site-done-title' },
      h('h3', { id: 'site-done-title', text: result.new ? t('site.online') : t('site.version_online') }), ...lines,
      h('div', { class: 'b-dialog__btns' }, view, ok));
    close = openDialog(dialog);
    ok.addEventListener('click', () => close());
  }

  // ---------- Website from a template (docs/13) ----------

  let templateCache = null;
  async function templateList() {
    if (!templateCache) templateCache = await api('GET', '/api/templates');
    return templateCache;
  }

  async function templateChooser(ownerId, data, button) {
    const list = await act(button, () => templateList());
    if (!list) return;
    let close = () => {};
    const rows = list.templates.map((tpl, index) => h('a', { class: 'area bc-tpl', href: '#', role: 'button', 'data-template': tpl.id,
      onclick: (event) => { event.preventDefault(); close(); templateDialog(ownerId, data, list, tpl, null, null); } },
      h('span', { class: 'area__nr', text: nr(index) }),
      h('span', { class: 'bc-tpl__body' }, h('span', { class: 'area__name bc-tpl__name', text: tpl.name }),
        h('span', { class: 'bc-tpl__text', text: tpl.description })),
      tpl.records ? chip(t('template.records')) : null, h('span', { class: 'area__go' }, icon('arrow'))));
    const dialog = h('div', { class: 'b-dialog bc-dialog-wide', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'tpl-title' },
      h('h3', { id: 'tpl-title', text: t('template.title') }),
      h('p', { class: 'bc-muted bc-p0', text: t('template.lead') }),
      h('div', { class: 'bc-tpls' }, rows),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.cancel'), onclick: () => close() })));
    close = openDialog(dialog);
  }

  async function templateEdit(ownerId, data, appKey, button) {
    const both = await act(button, async () => [await templateList(),
      await api('POST', '/api/nodes/' + ownerId + '/template-load', { app: appKey.id })]);
    if (!both) return;
    const [list, saved] = both;
    const template = list.templates.find((entry) => entry.id === saved.template);
    if (!template) { toast('err', t('template.missing'), t('template.missing_text')); return; }
    templateDialog(ownerId, data, list, template, appKey, saved);
  }

  function templateInput(f, id, value) {
    const shown = value === undefined || value === null ? '' : value;
    if (f.type === 'switch') return h('input', { type: 'checkbox', id, checked: shown === true });
    if (f.type === 'area' || f.type === 'list') {
      return h('textarea', { class: 'b-input bc-tpl-area', id, rows: f.type === 'list' ? 4 : 3, maxlength: f.type === 'area' ? f.max : null,
        value: Array.isArray(shown) ? shown.join('\n') : String(shown), spellcheck: f.line === 'link' ? 'false' : null });
    }
    if (f.type === 'choice') {
      return h('select', { class: 'b-input', id }, f.options.map((o) => h('option', { value: o.value, text: o.label, selected: o.value === shown ? true : null })));
    }
    const attrs = { class: 'b-input', id, autocomplete: 'off', value: String(shown) };
    if (f.type === 'text') attrs.maxlength = f.max;
    if (f.type === 'date') attrs.type = 'date';
    if (f.type === 'time') attrs.type = 'time';
    if (f.type === 'link') Object.assign(attrs, { type: 'url', placeholder: 'https://…', spellcheck: 'false', class: 'b-input b-input--mono' });
    return h('input', attrs);
  }

  function templateDialog(ownerId, data, list, template, appKey, saved) {
    const net = data.net;
    const values = saved ? saved.settings || {} : {};
    const inputs = {};
    const fieldEls = template.fields.map((f) => {
      const id = 'tpl-' + f.key;
      const value = Object.prototype.hasOwnProperty.call(values, f.key) ? values[f.key] : f.default;
      const input = templateInput(f, id, value);
      inputs[f.key] = input;
      const hint = f.hint || (f.type === 'list' ? t('template.list_hint', { max: f.max }) : '');
      if (f.type === 'switch') {
        const box = h('label', { class: 'b-switch' }, input, h('span', { class: 'b-switch__track' }, h('span', { class: 'b-switch__knob' })), f.label);
        return h('div', { class: 'b-field' }, box, h('span', { class: 'b-hint', id: id + '-hint', text: hint, hidden: hint ? null : true }));
      }
      if (f.type === 'choice') {
        const wrap = field(id, f.label, input, hint);
        input.replaceWith(h('div', { class: 'b-selectwrap' }, input, icon('chevron')));
        return wrap;
      }
      return field(id, f.required ? f.label : t('template.optional', { label: f.label }), input, hint);
    });
    let design = saved && list.designs.some((d) => d.id === saved.design) ? saved.design : list.designs[0].id;
    const designs = h('div', { class: 'bc-designs', role: 'radiogroup', 'aria-labelledby': 'tpl-design-label' }, list.designs.map((d) => {
      const radio = h('input', { type: 'radio', name: 'tpl-design', value: d.id, checked: d.id === design, onchange: () => { design = d.id; } });
      const [bg, card, fg, accent] = d.preview;
      const swatch = h('span', { class: 'bc-design__swatch', 'aria-hidden': 'true' });
      swatch.style.background = bg;
      const inner = h('span', { class: 'bc-design__card' });
      inner.style.background = card;
      inner.style.borderColor = accent;
      const line = h('span', { class: 'bc-design__line' });
      line.style.background = fg;
      const dot = h('span', { class: 'bc-design__dot' });
      dot.style.background = accent;
      inner.append(line, dot);
      swatch.append(inner);
      return h('label', { class: 'bc-design' }, radio, swatch, h('span', { class: 'bc-design__name', text: d.name }));
    }));
    const name = h('input', { class: 'b-input', maxlength: '64', autocomplete: 'off', value: appKey ? appKey.name : template.name });
    const description = h('input', { class: 'b-input', maxlength: '500', autocomplete: 'off', placeholder: t('site.description_example') });
    const address = h('input', { class: 'mono', id: 'tpl-address', maxlength: '40', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: t('site.address_example') });
    const addressField = h('div', { class: 'b-field' }, h('label', { for: 'tpl-address', text: template.records ? t('template.address') : t('site.address') }),
      h('div', { class: 'b-wrap' }, address, net.short ? h('span', { class: 'b-affix', text: '.' + net.short }) : null),
      h('span', { class: 'b-hint', id: 'tpl-address-hint', text: template.records ? t('template.address_hint') : t('site.address_hint') }));
    const slug = (text) => text.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/ß/g, 'ss')
      .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
    let suggested = '';
    const suggest = () => {
      const next = slug(name.value);
      if (address.value === suggested) address.value = next;
      suggested = next;
    };
    name.addEventListener('input', suggest);
    if (!appKey) suggest();
    const general = h('p', { class: 'b-hint b-hint--err bc-p0', hidden: true });
    const body = [
      h('p', { class: 'bc-muted bc-p0' }, chip(template.name), ' ', template.description),
      fieldEls,
      h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', id: 'tpl-design-label', text: t('template.design') }), designs),
      appKey ? h('p', { class: 'bc-muted bc-p0', text: t('template.new_version_of', { name: appKey.name }) }) : field('tpl-name', t('site.name'), name),
      appKey ? null : addressField,
      field('tpl-description', t('site.description'), description),
      template.records ? h('p', { class: 'bc-muted bc-p0', text: t('template.records_hint') }) : null,
      general,
    ];
    formDialog(appKey ? t('template.edit') : t('template.title'), null, body, appKey ? t('common.save') : t('template.publish'), async () => {
      const ids = ['tpl-name', 'tpl-address'].concat(template.fields.map((f) => 'tpl-' + f.key));
      ids.forEach((id) => setFieldError(id, null));
      general.hidden = true;
      const settings = {};
      for (const f of template.fields) {
        const input = inputs[f.key];
        settings[f.key] = f.type === 'switch' ? input.checked : input.value;
      }
      const payload = { template: template.id, design, settings, description: description.value.trim() };
      if (appKey) payload.app = appKey.id;
      else Object.assign(payload, { name: name.value.trim(), address: address.value.trim().toLowerCase() });
      let result;
      try {
        result = await api('POST', '/api/nodes/' + ownerId + '/template-publish', payload);
      } catch (error) {
        const message = error.message || '';
        const hit = template.fields.find((f) => message.startsWith(f.label + ':') || message.startsWith(f.label + ','));
        if (hit && hit.type !== 'switch') setFieldError('tpl-' + hit.key, message);
        else if (/^Address/.test(message)) setFieldError('tpl-address', message);
        else if (/^Name of the website/.test(message)) setFieldError('tpl-name', message);
        else { general.replaceChildren(icon('err'), message); general.hidden = false; }
        return false;
      }
      refresh();
      siteDone(ownerId, result);
      return true;
    }, { wide: true });
  }

  // Moderate the entries of a template website (docs/13 §6): delete other people's entries, at every host.
  async function entriesDialog(ownerId, appKey, button) {
    const first = await act(button, () => api('POST', '/api/nodes/' + ownerId + '/site-entries', { app: appKey.id }));
    if (!first) return;
    const list = h('div', { class: 'bc-list' });
    const more = h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('entries.older'), hidden: true });
    const count = h('p', { class: 'bc-muted bc-p0' });
    let next = null;
    let total = first.total;
    const showCount = () => { count.textContent = plural(total, t('entries.one'), t('entries.many')); };
    const describe = (f) => Object.entries(f || {}).filter(([k]) => k !== 'name')
      .map(([k, v]) => (k === 'text' ? '' : k + ': ') + String(v)).join(' · ');
    const row = (e) => {
      const remove = h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: t('common.delete') });
      const item = h('div', { class: 'srv', 'data-entry': e.id },
        h('div', { class: 'srv__body' }, h('span', { class: 'bc-text', text: describe(e.f).slice(0, 300) || '–' }),
          h('div', { class: 'srv__meta' }, chip(e.c), chip(e.n || (e.f && e.f.name ? t('entries.no_login', { name: e.f.name }) : (e.u ? t('entries.user', { id: short(e.u) }) : t('entries.guest')))),
            chip(new Date(e.t).toLocaleString('en-GB', { dateStyle: 'short', timeStyle: 'short' })))),
        h('div', { class: 'srv__actions' }, remove));
      remove.addEventListener('click', async () => {
        const path = '/api/nodes/' + ownerId + '/site-entry-remove';
        const done = await SYS.confirm({ title: sys('entries.delete_title'), text: sys('entries.delete_text'),
          details: [[sys('entries.entry'), describe(e.f).slice(0, 120) || '–']], ok: sys('common.delete'), path,
          run: (pass) => api('POST', path, { app: appKey.id, c: e.c, id: e.id }, pass) });
        if (done) { toast('ok', t('entries.deleted')); item.remove(); total = Math.max(0, total - 1); showCount(); }
      });
      return item;
    };
    const add = (answer) => {
      answer.entries.forEach((e) => list.append(row(e)));
      next = answer.next;
      more.hidden = next === null || next === undefined;
      if (!list.children.length) list.append(h('p', { class: 'bc-empty-line', text: t('entries.none') }));
    };
    more.addEventListener('click', async () => {
      const answer = await act(more, () => api('POST', '/api/nodes/' + ownerId + '/site-entries', { app: appKey.id, before: next }));
      if (answer) add(answer);
    });
    showCount();
    add(first);
    const dialog = h('div', { class: 'b-dialog bc-dialog-wide', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'entries-title' },
      h('h3', { id: 'entries-title', text: t('entries.title', { name: appKey.name }) }),
      h('p', { class: 'bc-muted bc-p0', text: t('entries.lead') }),
      count, list, more,
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--primary', type: 'button', text: t('common.done'), onclick: () => close() })));
    const close = openDialog(dialog);
  }

  function nameDialog(ownerId, data) {
    const net = data.net;
    const name = h('input', { class: 'mono', id: 'name-name', maxlength: '40', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'shop' });
    const nameField = h('div', { class: 'b-field' }, h('label', { for: 'name-name', text: t('common.name') }),
      h('div', { class: 'b-wrap' }, name, net.short ? h('span', { class: 'b-affix', text: '.' + net.short }) : null),
      h('span', { class: 'b-hint', id: 'name-name-hint', text: t('names.name_hint') }));
    let target = data.app_keys.length ? 'app' : 'node';
    const select = h('select', { class: 'b-input', id: 'name-app', 'aria-label': t('kind.app') },
      data.app_keys.map((a) => h('option', { value: a.id, text: a.name + ' (' + short(a.id) + ')' })));
    const appField = h('div', { class: 'b-field' }, h('label', { for: 'name-app', text: t('kind.app') }),
      data.app_keys.length ? h('div', { class: 'b-selectwrap' }, select, icon('chevron'))
        : h('p', { class: 'bc-muted bc-p0', text: t('names.no_app') }));
    const targetHint = h('span', { class: 'b-hint' });
    const targetTexts = {
      app: t('names.target_app_hint'),
      node: t('names.target_node_hint'),
      member: t('names.target_member_hint'),
    };
    const syncTarget = () => { appField.hidden = target !== 'app'; targetHint.replaceChildren(targetTexts[target]); };
    const seg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': t('names.target') },
      [['app', t('kind.app')], ['node', t('node.owner_node')], ['member', t('dash.you_operator')]].map(([value, label]) => h('label', {},
        h('input', { type: 'radio', name: 'name-target', value, checked: value === target, onchange: () => { target = value; syncTarget(); } }),
        h('span', { text: label }))));
    const description = h('input', { class: 'b-input', maxlength: '200', autocomplete: 'off', placeholder: t('names.description_example') });
    const tags = h('input', { class: 'b-input', autocomplete: 'off', spellcheck: 'false', placeholder: t('names.tags_example') });
    const adult = net.adult === 'allowed' ? switchBox(t('names.adult'), {}) : null;
    const body = [nameField, h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: t('names.target') }), seg, targetHint), appField,
      field('name-description', t('names.description'), description), field('name-tags', t('names.tags'), tags), adult,
      h('p', { class: 'bc-muted bc-p0', text: t('names.lead') })];
    syncTarget();
    formDialog(t('names.register'), null, body, t('names.register_button'), async () => {
      setFieldError('name-name', null);
      const request = {
        name: name.value.trim().toLowerCase(), target, description: description.value.trim(),
        tags: tags.value.split(',').map((tag) => tag.trim().toLowerCase()).filter((tag) => tag),
        category: adult && adult.querySelector('input').checked ? 'adult' : 'general',
      };
      if (target === 'app') request.app = select.value;
      try {
        const result = await api('POST', '/api/nodes/' + ownerId + '/name-register', request);
        toast('ok', t('names.registered'), result.address);
      } catch (error) {
        setFieldError('name-name', error.message);
        return false;
      }
      refresh();
      return true;
    }, { wide: true });
  }

  function revokeNameDialog(ownerId, n) {
    const path = '/api/nodes/' + ownerId + '/name-revoke';
    SYS.confirm({ title: sys('names.revoke_title', { name: n.address }), text: sys('names.revoke_text'), ok: sys('names.revoke'), path,
      run: async (pass) => {
        await api('POST', path, { name: n.name }, pass);
        toast('ok', t('names.revoked'), n.address);
        refresh();
      } });
  }

  // Co-hosts show the websites they host to visitors from the internet (docs/11 §22): the network rule, switched by
  // the owner through the system layer's confirmation.
  function cohostRow(net, ownerId) {
    const on = net.cohosts_public !== false;
    const path = '/api/nodes/' + ownerId + '/apps-public';
    const change = (want) => SYS.confirm({
      title: want ? sys('cohost.on_title') : sys('cohost.off_title'), text: want ? sys('cohost.on_text') : sys('cohost.off_text'),
      ok: want ? sys('cohost.on_button') : sys('cohost.off_button'), danger: !want, path,
      run: (pass) => api('POST', path, { on: want }, pass).then(() => { toast('ok', want ? t('cohost.on_done') : t('cohost.off_done')); refresh(); }) });
    return h('div', { class: 'bc-row bc-list-after', 'data-cohosts': on ? 'on' : 'off' },
      h('span', { class: 'bc-muted', text: on ? t('cohost.state_on') : t('cohost.state_off') }),
      h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: on ? t('cohost.off_button') : t('cohost.on_button'), onclick: () => change(!on) }));
  }

  // From which level members put up websites on their own nodes (docs/07 §11.3): the network rule apps.min_level,
  // switched by the owner through the system layer's confirmation.
  function minLevelRow(net, ownerId) {
    const level = net.apps_min_level || 0;
    const meaning = [t('minlevel.meaning_0'), t('minlevel.meaning_1'), t('minlevel.meaning_2'), t('minlevel.meaning_3')][Math.min(level, 3)];
    const path = '/api/nodes/' + ownerId + '/apps-min-level';
    const change = (want) => SYS.confirm({
      title: sys('minlevel.title', { level: want }), text: want > level ? sys('minlevel.text_up') : sys('minlevel.text_down'),
      ok: sys('minlevel.button', { level: want }), danger: want > level, path,
      run: (pass) => api('POST', path, { level: want }, pass).then(() => { toast('ok', t('minlevel.done', { level: want })); refresh(); }) });
    return h('div', { class: 'bc-row bc-list-after', 'data-min-level': String(level) },
      h('span', { class: 'bc-muted', text: t('minlevel.state', { level }) + ' ' + meaning }),
      [0, 1, 2].filter((l) => l !== level).map((l) => h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('minlevel.button', { level: l }), onclick: () => change(l) })));
  }

  function contactDialog(ownerId, current) {
    const input = h('input', { class: 'b-input', maxlength: '200', autocomplete: 'email', value: current || '', placeholder: t('wizard.contact_example') });
    formDialog(current ? t('contact.change') : t('dash.contact_enter'), t('contact.lead'),
      [field('contact-input', t('contact.label'), input, t('contact.hint'))],
      t('common.save'), async () => {
        setFieldError('contact-input', null);
        try {
          await api('POST', '/api/nodes/' + ownerId + '/contact', { contact: input.value.trim() });
        } catch (error) { setFieldError('contact-input', error.message); return false; }
        toast('ok', t('contact.saved'));
        refresh();
        return true;
      });
  }

  function reportsSection(data, ownerId) {
    const r = data.reports || { status: 'open', reports: [] };
    const seg = h('div', { class: 'b-seg b-seg--sm', role: 'radiogroup', 'aria-label': t('reports.show') },
      [['open', t('reports.open')], ['done', t('reports.done')], ['all', t('reports.all')]].map(([value, label]) => h('label', {},
        h('input', { type: 'radio', name: 'reports-status', value, checked: r.status === value, onchange: async () => {
          reportState.status = value;
          await loadReports(ownerId, true);
          refresh();
        } }), h('span', { text: label }))));
    const rows = [];
    // Reading the reports needs the admin key: locked with the Bridge PIN, an "Unlock" instead of an error.
    if (r.error && r.pin) {
      rows.push(h('div', { class: 'b-banner b-banner--info', role: 'status' }, icon('info'), h('span', { class: 'b-banner__text', text: t('reports.locked') }),
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('pin.unlock'),
          onclick: () => pinPrompt(r.pin).then((ok) => { if (ok) { reportState.at = 0; refresh(); } }) })));
    } else if (r.error) rows.push(h('div', { class: 'b-banner b-banner--warn', role: 'status' }, icon('warn'), h('span', { class: 'b-banner__text', text: t('reports.failed', { error: r.error }) })));
    const operatorId = data.operator ? data.operator.id : null;
    for (const report of r.reports) rows.push(reportRow(ownerId, report, operatorId));
    if (!r.error && !r.reports.length) {
      rows.push(h('p', { class: 'bc-empty-line', text: r.status === 'open' ? t('reports.none_open') : t('reports.none') }));
    }
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': t('reports.title') },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: t('reports.title') }), seg),
      h('p', { class: 'bc-muted bc-p0', text: t('reports.lead') }),
      h('div', { class: 'bc-list' }, rows));
  }

  function reportRow(ownerId, report, operatorId) {
    const severe = report.reason === 'illegal' || report.reason === 'phishing';
    const when = t('time.ago', { age: age(Date.now() - report.received) });
    const about = report.about || { actions: {} };
    const done = report.status === 'done';
    const quick = (label, okRef, action, title, text) => h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: label,
      onclick: () => SYS.confirm({ title, text, ok: okRef, path: '/api/nodes/' + ownerId + '/report-action',
        run: async (pass) => {
          await api('POST', '/api/nodes/' + ownerId + '/report-action', { target: report.target, action, report: report.id, reason: t('reports.reason', { reason: report.reason_text }) }, pass);
          toast('ok', t('reports.action_done', { action: label }), report.target);
          await loadReports(ownerId, true);
          refresh();
        } }) });
    const actions = [];
    if (!done) {
      if (about.actions.label) actions.push(quick(t('reports.label'), sys('reports.label'), 'label_adult', sys('reports.label_title', { target: report.target }),
        about.app ? sys('reports.label_text_app') : sys('reports.label_text')));
      if (about.actions.ban_app) actions.push(quick(t('reports.ban'), sys('reports.ban'), 'ban_app', sys('reports.ban_title', { target: report.target }),
        sys('reports.ban_text', { id: short(about.app || ''), kind: about.id_kind_text || t('reports.an_app') })));
      if (about.actions.revoke_name) actions.push(quick(t('reports.revoke'), sys('reports.revoke'), 'revoke_name', sys('names.revoke_title', { name: report.target }),
        sys('reports.revoke_text')));
    }
    actions.push(h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: done ? t('reports.reopen') : t('reports.done'),
      onclick: (event) => act(event.currentTarget, async () => {
        await api('POST', '/api/nodes/' + ownerId + '/report-status', { id: report.id, status: done ? 'open' : 'done' });
        await loadReports(ownerId, true);
        refresh();
      }, done ? t('reports.reopened') : t('reports.marked_done')) }));
    return h('div', { class: 'bc-report', 'data-report': report.id },
      h('div', { class: 'bc-row' }, pill(severe ? 'err' : 'warn', report.reason_text),
        h('span', { class: 'bc-mono bc-report__target', text: report.target }),
        about.name_kind ? chip(KIND_TEXT[about.name_kind] || about.name_kind) : null,
        done ? pill('ok', t('reports.done'), 'check') : pill('info', t('reports.open')),
        h('span', { class: 'bc-muted', text: when })),
      report.text ? h('p', { class: 'bc-text bc-pre bc-p0', text: report.text })
        : h('p', { class: 'bc-muted bc-p0', text: report.text === null ? t('reports.sealed', { id: short(report.sealed_to || '') }) : t('reports.no_text') }),
      about.kind === 'id' && about.id_kind_text ? h('p', { class: 'bc-muted bc-p0', text: t('reports.id_is', { kind: about.id_kind_text }) }) : null,
      h('p', { class: 'bc-muted bc-p0', text: t('reports.from', { who: report.login ? t('reports.from_login', { id: short(report.reporter) }) : report.reporter === operatorId ? t('reports.from_you') : t('reports.from_member', { id: short(report.reporter) }), via: short(report.via) }) }),
      h('div', { class: 'bc-row' }, actions));
  }

  // ---------- Bridge Browser (docs/08 §12) ----------

  const browserState = { safe: true };

  function browserScreen(nodeId, address) {
    if (framesStale) {
      framesStale = false;
      location.reload();
      return;
    }
    const main = h('main', { class: 'bc-dash b-page-in' });
    app.replaceChildren(main);
    const render = (info) => {
      const nets = info.nets.filter((n) => n.net);
      const chosen = nets.find((n) => n.node === nodeId) || nets.find((n) => n.node) || nets[0] || null;
      const current = chosen ? (chosen.node || nodeId) : null;
      const head = h('div', { class: 'bc-dash__head' },
        h('div', { class: 'bc-dash__title' },
          h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), t('common.all_networks')),
          h('h1', { class: 'bc-hero', text: t('home.browser') }),
          h('p', { class: 'bc-lead', text: t('browser.lead') })));
      if (!nets.length) {
        main.replaceChildren(head, h('div', { class: 'b-empty' }, h('h3', { text: t('home.empty_title') }),
          h('p', { text: t('browser.empty') }),
          h('a', { class: 'b-btn b-btn--primary', href: '#/beitreten' }, icon('link'), t('browser.join'))));
        return;
      }
      const picker = nets.length > 1
        ? h('div', { class: 'b-seg', role: 'radiogroup', 'aria-label': t('common.network') }, nets.map((n) => h('label', { title: n.net.fingerprint },
          h('input', { type: 'radio', name: 'browser-net', value: n.node || '', checked: n === chosen, disabled: !n.node,
            onchange: () => { if (n.node) location.hash = '#/browser/' + n.node; } }), h('span', { text: n.net.name }))))
        : chip(t('browser.net', { name: chosen.net.name, fingerprint: chosen.net.fingerprint }));
      const input = h('input', { id: 'browser-address', 'aria-label': t('browser.input_aria'), value: address || '', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off',
        placeholder: chosen.net.short ? t('browser.placeholder_short', { short: chosen.net.short }) : t('browser.placeholder') });
      const go = h('button', { class: 'b-btn b-btn--primary', type: 'submit' }, t('browser.open'), icon('arrow'));
      const safe = switchBox(t('browser.safe'), { checked: browserState.safe, onchange: (event) => {
        browserState.safe = event.target.checked;
        if (address) showAddress(address); else if (input.value.trim()) searchNow(input.value.trim());
      } });
      const results = h('section', { class: 'bc-stack--tight', id: 'browser-results', 'aria-live': 'polite' });
      const page = h('section', { class: 'bc-browser__page', id: 'browser-page' });
      const form = h('form', { class: 'bc-browser__bar', role: 'search', novalidate: true },
        h('div', { class: 'b-wrap' }, h('span', { class: 'b-in-icon bc-in-icon--static', 'aria-hidden': 'true' }, icon('globe')), input), go, safe);
      const notes = [];
      if (!chosen.node && chosen.why) {
        notes.push(h('div', { class: 'b-banner b-banner--warn', role: 'status' }, icon('warn'), h('span', { class: 'b-banner__text', text: chosen.why })));
      }
      notes.push(h('p', { class: 'bc-muted bc-p0', text: t('browser.safe_hint') }));
      main.replaceChildren(head, h('div', { class: 'bc-row' }, picker), form, ...notes, results, page);
      let timer2 = null;
      const searchNow = async (query) => {
        if (!current) return;
        try {
          const found = await api('POST', '/api/browser/search', { node: current, q: query, safe: browserState.safe });
          renderResults(results, found, query);
        } catch (error) {
          results.replaceChildren(h('p', { class: 'bc-empty-line', text: error.message }));
        }
      };
      input.addEventListener('input', () => {
        clearTimeout(timer2);
        const query = input.value.trim();
        if (!query || query.includes('.')) { if (!query) results.replaceChildren(); return; }
        timer2 = setTimeout(() => searchNow(query), 300);
      });
      form.addEventListener('submit', (event) => {
        event.preventDefault();
        const value = input.value.trim().toLowerCase();
        if (!value) return;
        if (/^[a-z0-9-]{2,40}(\.[a-z0-9-]{2,24})?$/.test(value) && current) {
          location.hash = '#/browser/' + current + '/' + value;
        } else {
          searchNow(value);
        }
      });
      const showAddress = async (target) => {
        results.replaceChildren();
        page.replaceChildren(h('p', { class: 'bc-muted bc-p0' }, h('span', { class: 'b-spin b-spin--blue' }), ' ', t('browser.checking', { address: target })));
        try {
          const found = await api('POST', '/api/browser/resolve', { address: target, node: current, safe: browserState.safe });
          if (found.choose) return chooseNet(found);
          if (found.node && found.node !== nodeId) history.replaceState(null, '', '#/browser/' + found.node + '/' + target);
          lastRoute = location.hash;
          renderPage(page, found);
        } catch (error) {
          page.replaceChildren(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
            h('span', { class: 'b-banner__text' }, h('b', { text: t('browser.address_error', { address: target }) }), ' ', error.message)));
        }
      };
      if (address) showAddress(address); else input.focus();
    };
    api('GET', '/api/browser').then(render).catch((error) => {
      main.replaceChildren(h('div', { class: 'b-empty' }, h('h3', { text: t('browser.unavailable') }), h('p', { text: error.message })));
    });
  }

  function renderResults(box, found, query) {
    const rows = found.results.map((r) => {
      const meta = [chip(r.address), pill(r.owner_level >= 2 ? 'info' : 'warn', t('browser.holder', { level: r.owner_level_text }))];
      if (r.kind !== 'app') meta.push(chip(KIND_TEXT[r.kind] || r.kind));
      if (r.category === 'adult') meta.push(pill('warn', '18+'));
      r.tags.forEach((tag) => meta.push(chip('#' + tag)));
      return h('div', { class: 'srv bc-result', 'data-name': r.name },
        h('div', { class: 'srv__body' },
          h('span', { class: 'srv__name bc-name', text: r.name }),
          r.description ? h('p', { class: 'bc-text bc-p0', text: r.description }) : null,
          h('div', { class: 'srv__meta' }, meta)),
        h('div', { class: 'srv__actions' },
          h('a', { class: 'b-go', href: '#/browser/' + found.node + '/' + r.address, 'aria-label': t('node.open', { name: r.address }) }, icon('arrow'))));
    });
    // append() skips null (replaceChildren would print it).
    box.replaceChildren();
    append(box, [h('h2', { class: 'bc-h2', text: t('browser.results', { query }) }),
      h('div', { class: 'bc-list' }, rows.length ? rows : h('p', { class: 'bc-empty-line', text: found.safe ? t('browser.nothing_safe') : t('browser.nothing') })),
      found.more ? h('p', { class: 'bc-muted bc-p0', text: t('browser.more') }) : null]);
  }

  function chooseNet(found) {
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'choose-title' },
      h('h3', { id: 'choose-title', text: t('browser.choose_title') }),
      h('p', { text: t('browser.choose_text') }),
      h('div', { class: 'bc-stack--tight' }, found.choose.map((c) => h('button', { class: 'b-btn b-btn--secondary', type: 'button', disabled: !c.usable,
        onclick: () => { close(); location.hash = '#/browser/' + c.node + '/' + found.address; } },
        c.net.name + ' · ' + c.net.fingerprint))),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--ghost', type: 'button', text: t('common.cancel'), onclick: () => close() }))));
  }

  const LOCK = {
    ok: ['lock', t('safety.ok'), t('safety.ok_text')],
    warn: ['lock', t('safety.warn'), t('safety.warn_text')],
    blocked: ['unlock', t('safety.blocked'), t('safety.blocked_text')],
  };

  function safetyPanel(found) {
    const safety = found.safety;
    const [lockIcon, lockTitle, lockText] = LOCK[safety.status] || LOCK.warn;
    const facts = [
      [t('common.network'), [h('span', { text: found.net.name }), h('span', { class: 'bc-mono bc-fp', text: found.net.fingerprint })]],
      [t('safety.holder'), [pill(safety.owner_level >= 2 ? 'info' : 'warn', safety.owner_level_text), h('span', { class: 'bc-mono bc-fp', text: short(found.owner) })]],
      [t('contact.label'), safety.contact && found.net.contact ? [h('span', { class: 'bc-mono', text: found.net.contact })] : [pill('warn', t('dash.contact_none'))]],
      [t('safety.category'), [found.category === 'adult' ? pill('warn', t('wizard.adult')) : pill('neutral', t('safety.general')),
        safety.labels.name || safety.labels.target ? h('span', { class: 'bc-muted', text: t('safety.marked') }) : h('span', { class: 'bc-muted', text: t('safety.self') })]],
    ];
    if (found.app) facts.push([t('kind.app'), [h('span', { text: found.app.name }), h('span', { class: 'bc-muted', text: t('update.version', { version: found.app.version }) + ' · ' + plural(found.app.hosts, t('chip.hosts_one'), t('chip.hosts_many')) })]]);
    if (safety.reserved) facts.push([t('common.note'), [h('span', { class: 'bc-muted', text: t('safety.reserved') })]]);
    const list = h('dl', { class: 'bc-facts' }, facts.map(([label, value]) => [h('dt', { text: label }), h('dd', {}, value)]));
    const warnings = safety.warnings.map((w) => h('li', { class: 'bc-warning', 'data-code': w.code }, icon('warn'), h('span', { text: w.text })));
    return h('aside', { class: 'bc-card bc-safety', 'aria-label': t('safety.aria') },
      h('div', { class: 'bc-lock bc-lock--' + safety.status }, icon(lockIcon), h('span', { text: lockTitle })),
      h('p', { class: 'bc-muted bc-p0', text: lockText }),
      list,
      warnings.length ? h('ul', { class: 'bc-warnings' }, warnings) : null);
  }

  // ---------- Bridge Login in the Bridge Browser (docs/08 §12, docs/11 §23.7) ----------

  // This page is the app's shell, like Bridge's shell at a node (docs/07 §5a): the frame's address carries a fresh
  // pass; only a question with that pass and exactly one MessagePort gets an answer - over that port. Unasked the frame
  // only hears "changed". Logging in opens the login node's window; a node of this PC vouches for this page's origin
  // (/api/browser/login). The website key stays in this page's memory - with "stay logged in" in localStorage.
  const LOGIN_KEY = /^[A-Za-z0-9_-]{43}$/;
  const LOGIN_USER = /^[a-z2-7]{1,64}$/;
  const LOGIN_TOKEN = /^[A-Za-z0-9_-]{1,4096}$/;
  const LOGIN_APP = /^[a-z2-7]{16,64}$/;
  const LOGIN_NAME_MAX = 64;
  const LOGIN_REFRESH_MS = 5 * 60 * 1000;
  const LOGIN_STORE = 'bridge4.login.';
  let loginFrame = null; // the shown frame: {frame, found, pass, bar}
  let loginWindow = null; // the window this page opened: {win, current, nonce, origin, asked}
  const logins = new Map(); // app ID → {key, keyExp, login, remember, user, name, token, exp}

  function randomText(bytes) {
    const raw = crypto.getRandomValues(new Uint8Array(bytes));
    return btoa(String.fromCharCode(...raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  // Compares the whole text, however early it differs.
  function sameText(given, wanted) {
    if (typeof given !== 'string' || given.length !== wanted.length) return false;
    let diff = 0;
    for (let i = 0; i < wanted.length; i++) diff |= given.charCodeAt(i) ^ wanted.charCodeAt(i);
    return diff === 0;
  }

  /** The login node's address for an app opened here (https only), or null. */
  function loginBase(found) {
    return typeof found.login === 'string' && /^https:\/\/[^\s"'<>\\`]{1,300}$/.test(found.login) ? found.login : null;
  }

  function loginOrigin(found) {
    try { return new URL(loginBase(found)).origin; } catch (_) { return null; }
  }

  function appOf(found) {
    return typeof found.target === 'string' && LOGIN_APP.test(found.target) ? found.target : null;
  }

  /** A user, token and expiry as the login node sends them - or null. */
  function checkedUser(data) {
    if (!data || typeof data.user !== 'string' || !LOGIN_USER.test(data.user)) return null;
    if (typeof data.token !== 'string' || !LOGIN_TOKEN.test(data.token)) return null;
    if (typeof data.name !== 'string' || [...data.name].length > LOGIN_NAME_MAX) return null;
    if (typeof data.exp !== 'number' || !Number.isFinite(data.exp)) return null;
    return { user: data.user, name: data.name, token: data.token, exp: data.exp };
  }

  // The key kept with "stay logged in" - only for the same login node, only while it holds.
  function keptLogin(app, base) {
    if (logins.has(app)) return;
    let kept = null;
    try { kept = JSON.parse(localStorage.getItem(LOGIN_STORE + app) || 'null'); } catch (_) { kept = null; }
    if (!kept || typeof kept !== 'object') return;
    if (!LOGIN_KEY.test(String(kept.key)) || typeof kept.exp !== 'number' || kept.exp <= Date.now() || kept.login !== base) {
      try { localStorage.removeItem(LOGIN_STORE + app); } catch (_) { /* nothing kept */ }
      return;
    }
    logins.set(app, { key: kept.key, keyExp: kept.exp, login: base, remember: true, user: null, name: '', token: null, exp: 0 });
  }

  function forgetLogin(app) {
    logins.delete(app);
    try { localStorage.removeItem(LOGIN_STORE + app); } catch (_) { /* nothing kept */ }
    loginChanged(app);
  }

  // Calls the login node (CORS without cookies, like every /v4/ call); the page's CSP allows only its address.
  async function loginCall(base, call, body) {
    const response = await fetch(base + '/v4/login/' + call, {
      method: 'POST', credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
      headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    });
    let data = null;
    try { data = await response.json(); } catch (_) { data = null; }
    return { status: response.status, data };
  }

  // A new app token for the key (shortly before the old one ends; one call at a time); the key no longer holds:
  // logged out.
  function freshToken(app) {
    const entry = logins.get(app);
    if (!entry) return Promise.resolve();
    if (!entry.asking) {
      entry.asking = (async () => {
        let answer;
        try { answer = await loginCall(entry.login, 'site', { key: entry.key, app }); } catch (_) { return; }
        if (logins.get(app) !== entry) return;
        if (answer.status === 401 || answer.status === 403) { forgetLogin(app); return; }
        const user = answer.status === 200 ? checkedUser(answer.data) : null;
        if (!user) return;
        const had = !!entry.token;
        Object.assign(entry, user);
        if (!had && loginFrame && appOf(loginFrame.found) === app) showLoginBar(loginFrame);
      })().finally(() => { entry.asking = null; });
    }
    return entry.asking;
  }

  async function loginAnswer(app) {
    const entry = logins.get(app);
    if (entry && (!entry.token || entry.exp - LOGIN_REFRESH_MS < Date.now())) await freshToken(app);
    const now = logins.get(app);
    if (!now || !now.token || now.exp <= Date.now()) return { bridge: 'login', user: null };
    return { bridge: 'login', user: now.user, name: now.name, token: now.token, exp: now.exp };
  }

  // Something changed for `app`: the bar shows it, the frame hears "changed" (never a value) and asks with its pass.
  function loginChanged(app) {
    const current = loginFrame;
    if (!current || appOf(current.found) !== app) return;
    showLoginBar(current);
    if (current.frame.isConnected && current.frame.contentWindow) {
      current.frame.contentWindow.postMessage({ bridge: 'login', changed: true }, '*');
    }
  }

  function showLoginBar(current) {
    const bar = current.bar;
    if (!bar) return;
    const entry = logins.get(appOf(current.found));
    if (entry && entry.token) {
      bar.replaceChildren(h('span', { class: 'bc-muted', text: t('browser.logged_in', { name: entry.name || '–' }) }),
        h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: t('browser.logout'), onclick: () => logout(current) }));
    } else {
      bar.replaceChildren(h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: t('browser.login'), onclick: () => openLogin(current) }));
    }
  }

  function logout(current) {
    const app = appOf(current.found);
    const entry = logins.get(app);
    if (entry) loginCall(entry.login, 'site/end', { key: entry.key }).catch(() => {});
    forgetLogin(app);
  }

  // Opens the login node's window (from a click; asked by the app it may be blocked: then a dialog with the button).
  function openLogin(current) {
    const base = loginBase(current.found);
    if (!base || !appOf(current.found)) { loginNone(current.found); return; }
    if (loginWindow && !loginWindow.win.closed && loginWindow.current === current) { loginWindow.win.focus(); return; }
    const win = window.open(base + '/login/window', 'bridge-login', 'popup,width=480,height=680');
    if (!win) { loginBlocked(current); return; }
    loginWindow = { win, current, nonce: randomText(16), origin: loginOrigin(current.found), asked: false };
  }

  function loginBlocked(current) {
    if (document.querySelector('[data-login-dialog]')) return;
    const go = h('button', { class: 'b-btn b-btn--primary', type: 'button', text: t('browser.login') });
    const dialog = h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlg-title', 'data-login-dialog': '' },
      h('h3', { id: 'dlg-title', text: t('browser.login_title') }), h('p', { text: t('browser.login_popup') }),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.cancel'), onclick: () => close() }), go));
    const close = openDialog(dialog);
    go.addEventListener('click', () => { close(); openLogin(current); });
  }

  function loginNone(found) {
    if (document.querySelector('[data-login-dialog]')) return;
    const link = publicFrame(found);
    const dialog = h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlg-title', 'data-login-dialog': '' },
      h('h3', { id: 'dlg-title', text: t('browser.login_title') }), h('p', { text: t('browser.login_none') }),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: t('common.close'), onclick: () => close() }),
        link ? publicLink(found, true) : null));
    const close = openDialog(dialog);
    const anchor = dialog.querySelector('a');
    if (anchor) anchor.addEventListener('click', () => close());
  }

  // The window said "ready": a node of this PC vouches for this page, the window gets app, name, nonce and the vouch -
  // only at the login node's origin.
  async function vouch(w) {
    const found = w.current.found;
    let answer;
    try {
      answer = await api('POST', '/api/browser/login', { node: found.node, app: appOf(found), origin: location.origin });
    } catch (error) {
      // Nobody vouches: the window could not log in for this page - it goes, the reason shows here.
      if (loginWindow === w) loginWindow = null;
      try { w.win.close(); } catch (_) { /* gone already */ }
      toast('err', t('browser.login_failed'), error.message);
      return;
    }
    if (loginWindow !== w || w.win.closed || !answer || typeof answer.via !== 'object') return;
    w.win.postMessage({ bridge: 'login-window', app: appOf(found), name: found.name, nonce: w.nonce, via: answer.via }, w.origin);
  }

  // Only the window this page opened, only from the login node's origin, the answer only with its nonce and in form.
  function fromLoginWindow(event) {
    const w = loginWindow;
    if (!w || event.source !== w.win || event.origin !== w.origin) return false;
    const data = event.data;
    if (!data || typeof data !== 'object' || data.bridge !== 'login-window') return true;
    if (data.ready === true) {
      if (!w.asked) { w.asked = true; vouch(w); }
      return true;
    }
    if (!sameText(data.nonce, w.nonce) || typeof data.key !== 'string' || !LOGIN_KEY.test(data.key)) return true;
    if (typeof data.key_exp !== 'number' || !(data.key_exp > Date.now())) return true;
    const user = checkedUser(data);
    if (!user) return true;
    loginWindow = null;
    const app = appOf(w.current.found);
    const entry = { key: data.key, keyExp: data.key_exp, login: loginBase(w.current.found), remember: data.remember === true, ...user };
    logins.set(app, entry);
    try {
      if (entry.remember) localStorage.setItem(LOGIN_STORE + app, JSON.stringify({ key: entry.key, exp: entry.keyExp, login: entry.login }));
      else localStorage.removeItem(LOGIN_STORE + app);
    } catch (_) { /* memory only */ }
    loginChanged(app);
    return true;
  }

  // Questions of the shown frame: only with its pass and one port of its own; the answer goes only over that port.
  function fromFrame(event) {
    const current = loginFrame;
    if (!current || !current.frame.isConnected || event.source !== current.frame.contentWindow) return;
    const data = event.data;
    if (!data || typeof data !== 'object' || data.bridge !== 'login') return;
    const port = event.ports && event.ports.length === 1 ? event.ports[0] : null;
    if (!port || !sameText(data.pass, current.pass)) return;
    const app = appOf(current.found);
    if (data.ask === true && !(logins.get(app) || {}).token) openLogin(current);
    loginAnswer(app).then((answer) => {
      try { port.postMessage(answer); } catch (_) { /* the page is gone */ }
      port.close();
    });
  }

  window.addEventListener('message', (event) => {
    if (!fromLoginWindow(event)) fromFrame(event);
  });

  /** The public frame of a resolved app, if it is one we may link to (https only). */
  function publicFrame(found) {
    return typeof found.public === 'string' && /^https:\/\/[^\s"'<>\\`]+$/.test(found.public) ? found.public : null;
  }

  function publicLink(found, primary) {
    return h('a', { class: 'b-btn b-btn--sm ' + (primary ? 'b-btn--primary' : 'b-btn--ghost'), href: publicFrame(found), target: '_blank', rel: 'noopener noreferrer' },
      icon('external'), t('browser.open_public'));
  }

  function renderPage(page, found) {
    const report = h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', onclick: () => reportDialog(found) }, icon('flag'), t('report.button'));
    const tools = [h('span', { class: 'bc-mono bc-browser__address', text: found.address })];
    const frameBox = h('div', { class: 'bc-frame-wrap' });
    const open = () => {
      // The app runs sandboxed in an opaque origin of its own: scripts, forms and popups - nothing more.
      const frame = document.createElement('iframe');
      frame.className = 'bc-frame';
      frame.setAttribute('sandbox', 'allow-scripts allow-forms allow-popups allow-downloads');
      frame.setAttribute('referrerpolicy', 'no-referrer');
      frame.setAttribute('title', t('browser.frame_title', { name: found.name }));
      // A fresh pass for every load (docs/07 §5a): only the page loaded here can ask for the login.
      const current = { frame, found, pass: randomText(16), bar: loginBar };
      loginFrame = current;
      const app = appOf(found);
      if (app && loginBase(found)) {
        keptLogin(app, loginBase(found));
        const kept = logins.get(app);
        if (kept && !kept.token) freshToken(app);
      }
      frame.src = found.url + '#bridge=' + current.pass;
      frameBox.replaceChildren(frame);
      newTab.hidden = false;
      if (publicOpen) publicOpen.hidden = false;
      if (loginBar) { loginBar.hidden = false; showLoginBar(current); }
    };
    const newTab = h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: found.url || '#', target: '_blank', rel: 'noopener noreferrer' }, icon('external'), t('browser.new_tab'));
    newTab.hidden = true;
    const publicOpen = !found.blocked && publicFrame(found) ? publicLink(found, false) : null;
    if (publicOpen) publicOpen.hidden = true;
    const loginBar = !found.blocked && loginBase(found) && appOf(found) ? h('span', { class: 'bc-row' }) : null;
    if (loginBar) loginBar.hidden = true;
    tools.push(loginBar, newTab, publicOpen, report);
    if (found.blocked) {
      frameBox.replaceChildren(h('div', { class: 'b-empty bc-frame-note' }, h('h3', { text: t('safety.blocked') }), h('p', { text: found.blocked })));
    } else if (found.gate === 'adult') {
      const ok = h('input', { type: 'checkbox' });
      const button = h('button', { class: 'b-btn b-btn--primary', type: 'button', text: t('browser.open'), disabled: true, onclick: open });
      ok.addEventListener('change', () => { button.disabled = !ok.checked; });
      frameBox.replaceChildren(h('div', { class: 'bc-card bc-frame-note' }, h('strong', { class: 'bc-card__title', text: t('wizard.adult') }),
        h('p', { class: 'bc-text', text: t('browser.adult_text') }),
        h('label', { class: 'b-check' }, ok, h('span', { class: 'b-check__box' }, icon('check3')), t('browser.adult_ok')),
        h('div', { class: 'bc-row' }, button)));
    } else if (found.gate === 'caution') {
      frameBox.replaceChildren(h('div', { class: 'bc-card bc-frame-note' }, h('strong', { class: 'bc-card__title', text: t('browser.caution') }),
        h('p', { class: 'bc-text', text: t('browser.caution_text') }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--primary', type: 'button', text: t('browser.open_anyway'), onclick: open }))));
    } else {
      open();
    }
    page.replaceChildren(h('div', { class: 'bc-cols' },
      h('div', { class: 'bc-cols__main bc-stack--tight' },
        h('div', { class: 'bc-row bc-row--between' }, h('div', { class: 'bc-stack--tight' },
          h('h2', { class: 'bc-h2', text: found.name }), found.description ? h('p', { class: 'bc-text bc-p0', text: found.description }) : null),
          h('div', { class: 'bc-row' }, tools)),
        frameBox),
      h('div', { class: 'bc-cols__side' }, safetyPanel(found))));
  }

  function reportDialog(found) {
    const reasons = [['phishing', t('report.phishing')], ['illegal', t('report.illegal')], ['adult_unlabeled', t('report.adult')], ['spam', t('report.spam')], ['other', t('report.other')]];
    let reason = null;
    const list = h('div', { class: 'bc-stack--tight', role: 'radiogroup', 'aria-labelledby': 'report-reason-label' },
      reasons.map(([value, label]) => h('label', { class: 'b-radio' },
        h('input', { type: 'radio', name: 'report-reason', value, onchange: () => { reason = value; } }), h('span', { class: 'b-radio__dot' }), label)));
    const text = h('textarea', { class: 'b-input bc-textarea', maxlength: '500', placeholder: t('report.text_placeholder') });
    const body = [
      h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', id: 'report-reason-label', text: t('ban.reason') }), list,
        h('span', { class: 'b-hint', id: 'report-reason-hint', hidden: true })),
      field('report-text', t('site.description'), text),
      h('p', { class: 'bc-muted bc-p0', text: t('report.lead', { name: found.net.name }) }),
      found.net.contact ? h('p', { class: 'bc-muted bc-p0' }, t('report.contact'), ' ', h('span', { class: 'bc-mono', text: found.net.contact })) : null,
    ];
    formDialog(t('report.title', { address: found.address }), null, body, t('report.button'), async () => {
      if (!reason) {
        const hint = document.getElementById('report-reason-hint');
        hint.className = 'b-hint b-hint--err';
        hint.replaceChildren(icon('err'), t('report.reason_missing'));
        hint.hidden = false;
        return false;
      }
      const result = await api('POST', '/api/nodes/' + found.node + '/report', { target: found.name, reason, text: text.value });
      toast('ok', result.duplicate ? t('report.duplicate') : t('report.sent'), t('report.sent_to', { name: result.net }));
      return true;
    }, { wide: true });
  }

  // A page loaded before a node existed (or changed its port) does not allow framing it yet: load the page again -
  // only for an origin that really is a reader of this PC (`frames` of /api/browser) and is not in this page's CSP,
  // at most once per page load (review 9: a framed app that navigates to other 127.0.0.1 ports caused a reload loop).
  let frameReloaded = false;
  let frameChecking = false;
  document.addEventListener('securitypolicyviolation', async (event) => {
    if (frameReloaded || frameChecking || !String(event.violatedDirective || '').startsWith('frame-src')) return;
    let origin = '';
    try { origin = new URL(String(event.blockedURI || '')).origin; } catch (_) { return; }
    const policy = String(event.originalPolicy || '').split(';').map((part) => part.trim().split(/\s+/));
    const allowed = (policy.find((part) => part[0] === 'frame-src') || []).slice(1);
    if (allowed.includes(origin)) return;
    frameChecking = true;
    let frames = [];
    try { frames = (await api('GET', '/api/browser')).frames || []; } catch (_) { frames = []; }
    frameChecking = false;
    if (frameReloaded || !Array.isArray(frames) || !frames.includes(origin)) return;
    // Across loads: never twice for the same origin (should the CSP still lack it, no loop).
    let last = null;
    try { last = sessionStorage.getItem('bc-frame-reload'); sessionStorage.setItem('bc-frame-reload', origin); } catch (_) { last = origin; }
    if (last === origin) return;
    frameReloaded = true;
    location.reload();
  });

  route();
})();
