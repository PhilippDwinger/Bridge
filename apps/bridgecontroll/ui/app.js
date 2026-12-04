// BridgeControll v2 – Oberfläche (ADR 0017). Kein Framework, kein HTML aus Daten: alles, was von Knoten
// kommt (Namen, Beschreibungen, Meldungen, IDs, Adressen), landet nur als Text im DOM (textContent). Die 24 Wörter gibt
// es nur in der Antwort eines POST und nur, solange Schritt 2 des Assistenten offen ist; danach werden sie aus DOM und
// Speicher entfernt. Der Bridge-Browser zeigt Apps nur in einem iframe mit sandbox="allow-scripts allow-forms
// allow-popups allow-downloads" (nie allow-same-origin), geladen vom Leser des eigenen Knotens (docs/08 §8, §12).
'use strict';

(() => {
  const app = document.getElementById('app');
  const dialogs = document.getElementById('dialogs');
  const toasts = document.getElementById('toasts');
  let timer = null;
  let lastRoute = '';
  // Counts the screens shown: an answer that arrives after the screen changed is dropped (it would cover the new one).
  let routeGen = 0;
  let lastKey = '';
  let overviewData = null;
  // The page's CSP lists the node readers it may frame as they were when it loaded (docs/08 §12): after this page
  // made, joined or changed a node, the browser screen loads the page again first.
  let framesStale = false;

  // ---------- Bausteine ----------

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
  const plural = (n, one, many) => (n === 1 ? '1 ' + one : n.toLocaleString('de-DE') + ' ' + many);

  function shortUrl(url) {
    const text = url.replace(/^https?:\/\//, '');
    return text.length > 34 ? text.slice(0, 18) + '…' + text.slice(-12) : text;
  }

  function age(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 120) return s + ' s';
    if (s < 7200) return Math.round(s / 60) + ' min';
    if (s < 172800) return Math.round(s / 3600) + ' h';
    return Math.round(s / 86400) + ' Tagen';
  }

  async function api(method, path, body) {
    const options = { method, credentials: 'same-origin', cache: 'no-store', headers: {} };
    if (method !== 'GET') {
      options.headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body || {});
    }
    const response = await fetch(path, options);
    let data = {};
    try { data = await response.json(); } catch (_) { data = {}; }
    if (response.status === 401) {
      showLoggedOut();
      throw new Error(data.error || 'Nicht angemeldet');
    }
    if (!response.ok) {
      const error = new Error(data.error || 'Fehler ' + response.status);
      error.field = typeof data.field === 'string' ? data.field : null;
      throw error;
    }
    return data;
  }

  function showLoggedOut() {
    stopTimer();
    app.replaceChildren(h('main', { class: 'bc-login' }, h('div', { class: 'b-empty' },
      h('img', { class: 'bc-login__mark', src: '/ui/logo/bridge4-bildmarke.svg', alt: '' }),
      h('h3', { text: 'Nicht angemeldet' }),
      h('p', { text: 'Öffne BridgeControll noch einmal (Doppelklick) – es öffnet sich dann mit einem neuen Anmelde-Link.' }))));
  }

  function toast(kind, title, text) {
    const icons = { ok: 'check3', err: 'err', warn: 'warn', info: 'info' };
    const el = h('div', { class: 'b-toast is-in', role: kind === 'err' ? 'alert' : 'status' },
      h('span', { class: 'b-toast__ic b-toast__ic--' + kind }, icon(icons[kind] || 'info')),
      h('span', { class: 'b-toast__body' }, h('span', { class: 'b-toast__title', text: title }),
        text ? h('span', { class: 'b-toast__text', text }) : null),
      h('button', { class: 'b-toast__x', type: 'button', 'aria-label': 'Schließen', onclick: () => el.remove() }, icon('x')));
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
      toast('err', 'Nicht geklappt', error.message);
      return null;
    } finally {
      busy(button, false);
    }
  }

  function copyField(value, label) {
    const button = h('button', { class: 'b-copy__btn', type: 'button' }, icon('copy'), 'Kopieren');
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
      button.replaceChildren(icon('check'), 'Kopiert');
      setTimeout(() => { button.classList.remove('is-done'); button.replaceChildren(icon('copy'), 'Kopieren'); }, 1600);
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

  // ---------- Dialoge ----------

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
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Abbrechen', onclick: () => close() }), ok));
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
      h('div', { class: 'b-form__foot' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Abbrechen', onclick: () => close() }), ok));
    const close = openDialog(form, { onclose: opts.onclose });
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const done = await act(ok, onOk);
      if (done !== null && done !== false) close();
    });
    return { form, ok, close };
  }

  // ---------- Routen ----------

  function stopTimer() { if (timer) { clearInterval(timer); timer = null; } }

  function route() {
    const hash = location.hash || '#/';
    const changed = hash !== lastRoute;
    lastRoute = hash;
    lastKey = '';
    routeGen += 1;
    stopTimer();
    if (hash === '#/neu') return wizardStart(changed);
    if (hash === '#/einstellungen') return settingsScreen();
    const dash = hash.match(/^#\/netz\/([0-9a-f]{8})$/);
    if (dash) return dashboard(dash[1]);
    const browse = hash.match(/^#\/browser(?:\/([0-9a-f]{8})(?:\/([a-z0-9.-]{1,80}))?)?$/);
    if (browse) return browserScreen(browse[1] || null, browse[2] || null);
    startPage(hash === '#/beitreten');
  }

  window.addEventListener('hashchange', route);

  // ---------- N01 Deine Netze ----------

  function runPill(run) {
    switch (run.state) {
      case 'ready': return pill('ok', 'Läuft', 'live');
      case 'starting': return pill('info', 'Startet …', 'spin');
      case 'stopping': return pill('neutral', 'Stoppt …', 'spin');
      case 'waiting': return pill('warn', 'Neustart in ' + age(run.retry_in_ms || 0) + (run.restarts ? ' (' + run.restarts + '×)' : ''));
      case 'failed': return pill('err', 'Abgestürzt');
      default: return pill('neutral', 'Aus', 'hollow');
    }
  }

  function rolePills(node) {
    const out = [];
    const me = node.me;
    if (node.role === 'owner') out.push(pill('info', 'Owner'));
    else if (node.joining && !node.net) out.push(pill('info', 'Tritt bei …', 'spin'));
    else if (me) {
      const level = me.level === null || me.level === undefined ? null : me.level;
      const roles = me.roles.length ? me.roles.join(' · ') + ' · ' : '';
      if (level === null) out.push(pill('neutral', 'Mein Knoten: folgt dem Netz'));
      else out.push(pill('neutral', 'Mein Knoten: ' + roles + 'Stufe ' + level));
      if (node.offer_gateway && (level === null || level < 2)) out.push(pill('warn', 'Wartet auf Siegel'));
    } else if (node.role === 'member') out.push(pill('neutral', 'Mein Knoten: neu'));
    if (node.net) {
      if (node.net.evidence > 0) out.push(pill('err', 'Beweis gegen Log-Führer'));
      else if (node.net.witnessed) out.push(pill('ok', 'Log bezeugt', 'check'));
      else if (node.run.state === 'ready') out.push(pill('info', 'Log wird bezeugt …', 'spin'));
    }
    return out;
  }

  function nodeChips(node) {
    const out = [];
    if (node.role === 'owner' && node.net) {
      out.push(chip(plural(node.net.gateways, 'Empfänger', 'Empfänger')));
      out.push(chip(plural(node.net.members, 'Mitglied', 'Mitglieder')));
      if (node.apps !== null && node.apps !== undefined) out.push(chip(plural(node.apps, 'App', 'Apps')));
    } else if (node.net) {
      out.push(chip('Log ' + node.net.log_size.toLocaleString('de-DE') + ' Einträge'));
    }
    out.push(chip('Knoten ' + node.name));
    out.push(node.lan_port ? chip('LAN ' + node.lan_port) : chip(node.public_url ? 'kein LAN' : 'nur dieser PC'));
    if (node.public_url) out.push(chip(shortUrl(node.public_url)));
    out.push(chip('Port ' + node.listen_port));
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
        icon('warn'), h('span', { class: 'b-banner__text' }, h('b', { text: 'Einstellungen: ' }), text)));
      const list = h('section', { class: 'hs__list', 'aria-label': 'Netze' }, warnings, updateBanners(data.update),
        data.nodes.length ? data.nodes.map((node, index) => nodeRow(node, index)) : emptyState());
      const autostart = autostartSwitch(data);
      const main = h('main', { class: 'hs' + (first ? ' b-page-in' : '') },
        h('aside', { class: 'hs__aside' },
          h('div', { class: 'bc-stack' },
            h('img', { class: 'start__wordmark bc-wordmark', src: '/ui/logo/bridge4-wortmarke.svg', alt: 'Bridge 4' }),
            h('p', { class: 'start__lead bc-p0' }, 'Deine BridgeNetze auf ', h('strong', { text: data.host }), '. Erstell ein eigenes Netz oder tritt einem bei.'),
            h('div', { class: 'b-stats' },
              h('div', { class: 'b-stat' }, h('span', { class: 'b-stat__val', text: String(data.nodes.length ? nets.size : 0) }), h('span', { class: 'b-stat__lbl', text: 'Netze' })),
              h('div', { class: 'b-stat' }, h('span', { class: 'b-stat__val b-stat__val--ok', text: String(running) }), h('span', { class: 'b-stat__lbl', text: 'Knoten laufen' })),
              h('div', { class: 'b-stat' }, h('span', { class: 'b-stat__val' + (waiting ? ' b-stat__val--warn' : ''), text: String(waiting) }), h('span', { class: 'b-stat__lbl', text: 'wartet' }))),
            h('div', { class: 'hs__actions' },
              h('a', { class: 'b-btn b-btn--sticker', href: '#/neu' }, icon('plus'), 'Neues BridgeNet'),
              h('a', { class: 'b-btn b-btn--ghost', href: '#/beitreten' }, icon('link'), 'Netz beitreten (Link)'),
              h('button', { class: 'b-btn b-btn--ghost', type: 'button', onclick: restoreDialog }, icon('back'), 'Netz wiederherstellen'),
              data.nodes.some((n) => n.net) ? h('a', { class: 'b-btn b-btn--ghost', href: '#/browser' }, icon('globe'), 'Bridge-Browser') : null)),
          h('div', { class: 'bc-foot' },
            h('div', { class: 'start__foot' },
              h('img', { class: 'start__mark', src: '/ui/logo/bridge4-bildmarke.svg', alt: '' }),
              h('span', { class: 'start__version' }, h('span', { text: 'BridgeControll v2 · ' + data.version }), h('span', { text: 'Bridge 4 · bridge-node ' + data.version }))),
            updateRow(data.update),
            h('div', { class: 'bc-foot__row' }, autostart,
              data.startmenu && data.startmenu.supported ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button',
                text: data.startmenu.exists ? 'Startmenü' : 'Ins Startmenü', title: 'Eintrag „BridgeControll“ im Startmenü auf dieses Programm setzen',
                onclick: () => startmenuDialog(data.autostart.windows) }) : null,
              h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/einstellungen' }, 'Einstellungen'),
              h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Beenden', onclick: quitDialog })))),
        list);
      app.replaceChildren(main);
    };
    const gen = routeGen;
    const load = async () => {
      try {
        const data = await api('GET', '/api/overview');
        if (gen === routeGen) render(data);
      } catch (error) { if (gen === routeGen && !lastKey) toast('err', 'Status nicht abrufbar', error.message); }
    };
    load().then(() => { if (openJoin) joinDialog(); });
    timer = setInterval(load, 2000);
  }

  function autostartSwitch(data) {
    if (!data.autostart.supported) return null;
    return switchBox(data.autostart.windows ? 'Mit Windows starten' : 'Mit dem PC starten', {
      checked: data.autostart.enabled,
      onchange: async (event) => {
        const on = event.target.checked;
        try {
          await api('POST', '/api/settings', { login_autostart: on });
          toast('ok', on ? 'Startet ab jetzt mit dem PC' : 'Startet nicht mehr mit dem PC');
        } catch (error) { event.target.checked = !on; toast('err', 'Nicht geklappt', error.message); }
      },
    });
  }

  // ---------- Einstellungen (ADR 0017 Nachtrag 6) ----------

  function applyTheme(id) {
    if (!id || id === 'standard') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = id;
  }

  async function settingsScreen() {
    const main = h('main', { class: 'bc-dash b-page-in' });
    app.replaceChildren(main);
    let data;
    try {
      data = await api('GET', '/api/overview');
    } catch (error) {
      toast('err', 'Einstellungen nicht abrufbar', error.message);
      return;
    }
    const look = data.appearance;
    let current = look.theme;
    const presets = h('div', { class: 'bc-designs', role: 'radiogroup', 'aria-labelledby': 'set-theme-label' }, look.themes.map((t) => {
      const radio = h('input', { type: 'radio', name: 'set-theme', value: t.id, checked: t.id === current });
      radio.addEventListener('change', async () => {
        const before = current;
        current = t.id;
        applyTheme(t.id);
        try {
          await api('POST', '/api/settings', { theme: t.id });
          toast('ok', 'Aussehen „' + t.name + '“');
        } catch (error) {
          current = before;
          applyTheme(before);
          presets.querySelector('input[value="' + before + '"]').checked = true;
          toast('err', 'Nicht geklappt', error.message);
        }
      });
      const [bg, card, fg, accent] = t.preview;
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
      return h('label', { class: 'bc-design', 'data-theme-id': t.id }, radio, swatch, h('span', { class: 'bc-design__name', text: t.name }));
    }));
    const u = data.update;
    const updates = u && u.enabled ? updateRow(u)
      : h('p', { class: 'bc-muted bc-p0', text: 'Selbst-Update ist in dieser Version noch aus – neue Versionen gibt es bis dahin über GitHub.' });
    main.replaceChildren(
      h('div', { class: 'bc-dash__head' },
        h('div', { class: 'bc-dash__title' },
          h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), 'Alle Netze'),
          h('h1', { class: 'bc-hero', text: 'Einstellungen' }),
          h('p', { class: 'bc-lead', text: 'Wie BridgeControll aussieht und startet. Am Netz und an den Knoten ändert sich dadurch nichts.' }))),
      h('section', { class: 'bc-card', 'aria-labelledby': 'set-theme-label' },
        h('h2', { class: 'bc-card__title', id: 'set-theme-label', text: 'Aussehen' }),
        h('p', { class: 'bc-muted bc-p0', text: 'Nur die Farben ändern sich. „Wie Windows“ wird hell oder dunkel, je nachdem, was in Windows eingestellt ist.' }),
        presets),
      h('section', { class: 'bc-card' },
        h('h2', { class: 'bc-card__title', text: 'Start' }),
        h('div', { class: 'bc-foot__row' }, autostartSwitch(data),
          data.startmenu && data.startmenu.supported ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button',
            text: data.startmenu.exists ? 'Startmenü-Eintrag erneuern' : 'Ins Startmenü', onclick: () => startmenuDialog(data.autostart.windows) }) : null)),
      h('section', { class: 'bc-card' }, h('h2', { class: 'bc-card__title', text: 'Updates' }), updates),
      h('section', { class: 'bc-card' },
        h('h2', { class: 'bc-card__title', text: 'Über' }),
        h('p', { class: 'bc-text bc-p0', text: 'BridgeControll v2 · Version ' + data.version + ' · auf ' + data.host }),
        data.app_dir ? copyField(data.app_dir, 'App-Ordner') : null,
        h('p', { class: 'bc-muted bc-p0', text: 'Im App-Ordner liegen deine Knoten (Schlüssel, Datenbanken). Das Programm selbst kannst du verschieben oder ersetzen – der Ordner bleibt.' }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'BridgeControll beenden', onclick: quitDialog }))));
  }

  function emptyState() {
    return h('div', { class: 'b-empty' },
      h('img', { class: 'bc-login__mark', src: '/ui/logo/bridge4-bildmarke.svg', alt: '' }),
      h('h3', { text: 'Noch kein Netz' }),
      h('p', { text: 'Erstell dein erstes BridgeNet oder tritt mit einem Einladungslink einem Netz bei. Jeder Knoten läuft als eigenes Programm auf diesem PC.' }),
      h('a', { class: 'b-btn b-btn--primary', href: '#/neu' }, icon('plus'), 'Erstes Netz erstellen'));
  }

  function nodeRow(node, index) {
    const title = node.net ? node.net.name : (node.net_name || node.name);
    const running = ['ready', 'starting', 'waiting'].includes(node.run.state);
    const power = running
      ? h('button', { class: 'b-btn b-btn--secondary', type: 'button', onclick: () => stopDialog(node) }, filledIcon('stop'), 'Stop')
      : h('button', { class: 'b-btn b-btn--primary', type: 'button', disabled: node.run.state === 'stopping',
        onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + node.id + '/start')).then(refresh) }, filledIcon('play'), 'Starten');
    const meta = [runPill(node.run), rolePills(node), nodeChips(node)];
    if (node.run.state === 'failed' && node.run.last_exit) meta.push(h('span', { class: 'srv__step', text: node.run.last_exit }));
    return h('div', { class: 'srv', 'data-node': node.id },
      h('span', { class: 'srv__nr', text: nr(index) }),
      h('div', { class: 'srv__body' },
        h('a', { class: 'srv__name', href: '#/netz/' + node.id, text: title }),
        h('div', { class: 'srv__meta' }, meta)),
      h('div', { class: 'srv__actions' }, power,
        h('button', { class: 'b-icon', type: 'button', 'aria-label': 'Mehr zu ' + title, onclick: () => nodeMenu(node) }, filledIcon('more')),
        h('a', { class: 'b-go', href: '#/netz/' + node.id, 'aria-label': title + ' öffnen' }, icon('arrow'))));
  }

  function refresh() { lastKey = ''; route(); }

  function stopDialog(node) {
    const owner = node.role === 'owner';
    confirmDialog(node.name + ' stoppen?',
      owner ? 'Das ist der Owner-Knoten: Solange er aus ist, nimmt das Netz keine neuen Einträge an (Log-Führer). Clients anderer Empfänger merken nichts.'
        : 'Clients, die bei diesem Knoten wohnen, verlieren kurz die Verbindung. Die Post bleibt gespeichert.',
      'Stoppen', () => api('POST', '/api/nodes/' + node.id + '/stop').then(refresh));
  }

  // Self-update (docs/12): banners above the networks, the switch and "Nach Updates suchen" in the footer.
  function updateBanners(u) {
    if (!u || !u.enabled) return null;
    const out = [];
    const banner = (kind, text, button) => h('div', { class: 'b-banner b-banner--' + kind, role: 'status' }, icon(kind === 'warn' ? 'warn' : 'info'),
      h('span', { class: 'b-banner__text' }, ...text), button || null);
    const now = h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: 'Jetzt aktualisieren', onclick: () => updateDialog(u) });
    if (u.installing) {
      out.push(banner('info', [h('b', { text: 'BridgeControll wird aktualisiert … ' }), 'Gleich startet es neu.']));
    } else if (u.available && u.failed === u.available.version) {
      out.push(banner('warn', [h('b', { text: 'Update auf ' + u.failed + ' ging schief. ' }), 'BridgeControll läuft weiter mit ' + u.version + '.'], now));
    } else if (u.available) {
      out.push(banner('info', [h('b', { text: 'BridgeControll ' + u.available.version + ' ist da. ' }), u.available.notes || ''], now));
    }
    if (u.last && u.last.ok && Date.now() - u.last.at < 24 * 3600 * 1000) {
      out.push(banner('info', [h('b', { text: 'Aktualisiert ' }), 'von ' + u.last.from + ' auf ' + u.last.to + '.']));
    }
    return out;
  }

  function updateRow(u) {
    if (!u || !u.enabled) return null;
    const auto = switchBox('Automatisch aktualisieren', {
      checked: u.auto,
      onchange: async (event) => {
        const on = event.target.checked;
        try {
          await api('POST', '/api/update/auto', { on });
          toast('ok', on ? 'Updates kommen automatisch' : 'Updates nur noch per Knopf');
        } catch (error) { event.target.checked = !on; toast('err', 'Nicht geklappt', error.message); }
      },
    });
    const search = h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Nach Updates suchen' });
    search.addEventListener('click', () => act(search, async () => {
      const state = await api('POST', '/api/update/check', {});
      refresh();
      if (state.available) toast('info', 'BridgeControll ' + state.available.version + ' ist da');
      else toast('ok', 'BridgeControll ist aktuell', 'Version ' + state.version);
    }));
    return h('div', { class: 'bc-foot__row' }, auto, search);
  }

  function updateDialog(u) {
    const size = u.available.size >= 1048576 ? ' (' + Math.round(u.available.size / 1048576) + ' MB)' : '';
    confirmDialog('Auf ' + u.available.version + ' aktualisieren?',
      'BridgeControll lädt die neue Version' + size + ', prüft Paddys Unterschrift und startet neu. Die Knoten sind dafür ein paar Sekunden aus; danach öffnet sich ein neues Fenster.',
      'Aktualisieren', async () => {
        await api('POST', '/api/update/install', {});
        stopTimer();
        app.replaceChildren(h('main', { class: 'bc-login' }, h('div', { class: 'b-empty' }, h('h3', { text: 'BridgeControll startet neu' }),
          h('p', { text: 'Gleich öffnet sich ein neues Fenster mit der neuen Version. Dieses kannst du schließen.' }))));
      }, false);
  }

  function quitDialog() {
    confirmDialog('BridgeControll beenden?', 'Alle Knoten dieses PCs werden sauber gestoppt. Beim nächsten Start laufen die mit Autostart wieder an.',
      'Beenden', async () => {
        await api('POST', '/api/quit');
        stopTimer();
        app.replaceChildren(h('main', { class: 'bc-login' }, h('div', { class: 'b-empty' }, h('h3', { text: 'BridgeControll ist beendet' }), h('p', { text: 'Du kannst dieses Fenster schließen.' }))));
      });
  }

  function nodeMenu(node) {
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'menu-title' },
      h('h3', { id: 'menu-title', text: node.name }),
      h('p', { text: (node.net ? node.net.name : node.net_name || 'Netz') + ' · ' + (node.role === 'owner' ? 'Owner-Knoten' : 'Knoten') }),
      h('div', { class: 'bc-stack--tight' },
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Einstellungen', onclick: () => { close(); settingsDialog(node); } }),
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Speicher fürs Netz', onclick: (event) => storageDialog(node, event.currentTarget, close) }),
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Protokoll', onclick: () => { close(); logDialog(node); } }),
        h('button', { class: 'b-btn b-btn--danger', type: 'button', text: 'Löschen', onclick: () => { close(); deleteDialog(node); } })),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--ghost', type: 'button', text: 'Schließen', onclick: () => close() }))));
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
      : field(prefix + '-url', 'Own public address', own, 'Your own domain or proxy (https). It wins over Tailscale – leave it empty to use Tailscale.');
    const extra = h('div', { class: 'bc-stack--tight', hidden: !o.url }, ownField, o.advanced || null);
    const more = h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', 'aria-expanded': o.url ? 'true' : 'false', text: o.url ? 'Hide advanced' : 'Advanced' });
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
        line.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: 'Your own address is used – Tailscale is not asked.' }));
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
      line.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: 'Asking Tailscale for the address …' }));
      let result;
      try { result = await api('POST', '/api/public/preview', body); } catch (error) { result = { ok: false, error: error.message }; }
      if (mine !== gen) return;
      if (result.ok) {
        line.replaceChildren(note('info', [h('b', { text: 'Public address: ' }), h('span', { class: 'bc-mono', 'data-public-url': result.url, text: result.url + '/' }),
          h('br'), 'Tailscale Funnel on port ' + result.port + (result.shared ? ' (shared with your other public nodes)' : '') + '. Nothing changes before you confirm.']));
      } else {
        lastKey = null;
        line.replaceChildren(note('warn', [h('b', { text: 'Not reachable from the internet yet. ' }), result.error || '',
          o.fallback ? h('br') : null, o.fallback || null]));
      }
    };
    more.addEventListener('click', () => {
      extra.hidden = !extra.hidden;
      more.setAttribute('aria-expanded', String(!extra.hidden));
      more.textContent = extra.hidden ? 'Advanced' : 'Hide advanced';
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
    const lanField = field(prefix + '-lan', 'LAN port (TLS, mDNS)', lan, opts.compact ? null : 'In the same Wi-Fi the nodes find each other without the internet.');
    const sync = () => { lanField.hidden = !lanOn.checked; };
    lanOn.addEventListener('change', sync);
    sync();
    const lanSwitch = h('label', { class: 'b-switch' }, lanOn, h('span', { class: 'b-switch__track' }, h('span', { class: 'b-switch__knob' })), 'Reachable in the LAN');
    // With `tailscale` the address is worked out (the block above); otherwise a field, e.g. in the settings.
    const block = opts.tailscale ? tailscaleBlock(prefix, Object.assign({ url: values.public_url }, opts.tailscale)) : null;
    const urlField = block ? null : field(prefix + '-url', 'Public address (optional)', url,
      opts.urlLocked || 'Empty: only this PC and the LAN. For your own domain or proxy, e.g. https://bridge.example.org/node1');
    return {
      nodes: [lanSwitch, h('div', { class: 'bc-fieldrow' }, field(prefix + '-listen', 'Port on this PC', listen, opts.compact ? null : 'Only 127.0.0.1 – from outside through the LAN or the public address.'), lanField),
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
    const reach = reachFields('set', node, { urlLocked: node.public ? 'Comes from “Make public” – first “Not public any more”.' : null });
    const autostart = switchBox('Start with BridgeControll', { checked: node.autostart });
    // Which addresses other nodes chose this node calls (docs/06 §2 "Adress-Schutz").
    const rules = [['public', 'Public'], ['tailnet', 'Public + tailnet'], ['any', 'All (unsafe)']];
    let rule = node.peer_addresses || 'tailnet';
    const peers = h('div', { class: 'b-field' },
      h('span', { class: 'b-flabel', id: 'set-peers-label', text: 'Addresses of other nodes' }),
      h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-labelledby': 'set-peers-label' },
        rules.map(([value, label]) => h('label', {}, h('input', { type: 'radio', name: 'set-peers', value, checked: value === rule,
          onchange: () => { rule = value; } }), h('span', { text: label })))),
      h('span', { class: 'b-hint', text: 'Which addresses the node calls that another node chose itself. “All” also allows addresses in your home network and on this PC.' }));
    // The reader serves the Bridge-Browser (docs/08 §8).
    const readers = [['off', 'Off'], ['local', 'This PC only'], ['lan', 'Home network (LAN)'], ['tailnet', 'Tailnet']];
    let reader = node.reader || 'local';
    const readerField = h('div', { class: 'b-field' },
      h('span', { class: 'b-flabel', id: 'set-reader-label', text: 'Reader for the Bridge-Browser' }),
      h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-labelledby': 'set-reader-label' },
        readers.map(([value, label]) => h('label', {}, h('input', { type: 'radio', name: 'set-reader', value, checked: value === reader,
          onchange: () => { reader = value; } }), h('span', { text: label })))),
      h('span', { class: 'b-hint', text: 'The reader loads apps of other PCs for your Bridge-Browser and checks every file itself. “This PC only” is the default; “Home network” also lets devices in the LAN in, “Tailnet” your devices in the Tailscale network. With a public address the node gets its own entrance for this PC only.' }));
    const body = [field('set-name', 'Name of the node', name), reach.nodes, peers, readerField, autostart,
      h('p', { class: 'bc-muted bc-p0', text: 'A running node restarts with the new values. A new address or LAN: the owner seals the node again (the dashboard shows “Karte veraltet”).' })];
    formDialog('Settings of ' + node.name, null, body, 'Save', async () => {
      const values = Object.assign({ name: name.value.trim(), autostart: autostart.querySelector('input').checked, peer_addresses: rule, reader }, reach.value());
      const result = await api('POST', '/api/nodes/' + node.id + '/settings', values);
      framesStale = true;
      toast('ok', 'Saved', result.restarted ? 'The node restarts.' : null);
      refresh();
      return true;
    });
  }

  // ---------- Speicher fürs Netz (docs/09 §4a) ----------

  function gbText(bytes) {
    const gb = bytes / 1073741824;
    return (gb >= 10 ? Math.round(gb).toString() : gb.toFixed(1).replace('.', ',')) + ' GB';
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
        h('div', { class: 'b-barhead' }, h('span', { text: 'Belegt' }), h('b', { text: gbText(info.used) + ' von ' + info.limit_gib + ' GB' })),
        h('div', { class: 'b-bar', role: 'img', 'aria-label': gbText(info.used) + ' von ' + info.limit_gib + ' GB belegt' }, fill));
    } else {
      usage = h('p', { class: 'bc-muted bc-p0', text: 'Der Knoten läuft gerade nicht – wie viel belegt ist, steht hier, sobald er läuft.' });
    }
    const services = (node.me && node.me.services) || [];
    const statusBox = h('div', { class: 'bc-stack--tight' });
    const showStatus = (isStorage) => {
      if (isStorage) {
        statusBox.replaceChildren(h('p', { class: 'bc-p0' }, pill('ok', 'Speicher-Knoten'), ' Das Netz legt hier Stücke von Dateien ab.'));
      } else if (node.role === 'owner') {
        const seal = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Als Speicher-Knoten siegeln' });
        seal.addEventListener('click', async () => {
          const done = await act(seal, () => api('POST', '/api/nodes/' + node.id + '/storage-seal', {}), 'Der Knoten ist Speicher-Knoten');
          if (done) { showStatus(true); refresh(); }
        });
        statusBox.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: 'Noch kein Speicher-Knoten: Erst mit dem Dienst „Speicher“ im Siegel legt das Netz hier Stücke ab. Als Owner kannst du ihn gleich siegeln (Stufe und Dienste bleiben, ein Eintrag im Transparenz-Log).' }),
          h('div', { class: 'bc-row' }, seal));
      } else {
        statusBox.replaceChildren(h('p', { class: 'bc-muted bc-p0', text: 'Noch kein Speicher-Knoten. Das entscheidet der Owner des Netzes: Schick ihm den Knoten-Ausweis dieses Knotens – er siegelt ihn mit „Speicher“.' }));
      }
    };
    showStatus(services.includes('storage'));
    const hint = tooFull
      ? 'Auf dem Laufwerk ist zu wenig frei (' + gbText(info.disk_free || 0) + '): Ein Knoten gibt mindestens ' + info.min_gib + ' GB, und 1 GB bleibt immer für den PC.'
      : 'Mindestens ' + info.min_gib + ' GB – sonst passen keine ganzen Stücke von Dateien. Höchstens ' + info.max_gib + ' GB' +
        (typeof info.disk_free === 'number' ? ' (frei auf dem Laufwerk: ' + gbText(info.disk_free) + '; 1 GB bleibt immer für den PC).' : '.') +
        (info.limit_gib > info.max_gib ? ' Eingestellt ist mehr, als frei ist: Der Knoten nimmt nur Stücke an, solange 1 GB frei bleibt.' : '');
    const body = [
      h('p', { class: 'bc-muted bc-p0', text: 'So viel Platz gibt „' + node.name + '“ dem Netz: für verschlüsselte Stücke von Dateien anderer Mitglieder und für die Websites, die er hostet. Lesen kann der Knoten davon nichts – jedes Stück ist nur ein Teil einer verschlüsselten Datei.' }),
      usage,
      field('storage-gib', 'Platz fürs Netz (GB)', amount, hint),
      h('div', { class: 'bc-stack--tight' }, h('span', { class: 'b-flabel', text: 'Hier liegen die Daten' }), copyField(info.folder, 'Ordner der Daten')),
      statusBox,
    ];
    formDialog('Speicher fürs Netz', null, body, 'Speichern', async () => {
      setFieldError('storage-gib', null);
      const gib = Number(amount.value);
      if (!Number.isInteger(gib)) {
        setFieldError('storage-gib', 'Bitte eine ganze Zahl (GB).');
        return false;
      }
      if (gib === info.limit_gib) return true;
      try {
        const result = await api('POST', '/api/nodes/' + node.id + '/storage', { gib });
        toast('ok', 'Gespeichert', result.restarted ? 'Der Knoten startet mit ' + gib + ' GB neu.' : null);
        refresh();
        return true;
      } catch (error) {
        setFieldError('storage-gib', error.message);
        return false;
      }
    }, { wide: true });
  }

  function logDialog(node, path) {
    const box = h('div', { class: 'b-log bc-log', role: 'log', 'aria-label': 'Protokoll' });
    const load = async () => {
      try {
        const data = await api('GET', (path || '/api/nodes/' + node.id + '/log') + '?lines=300');
        box.replaceChildren(...(data.lines.length ? data.lines : ['(noch leer)']).map((line) => h('div', { class: 'b-log__line', text: line })));
        box.scrollTop = box.scrollHeight;
      } catch (error) { toast('err', 'Protokoll nicht lesbar', error.message); }
    };
    const close = openDialog(h('div', { class: 'b-dialog bc-dialog-log', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'log-title' },
      h('h3', { id: 'log-title', text: 'Protokoll von ' + node.name }), box,
      h('div', { class: 'b-dialog__btns' },
        h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Neu laden', onclick: load }),
        h('button', { class: 'b-btn b-btn--primary', type: 'button', text: 'Schließen', onclick: () => close() }))));
    load();
  }

  function deleteDialog(node) {
    const input = h('input', { class: 'b-input', autocomplete: 'off', spellcheck: 'false' });
    const ok = h('button', { class: 'b-btn b-btn--danger-solid', type: 'button', text: 'Löschen', disabled: true });
    input.addEventListener('input', () => { ok.disabled = input.value.trim() !== node.name; });
    const text = node.role === 'owner'
      ? 'Das ist der Owner-Knoten mit dem Admin-Schlüssel. Er verschwindet aus BridgeControll; sein Ordner (mit allen Schlüsseln) wird in den Ordner „backup“ verschoben, nicht gelöscht. Ohne ihn steht das Netz, bis du ihn zurückholst.'
      : 'Der Knoten verschwindet aus BridgeControll. Sein Ordner (mit seinem Schlüssel) wird in den Ordner „backup“ verschoben, nicht gelöscht.';
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'del-title' },
      h('h3', { id: 'del-title', text: node.name + ' löschen?' }), h('p', { text }),
      h('label', { for: 'del-confirm', class: 'bc-muted' }, 'Tippe ', h('span', { class: 'bc-mono', text: node.name }), ' zum Bestätigen'),
      Object.assign(input, { id: 'del-confirm' }),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Abbrechen', onclick: () => close() }), ok)));
    ok.addEventListener('click', async () => {
      const done = await act(ok, () => api('POST', '/api/nodes/' + node.id + '/delete', { confirm: input.value }), 'Knoten entfernt');
      if (done) { close(); location.hash = '#/'; refresh(); }
    });
  }

  // ---------- N04 Netz beitreten ----------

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
        waiting: 'Paste the invite link – the address shows here.',
        fallback: 'The node is made anyway, reachable in your LAN; “Make reachable” in its dashboard tries again.',
      },
    });
    const modes = [['lan', 'LAN only'], ['both', 'LAN + Tailscale'], ['public', 'Tailscale only']];
    let mode = 'lan';
    const seg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': 'Reachability' },
      modes.map(([value, label]) => h('label', {}, h('input', { type: 'radio', name: 'join-reach', value, checked: value === mode,
        onchange: () => { mode = value; syncMode(); } }), h('span', { text: label }))));
    const tailscaleNodes = h('div', { class: 'bc-stack--tight' }, reach.nodes[2]);
    const syncMode = () => {
      reach.setLan(mode !== 'public');
      tailscaleNodes.hidden = mode === 'lan';
      reach.block.setActive(mode !== 'lan');
      reach.lanSwitchInput.closest('label').hidden = true;
    };
    const offer = switchBox('Offer as receiver (the owner must seal)', { checked: true });
    const host = switchBox('Co-host apps (service “web”) – the network’s watchers check the node', {});
    const auto = overviewData && overviewData.autostart.supported
      ? switchBox(overviewData.autostart.windows ? 'Start with Windows' : 'Start with the PC', { checked: overviewData.autostart.enabled }) : null;
    const linkField = field('join-link', 'Invite link', link, 'You get the link from the network’s owner.');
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
      hint.replaceChildren('Checking the link …');
      try {
        const result = await api('POST', '/api/join/check', { link: value });
        if (!result.ok) { setFieldError('join-link', result.error); return; }
        setFieldError('join-link', null);
        hint.hidden = false;
        hint.className = 'b-hint';
        const parts = [];
        parts.push(result.name ? 'Found: “' + result.name + '”' + (result.mode ? ' (' + result.mode + ')' : '') : 'Network ' + short(result.net));
        parts.push(result.reachable ? 'the receiver answers at its address' : (result.lan ? 'address not reachable – in the same LAN it works anyway (fingerprint in the link)' : 'receiver not reachable right now'));
        if (result.code) parts.push('with invite code');
        hint.replaceChildren(parts.join(' · '));
        // Short name and 18+ policy only from a network that answered (not known: the server keeps the node private).
        found = { net: result.net, short: result.short || null, adult: result.adult || null };
        reach.block.refresh();
      } catch (error) { setFieldError('join-link', error.message); }
    };
    link.addEventListener('input', () => { clearTimeout(checkTimer); checkTimer = setTimeout(check, 400); });
    let nameTimer = null;
    name.addEventListener('input', () => { clearTimeout(nameTimer); nameTimer = setTimeout(() => reach.block.refresh(), 400); });
    const body = [linkField, field('join-name', 'Name of the node', name),
      h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Reachability' }), seg), reach.nodes[0], reach.nodes[1], tailscaleNodes, offer, host, auto];
    const dlg = formDialog('Join network', 'Paste the invite link. This PC gets its own node for it.', body, 'Join', async () => {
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
        toast('warn', 'Node created – LAN only', result.public_error);
      } else {
        toast('ok', 'Node created', (result.public ? 'Public address: ' + result.public + '/ · ' : '') + 'It is loading the network’s log now.');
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

  // ---------- N02 Assistent ----------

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
    const labels = ['Name and kind', 'Recovery words', 'Reachability', 'Invite'];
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
      h('button', { class: 'b-btn b-btn--ghost', type: 'button', onclick: cancelWizard }, icon('back'), s.step === 4 ? 'All networks' : 'Cancel'),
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
    const name = h('input', { class: 'b-input', value: s.name, maxlength: '64', autocomplete: 'off', placeholder: 'z. B. Testnetz' });
    const templates = [
      ['open', 'Offen', 'Jeder mit dem Link wird Mitglied.'],
      ['invite', 'Mit Einladung', 'Nur mit einem Einladungscode (empfohlen).'],
      ['closed', 'Geschlossen', 'Nur Admins nehmen Mitglieder auf.'],
    ];
    const hint = h('span', { class: 'b-hint' }, templates.find((t) => t[0] === s.template)[2]);
    const seg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': 'Art des Netzes' },
      templates.map(([value, label, text]) => h('label', {}, h('input', { type: 'radio', name: 'template', value, checked: s.template === value,
        onchange: () => { s.template = value; hint.replaceChildren(text); } }), h('span', { text: label }))));
    // Operator rules (docs/08 §2, ADR 0018): Meldeweg (required), short name for addresses, 18+ policy.
    const contact = h('input', { class: 'b-input', value: s.contact, maxlength: '200', autocomplete: 'email', placeholder: 'z. B. meldungen@beispiel.de' });
    const short = h('input', { class: 'mono', id: 'wiz-short', value: s.short, maxlength: '24', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', 'aria-describedby': 'wiz-short-hint' });
    const shortHint = h('span', { class: 'b-hint', id: 'wiz-short-hint' }, 'So heißen Adressen in deinem Netz: shop.' + (s.short || 'kurzname') + ' – 2–24 Zeichen a–z, 0–9 und -.');
    const shortField = h('div', { class: 'b-field' }, h('label', { for: 'wiz-short', text: 'Kurzname für Adressen' }),
      h('div', { class: 'b-wrap' }, h('span', { class: 'b-affix', text: 'shop.' }), short), shortHint);
    const syncShortHint = () => shortHint.replaceChildren('So heißen Adressen in deinem Netz: shop.' + (short.value.trim() || 'kurzname') + ' – 2–24 Zeichen a–z, 0–9 und -.');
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
      forbidden: 'Standard: Namen und Apps mit 18+-Inhalten werden abgelehnt; gekennzeichnete Apps liefert kein Knoten aus.',
      allowed: 'Nur gekennzeichnet und nie in der sicheren Suche. Als Betreiber bist du für eine nötige Altersprüfung verantwortlich (in Deutschland z. B. JMStV).',
    };
    adultHint.replaceChildren(adultTexts[s.adult]);
    const adultSeg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': 'Inhalte ab 18' },
      [['forbidden', 'Nicht erlaubt'], ['allowed', 'Erlaubt (gekennzeichnet)']].map(([value, label]) => h('label', {},
        h('input', { type: 'radio', name: 'adult', value, checked: s.adult === value, onchange: () => { s.adult = value; adultHint.replaceChildren(adultTexts[value]); } }),
        h('span', { text: label }))));
    const next = h('button', { class: 'b-btn b-btn--primary', type: 'submit', text: 'Weiter zu den Wörtern' });
    const form = h('form', { class: 'bc-stack', novalidate: true },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: 'Neues BridgeNet' }),
        h('p', { class: 'bc-lead', text: 'Wie soll dein Netz heißen, und wer darf hinein? Dieser PC wird der erste Knoten: Log-Führer, Zeuge und Empfänger.' })),
      h('div', { class: 'bc-card' }, field('wiz-name', 'Name des Netzes', name), h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Art' }), seg, hint)),
      h('div', { class: 'bc-card' },
        h('strong', { class: 'bc-card__title', text: 'Du bist der Betreiber' }),
        h('p', { class: 'bc-text', text: 'Wer ein Netz erstellt, ist für dieses Netz verantwortlich – auch dafür, auf Meldungen zu reagieren (NUTZUNGSREGELN.md). Bridge selbst hat keinen zentralen Betreiber.' }),
        field('wiz-contact', 'Meldeweg (Pflicht)', contact, 'Wie man dich erreicht, wenn in deinem Netz etwas Verbotenes auftaucht – z. B. eine E-Mail-Adresse. Er steht öffentlich im Netz; jeder Bridge-Browser zeigt ihn.'),
        shortField,
        h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Inhalte ab 18' }), adultSeg, adultHint)),
      h('div', { class: 'bc-row bc-row--end' }, next));
    if (!s.short && !s.shortTouched && s.name) suggest();
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      s.name = name.value.trim();
      s.contact = contact.value.trim();
      s.short = short.value.trim();
      ['wiz-name', 'wiz-contact', 'wiz-short'].forEach((id) => setFieldError(id, null));
      if (!s.name) { setFieldError('wiz-name', 'Bitte einen Namen eingeben'); return; }
      if (!s.contact) { setFieldError('wiz-contact', 'Bitte einen Meldeweg angeben – ohne ihn kann dich niemand auf Missbrauch hinweisen.'); return; }
      busy(next, true);
      let result = null;
      try {
        result = await api('POST', '/api/wizard/start', { name: s.name, template: s.template, contact: s.contact, short: s.short, adult: s.adult });
      } catch (error) {
        const fields = { name: 'wiz-name', contact: 'wiz-contact', short: 'wiz-short' };
        if (error.field && fields[error.field]) setFieldError(fields[error.field], error.message);
        else toast('err', 'Nicht geklappt', error.message);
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
    const words = h('ol', { class: 'bc-words', id: 'words', 'aria-label': 'Die 24 Wörter' },
      (s.words || []).map((word, index) => h('li', { class: 'bc-word' }, h('span', { class: 'bc-word__nr', text: String(index + 1) }), h('span', { class: 'bc-word__w', text: word }))));
    const inputs = s.quiz.map((position) => h('input', { class: 'b-input', placeholder: 'eintippen', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'data-position': String(position) }));
    const written = h('input', { type: 'checkbox' });
    const next = h('button', { class: 'b-btn b-btn--primary', type: 'submit', text: 'Weiter zu Erreichbarkeit', disabled: true });
    const sync = () => { next.disabled = !(written.checked && inputs.every((input) => input.value.trim())); };
    inputs.forEach((input) => input.addEventListener('input', sync));
    written.addEventListener('change', sync);
    const back = h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Zurück', onclick: () => {
      api('POST', '/api/wizard/cancel', { wizard: s.id }).catch(() => {});
      wipeWords();
      Object.assign(s, { step: 1, id: null, quiz: null });
      renderWizard();
    } });
    const form = h('form', { class: 'bc-stack', novalidate: true, autocomplete: 'off' },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: 'Schreib diese 24 Wörter auf Papier' }),
        h('p', { class: 'bc-lead', text: 'Sie sind der Hauptschlüssel von „' + s.name + '“. Nur damit kannst du Admins einsetzen und das Netz retten. BridgeControll speichert sie nicht – sie werden nur jetzt einmal gezeigt. Zurück heißt: neue Wörter.' })),
      h('div', { class: 'b-banner b-banner--warn', role: 'status' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: 'Kein Foto, keine Datei, keine Cloud.' }), ' Wer die Wörter hat, besitzt das Netz.')),
      words,
      h('div', { class: 'bc-card' }, h('strong', { class: 'bc-card__title', text: 'Kurzer Test' }),
        h('div', { class: 'bc-grid3' }, inputs.map((input, index) => field('quiz-' + s.quiz[index], 'Wort ' + s.quiz[index], input))),
        h('label', { class: 'b-check' }, written, h('span', { class: 'b-check__box' }, icon('check3')), 'Ich habe alle 24 Wörter auf Papier und weiß, wo es liegt.')),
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
        label: 'Make reachable from the internet (Tailscale)',
        on: values.tailscale,
        blocked: s.adult === 'allowed' ? 'This network allows 18+ content – such networks are never public.' : null,
        body: () => (s.id ? { wizard: s.id } : null),
        fallback: 'The network is made anyway, reachable in your LAN; “Make public” in the dashboard tries again.',
      },
    });
    const uses = h('input', { class: 'b-input b-input--mono', inputmode: 'numeric', value: String(s.uses) });
    const create = h('button', { class: 'b-btn b-btn--primary', type: 'submit', text: 'Create network' });
    const form = h('form', { class: 'bc-stack', novalidate: true },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: 'How is your network reachable?' }),
        h('p', { class: 'bc-lead', text: 'The node listens on this PC only. Others reach it in the LAN (encrypted, with a fingerprint) or from the internet – BridgeControll sets up Tailscale Funnel for you.' })),
      h('div', { class: 'bc-card' }, reach.nodes,
        s.template === 'invite' ? field('wiz-uses', 'Invite: how often it can be used', uses, '1–1000 joins, valid for 30 days. More links in the dashboard.') : null),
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
        toast('err', 'Network not created', error.message);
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
      invite: 'The link holds an invite code for ' + (r.uses || 1) + ' joins (30 days). Clients and nodes join with it.',
      open: 'Open network: anyone with this link can join.',
      closed: 'Closed network: with the link, nodes follow the network; an admin admits members.',
    }[s.template];
    const text = [h('p', { class: 'bc-lead', text: modeText })];
    if (r.public) {
      text.push(h('div', { class: 'b-banner b-banner--info', role: 'status', 'data-public': r.public }, icon('globe'), h('span', { class: 'b-banner__text' },
        h('b', { text: 'Reachable from the internet: ' }), h('span', { class: 'bc-mono', text: r.public + '/' }), ' – the link names this address.')));
    }
    if (r.public_error) {
      text.push(h('div', { class: 'b-banner b-banner--warn', role: 'status', 'data-public-error': '' }, icon('warn'), h('span', { class: 'b-banner__text' },
        h('b', { text: 'Not reachable from the internet yet. ' }), r.public_error, h('br'),
        'The network works in your LAN' + (r.lan_port ? ' (switched on, port ' + r.lan_port + ')' : '') + '; “Make public” in the dashboard tries again.')));
    }
    if (r.lan) text.push(h('p', { class: 'bc-text', text: 'The link carries the LAN fingerprint: in the same Wi-Fi, joining works without the internet too.' }));
    if (r.link && r.link.includes('gw=http%3A%2F%2F127.0.0.1')) {
      text.push(h('p', { class: 'bc-muted bc-p0', text: 'Without a public address the link names 127.0.0.1: other PCs find the node in the same LAN only. “Make public” in the dashboard makes it reachable from the internet.' }));
    }
    if (s.short) text.push(h('p', { class: 'bc-text', text: 'Addresses in your network: <name>.' + s.short + ' – register names in the dashboard under “Namen”. Report channel: ' + s.contact }));
    if (r.warning) text.push(h('div', { class: 'b-banner b-banner--warn', role: 'status' }, icon('warn'), h('span', { class: 'b-banner__text', text: r.warning })));
    return h('div', { class: 'bc-stack' },
      h('div', { class: 'bc-head' }, h('h1', { class: 'bc-h1', text: '“' + s.name + '” is ready' }),
        h('p', { class: 'bc-lead', text: 'The owner node is running. Send this link to the PCs and clients that should join.' })),
      h('div', { class: 'bc-result' },
        h('div', { class: 'bc-result__text' }, r.link ? copyField(r.link, 'Invite link') : null, text),
        r.qr ? qrBox(r.qr) : null),
      h('div', { class: 'bc-row bc-row--end' },
        h('a', { class: 'b-btn b-btn--secondary', href: '#/', text: 'Done' }),
        r.node ? h('a', { class: 'b-btn b-btn--primary', href: '#/netz/' + r.node }, 'To the dashboard', icon('arrow')) : null));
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
      reportState.data = { status: reportState.status, reports: [], error: error.message };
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
          const focused = document.activeElement && document.activeElement.id === 'member-search';
          const caret = focused ? document.activeElement.selectionStart : null;
          app.replaceChildren(data.node.role === 'owner' ? ownerView(data, id, (value) => { search = value; load(); }, search)
            : memberView(data));
          if (focused) {
            const input = document.getElementById('member-search');
            if (input) { input.focus(); input.setSelectionRange(caret, caret); }
          }
        }
        const ageEl = document.getElementById('head-age');
        if (ageEl && data.net && data.net.head) ageEl.textContent = 'letzter Kopf vor ' + age(data.net.head.age_ms);
      } catch (error) {
        if (gen === routeGen && !lastKey) {
          app.replaceChildren(h('main', { class: 'bc-dash' }, h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), 'Alle Netze'),
            h('div', { class: 'b-empty' }, h('h3', { text: 'Nicht gefunden' }), h('p', { text: error.message }))));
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
      if (net.evidence > 0) pills.push(pill('err', 'Beweis gegen Log-Führer'));
      else if (net.head) pills.push(pill('ok', 'Log bezeugt · ' + net.head.cosigns + ' von ' + net.witnesses + ' Zeugen'));
      else pills.push(pill('info', 'Log wird bezeugt …', 'spin'));
      pills.push(pill('neutral', net.mode_name));
    } else rolePills(node).forEach((p) => pills.push(p));
    if (net) pills.push(chip('Netz-ID ' + short(net.id)));
    const browserLink = net ? h('a', { class: 'b-btn b-btn--secondary b-btn--sm', href: '#/browser/' + node.id }, icon('globe'), 'Bridge-Browser') : null;
    return h('div', { class: 'bc-dash__head' },
      h('div', { class: 'bc-dash__title' },
        h('div', { class: 'bc-row' }, h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), 'Alle Netze'), browserLink,
          h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/einstellungen' }, 'Einstellungen')),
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
          h('span', { class: 'b-banner__text', text: data.node.run.state === 'off' ? 'Der Owner-Knoten ist aus. Starte ihn auf der Startseite.' : 'Der Owner-Knoten startet …' })));
    }
    const sealedNodes = data.nodes.filter((n) => n.standing.level !== null && n.standing.level >= 1);
    const loginAt = data.login && data.login.node ? data.nodes.find((n) => n.id === data.login.node) : null;
    dashLogin = { node: data.login ? data.login.node : null, name: loginAt ? (loginAt.name || short(loginAt.id)) : (data.login && data.login.node ? short(data.login.node) : '') };
    const openReports = data.reports && data.reports.status === 'open' && !data.reports.error ? data.reports.reports.length : null;
    const stats = [
      [sealedNodes.length, 'Knoten'],
      [net.members, 'Mitglieder'],
      [data.names.total, 'Namen'],
      openReports === null ? [data.candidates.length, 'wartet auf Siegel', data.candidates.length ? 'warn' : null]
        : [openReports, 'offene Meldungen', openReports ? 'warn' : null],
    ];
    const banners = [];
    if (data.login && data.login.takeover) {
      // Networks from before docs/11 §18: the owner node holds the accounts, but nobody is the login node yet.
      banners.push(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: 'Bridge Login ist aus.' }), ' Jedes Netz hat jetzt genau einen Anmelde-Knoten – dein Owner-Knoten hat die Konten schon.'),
        h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: 'Weiter wie bisher',
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/login-on', {}), 'Bridge Login läuft weiter').then(refresh) })));
    }
    if (!net.contact) {
      banners.push(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: 'Meldeweg fehlt.' }), ' Als Betreiber musst du für Meldungen erreichbar sein (NUTZUNGSREGELN.md). Bis dahin zeigt jeder Bridge-Browser dein Netz als „ohne Meldeweg“.'),
        h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: 'Meldeweg eintragen', onclick: () => contactDialog(id) })));
    }
    if (net.evidence > 0) {
      banners.push(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: 'Beweis gegen einen Log-Führer.' }), ' Ein Log-Führer hat zwei verschiedene Log-Versionen gezeigt und ist abgesetzt (docs/06 §5). Prüfe die Log-Regeln.')));
    }
    if (data.candidates.length) {
      const c = data.candidates[0];
      banners.push(h('div', { class: 'b-banner b-banner--info', role: 'status' }, icon('info'),
        h('span', { class: 'b-banner__text' }, h('b', { text: '„' + (c.name || short(c.id)) + '“ ' + (c.offer_gateway ? 'möchte Empfänger werden.' : 'wartet auf ein Siegel.') }), ' Prüf die Knoten-ID, bevor du siegelst.'),
        h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: 'Siegeln', onclick: () => sealDialog(id, { local: c.local, id: c.id, name: c.name, offer: c.offer_gateway, urls: (data.nodes.find((n) => n.id === c.id) || {}).urls }) })));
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
          h('div', { class: 'srv__meta' }, a.banned ? pill('err', 'Gesperrt') : (a.state === 'serving' ? pill('ok', 'Version ' + a.version) : pill('info', 'Holt Version ' + a.version, 'spin')),
            a.address ? chip(a.address) : null, chip(plural(a.hosts, 'Host', 'Hosts')), chip('App ' + short(a.id)), chip('Owner ' + short(a.owner)))),
        h('div', { class: 'srv__actions' },
          serving && a.public ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.public, target: '_blank', rel: 'noopener noreferrer', title: 'Über die öffentliche Adresse – mit Bridge Login' }, icon('globe'), 'Öffentlich') : null,
          serving && a.view ? h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: a.view, target: '_blank', rel: 'noopener noreferrer', title: 'Auf diesem PC (ohne Login)' }, icon('external'), 'Ansehen') : null,
          !a.banned && own && key.records ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Einträge',
            onclick: (event) => entriesDialog(id, key, event.currentTarget) }) : null,
          !a.banned && own && key.template ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Bearbeiten',
            onclick: (event) => templateEdit(id, data, key, event.currentTarget) }) : null,
          !a.banned && own && !key.template ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Neue Version',
            onclick: () => siteDialog(id, data, key) }) : null,
          !a.banned && own && a.state === 'serving' ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Hosts',
            onclick: () => hostsDialog(id, data, a) }) : null,
          own ? h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: 'Löschen', onclick: () => deleteSiteDialog(id, a) })
            : (a.banned ? null : h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: 'Sperren',
              onclick: () => banDialog(id, a.id, a.name || 'diese App', true) })))); }) : [h('p', { class: 'bc-empty-line', text: data.app_keys.length
      ? 'Keine App auf dem Owner-Knoten. Deine Apps (' + data.app_keys.map((a) => a.name).join(', ') + ') liegen auf anderen Hosts – im Bridge-Browser findest du sie über ihre Namen.'
      : 'Noch keine Website. „Website aus Vorlage“ macht eine fertige Seite (Gästebuch, Umfrage, Termine …) mit ein paar Feldern; „Website hochladen“ macht einen Ordner auf diesem PC zur Website.' })];

    const searchInput = h('input', { class: 'b-input', id: 'member-search', placeholder: 'Name oder ID', value: search, autocomplete: 'off', spellcheck: 'false' });
    let searchTimer = null;
    searchInput.addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => onSearch(searchInput.value.trim()), 300); });
    const operatorId = data.operator ? data.operator.id : null;
    const members = data.members.list.length ? data.members.list.map((m) => h('div', { class: 'bc-member' },
      h('span', { class: 'bc-member__name', title: m.id }, m.id === operatorId ? 'Du (Betreiber)' : (m.name || (m.node ? 'Knoten' : 'Mitglied')), ' ', h('span', { class: 'bc-member__id', text: short(m.id) })),
      m.standing.banned ? pill('err', 'Gesperrt') : pill(m.standing.level >= 1 ? 'info' : 'neutral', 'Stufe ' + (m.standing.level === null ? '–' : m.standing.level)),
      m.id === operatorId ? null : m.standing.banned
        ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Entsperren', onclick: () => confirmDialog('Sperre aufheben?', 'Die Sperre von ' + (m.name || short(m.id)) + ' wird widerrufen (Eintrag im Transparenz-Log).', 'Aufheben', () => api('POST', '/api/nodes/' + id + '/unban', { subject: m.id }).then(refresh), false) })
        : h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Sperren', onclick: () => banDialog(id, m.id, m.name || short(m.id), false) })))
      : [h('p', { class: 'bc-empty-line', text: search ? 'Niemand gefunden.' : 'Noch keine Mitglieder.' })];
    if (data.members.more && !search) members.push(h('p', { class: 'bc-muted bc-p0', text: 'Gezeigt: ' + data.members.list.length + ' von ' + net.members + ' – suche nach Name oder ID.' }));

    const link = data.link;
    const invite = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: 'Einladen' }),
      link ? copyField(link.link, 'Einladungslink') : h('p', { class: 'bc-muted bc-p0', text: net.mode === 'invite' ? 'Erstell einen Link mit Einladungscode.' : 'Erstell den Link für dieses Netz.' }),
      h('div', { class: 'bc-row' },
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: net.mode === 'invite' ? 'Neuer Link (5×)' : 'Link erstellen',
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/invite', { uses: 5, days: 30 }), 'Link erstellt').then((r) => { if (r) refresh(); }) }),
        link ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'QR-Code', onclick: () => qrDialog(link) }) : null,
      ),
      data.invites.length ? h('p', { class: 'bc-muted bc-p0', text: data.invites.map((i) => i.left + ' von ' + i.uses + ' frei').slice(0, 3).join(' · ') + ' (offene Einladungen)' }) : null);

    const logBox = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: 'Transparenz-Log' }),
      h('p', { class: 'bc-text' }, net.log_size.toLocaleString('de-DE') + ' Einträge · ',
        h('span', { id: 'head-age', text: net.head ? 'letzter Kopf vor ' + age(net.head.age_ms) : 'noch kein bezeugter Kopf' }),
        ' · ' + (net.evidence ? net.evidence + ' Beweise gegen Log-Führer' : 'keine Beweise gegen Log-Führer')),
      h('p', { class: 'bc-muted bc-p0', text: 'Manifest Version ' + net.manifest_version + ' · ' + net.witnesses + ' Zeugen, Schwelle ' + net.threshold + (net.truncated ? ' · Anzeige gekürzt' : '') }));
    const rules = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: 'Regeln für Namen' }),
      h('p', { class: 'bc-text', text: 'Adressen: <name>.' + (net.short || '–') + ' · Inhalte ab 18: ' + (net.adult === 'allowed' ? 'erlaubt (gekennzeichnet)' : 'nicht erlaubt') }),
      h('p', { class: 'bc-muted bc-p0' }, 'Meldeweg: ', net.contact ? h('span', { class: 'bc-mono', text: net.contact }) : h('b', { text: 'fehlt' }),
        net.contact ? ' · ' : null,
        net.contact ? h('button', { class: 'bc-link-btn', type: 'button', text: 'ändern', onclick: () => contactDialog(id, net.contact) }) : null));
    const watch = h('div', { class: 'bc-stack--tight' },
      h('h2', { class: 'bc-h2', text: 'Wächter' }),
      h('p', { class: 'bc-text', text: data.watch
        ? 'Der Owner-Knoten ist Wächter: ' + data.watch.nodes + ' angemeldete Knoten, ' + data.watch.seals + ' Stufe-1-Siegel, heute ' + data.watch.used_today + ' von ' + data.watch.per_day + '.'
        : 'Kein Wächter auf dem Owner-Knoten. Stufe 1 vergeben nur Admins (oder ein Knoten mit Dienst „watch“).' }));

    return h('main', { class: 'bc-dash' },
      header(data, stats), banners,
      h('div', { class: 'bc-cols' },
        h('section', { class: 'bc-cols__main', 'aria-label': 'Knoten' },
          h('h2', { class: 'bc-h2 bc-list-title', text: 'Knoten' }), h('div', { class: 'bc-list' }, nodeRows),
          h('div', { class: 'bc-row bc-list-after' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', onclick: () => sealDialog(id, null) }, icon('plus'), 'Knoten von einem anderen PC siegeln (Ausweis)')),
          h('div', { class: 'bc-row bc-row--between bc-section-gap' }, h('h2', { class: 'bc-h2 bc-list-title', text: 'Apps' }),
            h('div', { class: 'bc-row' },
              h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', onclick: () => siteDialog(id, data, null) }, icon('plus'), 'Website hochladen'),
              h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', onclick: (event) => templateChooser(id, data, event.currentTarget) }, icon('plus'), 'Website aus Vorlage'))),
          h('div', { class: 'bc-list' }, appRows),
          bridge3Section(data, id),
          reportsSection(data, id),
          namesSection(data, id)),
        h('aside', { class: 'bc-cols__side', 'aria-label': 'Mitglieder und Einladungen' },
          publicSection(data, id),
          abilitiesSection(data, id),
          backupSection(data, id),
          invite,
          h('div', { class: 'bc-stack--tight' }, h('h2', { class: 'bc-h2', text: 'Mitglieder' }), field('member-search', 'Suchen', searchInput), members),
          rules, logBox, watch)));
  }

  function dashNodeRow(ownerId, n, index, net) {
    const level = n.standing.level;
    const meta = [];
    if (n.running === true) meta.push(pill('ok', 'Läuft', 'live'));
    else if (n.running === false) meta.push(pill('neutral', 'Aus', 'hollow'));
    if (n.standing.banned) meta.push(pill('err', 'Gesperrt'));
    else if (level !== null && level >= 1) meta.push(pill('info', 'Stufe ' + level));
    else meta.push(pill('warn', 'Wartet auf Siegel'));
    n.standing.roles.forEach((role) => meta.push(chip(role)));
    if (n.lan) meta.push(chip('LAN'));
    if (n.card_stale) meta.push(pill('warn', 'Karte veraltet'));
    meta.push(chip('ID ' + short(n.id)));
    const actions = [];
    if (!n.self && (level === null || level < 2) && n.local) {
      actions.push(h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: 'Siegeln', onclick: () => sealDialog(ownerId, { local: n.local, id: n.id, name: n.name, urls: n.urls }) }));
    }
    if (n.card_stale && n.local) {
      actions.push(h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Neu siegeln',
        onclick: () => sealDialog(ownerId, { local: n.local, id: n.id, name: n.name, level, services: n.standing.services, urls: n.urls }) }));
    }
    const infra = n.standing.roles.includes('Log-Führer') || n.standing.roles.includes('Zeuge');
    if (!n.self && !infra && level !== null && level >= 1) {
      actions.push(h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Siegel entziehen', onclick: () => confirmDialog(
        'Siegel von ' + (n.name || short(n.id)) + ' entziehen?', 'Der Knoten verliert Stufe und Dienste im ganzen Netz (Eintrag im Transparenz-Log, wirkt in wenigen Sekunden).'
          + (dashLogin.node === n.id ? ' Er ist der Anmelde-Knoten: Danach ist Bridge Login aus, bis du einen neuen festlegst.' : ''),
        'Entziehen', () => api('POST', '/api/nodes/' + ownerId + '/unseal', { node: n.id }).then(() => { toast('ok', 'Siegel entzogen'); refresh(); })) }));
    }
    return h('div', { class: 'srv', 'data-id': n.id },
      h('span', { class: 'srv__nr', text: nr(index) }),
      h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: n.name || short(n.id) }), h('div', { class: 'srv__meta' }, meta)),
      h('div', { class: 'srv__actions' }, actions));
  }

  function memberView(data) {
    const node = data.node;
    const me = node.me;
    const stats = node.net ? [[node.net.log_size, 'Log-Einträge'], [node.net.gateways, 'Empfänger'], [node.net.members, 'Mitglieder']] : null;
    const level = me && me.level !== null && me.level !== undefined ? me.level : null;
    const status = !node.net ? 'Der Knoten lädt das Log des Netzes …'
      : level !== null && level >= 2 ? 'Dein Knoten ist gesiegelt (Stufe ' + level + '): ' + (me.roles.join(', ') || 'ohne Dienste') + '.'
        : 'Dein Knoten folgt dem Netz. Damit er Empfänger wird, siegelt ihn der Owner – schick ihm dafür den Knoten-Ausweis.';
    return h('main', { class: 'bc-dash' }, header(data, stats),
      h('div', { class: 'b-banner b-banner--info', role: 'status' }, icon('info'), h('span', { class: 'b-banner__text', text: status })),
      h('div', { class: 'bc-cols' },
        h('section', { class: 'bc-cols__main bc-stack', 'aria-label': 'Dein Knoten' },
          h('h2', { class: 'bc-h2', text: 'Knoten-Ausweis' }),
          h('p', { class: 'bc-text', text: 'Der Owner fügt diesen Ausweis in seinem Dashboard ein („Knoten von einem anderen PC siegeln“) und vergleicht dabei die ersten 12 Zeichen der Knoten-ID mit dieser Anzeige – am besten am Telefon oder direkt am Bildschirm.' }),
          node.ausweis ? copyField(node.ausweis, 'Knoten-Ausweis') : h('p', { class: 'bc-muted bc-p0', text: 'Erscheint, sobald der Knoten läuft.' }),
          h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Knoten-ID' }),
            node.node_id ? h('span', { class: 'bc-mono', id: 'node-id', text: node.node_id }) : h('span', { class: 'bc-muted', text: '–' }))),
        h('aside', { class: 'bc-cols__side' },
          publicSection(data, node.id),
          h('div', { class: 'bc-stack--tight' }, h('h2', { class: 'bc-h2', text: 'Erreichbarkeit' }),
            h('div', { class: 'bc-row' }, nodeChips(node))),
          node.net ? h('div', { class: 'bc-stack--tight' }, h('h2', { class: 'bc-h2', text: 'Netz' }),
            h('p', { class: 'bc-text', text: node.net.name + ' · ' + node.net.mode + ' · ' + (node.net.witnessed ? 'Log bezeugt' : 'Log wird bezeugt') }),
            h('p', { class: 'bc-mono', text: node.net.id })) : null)));
  }

  // ---------- Bridge-3-Server (docs/11 §8) ----------

  function bridge3Section(data, id) {
    const b3 = data.bridge3;
    if (!b3) return null;
    const states = { running: ['ok', 'Läuft', 'live'], waiting: ['warn', 'Startet neu'], failed: ['err', 'Abgestürzt'], stopping: ['info', 'Stoppt', 'spin'], off: ['neutral', 'Aus', 'hollow'] };
    const setup = !b3.code_dir
      ? h('p', { class: 'bc-muted bc-p0' }, 'Realms, Topics, Commands und Friends aus Bridge 3 laufen hier in echten Bridge-3-Servern. Dafür einmal den Bridge-3-Ordner einstellen. ',
        h('button', { class: 'bc-link-btn', type: 'button', text: 'Einstellen', onclick: () => bridge3SettingsDialog(b3) }))
      : h('p', { class: 'bc-muted bc-p0' }, 'Ordner: ', h('span', { class: 'bc-mono', text: b3.code_dir }),
        b3.check && b3.check.ok ? ' · Python: ' + b3.check.python : '',
        b3.check && !b3.check.ok ? h('span', { class: 'bc-err-text', text: ' · ' + b3.check.problem }) : '',
        ' · ', h('button', { class: 'bc-link-btn', type: 'button', text: 'ändern', onclick: () => bridge3SettingsDialog(b3) }));
    const rows = b3.servers.length ? b3.servers.map((server, index) => {
      const state = states[server.state] || states.off;
      const running = server.state === 'running' || server.state === 'waiting';
      return h('div', { class: 'srv' },
        h('span', { class: 'srv__nr', text: nr(index) }),
        h('div', { class: 'srv__body' }, h('span', { class: 'srv__name', text: server.name }),
          h('div', { class: 'srv__meta' }, pill(state[0], state[1], state[2]), chip('ID ' + server.id), chip('Port ' + server.port),
            server.last_exit && server.state !== 'running' ? h('span', { class: 'bc-muted', text: server.last_exit }) : null),
          copyField(server.url, 'Adresse von ' + server.name)),
        h('div', { class: 'srv__actions' },
          running
            ? h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Stop',
              onclick: (event) => act(event.currentTarget, () => api('POST', '/api/bridge3/' + server.id + '/stop', {}), 'Gestoppt').then(refresh) })
            : h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: 'Starten',
              onclick: (event) => act(event.currentTarget, () => api('POST', '/api/bridge3/' + server.id + '/start', {}), 'Startet').then(refresh) }),
          h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Protokoll', onclick: () => logDialog({ name: server.name }, '/api/bridge3/' + server.id + '/log') }),
          h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: 'Löschen', onclick: () => bridge3DeleteDialog(server) })));
    }) : [h('p', { class: 'bc-empty-line', text: 'Noch kein Bridge-3-Server in diesem Netz.' })];
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': 'Bridge-3-Server' },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: 'Bridge-3-Server' }),
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', onclick: () => (b3.code_dir ? bridge3AddDialog(id) : bridge3SettingsDialog(b3)) }, icon('plus'), 'Bridge-3-Server hinzufügen')),
      setup, h('div', { class: 'bc-list' }, rows));
  }

  function bridge3SettingsDialog(b3) {
    const dir = h('input', { class: 'b-input b-input--mono', id: 'b3-dir', autocomplete: 'off', spellcheck: 'false', value: b3.code_dir || '', placeholder: 'C:\\Users\\name\\Documents\\Programmieren\\Projekte\\Bridge' });
    const python = h('input', { class: 'b-input b-input--mono', id: 'b3-python', autocomplete: 'off', spellcheck: 'false', value: b3.python || '', placeholder: 'leer = automatisch' });
    const body = [
      field('b3-dir', 'Bridge-3-Ordner', dir, 'Der Ordner mit main.py (Branch bridge-3).'),
      field('b3-python', 'Python (optional)', python, 'Leer: BridgeControll sucht selbst (.venv von BridgeControll 3, dann py -3). Es braucht die Pakete aus requirements.txt.')];
    formDialog('Bridge-3-Server: Einstellungen', null, body, 'Speichern und prüfen', async () => {
      const result = await api('POST', '/api/bridge3/settings', { code_dir: dir.value, python: python.value });
      if (result.ok) toast('ok', 'Bridge 3 bereit', 'Python: ' + result.python);
      else toast('warn', 'Gespeichert, aber', result.problem);
      refresh();
      return true;
    });
  }

  function bridge3AddDialog(id) {
    const sid = h('input', { class: 'b-input b-input--mono', id: 'b3-id', autocomplete: 'off', spellcheck: 'false', maxlength: '40', placeholder: 'z. B. spiel' });
    const name = h('input', { class: 'b-input', id: 'b3-name', autocomplete: 'off', maxlength: '64', placeholder: 'z. B. Mein Spiel' });
    const password = h('input', { class: 'b-input', id: 'b3-pw', type: 'password', autocomplete: 'new-password', maxlength: '200' });
    const body = [
      field('b3-name', 'Name', name),
      field('b3-id', 'Server-ID', sid, 'Teil der Adresse …/bridge3/<ID> – danach fest. a-z, 0-9 und -.'),
      field('b3-pw', 'Admin-Passwort', password, 'Mindestens 8 Zeichen – damit meldest du dich im Dashboard des Bridge-3-Servers an.'),
      h('p', { class: 'bc-muted bc-p0', text: 'Der Server läuft wie in Bridge 3 (alles im Arbeitsspeicher, Passwort-Schutz) und ist über die Adresse des Netzes erreichbar. Am besten das Netz zuerst öffentlich machen – sonst ändert sich die Adresse später.' })];
    name.addEventListener('input', () => {
      if (!sid.dataset.touched) sid.value = name.value.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ß/g, 'ss').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
    });
    sid.addEventListener('input', () => { sid.dataset.touched = '1'; });
    formDialog('Bridge-3-Server hinzufügen', null, body, 'Hinzufügen', async () => {
      const result = await api('POST', '/api/nodes/' + id + '/bridge3-add', { id: sid.value, name: name.value, password: password.value, autostart: true });
      if (result.started) toast('ok', 'Bridge-3-Server startet', result.url);
      else toast('warn', 'Angelegt, aber nicht gestartet', result.problem || '');
      refresh();
      return true;
    });
  }

  function bridge3DeleteDialog(server) {
    const input = h('input', { class: 'b-input', autocomplete: 'off', spellcheck: 'false' });
    const ok = h('button', { class: 'b-btn b-btn--danger-solid', type: 'button', text: 'Löschen', disabled: true });
    input.addEventListener('input', () => { ok.disabled = input.value.trim() !== server.id; });
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'b3-del-title' },
      h('h3', { id: 'b3-del-title', text: server.name + ' löschen?' }),
      h('p', { text: 'Der Server stoppt und verschwindet. Was er im Arbeitsspeicher hatte (Realms, Nachrichten), ist danach weg. Tippe zum Bestätigen: ' + server.id }),
      input,
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Abbrechen', onclick: () => close() }), ok)));
    ok.addEventListener('click', async () => {
      const done = await act(ok, () => api('POST', '/api/bridge3/' + server.id + '/delete', { confirm: input.value }), 'Gelöscht');
      if (done !== null) { close(); refresh(); }
    });
  }

  // ---------- Öffentlich (docs/11 §5) ----------

  function publicSection(data, id) {
    const node = data.node;
    const pub = node.public;
    const summary = data.public || {};
    const owner = node.role === 'owner';
    const title = h('h2', { class: 'bc-h2', text: owner ? 'Public' : 'Over the internet' });
    if (!pub) {
      const adult = node.net && node.net.adult === 'allowed';
      return h('div', { class: 'bc-stack--tight' }, title,
        h('p', { class: 'bc-text', text: owner
          ? 'Make the websites and apps of this network reachable for everyone on the internet – through Tailscale Funnel, free of charge. BridgeControll works the address out itself; several networks and nodes share one port.'
          : 'Make this node reachable from the internet – through Tailscale Funnel on this PC, free of charge. Then it helps the network outside your home network too, e.g. as a storage node. It shows websites only once the owner gives it level 3.' }),
        adult ? h('p', { class: 'bc-muted bc-p0', text: 'This network allows 18+ content – such networks are never public.' })
          : h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: owner ? 'Make public' : 'Make reachable', onclick: () => publicDialog(id, summary, owner) })));
    }
    const base = pub.url + '/';
    const stop = (question, text) => confirmDialog(question, text, 'Stop',
      () => api('POST', '/api/nodes/' + id + '/public-off', {}).then((r) => { if (r && r.warning) toast('warn', 'Note', r.warning); refresh(); }));
    if (!owner) {
      return h('div', { class: 'bc-stack--tight' }, title,
        h('div', { class: 'bc-row' }, pill('ok', 'Reachable', 'live')),
        copyField(base, 'Public address'),
        h('p', { class: 'bc-muted bc-p0', text: 'If the owner node is on this PC, it has sealed the node with this address already. Otherwise send the owner your node card (Knoten-Ausweis – it holds the address now); they seal the node again with it, e.g. with “Storage” – then it also holds Bridge Login accounts.' }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Not reachable any more',
          onclick: () => stop('Not reachable any more?', 'The node is then reachable on this PC and in your home network only. It restarts briefly.') })));
    }
    const parts = [title,
      h('div', { class: 'bc-row' }, pub.web ? pill('ok', 'Websites public', 'live') : pill('warn', 'Websites off (emergency stop)')),
      copyField(base, 'Public address'),
      h('p', { class: 'bc-muted bc-p0' }, h('a', { href: base, target: '_blank', rel: 'noopener noreferrer', text: 'Open start page' }), ' · ',
        h('a', { href: base.replace(/\/$/, '') + '/status', target: '_blank', rel: 'noopener noreferrer', text: 'Status' }),
        summary.funnel_port && summary.funnel_port !== 443 ? ' · Port ' + summary.funnel_port : '')];
    parts.push(h('div', { class: 'bc-row' },
      pub.web
        ? h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: 'Websites off',
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/public-web', { on: false }), 'Websites are off').then(refresh) })
        : h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Websites on',
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/public-web', { on: true }), 'Websites are public again').then(refresh) }),
      h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Not public any more',
        onclick: () => stop('Not public any more?', 'The network is then reachable on this PC and inside the network only. The node restarts briefly.') })));
    return h('div', { class: 'bc-stack--tight' }, parts);
  }

  // "Make reachable now" next to an option that needs a public https address (docs/11 §19.5): the same function as
  // "Make public"/"Make reachable" (address worked out, Funnel, sealed again). `done(url)` once it worked.
  function reachNowButton(localId, done) {
    const button = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Make reachable now', 'data-reach-now': localId });
    button.addEventListener('click', async () => {
      const result = await act(button, () => api('POST', '/api/nodes/' + localId + '/public', {}));
      if (!result) return;
      toast('ok', 'Reachable', result.url + '/');
      button.remove();
      done(result.url);
      refresh();
    });
    return button;
  }

  // ---------- Was kann mein Netz? (docs/11 §9) ----------

  function abilitiesSection(data, id) {
    const list = data.abilities;
    if (!list || !list.length) return null;
    const looks = { green: ['ok', 'Bereit'], yellow: ['warn', 'Geht, aber schwach'], red: ['err', 'Fehlt'] };
    const rows = list.map((a) => {
      const [kind, text] = looks[a.status] || looks.red;
      return h('div', { class: 'bc-stack--tight', 'data-ability': a.key },
        h('div', { class: 'bc-row bc-row--between' }, h('b', { text: a.name }), pill(kind, text)),
        h('p', { class: 'bc-muted bc-p0', text: a.have + ' von ' + a.green + ' · braucht ' + a.needs }),
        a.key === 'storage' && data.node ? h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button',
          text: 'Speicher fürs Netz', onclick: (event) => storageDialog(data.node, event.currentTarget) })) : null);
    });
    const login = data.login || {};
    const loginNode = login.node ? (data.nodes.find((n) => n.id === login.node) || { id: login.node }) : null;
    const copies = Math.max(0, (login.holders || 0) - (loginNode ? 1 : 0));
    let action;
    if (loginNode) {
      const address = (loginNode.urls || []).find((url) => /^https:\/\//.test(url));
      const where = (loginNode.self ? 'dieser Owner-Knoten' : '„' + (loginNode.name || short(loginNode.id)) + '“') + (address ? ' (' + address + ')' : '');
      const count = typeof login.accounts === 'number' ? ' ' + plural(login.accounts, 'Konto', 'Konten') + ' bisher.' : '';
      const backup = copies ? ' ' + plural(copies, 'Kopie', 'Kopien') + ' der Konten auf Speicher-Knoten.'
        : ' Noch keine Kopie – mit einem Speicher-Knoten (Stufe 2) auf einem anderen PC gehen die Konten nicht verloren.';
      action = h('div', { class: 'bc-stack--tight', id: 'login-node' },
        h('p', { class: 'bc-muted bc-p0', text: 'Anmelde-Knoten: ' + where + ' – alle Anmeldungen laufen dort, an seiner öffentlichen Adresse (Passkeys ohne Passwort und E-Mail).' + backup + count }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Anmelde-Knoten wechseln',
          onclick: () => loginNodeDialog(data, id, loginNode) })));
    } else if (login.takeover) {
      action = h('div', { class: 'bc-stack--tight', id: 'login-node' },
        h('p', { class: 'bc-muted bc-p0', text: 'Bridge Login ist aus: Jedes Netz hat jetzt genau einen Anmelde-Knoten. Dein Owner-Knoten hat die Konten schon – ein Klick, und alles läuft weiter wie bisher (Adresse und Passkeys bleiben).' }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--primary b-btn--sm', type: 'button', text: 'Weiter wie bisher',
          onclick: (event) => act(event.currentTarget, () => api('POST', '/api/nodes/' + id + '/login-on', {}), 'Bridge Login läuft weiter').then(refresh) })));
    } else {
      action = h('div', { class: 'bc-stack--tight', id: 'login-node' },
        h('p', { class: 'bc-muted bc-p0', text: 'Noch kein Anmelde-Knoten – Bridge Login ist aus. Wer sich auf einer Website anmelden will, sieht eine Warnung. Leg einen Knoten fest, der die Konten hält und alle Anmeldungen annimmt.' }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Anmelde-Knoten festlegen',
          onclick: () => loginNodeDialog(data, id, null) })));
    }
    return h('div', { class: 'bc-stack--tight', id: 'abilities' }, h('h2', { class: 'bc-h2', text: 'Was kann mein Netz?' }), rows, action);
  }

  // The login node as the last owner dashboard showed it (for the seal dialog: only one, docs/11 §18).
  let dashLogin = { node: null, name: '' };

  // Anmelde-Knoten festlegen / wechseln (docs/11 §18.4): one node takes every login, at its public address. A node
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
      const hint = now ? 'login node now' : (n.self ? 'this PC – good if it runs most of the time' : 'level ' + n.standing.level + ' → becomes level 3');
      const input = h('input', { type: 'radio', name: 'login-node', value: n.id, disabled: now || !address, onchange: () => { chosen = n.id; } });
      const detail = h('span', { class: 'bc-muted bc-mono', text: address ? address + ' · ' + hint : 'Needs a public https address' });
      const local = n.local || (n.self ? ownerId : null);
      const fix = address ? null
        : local ? reachNowButton(local, (url) => {
          input.disabled = false;
          input.checked = true;
          chosen = n.id;
          detail.textContent = url + ' · ' + hint;
          row.classList.remove('is-disabled');
        })
          : h('span', { class: 'bc-muted', text: 'On its PC: “Make reachable”, then seal it again with its node card.' });
      const row = h('div', { class: 'bc-stack--tight' + (address ? '' : ' is-disabled'), 'data-login-choice': n.id },
        h('label', { class: 'b-radio' }, input, h('span', { class: 'b-radio__dot' }),
          h('span', { class: 'bc-stack--tight' }, h('b', { text: n.name || short(n.id) }), detail)),
        fix ? h('div', { class: 'bc-row' }, fix, n.self && local ? h('span', { class: 'bc-muted', text: 'also makes this network’s websites public' }) : null) : null);
      return row;
    });
    const understood = checkBox('Understood: every user creates a new passkey at the new login node (with their recovery code).', { value: 'ok' });
    const body = [
      h('p', { class: 'bc-muted bc-p0', text: 'Every sign-in goes through this one node; the users’ passkeys belong to its address. Take a device that always runs. It is sealed with level 3 (trusted); storage nodes keep a copy of the accounts.' }),
      h('div', { class: 'bc-stack--tight', role: 'radiogroup', 'aria-label': 'Login node' }, radios),
      current ? h('div', { class: 'b-banner b-banner--warn', role: 'note' }, icon('warn'), h('span', { class: 'b-banner__text' },
        h('b', { text: 'When switching, the accounts move along' }), ' (the previous login node keeps a copy) – the passkeys do not: they belong to the old address.')) : null,
      current ? understood : null];
    formDialog(current ? 'Switch login node' : 'Set login node', null, body, current ? 'Switch' : 'Set', async () => {
      if (!chosen) throw new Error('Please choose a node.');
      if (current && !understood.querySelector('input').checked) throw new Error('Please confirm that the users need new passkeys.');
      const result = await api('POST', '/api/nodes/' + ownerId + '/login-node', { node: chosen });
      toast('ok', 'Login node set', result.address);
      refresh();
      return true;
    }, { wide: true });
  }

  // Mithosten (docs/07 §8a): which nodes of the network serve this website; the owner node always stays a host. A node
  // that cannot (no seal with "Apps (web)") says why and offers "Seal now" (docs/11 §19.5).
  function hostsDialog(ownerId, data, a) {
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
      const hint = n.self ? 'Owner node – always stays a host'
        : !web ? (now ? 'Seal without “Apps (web)” – deselect' : 'Needs a seal with “Apps (web)”')
          : (now ? 'Host' : 'can co-host');
      const seal = !n.self && !web && !st.banned
        ? h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Seal now', 'data-seal-now': n.id, onclick: () => {
          if (dlg) dlg.close();
          const services = Array.from(new Set((st.services && st.services.length ? st.services : ['gateway']).concat(['web'])));
          sealDialog(ownerId, { local: n.local, id: n.id, name: n.name, level: typeof st.level === 'number' && st.level >= 1 ? st.level : 2, services, urls: n.urls });
        } }) : null;
      return h('div', { class: 'bc-row bc-row--between', 'data-host': n.id }, box, h('span', { class: 'bc-row' }, h('span', { class: 'bc-muted', text: hint }), seal));
    });
    const body = [h('div', { class: 'bc-stack--tight' }, rows),
      h('p', { class: 'bc-muted bc-p0', text: 'A node can co-host once you sealed it with the service “Apps (web)”. It fetches the files itself; then the website stays reachable when a PC is off.' })];
    dlg = formDialog('Hosts of “' + (a.name || short(a.id)) + '”', 'These nodes serve the website – for every member’s Bridge-Browser and, for templates, with all entries.', body, 'Save', async () => {
      const hosts = boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => i.value);
      const result = await api('POST', '/api/nodes/' + ownerId + '/app-hosts', { app: a.id, hosts });
      toast('ok', result.changed ? 'Hosts saved' : 'Nothing changed',
        result.changed ? 'Version ' + result.version + ' – new hosts fetch the files in the next seconds.' : null);
      refresh();
      return true;
    }, { wide: true });
  }

  // Owner backup (docs/12 §10): when it was last saved, on how many hosts; "Jetzt sichern".
  function backupSection(data, id) {
    const b = data.backup;
    if (!b) return null;
    const when = b.at ? new Date(b.at).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' }) : null;
    const text = when
      ? 'Gesichert am ' + when + ' auf ' + plural(b.hosts || 1, 'Host', 'Hosts') + '. Mit den 24 Wörtern holst du auf einem neuen PC alles zurück (Start → „Netz wiederherstellen“).'
      : 'Noch nicht gesichert – BridgeControll sichert die Schlüssel des Owner-Knotens bald von selbst (verschlüsselt, nur mit den 24 Wörtern zu öffnen).';
    const now = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Jetzt sichern' });
    now.addEventListener('click', () => act(now, () => api('POST', '/api/nodes/' + id + '/backup', {}), 'Owner-Backup gesichert').then(refresh));
    return h('div', { class: 'bc-stack--tight', id: 'backup' },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: 'Owner-Backup' }), when ? pill('ok', 'Gesichert') : pill('warn', 'Offen')),
      h('p', { class: 'bc-muted bc-p0', text }),
      b.error ? h('p', { class: 'bc-muted bc-p0', text: 'Zuletzt ging es nicht: ' + b.error }) : null,
      h('div', { class: 'bc-row' }, now));
  }

  function restoreDialog() {
    const words = h('textarea', { class: 'b-input b-input--mono', rows: '3', autocomplete: 'off', spellcheck: 'false', placeholder: 'wort1 wort2 … wort24' });
    const address = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', placeholder: 'https://pc.tail1234.ts.net/bridge4/meinnetz' });
    const body = [
      field('restore-words', 'Die 24 Wörter', words, 'Sie werden nicht gespeichert.'),
      field('restore-address', 'Adresse eines Knotens des Netzes', address, 'Ein Einladungslink oder die öffentliche Adresse eines Mitglieds-PCs – oder deine alte Adresse, wenn der neue PC in Tailscale denselben Namen hat.'),
      h('div', { class: 'b-banner b-banner--warn', role: 'note' }, icon('warn'),
        h('span', { class: 'b-banner__text' }, h('b', { text: 'Nur, wenn der alte PC weg ist. ' }), 'Zwei Owner-Knoten mit demselben Schlüssel würden sich widersprechen.')),
    ];
    formDialog('Netz wiederherstellen', 'Holt den Owner-Knoten mit seinen Schlüsseln aus dem Backup im Netz zurück.', body, 'Wiederherstellen', async () => {
      const result = await api('POST', '/api/restore', { words: words.value, address: address.value });
      words.value = '';
      toast('ok', 'Wiederhergestellt', 'Der Owner-Knoten startet und holt das Log.');
      location.hash = '#/netz/' + result.node;
      return true;
    });
  }

  function deleteSiteDialog(ownerId, a) {
    const what = '„' + (a.name || short(a.id)) + '“';
    confirmDialog(what + ' löschen?',
      'Die Website verschwindet im ganzen Netz: alle Hosts hören auf und geben ihre Dateien frei' + (a.address ? ', die Adresse ' + a.address + ' wird frei' : '') + '. Das kann man nicht rückgängig machen – für eine neue Website lädst du den Ordner einfach wieder hoch.',
      'Endgültig löschen',
      () => api('POST', '/api/nodes/' + ownerId + '/site-delete', { app: a.id }).then(() => { toast('ok', 'Gelöscht', what + ' ist im ganzen Netz weg.'); refresh(); }));
  }

  // "Make public" (owner node) / "Make reachable" (a member's node): the address shown first (docs/11 §19.1); the port
  // is chosen by itself, "Advanced" lets you pick one while no network of this PC is public yet.
  function publicDialog(id, summary, owner) {
    const ports = summary.ports || [443, 8443, 10000];
    const select = h('select', { class: 'b-input', id: 'pub-port', 'aria-label': 'Port' },
      h('option', { value: '', text: 'Automatic', selected: true }),
      ports.map((port) => h('option', { value: String(port), text: port === 443 ? '443 (no port in the address)' : String(port) })));
    const portField = summary.funnel_on ? null : field('pub-port', 'Tailscale Funnel port', h('div', { class: 'b-selectwrap' }, select, icon('chevron')),
      'Automatic: the port this app set before, else one with /bridge4 or Funnel on, else a free one – never one with entries only for your tailnet.');
    const block = tailscaleBlock('pub', {
      on: true,
      ownUrl: false,
      advanced: portField,
      body: () => ({ node: id }),
      port: () => (summary.funnel_on || !select.value ? null : Number(select.value)),
    });
    select.addEventListener('change', () => block.refresh());
    const body = [
      h('p', { class: 'bc-text', text: owner
        ? 'Everyone on the internet can then open the websites and apps of this network (owners from level 2). You are responsible for what your PC shows (terms of use). “Websites off” switches it off at once, at any time.'
        : 'The other nodes of the network then reach your node over the internet (the Bridge protocol only). It shows websites only once the owner gives it level 3.' }),
      h('p', { class: 'bc-muted bc-p0', text: 'Needs Tailscale, installed and signed in, with Funnel allowed in the tailnet. BridgeControll sets the path /bridge4 only – entries of BridgeControll 3 and your other Tailscale entries stay as they are.' }),
      block.nodes];
    const label = owner ? 'Make public' : 'Make reachable';
    formDialog(label, null, body, label, async () => {
      const port = summary.funnel_on || !select.value ? null : Number(select.value);
      const result = await api('POST', '/api/nodes/' + id + '/public', { funnel_port: port });
      toast('ok', owner ? 'Public' : 'Reachable', result.url + '/' + (result.sealed ? '' : ' – send the owner your node card (Knoten-Ausweis); they seal the node again'));
      refresh();
      return true;
    });
  }

  function sealDialog(ownerId, target) {
    const local = target && target.local;
    const ausweis = h('textarea', { class: 'b-input bc-textarea', placeholder: 'bridge4://node?card=…', autocomplete: 'off', spellcheck: 'false' });
    const confirm = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', value: local ? target.id : '' });
    let level = target && target.level ? target.level : 2;
    const levels = h('div', { class: 'b-seg b-seg--sm', role: 'radiogroup', 'aria-label': 'Level' },
      [1, 2, 3].map((n) => h('label', {}, h('input', { type: 'radio', name: 'seal-level', value: String(n), checked: n === level, onchange: () => { level = n; } }), h('span', { text: 'Level ' + n }))));
    const given = target && target.services ? target.services : ['gateway'];
    const serviceList = [['gateway', 'Receiver'], ['web', 'Apps (web)'], ['storage', 'Storage (files, copy of the accounts)'], ['login', 'Sign-in (Bridge Login)'], ['compute', 'Compute'], ['watch', 'Watcher'], ['witness', 'Witness'], ['log', 'Log keeper']];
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
          const text = loginElsewhere ? 'The login node is “' + dashLogin.name + '” already – switch it under “Was kann mein Netz?”.'
            : 'Needs a public https address – the passkeys live there.';
          why = h('div', { class: 'bc-row', 'data-login-why': '' }, h('span', { class: 'bc-muted', text }),
            !loginElsewhere && local ? reachNowButton(local, () => {
              box.querySelector('input').disabled = false;
              why.remove();
            }) : null,
            !loginElsewhere && !local ? h('span', { class: 'bc-muted', text: 'On its PC: “Make reachable”, then paste its new node card here.' }) : null);
        }
      }
      return box;
    });
    const body = [];
    if (local) {
      body.push(h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Node of this PC' }), h('span', { class: 'bc-text', text: target.name || 'Node' })));
      body.push(field('seal-confirm', 'Node ID (read from the node itself)', confirm, 'A node of this PC: the ID comes from its own folder.'));
    } else {
      body.push(field('seal-ausweis', 'Node card (Knoten-Ausweis)', ausweis, 'The other PC shows it in the dashboard of its node.'));
      body.push(field('seal-confirm', 'The first 12 characters of the node ID', confirm, 'Read them on the other PC (not from the same message as the node card).'));
    }
    body.push(h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Level' }), levels));
    body.push(h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Services' }), h('div', { class: 'bc-checks' }, boxes), why));
    formDialog(target && target.level ? 'Seal again' : 'Seal node', 'The seal is in the transparency log and lasts a year. It takes effect in the whole network within seconds.', body, 'Seal', async () => {
      const services = boxes.map((b) => b.querySelector('input')).filter((i) => i.checked).map((i) => i.value);
      const request = { confirm: confirm.value.trim(), level, services };
      if (local) request.local = target.local; else request.ausweis = ausweis.value.trim();
      if (services.includes('login') && level !== 3) throw new Error('“Sign-in (Bridge Login)” needs level 3 (trusted).');
      await api('POST', '/api/nodes/' + ownerId + '/seal', request);
      toast('ok', 'Sealed', 'Level ' + level + (services.length ? ' · ' + services.join(', ') : ''));
      refresh();
      return true;
    }, { wide: true });
  }

  function banDialog(ownerId, subject, name, isApp) {
    const days = h('input', { class: 'b-input b-input--mono', inputmode: 'numeric', value: '30' });
    const reason = h('input', { class: 'b-input', maxlength: '200', autocomplete: 'off', placeholder: 'optional' });
    const body = [h('p', { class: 'bc-text', text: isApp ? 'Die App wird auf keinem Host mehr ausgeliefert.' : 'Gesperrte kommen nicht mehr ins Netz; laufende Sitzungen enden. Die Sperre steht im Transparenz-Log.' }),
      h('div', { class: 'bc-fieldrow' }, field('ban-days', 'Tage', days), field('ban-reason', 'Grund', reason))];
    const dlg = formDialog(name + ' sperren?', null, body, 'Sperren', async () => {
      await api('POST', '/api/nodes/' + ownerId + '/ban', { subject, days: Number(days.value.trim()), reason: reason.value.trim() });
      toast('ok', 'Gesperrt');
      refresh();
      return true;
    });
    dlg.ok.className = 'b-btn b-btn--danger-solid';
  }

  function qrDialog(link) {
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'qr-title' },
      h('h3', { id: 'qr-title', text: 'Einladung als QR-Code' }),
      h('p', { text: 'Mit dem Handy scannen oder den Link kopieren.' }),
      qrBox(link.qr), copyField(link.link, 'Einladungslink'),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--primary', type: 'button', text: 'Schließen', onclick: () => close() }))));
  }

  // ---------- Namen, Meldungen, Meldeweg (Owner-Dashboard, docs/08 §12) ----------

  const KIND_TEXT = { app: 'App', node: 'Knoten', member: 'Mitglied' };
  const days = (ms) => Math.max(0, Math.round(ms / 86400000));

  function namesSection(data, ownerId) {
    const names = data.names;
    const net = data.net;
    const rows = names.list.length ? names.list.map((n, index) => {
      const meta = [pill(n.resolves ? 'ok' : 'warn', n.resolves ? 'Gilt' : 'Löst nicht auf'), chip(KIND_TEXT[n.kind] || n.kind)];
      if (n.category === 'adult') meta.push(pill('warn', '18+'));
      if (n.owner_level !== null && n.owner_level !== undefined) meta.push(chip('Inhaber Stufe ' + n.owner_level));
      meta.push(chip('noch ' + plural(days(n.expires - Date.now()), 'Tag', 'Tage')));
      return h('div', { class: 'srv bc-name-row', 'data-name': n.name },
        h('span', { class: 'srv__nr', text: nr(index) }),
        h('div', { class: 'srv__body' },
          h('span', { class: 'srv__name bc-name', text: n.address }),
          h('div', { class: 'srv__meta' }, meta),
          n.description ? h('p', { class: 'bc-text bc-p0', text: n.description }) : null,
          n.why ? h('p', { class: 'bc-muted bc-p0', text: 'Warum nicht: ' + n.why }) : null),
        h('div', { class: 'srv__actions' },
          h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: 'Widerrufen', onclick: () => revokeNameDialog(ownerId, n) })));
    }) : [h('p', { class: 'bc-empty-line', text: 'Noch keine Namen. Mit einem Namen findet man deine App im Bridge-Browser als „shop.' + (net.short || 'kurzname') + '“.' })];
    if (names.more) rows.push(h('p', { class: 'bc-muted bc-p0', text: 'Gezeigt: ' + names.list.length + ' von ' + names.total + '.' }));
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': 'Namen' },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: 'Namen' }),
        h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', onclick: () => nameDialog(ownerId, data) }, icon('plus'), 'Name anmelden')),
      h('div', { class: 'bc-list' }, rows));
  }

  function startmenuDialog(windows) {
    const text = windows
      ? 'Der Eintrag „BridgeControll“ im Startmenü (und damit die Windows-Suche) öffnet dann dieses Programm – Bridge 4. Eine Desktop-Verknüpfung „BridgeControll“ zur alten BridgeControll (Bridge 3) heißt danach „BridgeControll 3“ und funktioniert weiter.'
      : 'Der Eintrag „BridgeControll“ im Anwendungsmenü öffnet dann dieses Programm – Bridge 4.';
    confirmDialog('Ins Startmenü?', text, 'Eintragen', async () => {
      const result = await api('POST', '/api/startmenu', {});
      toast('ok', 'Im Startmenü', result.renamed_old ? 'Die alte heißt jetzt „BridgeControll 3“.' : 'Suche „BridgeControll“ öffnet jetzt Bridge 4.');
      refresh();
      return true;
    }, false);
  }

  // ---------- Website hochladen (docs/07 §8a) ----------

  function bytesText(bytes) {
    if (bytes < 1024) return bytes + ' Bytes';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1).replace('.', ',') + ' KB';
    return (bytes / 1024 / 1024).toFixed(1).replace('.', ',') + ' MB';
  }

  function siteDialog(ownerId, data, appKey) {
    const net = data.net;
    const folder = h('input', { class: 'b-input b-input--mono', autocomplete: 'off', spellcheck: 'false', placeholder: 'C:\\Users\\name\\Documents\\MeineSeite' });
    const checkBtn = h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: 'Ordner prüfen' });
    const checkOut = h('div', { class: 'bc-stack--tight', 'aria-live': 'polite' });
    const name = h('input', { class: 'b-input', maxlength: '64', autocomplete: 'off', placeholder: 'z. B. Meine Testseite', value: appKey ? appKey.name : '' });
    const entry = h('input', { class: 'b-input b-input--mono', maxlength: '200', autocomplete: 'off', spellcheck: 'false', value: 'index.html' });
    const description = h('input', { class: 'b-input', maxlength: '500', autocomplete: 'off', placeholder: 'optional, öffentlich' });
    const address = h('input', { class: 'mono', id: 'site-address', maxlength: '40', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'meineseite' });
    const addressField = h('div', { class: 'b-field' }, h('label', { for: 'site-address', text: 'Adresse (optional)' }),
      h('div', { class: 'b-wrap' }, address, net.short ? h('span', { class: 'b-affix', text: '.' + net.short }) : null),
      h('span', { class: 'b-hint', id: 'site-address-hint', text: 'Unter dieser Adresse findet man die Website im Bridge-Browser. 2–40 Zeichen a–z, 0–9 und -.' }));
    let suggested = '';
    name.addEventListener('input', () => {
      const next = name.value.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/ß/g, 'ss')
        .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');
      if (address.value === suggested) address.value = next;
      suggested = next;
    });
    const request = () => ({ folder: folder.value, entry: entry.value.trim() || 'index.html' });
    const showCheck = (result) => {
      const lines = [h('p', { class: 'bc-p0' }, pill(result.ok ? 'ok' : 'err', result.ok ? 'Passt' : 'Geht so nicht'), ' ',
        plural(result.files, 'Datei', 'Dateien') + ', ' + bytesText(result.bytes))];
      result.problems.forEach((problem) => lines.push(h('p', { class: 'b-hint b-hint--err bc-p0' }, icon('err'), problem)));
      checkOut.replaceChildren(...lines);
    };
    checkBtn.addEventListener('click', async () => {
      setFieldError('site-folder', null);
      const result = await act(checkBtn, () => api('POST', '/api/nodes/' + ownerId + '/site-check', request()));
      if (result) showCheck(result);
    });
    const body = [
      field('site-folder', 'Ordner auf diesem PC', folder, 'Im Explorer: Rechtsklick auf den Ordner → „Als Pfad kopieren“, hier einfügen.'),
      h('div', { class: 'bc-row' }, checkBtn), checkOut,
      appKey ? h('p', { class: 'bc-muted bc-p0', text: 'Neue Version von „' + appKey.name + '“ – dieselben Hosts, die Adresse bleibt.' }) : field('site-name', 'Name der Website', name),
      field('site-entry', 'Startdatei', entry, 'Die Seite, die beim Öffnen kommt.'),
      field('site-description', 'Beschreibung', description),
      appKey ? null : addressField,
      h('p', { class: 'bc-muted bc-p0', text: 'Die Website liegt dann auf deinem Owner-Knoten und ist für alle im Netz sichtbar. Hat er noch keinen Dienst „Websites“, siegelt BridgeControll ihn dafür neu (ein Eintrag im Transparenz-Log). Dateien mit Schlüsseln werden nie hochgeladen.' }),
    ];
    formDialog(appKey ? 'Neue Version hochladen' : 'Website hochladen', null, body, 'Hochladen', async () => {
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
        if (/^Adresse/.test(message)) setFieldError('site-address', message);
        else if (/^Name der Website/.test(message)) setFieldError('site-name', message);
        else setFieldError('site-folder', message);
        return false;
      }
      refresh();
      siteDone(ownerId, result);
      return true;
    }, { wide: true });
  }

  function siteDone(ownerId, result) {
    const lines = [h('p', { text: 'Version ' + result.version + ' mit ' + plural(result.files, 'Datei', 'Dateien') + ' (' + bytesText(result.bytes) + ')' +
      (result.active ? ' – sie ist sofort da.' : ' – dein Knoten holt die Dateien noch, gleich ist sie da.') })];
    if (result.resealed) lines.push(h('p', { class: 'bc-muted', text: 'Dein Owner-Knoten hat dafür den Dienst „Websites“ bekommen (neues Siegel im Log).' }));
    let close = () => {};
    if (result.address) lines.push(h('p', {}, 'Adresse im Bridge-Browser: ', h('a', { href: '#/browser/' + ownerId + '/' + result.address, text: result.address, onclick: () => close() })));
    if (result.address_error) lines.push(h('p', { class: 'b-hint b-hint--err' }, icon('err'), 'Adresse nicht angemeldet: ' + result.address_error + ' – die Website ist trotzdem online; einen Namen kannst du bei „Namen“ anmelden.'));
    if (result.view) lines.push(h('div', { class: 'bc-stack--tight' }, h('p', { class: 'bc-p0', text: 'Auf diesem PC in jedem Browser (auch Brave):' }), copyField(result.view, 'Adresse der Website')));
    const ok = h('button', { class: 'b-btn b-btn--primary', type: 'button', text: 'Fertig' });
    const view = result.view ? h('a', { class: 'b-btn b-btn--secondary', href: result.view, target: '_blank', rel: 'noopener noreferrer' }, icon('external'), 'Ansehen') : null;
    const dialog = h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'site-done-title' },
      h('h3', { id: 'site-done-title', text: result.new ? 'Website ist online' : 'Neue Version ist online' }), ...lines,
      h('div', { class: 'b-dialog__btns' }, view, ok));
    close = openDialog(dialog);
    ok.addEventListener('click', () => close());
  }

  // ---------- Website aus Vorlage (docs/13) ----------

  let templateCache = null;
  async function templateList() {
    if (!templateCache) templateCache = await api('GET', '/api/templates');
    return templateCache;
  }

  async function templateChooser(ownerId, data, button) {
    const list = await act(button, () => templateList());
    if (!list) return;
    let close = () => {};
    const rows = list.templates.map((t, index) => h('a', { class: 'area bc-tpl', href: '#', role: 'button', 'data-template': t.id,
      onclick: (event) => { event.preventDefault(); close(); templateDialog(ownerId, data, list, t, null, null); } },
      h('span', { class: 'area__nr', text: nr(index) }),
      h('span', { class: 'bc-tpl__body' }, h('span', { class: 'area__name bc-tpl__name', text: t.name }),
        h('span', { class: 'bc-tpl__text', text: t.description })),
      t.records ? chip('mit Einträgen') : null, h('span', { class: 'area__go' }, icon('arrow'))));
    const dialog = h('div', { class: 'b-dialog bc-dialog-wide', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'tpl-title' },
      h('h3', { id: 'tpl-title', text: 'Website aus Vorlage' }),
      h('p', { class: 'bc-muted bc-p0', text: 'Wähl eine Vorlage, füll ein paar Felder aus, fertig – ohne Ordner und ohne Code. Dein Owner-Knoten hostet sie.' }),
      h('div', { class: 'bc-tpls' }, rows),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: 'Abbrechen', onclick: () => close() })));
    close = openDialog(dialog);
  }

  async function templateEdit(ownerId, data, appKey, button) {
    const both = await act(button, async () => [await templateList(),
      await api('POST', '/api/nodes/' + ownerId + '/template-load', { app: appKey.id })]);
    if (!both) return;
    const [list, saved] = both;
    const template = list.templates.find((t) => t.id === saved.template);
    if (!template) { toast('err', 'Vorlage fehlt', 'Diese Vorlage gibt es in dieser Version nicht mehr.'); return; }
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
      const hint = f.hint || (f.type === 'list' ? 'Je Zeile ein Eintrag, höchstens ' + f.max + '.' : '');
      if (f.type === 'switch') {
        const box = h('label', { class: 'b-switch' }, input, h('span', { class: 'b-switch__track' }, h('span', { class: 'b-switch__knob' })), f.label);
        return h('div', { class: 'b-field' }, box, h('span', { class: 'b-hint', id: id + '-hint', text: hint, hidden: hint ? null : true }));
      }
      if (f.type === 'choice') {
        const wrap = field(id, f.label, input, hint);
        input.replaceWith(h('div', { class: 'b-selectwrap' }, input, icon('chevron')));
        return wrap;
      }
      return field(id, f.label + (f.required ? '' : ' (optional)'), input, hint);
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
    const description = h('input', { class: 'b-input', maxlength: '500', autocomplete: 'off', placeholder: 'optional, öffentlich' });
    const address = h('input', { class: 'mono', id: 'tpl-address', maxlength: '40', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'meineseite' });
    const addressField = h('div', { class: 'b-field' }, h('label', { for: 'tpl-address', text: template.records ? 'Adresse' : 'Adresse (optional)' }),
      h('div', { class: 'b-wrap' }, address, net.short ? h('span', { class: 'b-affix', text: '.' + net.short }) : null),
      h('span', { class: 'b-hint', id: 'tpl-address-hint', text: template.records
        ? 'Über die Adresse öffnen andere die Website im Bridge-Rahmen – nur dort gibt es Bridge Login (zum Abstimmen, Zusagen …). 2–40 Zeichen a–z, 0–9 und -.'
        : 'Unter dieser Adresse findet man die Website im Bridge-Browser. 2–40 Zeichen a–z, 0–9 und -.' }));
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
      h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', id: 'tpl-design-label', text: 'Design' }), designs),
      appKey ? h('p', { class: 'bc-muted bc-p0', text: 'Neue Version von „' + appKey.name + '“ – dieselbe Adresse, Einträge bleiben.' }) : field('tpl-name', 'Name der Website', name),
      appKey ? null : addressField,
      field('tpl-description', 'Beschreibung', description),
      template.records ? h('p', { class: 'bc-muted bc-p0', text: 'Einträge (Grüße, Stimmen, Zusagen) speichern die Hosts der Website im Netz; alle, die die Website sehen, sehen sie auch.' }) : null,
      general,
    ];
    formDialog(appKey ? 'Website bearbeiten' : 'Website aus Vorlage', null, body, appKey ? 'Speichern' : 'Veröffentlichen', async () => {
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
        else if (/^Adresse/.test(message)) setFieldError('tpl-address', message);
        else if (/^Name der Website/.test(message)) setFieldError('tpl-name', message);
        else { general.replaceChildren(icon('err'), message); general.hidden = false; }
        return false;
      }
      refresh();
      siteDone(ownerId, result);
      return true;
    }, { wide: true });
  }

  // Einträge einer Vorlagen-Website moderieren (docs/13 §6): fremde Einträge löschen, bei allen Hosts.
  async function entriesDialog(ownerId, appKey, button) {
    const first = await act(button, () => api('POST', '/api/nodes/' + ownerId + '/site-entries', { app: appKey.id }));
    if (!first) return;
    const list = h('div', { class: 'bc-list' });
    const more = h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: 'Ältere Einträge', hidden: true });
    const count = h('p', { class: 'bc-muted bc-p0' });
    let next = null;
    let total = first.total;
    const showCount = () => { count.textContent = total === 1 ? '1 Eintrag' : total + ' Einträge'; };
    const describe = (f) => Object.entries(f || {}).filter(([k]) => k !== 'name')
      .map(([k, v]) => (k === 'text' ? '' : k + ': ') + String(v)).join(' · ');
    const row = (e) => {
      const remove = h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', text: 'Löschen' });
      const item = h('div', { class: 'srv', 'data-entry': e.id },
        h('div', { class: 'srv__body' }, h('span', { class: 'bc-text', text: describe(e.f).slice(0, 300) || '–' }),
          h('div', { class: 'srv__meta' }, chip(e.c), chip(e.n || (e.f && e.f.name ? e.f.name + ' (ohne Login)' : (e.u ? 'Nutzer ' + short(e.u) : 'Gast'))),
            chip(new Date(e.t).toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' })))),
        h('div', { class: 'srv__actions' }, remove));
      let armed = false;
      remove.addEventListener('click', async () => {
        if (!armed) { armed = true; remove.textContent = 'Wirklich löschen?'; return; }
        const done = await act(remove, () => api('POST', '/api/nodes/' + ownerId + '/site-entry-remove', { app: appKey.id, c: e.c, id: e.id }), 'Eintrag gelöscht');
        if (done) { item.remove(); total = Math.max(0, total - 1); showCount(); }
      });
      return item;
    };
    const add = (answer) => {
      answer.entries.forEach((e) => list.append(row(e)));
      next = answer.next;
      more.hidden = next === null || next === undefined;
      if (!list.children.length) list.append(h('p', { class: 'bc-empty-line', text: 'Noch keine Einträge.' }));
    };
    more.addEventListener('click', async () => {
      const answer = await act(more, () => api('POST', '/api/nodes/' + ownerId + '/site-entries', { app: appKey.id, before: next }));
      if (answer) add(answer);
    });
    showCount();
    add(first);
    const dialog = h('div', { class: 'b-dialog bc-dialog-wide', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'entries-title' },
      h('h3', { id: 'entries-title', text: 'Einträge von „' + appKey.name + '“' }),
      h('p', { class: 'bc-muted bc-p0', text: 'Hier löschst du Einträge anderer – zum Beispiel Spam. Gelöscht wird bei allen Hosts der Website; der Eintrag kommt nicht zurück.' }),
      count, list, more,
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--primary', type: 'button', text: 'Fertig', onclick: () => close() })));
    const close = openDialog(dialog);
  }

  function nameDialog(ownerId, data) {
    const net = data.net;
    const name = h('input', { class: 'mono', id: 'name-name', maxlength: '40', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', placeholder: 'shop' });
    const nameField = h('div', { class: 'b-field' }, h('label', { for: 'name-name', text: 'Name' }),
      h('div', { class: 'b-wrap' }, name, net.short ? h('span', { class: 'b-affix', text: '.' + net.short }) : null),
      h('span', { class: 'b-hint', id: 'name-name-hint', text: '2–40 Zeichen a–z, 0–9 und -. Wer zuerst kommt, bekommt ihn; verwechselbare und „offiziell“ klingende Namen (Bank, Login …) lehnt das Netz ab.' }));
    let target = data.app_keys.length ? 'app' : 'node';
    const select = h('select', { class: 'b-input', id: 'name-app', 'aria-label': 'App' },
      data.app_keys.map((a) => h('option', { value: a.id, text: a.name + ' (' + short(a.id) + ')' })));
    const appField = h('div', { class: 'b-field' }, h('label', { for: 'name-app', text: 'App' }),
      data.app_keys.length ? h('div', { class: 'b-selectwrap' }, select, icon('chevron'))
        : h('p', { class: 'bc-muted bc-p0', text: 'Noch keine eigene App. Lade erst eine Website hoch („Website hochladen“ bei Apps) – dort kannst du ihr auch gleich eine Adresse geben.' }));
    const targetHint = h('span', { class: 'b-hint' });
    const targetTexts = {
      app: 'Der Name zeigt auf eine App – App-Schlüssel und dein Betreiber-Schlüssel unterschreiben ihn.',
      node: 'Der Name zeigt auf den Owner-Knoten (z. B. als Empfänger).',
      member: 'Der Name zeigt auf dich als Betreiber (z. B. zum Anschreiben).',
    };
    const syncTarget = () => { appField.hidden = target !== 'app'; targetHint.replaceChildren(targetTexts[target]); };
    const seg = h('div', { class: 'b-seg b-seg--full', role: 'radiogroup', 'aria-label': 'Ziel' },
      [['app', 'App'], ['node', 'Owner-Knoten'], ['member', 'Du (Betreiber)']].map(([value, label]) => h('label', {},
        h('input', { type: 'radio', name: 'name-target', value, checked: value === target, onchange: () => { target = value; syncTarget(); } }),
        h('span', { text: label }))));
    const description = h('input', { class: 'b-input', maxlength: '200', autocomplete: 'off', placeholder: 'z. B. Mein Laden' });
    const tags = h('input', { class: 'b-input', autocomplete: 'off', spellcheck: 'false', placeholder: 'laden, kleidung' });
    const adult = net.adult === 'allowed' ? switchBox('Inhalte ab 18 (Kennzeichnung)', {}) : null;
    const body = [nameField, h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', text: 'Ziel' }), seg, targetHint), appField,
      field('name-description', 'Beschreibung (öffentlich)', description), field('name-tags', 'Schlagworte (Komma, höchstens 8)', tags), adult,
      h('p', { class: 'bc-muted bc-p0', text: 'Der Name steht ein Jahr im Transparenz-Log. Für Namen von Apps und von dir bekommt dein Betreiber-Schlüssel Stufe 2 (ein Siegel im Log) – sonst zeigt die sichere Suche sie nicht.' })];
    syncTarget();
    formDialog('Name anmelden', null, body, 'Anmelden', async () => {
      setFieldError('name-name', null);
      const request = {
        name: name.value.trim().toLowerCase(), target, description: description.value.trim(),
        tags: tags.value.split(',').map((t) => t.trim().toLowerCase()).filter((t) => t),
        category: adult && adult.querySelector('input').checked ? 'adult' : 'general',
      };
      if (target === 'app') request.app = select.value;
      try {
        const result = await api('POST', '/api/nodes/' + ownerId + '/name-register', request);
        toast('ok', 'Name angemeldet', result.address);
      } catch (error) {
        setFieldError('name-name', error.message);
        return false;
      }
      refresh();
      return true;
    }, { wide: true });
  }

  function revokeNameDialog(ownerId, n) {
    confirmDialog('„' + n.address + '“ widerrufen?', 'Der Name löst danach nirgends mehr auf und ist frei für andere. Der Widerruf steht im Transparenz-Log.',
      'Widerrufen', async () => {
        await api('POST', '/api/nodes/' + ownerId + '/name-revoke', { name: n.name });
        toast('ok', 'Name widerrufen', n.address);
        refresh();
      });
  }

  function contactDialog(ownerId, current) {
    const input = h('input', { class: 'b-input', maxlength: '200', autocomplete: 'email', value: current || '', placeholder: 'z. B. meldungen@beispiel.de' });
    formDialog(current ? 'Meldeweg ändern' : 'Meldeweg eintragen', 'Wie man dich als Betreiber erreicht, wenn in deinem Netz etwas Verbotenes auftaucht. Er steht öffentlich im Manifest; jeder Bridge-Browser zeigt ihn.',
      [field('contact-input', 'Meldeweg', input, 'Das Netz bekommt dafür eine neue Manifest-Version (signiert mit dem Admin-Schlüssel, Eintrag im Log).')],
      'Speichern', async () => {
        setFieldError('contact-input', null);
        try {
          await api('POST', '/api/nodes/' + ownerId + '/contact', { contact: input.value.trim() });
        } catch (error) { setFieldError('contact-input', error.message); return false; }
        toast('ok', 'Meldeweg gespeichert');
        refresh();
        return true;
      });
  }

  function reportsSection(data, ownerId) {
    const r = data.reports || { status: 'open', reports: [] };
    const seg = h('div', { class: 'b-seg b-seg--sm', role: 'radiogroup', 'aria-label': 'Meldungen zeigen' },
      [['open', 'Offen'], ['done', 'Erledigt'], ['all', 'Alle']].map(([value, label]) => h('label', {},
        h('input', { type: 'radio', name: 'reports-status', value, checked: r.status === value, onchange: async () => {
          reportState.status = value;
          await loadReports(ownerId, true);
          refresh();
        } }), h('span', { text: label }))));
    const rows = [];
    if (r.error) rows.push(h('div', { class: 'b-banner b-banner--warn', role: 'status' }, icon('warn'), h('span', { class: 'b-banner__text', text: 'Meldungen nicht abrufbar: ' + r.error })));
    const operatorId = data.operator ? data.operator.id : null;
    for (const report of r.reports) rows.push(reportRow(ownerId, report, operatorId));
    if (!r.error && !r.reports.length) {
      rows.push(h('p', { class: 'bc-empty-line', text: r.status === 'open' ? 'Keine offenen Meldungen.' : 'Keine Meldungen.' }));
    }
    return h('section', { class: 'bc-stack--tight bc-section-gap', 'aria-label': 'Meldungen' },
      h('div', { class: 'bc-row bc-row--between' }, h('h2', { class: 'bc-h2', text: 'Meldungen' }), seg),
      h('p', { class: 'bc-muted bc-p0', text: 'Mitglieder melden Namen und Apps deines Netzes. Eine Meldung löst nichts von selbst aus – du entscheidest und handelst (Kennzeichnen, Sperren, Widerrufen; alles steht im Transparenz-Log).' }),
      h('div', { class: 'bc-list' }, rows));
  }

  function reportRow(ownerId, report, operatorId) {
    const severe = report.reason === 'illegal' || report.reason === 'phishing';
    const when = 'vor ' + age(Date.now() - report.received);
    const about = report.about || { actions: {} };
    const done = report.status === 'done';
    const quick = (label, action, title, text) => h('button', { class: 'b-btn b-btn--secondary b-btn--sm', type: 'button', text: label,
      onclick: () => confirmDialog(title, text, label, async () => {
        await api('POST', '/api/nodes/' + ownerId + '/report-action', { target: report.target, action, report: report.id, reason: 'Meldung: ' + report.reason_text });
        toast('ok', label + ' – erledigt', report.target);
        await loadReports(ownerId, true);
        refresh();
      }) });
    const actions = [];
    if (!done) {
      if (about.actions.label) actions.push(quick('Als 18+ kennzeichnen', 'label_adult', report.target + ' als 18+ kennzeichnen?',
        'Die Admins kennzeichnen ' + (about.app ? 'den Namen und seine App' : 'das Ziel') + ' als 18+ (ein Jahr, Eintrag im Log). In einem Netz ohne 18+ löst der Name nicht mehr auf und kein Knoten liefert die App aus.'));
      if (about.actions.ban_app) actions.push(quick('App sperren', 'ban_app', 'App von ' + report.target + ' sperren?',
        'Die ID ' + short(about.app || '') + ' ist ' + (about.id_kind_text || 'eine App') + '. Sie wird für 365 Tage gesperrt: Kein Host liefert sie mehr aus, ihre Namen lösen nicht mehr auf. Die Sperre steht im Transparenz-Log.'));
      if (about.actions.revoke_name) actions.push(quick('Namen widerrufen', 'revoke_name', '„' + report.target + '“ widerrufen?',
        'Der Name löst danach nirgends mehr auf und ist wieder frei. Der Widerruf steht im Transparenz-Log.'));
    }
    actions.push(h('button', { class: 'b-btn b-btn--ghost b-btn--sm', type: 'button', text: done ? 'Wieder öffnen' : 'Erledigt',
      onclick: (event) => act(event.currentTarget, async () => {
        await api('POST', '/api/nodes/' + ownerId + '/report-status', { id: report.id, status: done ? 'open' : 'done' });
        await loadReports(ownerId, true);
        refresh();
      }, done ? 'Wieder offen' : 'Als erledigt markiert') }));
    return h('div', { class: 'bc-report', 'data-report': report.id },
      h('div', { class: 'bc-row' }, pill(severe ? 'err' : 'warn', report.reason_text),
        h('span', { class: 'bc-mono bc-report__target', text: report.target }),
        about.name_kind ? chip(KIND_TEXT[about.name_kind] || about.name_kind) : null,
        done ? pill('ok', 'Erledigt', 'check') : pill('info', 'Offen'),
        h('span', { class: 'bc-muted', text: when })),
      report.text ? h('p', { class: 'bc-text bc-pre bc-p0', text: report.text })
        : h('p', { class: 'bc-muted bc-p0', text: report.text === null ? '(Text verschlüsselt für den Log-Führer ' + short(report.sealed_to || '') + ' – nur dort lesbar)' : '(ohne Text)' }),
      about.kind === 'id' && about.id_kind_text ? h('p', { class: 'bc-muted bc-p0', text: 'Die gemeldete ID ist ' + about.id_kind_text + '.' }) : null,
      h('p', { class: 'bc-muted bc-p0', text: 'Von ' + (report.reporter === operatorId ? 'dir (Betreiber-Schlüssel)' : 'Mitglied ' + short(report.reporter)) + ' · abgegeben bei ' + short(report.via) }),
      h('div', { class: 'bc-row' }, actions));
  }

  // ---------- Bridge-Browser (docs/08 §12) ----------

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
          h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: '#/' }, icon('back'), 'Alle Netze'),
          h('h1', { class: 'bc-hero', text: 'Bridge-Browser' }),
          h('p', { class: 'bc-lead', text: 'Öffnet Apps und Websites deiner Netze – immer über deinen eigenen Knoten, der jede Datei selbst prüft.' })));
      if (!nets.length) {
        main.replaceChildren(head, h('div', { class: 'b-empty' }, h('h3', { text: 'Noch kein Netz' }),
          h('p', { text: 'Der Bridge-Browser zeigt Adressen der Netze, in denen dieser PC einen Knoten hat. Tritt erst einem Netz bei.' }),
          h('a', { class: 'b-btn b-btn--primary', href: '#/beitreten' }, icon('link'), 'Netz beitreten')));
        return;
      }
      const picker = nets.length > 1
        ? h('div', { class: 'b-seg', role: 'radiogroup', 'aria-label': 'Netz' }, nets.map((n) => h('label', { title: n.net.fingerprint },
          h('input', { type: 'radio', name: 'browser-net', value: n.node || '', checked: n === chosen, disabled: !n.node,
            onchange: () => { if (n.node) location.hash = '#/browser/' + n.node; } }), h('span', { text: n.net.name }))))
        : chip('Netz „' + chosen.net.name + '“ · ' + chosen.net.fingerprint);
      const input = h('input', { id: 'browser-address', 'aria-label': 'Adresse oder Suchwort', value: address || '', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off',
        placeholder: chosen.net.short ? 'shop.' + chosen.net.short + ' oder ein Suchwort' : 'Name oder Suchwort' });
      const go = h('button', { class: 'b-btn b-btn--primary', type: 'submit' }, 'Öffnen', icon('arrow'));
      const safe = switchBox('Sicherer Modus', { checked: browserState.safe, onchange: (event) => {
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
      notes.push(h('p', { class: 'bc-muted bc-p0', text: 'Sicherer Modus: keine Inhalte ab 18 und keine Namen von neuen Inhabern (unter Stufe 2) in der Suche.' }));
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
        page.replaceChildren(h('p', { class: 'bc-muted bc-p0' }, h('span', { class: 'b-spin b-spin--blue' }), ' Prüfe „' + target + '“ …'));
        try {
          const found = await api('POST', '/api/browser/resolve', { address: target, node: current, safe: browserState.safe });
          if (found.choose) return chooseNet(found);
          if (found.node && found.node !== nodeId) history.replaceState(null, '', '#/browser/' + found.node + '/' + target);
          lastRoute = location.hash;
          renderPage(page, found);
        } catch (error) {
          page.replaceChildren(h('div', { class: 'b-banner b-banner--warn', role: 'alert' }, icon('warn'),
            h('span', { class: 'b-banner__text' }, h('b', { text: '„' + target + '“: ' }), error.message)));
        }
      };
      if (address) showAddress(address); else input.focus();
    };
    api('GET', '/api/browser').then(render).catch((error) => {
      main.replaceChildren(h('div', { class: 'b-empty' }, h('h3', { text: 'Browser nicht verfügbar' }), h('p', { text: error.message })));
    });
  }

  function renderResults(box, found, query) {
    const rows = found.results.map((r) => {
      const meta = [chip(r.address), pill(r.owner_level >= 2 ? 'info' : 'warn', 'Inhaber ' + r.owner_level_text)];
      if (r.kind !== 'app') meta.push(chip(KIND_TEXT[r.kind] || r.kind));
      if (r.category === 'adult') meta.push(pill('warn', '18+'));
      r.tags.forEach((tag) => meta.push(chip('#' + tag)));
      return h('div', { class: 'srv bc-result', 'data-name': r.name },
        h('div', { class: 'srv__body' },
          h('span', { class: 'srv__name bc-name', text: r.name }),
          r.description ? h('p', { class: 'bc-text bc-p0', text: r.description }) : null,
          h('div', { class: 'srv__meta' }, meta)),
        h('div', { class: 'srv__actions' },
          h('a', { class: 'b-go', href: '#/browser/' + found.node + '/' + r.address, 'aria-label': r.address + ' öffnen' }, icon('arrow'))));
    });
    // append() skips null (replaceChildren would print it).
    box.replaceChildren();
    append(box, [h('h2', { class: 'bc-h2', text: 'Treffer für „' + query + '“' }),
      h('div', { class: 'bc-list' }, rows.length ? rows : h('p', { class: 'bc-empty-line', text: found.safe ? 'Nichts gefunden (der sichere Modus blendet 18+ und neue Inhaber aus).' : 'Nichts gefunden.' })),
      found.more ? h('p', { class: 'bc-muted bc-p0', text: 'Es gibt mehr Treffer – genauer suchen.' }) : null]);
  }

  function chooseNet(found) {
    const close = openDialog(h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'choose-title' },
      h('h3', { id: 'choose-title', text: 'Welches Netz?' }),
      h('p', { text: 'Mehrere deiner Netze haben diesen Kurznamen. Vergleiche Name und Netz-ID, bevor du öffnest.' }),
      h('div', { class: 'bc-stack--tight' }, found.choose.map((c) => h('button', { class: 'b-btn b-btn--secondary', type: 'button', disabled: !c.usable,
        onclick: () => { close(); location.hash = '#/browser/' + c.node + '/' + found.address; } },
        c.net.name + ' · ' + c.net.fingerprint))),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--ghost', type: 'button', text: 'Abbrechen', onclick: () => close() }))));
  }

  const LOCK = {
    ok: ['lock', 'Geprüft', 'Dein Knoten hat Name und App geprüft. Keine Warnungen.'],
    warn: ['lock', 'Vorsicht', 'Dein Knoten hat Name und App geprüft – aber lies die Hinweise.'],
    blocked: ['unlock', 'Nicht geöffnet', 'BridgeControll öffnet das nicht.'],
  };

  function safetyPanel(found) {
    const safety = found.safety;
    const [lockIcon, lockTitle, lockText] = LOCK[safety.status] || LOCK.warn;
    const facts = [
      ['Netz', [h('span', { text: found.net.name }), h('span', { class: 'bc-mono bc-fp', text: found.net.fingerprint })]],
      ['Inhaber', [pill(safety.owner_level >= 2 ? 'info' : 'warn', safety.owner_level_text), h('span', { class: 'bc-mono bc-fp', text: short(found.owner) })]],
      ['Meldeweg', safety.contact && found.net.contact ? [h('span', { class: 'bc-mono', text: found.net.contact })] : [pill('warn', 'fehlt')]],
      ['Kategorie', [found.category === 'adult' ? pill('warn', 'Inhalte ab 18') : pill('neutral', 'allgemein'),
        safety.labels.name || safety.labels.target ? h('span', { class: 'bc-muted', text: 'von den Admins gekennzeichnet' }) : h('span', { class: 'bc-muted', text: 'Selbstauskunft' })]],
    ];
    if (found.app) facts.push(['App', [h('span', { text: found.app.name }), h('span', { class: 'bc-muted', text: 'Version ' + found.app.version + ' · ' + plural(found.app.hosts, 'Host', 'Hosts') })]]);
    if (safety.reserved) facts.push(['Hinweis', [h('span', { class: 'bc-muted', text: 'enthält ein geschütztes Wort – nur vertraute Inhaber (Stufe 3) dürfen so einen Namen haben' })]]);
    const list = h('dl', { class: 'bc-facts' }, facts.map(([label, value]) => [h('dt', { text: label }), h('dd', {}, value)]));
    const warnings = safety.warnings.map((w) => h('li', { class: 'bc-warning', 'data-code': w.code }, icon('warn'), h('span', { text: w.text })));
    return h('aside', { class: 'bc-card bc-safety', 'aria-label': 'Sicherheit' },
      h('div', { class: 'bc-lock bc-lock--' + safety.status }, icon(lockIcon), h('span', { text: lockTitle })),
      h('p', { class: 'bc-muted bc-p0', text: lockText }),
      list,
      warnings.length ? h('ul', { class: 'bc-warnings' }, warnings) : null);
  }

  // ---------- Bridge Login im Bridge-Browser (docs/08 §12) ----------

  // A passkey belongs to the public address of the network's login node - under 127.0.0.1 there is no login. The
  // browser is the app's frame without one: the app hears "nobody" at once, its "Mit Bridge anmelden" leads to the
  // public address. Only messages of exactly the shown frame count.
  let loginFrame = null;
  window.addEventListener('message', (event) => {
    const current = loginFrame;
    if (!current || !current.frame.isConnected || event.source !== current.frame.contentWindow) return;
    const data = event.data;
    if (!data || typeof data !== 'object' || data.bridge !== 'login') return;
    if (data.ask === true) loginElsewhere(current.found);
    else current.frame.contentWindow.postMessage({ bridge: 'login', user: null }, '*');
  });

  /** The public frame of a resolved app, if it is one we may link to (https only). */
  function publicFrame(found) {
    return typeof found.public === 'string' && /^https:\/\/[^\s"'<>\\`]+$/.test(found.public) ? found.public : null;
  }

  function loginLink(found, primary) {
    return h('a', { class: 'b-btn b-btn--sm ' + (primary ? 'b-btn--primary' : 'b-btn--ghost'), href: publicFrame(found), target: '_blank', rel: 'noopener noreferrer' },
      icon('external'), 'Mit Bridge Login öffnen');
  }

  function loginElsewhere(found) {
    if (document.querySelector('[data-login-elsewhere]')) return;
    const link = publicFrame(found);
    const text = link
      ? 'Angemeldet wird am Anmelde-Knoten dieses Netzes – an seiner Adresse liegt dein Passkey. Hier im Bridge-Browser kommt die Seite von deinem eigenen Knoten (127.0.0.1), da geht keine Anmeldung. Öffne sie am Anmelde-Knoten, dann klappt „Mit Bridge anmelden“.'
      : 'Anmelden ist in diesem Netz noch nicht eingerichtet: Es gibt keinen Anmelde-Knoten (oder seine Websites sind gerade aus). Der Owner legt ihn in BridgeControll fest – „Was kann mein Netz?“ → Bridge Login.';
    const dialog = h('div', { class: 'b-dialog', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlg-title', 'data-login-elsewhere': '' },
      h('h3', { id: 'dlg-title', text: 'Mit Bridge anmelden' }), h('p', { text }),
      h('div', { class: 'b-dialog__btns' }, h('button', { class: 'b-btn b-btn--secondary', type: 'button', text: link ? 'Abbrechen' : 'Schließen', onclick: () => close() }),
        link ? loginLink(found, true) : null));
    const close = openDialog(dialog);
    const anchor = dialog.querySelector('a');
    if (anchor) anchor.addEventListener('click', () => close());
  }

  function renderPage(page, found) {
    const report = h('button', { class: 'b-btn b-btn--danger b-btn--sm', type: 'button', onclick: () => reportDialog(found) }, icon('flag'), 'Melden');
    const tools = [h('span', { class: 'bc-mono bc-browser__address', text: found.address })];
    const frameBox = h('div', { class: 'bc-frame-wrap' });
    const open = () => {
      // The app runs sandboxed in an opaque origin of its own: scripts, forms and popups - nothing more.
      const frame = document.createElement('iframe');
      frame.className = 'bc-frame';
      frame.setAttribute('sandbox', 'allow-scripts allow-forms allow-popups allow-downloads');
      frame.setAttribute('referrerpolicy', 'no-referrer');
      frame.setAttribute('title', 'App „' + found.name + '“');
      loginFrame = { frame, found };
      frame.src = found.url;
      frameBox.replaceChildren(frame);
      newTab.hidden = false;
      if (login) login.hidden = false;
    };
    const newTab = h('a', { class: 'b-btn b-btn--ghost b-btn--sm', href: found.url || '#', target: '_blank', rel: 'noopener noreferrer' }, icon('external'), 'In neuem Tab öffnen');
    newTab.hidden = true;
    const login = !found.blocked && publicFrame(found) ? loginLink(found, false) : null;
    if (login) login.hidden = true;
    tools.push(newTab, login, report);
    if (found.blocked) {
      frameBox.replaceChildren(h('div', { class: 'b-empty bc-frame-note' }, h('h3', { text: 'Nicht geöffnet' }), h('p', { text: found.blocked })));
    } else if (found.gate === 'adult') {
      const ok = h('input', { type: 'checkbox' });
      const button = h('button', { class: 'b-btn b-btn--primary', type: 'button', text: 'Öffnen', disabled: true, onclick: open });
      ok.addEventListener('change', () => { button.disabled = !ok.checked; });
      frameBox.replaceChildren(h('div', { class: 'bc-card bc-frame-note' }, h('strong', { class: 'bc-card__title', text: 'Inhalte ab 18' }),
        h('p', { class: 'bc-text', text: 'Dieses Netz erlaubt gekennzeichnete Inhalte ab 18. Für eine Altersprüfung ist der Betreiber verantwortlich – Bridge prüft kein Alter.' }),
        h('label', { class: 'b-check' }, ok, h('span', { class: 'b-check__box' }, icon('check3')), 'Ich bin volljährig und möchte die Seite öffnen.'),
        h('div', { class: 'bc-row' }, button)));
    } else if (found.gate === 'caution') {
      frameBox.replaceChildren(h('div', { class: 'bc-card bc-frame-note' }, h('strong', { class: 'bc-card__title', text: 'Neuer Inhaber' }),
        h('p', { class: 'bc-text', text: 'Den Namen hat ein Mitglied angemeldet, das noch kein Admin versiegelt hat. Das ist oft harmlos – gib dort aber keine Passwörter oder Zahlungsdaten ein.' }),
        h('div', { class: 'bc-row' }, h('button', { class: 'b-btn b-btn--primary', type: 'button', text: 'Trotzdem öffnen', onclick: open }))));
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
    const reasons = [['phishing', 'Phishing oder Betrug'], ['illegal', 'Illegale Inhalte'], ['adult_unlabeled', '18+ ohne Kennzeichnung'], ['spam', 'Spam'], ['other', 'Sonstiges']];
    let reason = null;
    const list = h('div', { class: 'bc-stack--tight', role: 'radiogroup', 'aria-labelledby': 'report-reason-label' },
      reasons.map(([value, label]) => h('label', { class: 'b-radio' },
        h('input', { type: 'radio', name: 'report-reason', value, onchange: () => { reason = value; } }), h('span', { class: 'b-radio__dot' }), label)));
    const text = h('textarea', { class: 'b-input bc-textarea', maxlength: '500', placeholder: 'Was ist dir aufgefallen? (optional, höchstens 500 Zeichen)' });
    const body = [
      h('div', { class: 'b-field' }, h('span', { class: 'b-flabel', id: 'report-reason-label', text: 'Grund' }), list,
        h('span', { class: 'b-hint', id: 'report-reason-hint', hidden: true })),
      field('report-text', 'Beschreibung', text),
      h('p', { class: 'bc-muted bc-p0', text: 'Deine Meldung geht an die Admins von „' + found.net.name + '“ – den Betreiber dieses Netzes, nicht an Bridge. Sie sehen, von welchem Mitglied (deinem PC) sie kommt. Den Text verschlüsselt dein PC für den Log-Führer des Netzes: Der Knoten, bei dem die Meldung abgegeben wird, kann ihn nicht lesen. Eine Meldung löst nichts automatisch aus; höchstens 10 Meldungen am Tag.' }),
      found.net.contact ? h('p', { class: 'bc-muted bc-p0' }, 'Meldeweg des Betreibers: ', h('span', { class: 'bc-mono', text: found.net.contact })) : null,
    ];
    formDialog('„' + found.address + '“ melden', null, body, 'Melden', async () => {
      if (!reason) {
        const hint = document.getElementById('report-reason-hint');
        hint.className = 'b-hint b-hint--err';
        hint.replaceChildren(icon('err'), 'Bitte einen Grund wählen.');
        hint.hidden = false;
        return false;
      }
      const result = await api('POST', '/api/nodes/' + found.node + '/report', { target: found.name, reason, text: text.value });
      toast('ok', result.duplicate ? 'Schon gemeldet' : 'Meldung gesendet', 'An die Admins von „' + result.net + '“.');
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
