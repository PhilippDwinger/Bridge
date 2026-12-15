// Helpers shared by every template (docs/13 §2). Settings come from config.json and are only ever set as text
// (`textContent`), never as HTML - a setting cannot change the page's code. Entries go through the built-in
// `records` of the hosts (docs/13 §4) with the Bridge Login app token. Every visible text comes from the template
// catalog `texts.js` (templates/texts/en.json, ADR 0034) through `t()`.

import { bridgeLogin, carryPass } from './login.js';
import { pageStore } from './store.js';
import TEXTS from './texts.js';

// Links and forms to other pages of THIS site take Bridge's pass along (`#bridge=…`, docs/07 §5a), so a second page
// still has its login and storage; links to other sites or addresses never get it.
carryPass();

/**
 * The text of `key` from the catalog, its placeholders `{name}` filled in once (a value is never read again); the
 * key itself if the catalog lacks it.
 */
export function t(key, values) {
  if (!Object.prototype.hasOwnProperty.call(TEXTS, key)) {
    console.error('missing text: ' + key);
    return key;
  }
  const text = TEXTS[key];
  if (!values) return text;
  return text.replace(/\{([a-z_]{1,32})\}/g, (whole, name) =>
    Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : whole);
}

/** A day in words (`date`: a Date), with the time when there is one (`HH:MM`). */
export function dayText(date, time) {
  const day = date.toLocaleDateString(t('page.locale'), { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
  return time ? t('page.date_time', { date: day, time }) : day;
}

/**
 * The page's own small storage (text values, per key) - the replacement for localStorage and cookies, which an app in
 * Bridge's sandbox does not have (docs/07 §5a). Kept by Bridge's frame for this page only; in memory outside it.
 * Never keep secrets in it.
 */
export function storage(options) {
  return pageStore(options);
}

/** The template's checked settings from `config.json`. */
export async function settings() {
  const response = await fetch('config.json', { cache: 'no-cache' });
  if (!response.ok) throw new Error('config.json: HTTP ' + response.status);
  const config = await response.json();
  return config && typeof config.settings === 'object' && config.settings ? config.settings : {};
}

/** An element with a class and a text (never HTML), children appended. */
export function el(tag, cls, text, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
  for (const child of children) if (child) node.append(child);
  return node;
}

/** A link that opens outside the app (only `https://`, the settings are checked already - checked again). */
export function link(href, text, cls) {
  const a = el('a', cls || '', text);
  if (typeof href === 'string' && /^https:\/\/[^\s]+$/.test(href)) {
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
  }
  return a;
}

/** The page's main element, emptied. */
export function page(narrow) {
  const main = document.getElementById('page');
  main.className = narrow ? 'b-page b-page--narrow' : 'b-page';
  main.replaceChildren();
  return main;
}

/** A readable time for a host time (ms). Never name anything `t` here: it would hide the text function. */
export function when(ms) {
  const date = new Date(ms);
  const minutes = Math.round((Date.now() - ms) / 60000);
  if (minutes < 1) return t('page.just_now');
  if (minutes < 60) return t('page.minutes_ago', { n: minutes });
  if (minutes < 24 * 60) return t('page.hours_ago', { n: Math.round(minutes / 60) });
  return date.toLocaleDateString(t('page.locale'), { day: 'numeric', month: 'long', year: 'numeric' });
}

/** Inside Bridge's frame (only there is a login possible). */
export function inBridge() {
  return window.parent !== window;
}

/**
 * Bridge Login and the entries of the hosts. `onChange(user)` runs on every login change.
 * Returns `{login, me(), add(c, f), list(c, options), count(c, by), counts(cs, by), remove(c, id)}`.
 */
export function connect(onChange) {
  const login = bridgeLogin({ onChange: onChange || (() => {}), timeout: 2500 });
  const call = (path, body) => login.api('api/' + path, body);
  return {
    login,
    me: () => call('me', {}),
    add: (c, f) => call('add', { c, f }),
    list: (c, options) => call('list', Object.assign({ c }, options || {})),
    count: (c, by) => call('count', { c, by }),
    counts: (cs, by) => call('counts', { cs, by }),
    remove: (c, id) => call('remove', { c, id }),
  };
}

/** The login line: who is logged in, or a button to log in (only inside Bridge). */
export function loginLine(login, user) {
  const line = el('div', 'b-login');
  if (user) {
    line.append(el('span', '', t('page.logged_in_as', { name: user.name || t('page.bridge_user') })));
  } else if (inBridge()) {
    const button = el('button', 'b-btn b-btn--small b-btn--quiet', t('page.log_in'));
    button.type = 'button';
    button.addEventListener('click', () => login.ask());
    line.append(button);
  } else {
    line.append(el('span', '', t('page.login_outside')));
  }
  return line;
}

/** "To <what>, please log in …" - with where the button is when there is one (`what`: a text of the catalog). */
export function loginHint(what) {
  return inBridge() ? t('page.login_to', { what }) : t('page.login_to_outside', { what });
}

/** A short message for an error of the hosts. */
export function problem(error) {
  const text = error && error.message ? error.message : String(error);
  if (/log in/.test(text)) return t('page.log_in_first');
  if (/too many|RATE/i.test(text)) return t('page.busy');
  if (/no room/.test(text)) return t('page.no_room');
  return t('page.failed', { error: text });
}

/** The footer every template shows. */
export function footer() {
  return el('p', 'b-foot', t('page.made_with'));
}

/** A short tag (8 hex characters, FNV-1a - only to tell things apart, not for security) for a collection name. */
export function tag(text) {
  let hash = 0x811c9dc5;
  for (const byte of new TextEncoder().encode(String(text))) {
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}
