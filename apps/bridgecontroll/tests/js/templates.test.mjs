// The helpers of the website templates (templates/bridge.js, docs/13 §2) in node, put together the way BridgeControll
// serves them (templates.rs `SHARED`: `texts.js` from the page catalog, `login.js` and `store.js` from the JavaScript
// SDK). Run: `node --test apps/bridgecontroll/tests/js/` (CI, job "SDKs").
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const app = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const templates = join(app, 'templates');
const sdk = join(app, '..', '..', 'sdk', 'javascript', 'src');
const catalog = JSON.parse(readFileSync(join(templates, 'texts', 'en.json'), 'utf8'));

/** bridge.js with its neighbours in a folder of its own, imported. */
async function bridge(t) {
  const dir = mkdtempSync(join(tmpdir(), 'bc-templates-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'package.json'), '{"type": "module"}\n');
  copyFileSync(join(templates, 'bridge.js'), join(dir, 'bridge.js'));
  copyFileSync(join(sdk, 'login.js'), join(dir, 'login.js'));
  copyFileSync(join(sdk, 'store.js'), join(dir, 'store.js'));
  const texts = readFileSync(join(templates, 'texts', 'en.json'), 'utf8');
  writeFileSync(join(dir, 'texts.js'), `export default Object.freeze(${texts});\n`);
  return import(pathToFileURL(join(dir, 'bridge.js')).href);
}

const fill = (key, n) => catalog[key].replace('{n}', String(n));

test('when() names a time in words (the list of every template with entries)', async (t) => {
  const { when } = await bridge(t);
  const now = Date.now();
  assert.equal(when(now), catalog['page.just_now']);
  assert.equal(when(now - 5 * 60_000), fill('page.minutes_ago', 5));
  assert.equal(when(now - 3 * 3_600_000), fill('page.hours_ago', 3));
  const long = when(now - 40 * 86_400_000);
  assert.ok(/\d{4}/.test(long), long);
});

test('t() fills placeholders once and gives the key for a missing text', async (t) => {
  const bridgeJs = await bridge(t);
  assert.equal(bridgeJs.t('page.minutes_ago', { n: 7 }), fill('page.minutes_ago', 7));
  // ATTACK: a value with a placeholder in it is not filled again.
  assert.equal(bridgeJs.t('page.minutes_ago', { n: '{n}' }), fill('page.minutes_ago', '{n}'));
  const error = console.error;
  console.error = () => {};
  try {
    assert.equal(bridgeJs.t('page.no_such_text'), 'page.no_such_text');
  } finally {
    console.error = error;
  }
});

/** Every script of the templates: bridge.js and `<template>/*.js`. */
function scripts() {
  const files = [join(templates, 'bridge.js')];
  for (const name of readdirSync(templates)) {
    const dir = join(templates, name);
    if (!statSync(dir).isDirectory()) continue;
    for (const file of readdirSync(dir)) if (file.endsWith('.js')) files.push(join(dir, file));
  }
  return files;
}

/** The names in a parameter list (`a, {b, c} = {}, ...d`). */
const names = (list) => list.split(',').map((part) => part.replace(/=.*$/s, '').replace(/[{}[\].\s]/g, ''));

// ATTACK on ourselves: a parameter or variable named `t` hides the text function - `t('…')` then throws "t is not a
// function" (so it was in when(t) from Teil 41 on: every list with entries broke).
test('no template script names anything t', () => {
  const found = [];
  for (const file of scripts()) {
    const code = readFileSync(file, 'utf8');
    const lists = [
      ...code.matchAll(/\bfunction\s*[\w$]*\s*\(([^)]*)\)/g),
      ...code.matchAll(/\(([^()]*)\)\s*=>/g),
      ...code.matchAll(/\bcatch\s*\(([^)]*)\)/g),
    ].map((match) => match[1]);
    const shadowed = lists.some((list) => names(list).includes('t')) ||
      /(?:^|[^\w$.])t\s*=>/.test(code) || /\b(?:const|let|var)\s+t\b/.test(code);
    if (shadowed) found.push(file);
  }
  assert.ok(scripts().length >= 10, 'the templates are found');
  assert.deepEqual(found, []);
});
