// Join links (docs/06 §7): bridge4://join?net=<id>&gw=<url>&code=<code>&node=<id>&tls=<pin>&head=<size>.<root>
// `head` is the join anchor: size and Merkle root of the first entries of the network's real log.

import { b64, b64Fixed } from './encoding.js';
import { BridgeError, badFormat } from './errors.js';
import { checkId, checkUrl } from './keys.js';
import { MAX_TREE_SIZE } from './merkle.js';

export const PREFIX = 'bridge4://join?';

function decode(text) {
  const bytes = [];
  const raw = new TextEncoder().encode(text);
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === 0x25) {
      const part = String.fromCharCode(raw[i + 1] ?? 0, raw[i + 2] ?? 0);
      if (!/^[0-9a-fA-F]{2}$/.test(part)) throw badFormat('join link: bad % escape');
      bytes.push(parseInt(part, 16));
      i += 2;
    } else {
      bytes.push(raw[i]);
    }
  }
  if (!bytes.every((b) => b >= 0x21 && b <= 0x7e)) throw badFormat('join link: only printable ASCII');
  return String.fromCharCode(...bytes);
}

/** A join anchor (docs/06 §7): `size` entries (1 to 2^32) and the Merkle `root` (32 bytes) of the first ones. */
export class LogAnchor {
  constructor(size, root) {
    Object.assign(this, { size, root });
  }

  /** `<size>.<root>`: decimal without leading zeros, canonical Base64url of 32 bytes - one spelling only. */
  static parse(text) {
    const dot = text.indexOf('.');
    const size = dot < 0 ? '' : text.slice(0, dot);
    if (!/^[1-9][0-9]{0,9}$/.test(size) || Number(size) > MAX_TREE_SIZE) {
      throw badFormat('join link: head must be <size>.<root>');
    }
    return new LogAnchor(Number(size), b64Fixed(text.slice(dot + 1), 'join link: head root', 32));
  }

  toString() {
    return `${this.size}.${b64(this.root)}`;
  }
}

export class JoinLink {
  constructor(net, gateway, code = null, node = null, tls = null, head = null) {
    Object.assign(this, { net, gateway, code, node, tls, head });
  }

  static parse(text) {
    if (text.length > 1024) throw new BridgeError('TOO_LARGE', 'join link');
    text = text.trim();
    if (!text.startsWith(PREFIX)) throw badFormat(`join link: must start with ${PREFIX}`);
    const found = new Map();
    text.slice(PREFIX.length).split('&').forEach((pair, count) => {
      if (count >= 8) throw badFormat('join link: too many parameters');
      const equals = pair.indexOf('=');
      if (equals < 0) throw badFormat('join link: key=value');
      const key = pair.slice(0, equals);
      if (!['net', 'gw', 'code', 'node', 'tls', 'head'].includes(key)) return;
      if (found.has(key)) throw badFormat(`join link: ${key} twice`);
      found.set(key, decode(pair.slice(equals + 1)));
    });
    if (!found.has('net') || !found.has('gw')) throw badFormat('join link: net and gw needed');
    const net = checkId(found.get('net'));
    const gateway = checkUrl(found.get('gw'));
    const code = found.get('code') ?? null;
    if (code !== null && !/^[A-Za-z0-9-]{4,64}$/.test(code)) throw badFormat('code: 4-64 of A-Z a-z 0-9 -');
    const node = found.get('node') ?? null;
    if (node !== null) {
      checkId(node);
      if (node === net) throw badFormat('join link: node is the network key');
    }
    const tls = found.has('tls') ? b64Fixed(found.get('tls'), 'join link: tls', 32) : null;
    if (tls && node === null) throw badFormat('join link: tls needs node');
    const head = found.has('head') ? LogAnchor.parse(found.get('head')) : null;
    return new JoinLink(net, gateway, code, node, tls, head);
  }
}
