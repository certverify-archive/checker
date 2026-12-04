// A small, dependency-free implementation of the parts of the OpenTimestamps proof format the
// log uses, compatible with the official tools: detached .ots files (header, SHA-256 file digest,
// timestamp tree) and the bare timestamps calendars answer with. Shared by the server and the
// checker.
//
// Parse first, then judge: a file that does not parse is malformed wherever the problem is. All
// eight operations of the official format are parsed; only append, prepend, SHA-256 and reverse
// are executed. A proof holding any of the other four is "unsupported".

import { sha256, bytesToHex } from './sha256.js';

/** The header of a detached .ots file. */
export const OTS_MAGIC = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00,
  0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94,
]);
export const OTS_BITCOIN_TAG = new Uint8Array([0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
export const OTS_PENDING_TAG = new Uint8Array([0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e]);

const OTS_OP_APPEND = 0xf0;
const OTS_OP_PREPEND = 0xf1;
const OTS_OP_REVERSE = 0xf2;
const OTS_OP_SHA256 = 0x08;
const OTS_BINARY_OPS = [OTS_OP_APPEND, OTS_OP_PREPEND];
const OTS_UNARY_OPS = [0x02, 0x03, OTS_OP_SHA256, 0x67, OTS_OP_REVERSE, 0xf3];
/** Parsed but never executed: SHA-1, RIPEMD-160, Keccak-256, hexlify. */
export const OTS_UNSUPPORTED_OPS = [0x02, 0x03, 0x67, 0xf3];

/**
 * @typedef {{ kind: 'att', tag: Uint8Array, payload: Uint8Array, height?: number, url?: string }} OtsAttestation
 * @typedef {{ kind: 'op', tag: number, arg: Uint8Array | null, child: OtsNode }} OtsOperation
 * @typedef {{ items: Array<OtsAttestation | OtsOperation> }} OtsNode
 */

class OtsMalformedError extends Error {}

function otsSameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function otsReader(bytes) {
  let pos = 0;
  const reader = {
    atEnd: () => pos === bytes.length,
    byte() {
      if (pos >= bytes.length) throw new OtsMalformedError('ends early');
      return bytes[pos++];
    },
    bytes(n) {
      if (pos + n > bytes.length) throw new OtsMalformedError('ends early');
      const out = bytes.slice(pos, pos + n);
      pos += n;
      return out;
    },
    varuint() {
      let value = 0;
      let factor = 1;
      for (;;) {
        const b = reader.byte();
        value += (b & 0x7f) * factor;
        if (!(b & 0x80)) break;
        factor *= 128;
        if (factor > 2 ** 56) throw new OtsMalformedError('varint too long');
      }
      return value;
    },
    varbytes() {
      return reader.bytes(reader.varuint());
    },
  };
  return reader;
}

function otsParseAttestation(r) {
  const tag = r.bytes(8);
  const payload = r.varbytes();
  /** @type {OtsAttestation} */
  const att = { kind: 'att', tag, payload };
  if (otsSameBytes(tag, OTS_BITCOIN_TAG)) {
    const p = otsReader(payload);
    att.height = p.varuint();
    if (!p.atEnd()) throw new OtsMalformedError('bytes left over in attestation');
  } else if (otsSameBytes(tag, OTS_PENDING_TAG)) {
    const p = otsReader(payload);
    const url = p.varbytes();
    if (!p.atEnd()) throw new OtsMalformedError('bytes left over in attestation');
    att.url = new TextDecoder().decode(url);
  }
  return att;
}

function otsParseItem(r, tag) {
  if (tag === 0x00) return otsParseAttestation(r);
  if (OTS_BINARY_OPS.includes(tag)) {
    const arg = r.varbytes();
    return { kind: 'op', tag, arg, child: otsParseNode(r) };
  }
  if (OTS_UNARY_OPS.includes(tag)) return { kind: 'op', tag, arg: null, child: otsParseNode(r) };
  throw new OtsMalformedError('unknown operation');
}

function otsParseNode(r) {
  const items = [];
  let tag = r.byte();
  while (tag === 0xff) {
    items.push(otsParseItem(r, r.byte()));
    tag = r.byte();
  }
  items.push(otsParseItem(r, tag));
  return { items };
}

/**
 * Parses a detached .ots file.
 * @param {Uint8Array} bytes
 * @returns {{ ok: true, digest: Uint8Array, tree: OtsNode } | { ok: false }}
 */
export function otsParseFile(bytes) {
  try {
    const r = otsReader(bytes);
    if (!otsSameBytes(r.bytes(OTS_MAGIC.length), OTS_MAGIC)) return { ok: false };
    if (r.varuint() !== 1) return { ok: false };
    if (r.byte() !== OTS_OP_SHA256) return { ok: false };
    const digest = r.bytes(32);
    const tree = otsParseNode(r);
    if (!r.atEnd()) return { ok: false };
    return { ok: true, digest, tree };
  } catch (err) {
    if (err instanceof OtsMalformedError) return { ok: false };
    throw err;
  }
}

/**
 * Parses a bare timestamp (what calendars answer, without the file header).
 * @param {Uint8Array} bytes
 * @returns {{ ok: true, tree: OtsNode } | { ok: false }}
 */
export function otsParseTimestamp(bytes) {
  try {
    const r = otsReader(bytes);
    const tree = otsParseNode(r);
    if (!r.atEnd()) return { ok: false };
    return { ok: true, tree };
  } catch (err) {
    if (err instanceof OtsMalformedError) return { ok: false };
    throw err;
  }
}

function otsVaruintBytes(value) {
  const out = [];
  let v = value;
  do {
    let b = v % 128;
    v = Math.floor(v / 128);
    if (v > 0) b |= 0x80;
    out.push(b);
  } while (v > 0);
  return out;
}

function otsWriteNode(node, out) {
  if (node.items.length === 0) throw new Error('an empty timestamp cannot be written');
  node.items.forEach((item, i) => {
    if (i < node.items.length - 1) out.push(0xff);
    if (item.kind === 'att') {
      out.push(0x00, ...item.tag, ...otsVaruintBytes(item.payload.length), ...item.payload);
    } else {
      out.push(item.tag);
      if (item.arg) out.push(...otsVaruintBytes(item.arg.length), ...item.arg);
      otsWriteNode(item.child, out);
    }
  });
}

/**
 * Writes a bare timestamp.
 * @param {OtsNode} tree
 * @returns {Uint8Array}
 */
export function otsWriteTimestamp(tree) {
  const out = [];
  otsWriteNode(tree, out);
  return Uint8Array.from(out);
}

/**
 * Writes a detached .ots file for a SHA-256 digest.
 * @param {Uint8Array} digest
 * @param {OtsNode} tree
 * @returns {Uint8Array}
 */
export function otsWriteFile(digest, tree) {
  const out = [...OTS_MAGIC, 0x01, OTS_OP_SHA256, ...digest];
  otsWriteNode(tree, out);
  return Uint8Array.from(out);
}

/**
 * A Bitcoin attestation for a block height.
 * @param {number} height
 * @returns {OtsAttestation}
 */
export function otsBitcoinAttestation(height) {
  return { kind: 'att', tag: OTS_BITCOIN_TAG.slice(), payload: Uint8Array.from(otsVaruintBytes(height)), height };
}

/**
 * A pending attestation naming a calendar URL.
 * @param {string} url
 * @returns {OtsAttestation}
 */
export function otsPendingAttestation(url) {
  const bytes = new TextEncoder().encode(url);
  return { kind: 'att', tag: OTS_PENDING_TAG.slice(), payload: Uint8Array.from([...otsVaruintBytes(bytes.length), ...bytes]), url };
}

/**
 * Whether the proof contains an operation that is parsed but not executed.
 * @param {OtsNode} tree
 * @returns {boolean}
 */
export function otsHasUnsupported(tree) {
  return tree.items.some(item => item.kind === 'op' && (OTS_UNSUPPORTED_OPS.includes(item.tag) || otsHasUnsupported(item.child)));
}

function otsExecute(tag, arg, msg, hashFn) {
  if (tag === OTS_OP_APPEND) {
    const out = new Uint8Array(msg.length + arg.length);
    out.set(msg);
    out.set(arg, msg.length);
    return out;
  }
  if (tag === OTS_OP_PREPEND) {
    const out = new Uint8Array(msg.length + arg.length);
    out.set(arg);
    out.set(msg, arg.length);
    return out;
  }
  if (tag === OTS_OP_SHA256) return hashFn(msg);
  if (tag === OTS_OP_REVERSE) return msg.slice().reverse();
  throw new Error('unsupported operation');
}

/**
 * Every attestation of a proof, in proof order (depth-first, in the order of the serialised proof),
 * with the message reached at its node. The proof must hold only supported operations.
 * @param {OtsNode} tree
 * @param {Uint8Array} digest the message at the root
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {Array<{ type: 'bitcoin' | 'pending' | 'unknown', height?: number, url?: string, msg: Uint8Array, node: OtsNode, item: OtsAttestation }>}
 */
export function otsAttestations(tree, digest, hashFn = sha256) {
  const out = [];
  const walk = (node, msg) => {
    for (const item of node.items) {
      if (item.kind === 'att') {
        const type = otsSameBytes(item.tag, OTS_BITCOIN_TAG) ? 'bitcoin' : otsSameBytes(item.tag, OTS_PENDING_TAG) ? 'pending' : 'unknown';
        out.push({ type, height: item.height, url: item.url, msg, node, item });
      } else {
        walk(item.child, otsExecute(item.tag, item.arg, msg, hashFn));
      }
    }
  };
  walk(tree, digest);
  return out;
}

/**
 * The Merkle root (display order, lowercase hex, as explorers show it) that a Bitcoin attestation's
 * message claims: the message is the root in internal byte order, the reverse of the display order.
 * @param {Uint8Array} msg
 * @returns {string}
 */
export function otsBitcoinRootHex(msg) {
  return bytesToHex(msg.slice().reverse());
}

function otsCloneItem(item) {
  if (item.kind === 'att') return { ...item, tag: item.tag.slice(), payload: item.payload.slice() };
  return { kind: 'op', tag: item.tag, arg: item.arg ? item.arg.slice() : null, child: otsCloneNode(item.child) };
}

/**
 * A deep copy of a proof tree.
 * @param {OtsNode} node
 * @returns {OtsNode}
 */
export function otsCloneNode(node) {
  return { items: node.items.map(otsCloneItem) };
}

/**
 * Merges `source` into `target` (both trees starting at the same message), as the official
 * library does: an operation already present (same tag and argument) is merged recursively, a new
 * one is added; an attestation (same type and payload) is kept once.
 * @param {OtsNode} target
 * @param {OtsNode} source
 */
export function otsMerge(target, source) {
  for (const item of source.items) {
    if (item.kind === 'att') {
      if (!target.items.some(t => t.kind === 'att' && otsSameBytes(t.tag, item.tag) && otsSameBytes(t.payload, item.payload))) {
        target.items.push(otsCloneItem(item));
      }
    } else {
      const same = target.items.find(t => t.kind === 'op' && t.tag === item.tag
        && ((t.arg === null && item.arg === null) || (t.arg !== null && item.arg !== null && otsSameBytes(t.arg, item.arg))));
      if (same && same.kind === 'op') otsMerge(same.child, item.child);
      else target.items.push(otsCloneItem(item));
    }
  }
}

/**
 * Pruning: removes the given items (an operation with its whole subtree, or a single attestation),
 * then every operation whose subtree has become empty, walking up towards the root. Returns false
 * when nothing is left of the proof.
 * @param {OtsNode} tree
 * @param {Set<object>} remove
 * @returns {boolean}
 */
export function otsPrune(tree, remove) {
  const walk = (node) => {
    node.items = node.items.filter(item => {
      if (remove.has(item)) return false;
      if (item.kind === 'op') {
        walk(item.child);
        return item.child.items.length > 0;
      }
      return true;
    });
  };
  walk(tree);
  return tree.items.length > 0;
}

/**
 * Removes every branch holding an operation that is parsed but not executed. Returns false when
 * nothing is left of the proof.
 * @param {OtsNode} tree
 * @returns {boolean}
 */
export function otsRemoveUnsupported(tree) {
  const remove = new Set();
  const walk = (node) => {
    for (const item of node.items) {
      if (item.kind !== 'op') continue;
      if (OTS_UNSUPPORTED_OPS.includes(item.tag)) remove.add(item);
      else walk(item.child);
    }
  };
  walk(tree);
  return otsPrune(tree, remove);
}
