// Canonical JSON (RFC 8785, JSON Canonicalization Scheme) and the leaf hash of a log entry.
// Shared by the server and the checker, so the two can never compute different hashes.

import { sha256, bytesToHex } from './sha256.js';

/**
 * Canonical JSON text of a value: object keys sorted by UTF-16 code units, no spaces, numbers
 * and strings serialised as ECMAScript does (which is what RFC 8785 specifies).
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalJson(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('canonical JSON cannot hold NaN or Infinity');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(item => canonicalJson(item)).join(',')}]`;
  if (typeof value === 'object') {
    const obj = /** @type {Record<string, unknown>} */ (value);
    const keys = Object.keys(obj).filter(k => obj[k] !== undefined).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
  }
  throw new Error('canonical JSON cannot hold this value');
}

/**
 * UTF-8 bytes of a string.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function utf8Bytes(text) {
  return new TextEncoder().encode(text);
}

/**
 * The bytes of the canonical JSON of a value.
 * @param {unknown} value
 * @returns {Uint8Array}
 */
export function canonicalBytes(value) {
  return utf8Bytes(canonicalJson(value));
}

/**
 * The log's leaf hash of an entry (RFC 6962): SHA-256(0x00 ‖ canonical JSON bytes), lowercase hex.
 * The entry is hashed exactly as given, unknown extra fields included.
 * @param {unknown} entry
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {string}
 */
export function entryLeafHash(entry, hashFn = sha256) {
  const body = canonicalBytes(entry);
  const input = new Uint8Array(body.length + 1);
  input[0] = 0x00;
  input.set(body, 1);
  return bytesToHex(hashFn(input));
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/**
 * Decodes standard base64 with padding; null when the text is not exactly that.
 * @param {unknown} text
 * @returns {Uint8Array | null}
 */
export function base64ToBytes(text) {
  if (typeof text !== 'string' || text.length % 4 !== 0) return null;
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(text)) return null;
  const padding = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0;
  const out = new Uint8Array((text.length / 4) * 3 - padding);
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const n = (BASE64_ALPHABET.indexOf(text[i]) << 18) | (BASE64_ALPHABET.indexOf(text[i + 1]) << 12)
      | ((text[i + 2] === '=' ? 0 : BASE64_ALPHABET.indexOf(text[i + 2])) << 6) | (text[i + 3] === '=' ? 0 : BASE64_ALPHABET.indexOf(text[i + 3]));
    if (o < out.length) out[o++] = (n >> 16) & 0xff;
    if (o < out.length) out[o++] = (n >> 8) & 0xff;
    if (o < out.length) out[o++] = n & 0xff;
  }
  return out;
}

/**
 * Standard base64 with padding.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | ((bytes[i + 1] || 0) << 8) | (bytes[i + 2] || 0);
    out += BASE64_ALPHABET[(n >> 18) & 63] + BASE64_ALPHABET[(n >> 12) & 63];
    out += i + 1 < bytes.length ? BASE64_ALPHABET[(n >> 6) & 63] : '=';
    out += i + 2 < bytes.length ? BASE64_ALPHABET[n & 63] : '=';
  }
  return out;
}
