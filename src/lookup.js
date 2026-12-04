// Finds the proof receipt for a PDF by its fingerprint, for a check without a receipt.
//
// What it sends, and to whom: only SHA-256 fingerprints (64 hex characters), never the file, to
// `<apiBase>/api/log/receipt?hash=`. apiBase is CertVerify's address (CERTVERIFY_API in config.js)
// in the offline file and on the command line, or the page's own site on the hosted page. It asks
// first for the whole file, then for its earlier revisions (a PDF signed or annotated after it
// was issued holds the registered original as a prefix), longest first, so the most recent
// registered revision wins. The receipt it gets back is checked by verify() like any other.
//
// When CertVerify gives no valid proof (it cannot be reached, answers something unexpected, says
// the file is unknown or not ready, or its receipt does not check out), checkPdf() also asks the
// independent copy (MIRROR_URL in config.js): an encrypted copy of every document's proof, named
// and keyed by values derived from the fingerprint, so only someone holding the file can find and
// read its copy. Every receipt, from either side, is checked by verify().

import { verifyEarlierRevisionHashes } from './verify.js';
import { sha256, bytesToHex, hexToBytes } from './sha256.js';
import { utf8Bytes, base64ToBytes } from './canonical.js';

/** At most this many fingerprints are asked for: the whole file and the 10 longest prefixes. */
const LOOKUP_MAX_CANDIDATES = 11;
/** The format of a proof receipt; a 200 answer without it is not a receipt. */
const LOOKUP_RECEIPT_FORMAT = 'certverify-proof/1';
/** The format of a file of the independent copy, and the two prefixes its name and key are made with. */
const MIRROR_FILE_FORMAT = 'certverify-mirror/1';
const MIRROR_NAME_PREFIX = 'certverify-mirror/1 name ';
const MIRROR_KEY_PREFIX = 'certverify-mirror/1 key ';

/**
 * The fingerprints to ask for, in order: the whole file, then its earlier revisions, longest first.
 * Duplicates dropped, at most 11, lowercase hex. Async so a later change can hash with WebCrypto.
 * @param {Uint8Array} pdfBytes
 * @param {(b: Uint8Array) => Uint8Array} hashFn
 * @returns {Promise<string[]>}
 */
export async function lookupCandidateHashes(pdfBytes, hashFn) {
  const whole = bytesToHex(hashFn(pdfBytes));
  const prefixes = [...verifyEarlierRevisionHashes(pdfBytes, hashFn)].reverse();
  return [...new Set([whole, ...prefixes])].slice(0, LOOKUP_MAX_CANDIDATES);
}

/** The body as a JSON object, or null when it is not JSON or not an object. */
function lookupJsonObject(text) {
  try {
    const body = JSON.parse(text);
    return body !== null && typeof body === 'object' ? body : null;
  } catch {
    return null;
  }
}

/**
 * Finds the proof receipt for a PDF by its fingerprint. Never throws. An answer that is not the
 * expected JSON (a 200 that is not a receipt, a 404 that is not one of the two known errors) counts
 * as a failed request, with the reason `unexpected answer`.
 * @param {Uint8Array} pdfBytes
 * @param {{ sha256: (b: Uint8Array) => Uint8Array, apiBase: string, fetchFn: typeof fetch }} options
 * @returns {Promise<{ kind: 'found', text: string, hash: string }
 *   | { kind: 'not_in_log_yet', code: string | null }
 *   | { kind: 'not_registered' }
 *   | { kind: 'unreachable', reason: string }>}
 */
export async function fetchReceiptForPdf(pdfBytes, options) {
  let firstReason = null;
  const remember = (reason) => { if (firstReason === null) firstReason = reason; };
  try {
    // Called as a plain function: a browser's fetch called as a method of another object throws.
    const fetchFn = options.fetchFn;
    const apiBase = options.apiBase;
    for (const hash of await lookupCandidateHashes(pdfBytes, options.sha256)) {
      let res;
      try {
        res = await fetchFn(`${apiBase}/api/log/receipt?hash=${hash}`);
      } catch {
        remember('network error');
        continue;
      }
      if (res.status !== 200 && res.status !== 404) {
        remember(`HTTP ${res.status}`);
        continue;
      }
      let text;
      try {
        text = await res.text();
      } catch {
        remember('network error');
        continue;
      }
      const body = lookupJsonObject(text);
      if (res.status === 200) {
        if (body && body.format === LOOKUP_RECEIPT_FORMAT) return { kind: 'found', text, hash };
      } else if (body && body.error === 'not_in_log_yet' && (body.code === undefined || typeof body.code === 'string')) {
        return { kind: 'not_in_log_yet', code: typeof body.code === 'string' ? body.code : null };
      } else if (body && body.error === 'not_registered') {
        continue;
      }
      remember('unexpected answer');
    }
  } catch {
    remember('network error');
  }
  return firstReason !== null ? { kind: 'unreachable', reason: firstReason } : { kind: 'not_registered' };
}

/** SHA-256 of an ASCII prefix followed by the 32 raw bytes of a fingerprint. */
function mirrorDigest(prefix, fHex) {
  const head = utf8Bytes(prefix);
  const f = hexToBytes(fHex);
  const input = new Uint8Array(head.length + f.length);
  input.set(head, 0);
  input.set(f, head.length);
  return sha256(input);
}

/**
 * The name of a fingerprint's file in the independent copy: 64 lowercase hex characters.
 * @param {string} fHex the file's SHA-256, hex
 * @returns {string}
 */
export function mirrorName(fHex) {
  return bytesToHex(mirrorDigest(MIRROR_NAME_PREFIX, fHex));
}

/**
 * The AES-256-GCM key of a fingerprint's file in the independent copy: 32 bytes.
 * @param {string} fHex the file's SHA-256, hex
 * @returns {Uint8Array}
 */
export function mirrorKey(fHex) {
  return mirrorDigest(MIRROR_KEY_PREFIX, fHex);
}

/**
 * Decrypts a file of the independent copy with the key and name derived from the fingerprint; the
 * additional authenticated data is `<name>|<mirroredAt>`, so neither can be changed. Never throws.
 * @param {string} fileText
 * @param {string} fHex
 * @returns {Promise<{ text: string, mirroredAt: string } | null>}
 */
export async function decryptMirrorFile(fileText, fHex) {
  try {
    const file = JSON.parse(fileText);
    if (file === null || typeof file !== 'object' || file.format !== MIRROR_FILE_FORMAT) return null;
    if (typeof file.mirroredAt !== 'string' || typeof file.iv !== 'string' || typeof file.data !== 'string') return null;
    const iv = base64ToBytes(file.iv);
    const data = base64ToBytes(file.data);
    if (!iv || iv.length !== 12 || !data || data.length < 16) return null;
    const subtle = globalThis.crypto.subtle;
    const key = await subtle.importKey('raw', mirrorKey(fHex), 'AES-GCM', false, ['decrypt']);
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: utf8Bytes(`${mirrorName(fHex)}|${file.mirroredAt}`), tagLength: 128 },
      key,
      data,
    );
    return { text: new TextDecoder().decode(plain), mirroredAt: file.mirroredAt };
  } catch {
    return null;
  }
}

/**
 * Checks a PDF on its own: asks CertVerify for its public proof and, when CertVerify gives no
 * valid proof, the independent copy; every receipt found is checked with `verify`. Never throws,
 * except `TypeError('mirrorOnly needs mirrorBase')` for that programming error.
 * @param {Uint8Array} pdfBytes
 * @param {{
 *   sha256: (b: Uint8Array) => Uint8Array, apiBase: string, fetchFn: typeof fetch,
 *   mirrorBase: string | null, mirrorOnly?: boolean,
 *   verify: (text: string, options: object) => Promise<{ verdict: string, lines: string[] }>,
 *   verifyOptions?: object,
 * }} options
 * @returns {Promise<{ kind: 'checked', source: 'certverify', text: string, hash: string, result: { verdict: string, lines: string[] } }
 *   | { kind: 'checked', source: 'mirror', certverify: 'unreachable' | 'not_registered' | 'not_in_log_yet' | 'not_valid' | 'not_asked', text: string, hash: string, mirroredAt: string, result: { verdict: string, lines: string[] } }
 *   | { kind: 'not_in_log_yet', code: string | null }
 *   | { kind: 'not_registered' }
 *   | { kind: 'unreachable', reason: string }
 *   | { kind: 'not_in_mirror' }>}
 */
export async function checkPdf(pdfBytes, options) {
  const mirrorBase = options.mirrorBase === undefined ? null : options.mirrorBase;
  const mirrorOnly = options.mirrorOnly === true;
  if (mirrorOnly && mirrorBase === null) throw new TypeError('mirrorOnly needs mirrorBase');
  const fetchFn = options.fetchFn;
  const verifyFn = options.verify;
  const verifyOptions = { ...(options.verifyOptions || {}), pdfBytes };
  // A verify() that throws gives an invalid result with the error's message.
  const check = async (text) => {
    try {
      return await verifyFn(text, verifyOptions);
    } catch (err) {
      const message = err && typeof err === 'object' && 'message' in err ? err.message : String(err);
      return { verdict: 'invalid', lines: [`could not check the proof: ${message}`] };
    }
  };

  // 1. CertVerify.
  let state = 'not_asked';
  let answer = null;
  if (!mirrorOnly) {
    const found = await fetchReceiptForPdf(pdfBytes, { sha256: options.sha256, apiBase: options.apiBase, fetchFn });
    if (found.kind === 'found') {
      const result = await check(found.text);
      answer = { kind: 'checked', source: 'certverify', text: found.text, hash: found.hash, result };
      if (result.verdict !== 'invalid') return answer;
      state = 'not_valid';
    } else {
      answer = found;
      state = found.kind;
    }
  }

  // 2. No independent copy to ask.
  if (mirrorBase === null) return answer;

  // 3. The independent copy, for every candidate: a valid copy wins; otherwise the first other one is kept.
  let mirrorReason = null;
  const remember = (reason) => { if (mirrorReason === null) mirrorReason = reason; };
  let kept = null;
  let valid = null;
  try {
    for (const hash of await lookupCandidateHashes(pdfBytes, options.sha256)) {
      const name = mirrorName(hash);
      let res;
      try {
        res = await fetchFn(`${mirrorBase}/r/${name.slice(0, 2)}/${name}.json`);
      } catch {
        remember('network error');
        continue;
      }
      if (res.status === 404) continue;
      if (res.status !== 200) {
        remember(`HTTP ${res.status}`);
        continue;
      }
      let bodyText;
      try {
        bodyText = await res.text();
      } catch {
        remember('network error');
        continue;
      }
      const decrypted = await decryptMirrorFile(bodyText, hash);
      if (decrypted === null) {
        remember('independent copy unreadable');
        continue;
      }
      const result = await check(decrypted.text);
      const hit = { kind: 'checked', source: 'mirror', certverify: state, text: decrypted.text, hash, mirroredAt: decrypted.mirroredAt, result };
      if (result.verdict === 'valid') {
        valid = hit;
        break;
      }
      if (kept === null) kept = hit;
    }
  } catch {
    remember('network error');
  }
  const copy = valid || kept;

  // 4. Decide.
  if (state === 'not_valid') {
    if (copy === null) return answer;
    if (copy.result.verdict === 'valid') return copy;
    const line = `An independent copy exists but could not be fully confirmed (${copy.result.verdict}).`;
    return { ...answer, result: { ...answer.result, lines: [...answer.result.lines, line] } };
  }
  if (copy !== null) return copy;
  if (state === 'not_in_log_yet' || state === 'not_registered') return answer;
  if (mirrorReason === null) return { kind: 'not_in_mirror' };
  if (state === 'not_asked') return { kind: 'unreachable', reason: mirrorReason };
  return { kind: 'unreachable', reason: `CertVerify: ${answer.reason}; copy: ${mirrorReason}` };
}

/**
 * The first line under the banner for a `checked` result of checkPdf(), the same on the page and
 * the command line. `sourceName` names CertVerify (the command line names its --api address).
 * @param {object} out a `checked` result
 * @param {string} [sourceName]
 * @returns {string}
 */
export function lookupFirstLine(out, sourceName = 'CertVerify') {
  let code = null;
  try {
    const c = JSON.parse(out.text).code;
    if (typeof c === 'string') code = c;
  } catch {}
  const what = code === null ? 'this document' : code;
  if (out.source !== 'mirror') return `Public proof fetched from ${sourceName} for ${what}.`;
  const date = typeof out.mirroredAt === 'string' && /^\d{4}-\d{2}-\d{2}/.test(out.mirroredAt) ? out.mirroredAt.slice(0, 10) : 'an unknown date';
  switch (out.certverify) {
    case 'not_registered':
      return `CertVerify says this file is not registered, but the independent copy has its proof, copied on ${date}. The proof below is checked against CertVerify's published keys and Bitcoin, not against CertVerify's answer.`;
    case 'not_in_log_yet':
      return `CertVerify says this file's proof is not ready yet, but the independent copy has its proof, copied on ${date}. The proof below is checked against CertVerify's published keys and Bitcoin, not against CertVerify's answer.`;
    case 'not_valid':
      return `CertVerify's proof for this file did not check out, but the independent copy, made on ${date}, does. The proof below is the copy's, checked against CertVerify's published keys and Bitcoin.`;
    case 'not_asked':
      return `Public proof fetched from the independent copy (made on ${date}); CertVerify was not asked. Changes after that date, such as a withdrawal, are not included.`;
    default:
      return `CertVerify could not be reached. Public proof fetched from the independent copy for ${what}, copied on ${date}. Changes after that date, such as a withdrawal, are not included.`;
  }
}
