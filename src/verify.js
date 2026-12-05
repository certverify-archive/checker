// Checks a CertVerify proof receipt, and optionally the PDF, using only public Bitcoin data.
// `verify()` owns every line of the result; the page and the command-line tool only print them.
//
// Checks per record: (1) the PDF matches it, (2) the receipt's entries are consistent; then per
// entry: (3) its contents match its fingerprint, (4) it is in its log summary, (5) the summary's
// OpenTimestamps proof is for that summary, (6) a Bitcoin block confirms it, (7) the summary is
// signed by CertVerify with a key valid at that time.

import { sha256, bytesToHex, hexToBytes } from './sha256.js';
import { canonicalBytes, entryLeafHash, base64ToBytes } from './canonical.js';
import { merkleVerifyInclusion } from './merkle.js';
import { otsParseFile, otsHasUnsupported, otsAttestations, otsBitcoinRootHex } from './ots.js';
import { createExplorerLookup } from './explorers.js';

const VERIFY_FORMAT = 'certverify-proof/1';
const VERIFY_TYPES = ['registered', 'revoked', 'restored', 'expiry_changed'];
const VERIFY_DAY_MS = 24 * 60 * 60 * 1000;
const VERIFY_CLOSING = 'This proof covers the entries it contains. Newer changes may exist: check the document on certverify.app or download a fresh receipt.';
const VERIFY_UNKNOWN_KEY = 'signed with a key this checker does not know; download the latest checker';
const VERIFY_NO_ED25519 = 'this browser cannot check signatures; use the command-line checker';

const verifyIsObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const verifyHas = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
const verifyIsText = (v) => typeof v === 'string' && v.length > 0;
const verifyIsHex64 = (v) => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const verifyIsIso = (v) => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(v);
const verifyIsIndex = (v) => Number.isInteger(v) && v >= 0;
const verifyDay = (unixSeconds) => new Date(unixSeconds * 1000).toISOString().slice(0, 10);

/**
 * The first schema problem of a record, as a path text (`records[0].entries[1].head.root is
 * invalid`), or null. Fields are checked in one fixed order.
 */
function verifyRecordSchema(rec, r) {
  const base = `records[${r}]`;
  if (!verifyIsObject(rec)) return `${base} is invalid`;
  const field = (obj, path, key, ok) => {
    if (!verifyHas(obj, key)) return `${path}.${key} is missing`;
    return ok(obj[key]) ? null : `${path}.${key} is invalid`;
  };
  let problem = field(rec, base, 'recordId', verifyIsText)
    || field(rec, base, 'fileHash', v => v === '' || verifyIsHex64(v))
    || field(rec, base, 'entries', v => Array.isArray(v) && v.length > 0);
  if (problem) return problem;
  for (let j = 0; j < rec.entries.length; j++) {
    const item = rec.entries[j];
    const ip = `${base}.entries[${j}]`;
    if (!verifyIsObject(item)) return `${ip} is invalid`;
    problem = field(item, ip, 'index', verifyIsIndex)
      || field(item, ip, 'leafHash', verifyIsHex64)
      || field(item, ip, 'inclusionProof', Array.isArray);
    if (problem) return problem;
    for (let k = 0; k < item.inclusionProof.length; k++) {
      if (!verifyIsHex64(item.inclusionProof[k])) return `${ip}.inclusionProof[${k}] is invalid`;
    }
    problem = field(item, ip, 'ots', v => base64ToBytes(v) !== null);
    if (problem) return problem;
    if (!verifyHas(item, 'head')) return `${ip}.head is missing`;
    if (!verifyIsObject(item.head)) return `${ip}.head is invalid`;
    const hp = `${ip}.head`;
    problem = field(item.head, hp, 'size', v => Number.isInteger(v) && v >= 1 && v > item.index)
      || field(item.head, hp, 'root', verifyIsHex64)
      || field(item.head, hp, 'createdAt', verifyIsIso)
      || field(item.head, hp, 'keyId', v => typeof v === 'string' && /^[0-9a-f]{8}$/.test(v))
      || field(item.head, hp, 'signature', v => { const b = base64ToBytes(v); return b !== null && b.length === 64; });
    if (problem) return problem;
    if (!verifyHas(item, 'entry')) return `${ip}.entry is missing`;
    if (!verifyIsObject(item.entry)) return `${ip}.entry is invalid`;
    const e = item.entry;
    const ep = `${ip}.entry`;
    problem = field(e, ep, 'v', v => v === 1)
      || field(e, ep, 'type', v => VERIFY_TYPES.includes(v))
      || field(e, ep, 'recordId', verifyIsText)
      || field(e, ep, 'code', verifyIsText)
      || field(e, ep, 'fileHash', v => v === '' || verifyIsHex64(v))
      || field(e, ep, 'recordedAt', v => v === null || verifyIsIso(v))
      || field(e, ep, 'nonce', v => typeof v === 'string' && /^[0-9a-f]{32}$/.test(v));
    if (problem) return problem;
    // Present (a date or null) in `registered` and `expiry_changed`, absent in the others; a wrong
    // presence is invalid.
    const carries = e.type === 'registered' || e.type === 'expiry_changed';
    if (carries !== verifyHas(e, 'expirationDate')) return `${ep}.expirationDate is invalid`;
    if (carries && !(e.expirationDate === null || (typeof e.expirationDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(e.expirationDate)))) {
      return `${ep}.expirationDate is invalid`;
    }
    // Optional, and only in `registered`: the issuer's verified domain when the document was registered.
    if (verifyHas(e, 'issuerDomain') && !(e.type === 'registered' && typeof e.issuerDomain === 'string'
      && e.issuerDomain.length <= 253 && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(e.issuerDomain))) {
      return `${ep}.issuerDomain is invalid`;
    }
  }
  return null;
}

/** Check 2 after the schema: the first failing rule, in the one precedence order, or null. */
function verifyRecordConsistency(rec, code, seenIds, seenIndexes) {
  const entries = rec.entries;
  if (seenIds.has(rec.recordId)) return `Record id ${rec.recordId} appears twice`;
  if (entries.some(it => it.entry.code !== code)) return 'Entry code does not match the receipt code';
  if (entries.some(it => it.entry.recordId !== rec.recordId || it.entry.fileHash !== rec.fileHash)) return 'Entry record id or fingerprint does not match its record';
  const registered = entries.filter(it => it.entry.type === 'registered').length;
  if (registered === 0) return 'Record has no registered entry';
  if (registered > 1) return 'Record has more than one registered entry';
  if (entries[0].entry.type !== 'registered') return 'Registered entry is not first';
  const here = new Set();
  for (const it of entries) {
    if (seenIndexes.has(it.index) || here.has(it.index)) return `Log index ${it.index} appears twice`;
    here.add(it.index);
  }
  for (let j = 1; j < entries.length; j++) {
    if (!(entries[j].index > entries[j - 1].index)) return 'Entries are not in ascending order';
  }
  return null;
}

/** SHA-256 of each earlier revision of a PDF (a prefix ending at a %%EOF marker), as the check page does. */
export function verifyEarlierRevisionHashes(bytes, hashFn) {
  const out = new Set();
  const ends = [];
  for (let i = 0; i + 5 <= bytes.length && ends.length < 20; i++) {
    if (bytes[i] === 0x25 && bytes[i + 1] === 0x25 && bytes[i + 2] === 0x45 && bytes[i + 3] === 0x4f && bytes[i + 4] === 0x46) {
      let end = i + 5;
      ends.push(end);
      if (bytes[end] === 0x0d) end++;
      if (bytes[end] === 0x0a) end++;
      if (end !== i + 5) ends.push(end);
    }
  }
  for (const end of ends) {
    if (end >= bytes.length) continue;
    out.add(bytesToHex(hashFn(bytes.subarray(0, end))));
  }
  return out;
}

/**
 * Combines the sources' answers about one Bitcoin attestation (the one combining rule).
 * @returns {{ kind: 'pass' | 'pass-one' | 'mismatch' | 'nosuch' | 'disagree' | 'couldnot', time?: number, reason?: string }}
 */
function verifyJudgeBlock(results, expectedRoot) {
  const list = Array.isArray(results) ? results.filter(r => r && typeof r === 'object') : [];
  const found = list.filter(r => r.status === 'found');
  const missing = list.filter(r => r.status === 'missing').length;
  const errors = list.length - found.length - missing;
  if (found.length > 0) {
    const roots = new Set(found.map(r => String(r.merkleRoot).toLowerCase()));
    if (roots.size > 1) return { kind: 'disagree' };
    if (!roots.has(expectedRoot)) return { kind: 'mismatch' };
    const preferred = found.find(r => r.source === 'blockstream.info') || found[0];
    const single = found.length === 1 && list.length > 1;
    return { kind: single ? 'pass-one' : 'pass', time: Number(preferred.time) };
  }
  if (list.length === 1 && list[0].source === 'node') {
    return missing === 1 ? { kind: 'nosuch' } : { kind: 'couldnot', reason: 'the Bitcoin node did not answer' };
  }
  if (list.length > 0 && missing === list.length) return { kind: 'nosuch' };
  if (missing > 0 && errors > 0) return { kind: 'couldnot', reason: 'one explorer did not answer and the other does not know this block yet' };
  return { kind: 'couldnot', reason: 'neither explorer answered' };
}

/**
 * Check 7: the summary is signed by CertVerify with a key valid at that time.
 * @returns {Promise<{ mark: '✓' | '✗' | '?', line: string, reason?: string }>}
 */
async function verifyHeadSignature(head, keys, verifySignature, countingTime) {
  const key = keys.find(k => k && k.keyId === head.keyId);
  if (!key) return { mark: '?', line: `? Could not check the signature (${VERIFY_UNKNOWN_KEY})`, reason: VERIFY_UNKNOWN_KEY };
  const lateLine = `✗ Log summary ${head.size} was signed with a key that was not valid at that time`;
  const created = Date.parse(head.createdAt);
  const from = Date.parse(key.validFrom);
  const to = key.validTo ? Date.parse(key.validTo) : null;
  if (!(from <= created) || (to !== null && !(created < to))) return { mark: '✗', line: lateLine };
  let ok = null;
  if (typeof verifySignature === 'function') {
    try {
      ok = await verifySignature(base64ToBytes(key.publicKey) || new Uint8Array(0),
        canonicalBytes({ v: 1, size: head.size, root: head.root, createdAt: head.createdAt }), base64ToBytes(head.signature));
    } catch {
      ok = null;
    }
  }
  if (ok === false) return { mark: '✗', line: `✗ Log summary ${head.size} was not signed by CertVerify` };
  if (ok !== true) return { mark: '?', line: `? Could not check the signature (${VERIFY_NO_ED25519})`, reason: VERIFY_NO_ED25519 };
  if (to !== null && countingTime !== null && !(countingTime * 1000 < to + 21 * VERIFY_DAY_MS)) return { mark: '✗', line: lateLine };
  return { mark: '✓', line: `✓ Log summary ${head.size} signed by CertVerify (key ${head.keyId})` };
}

/** Checks 3 to 7 for one entry of a record that passed check 2. */
async function verifyEntry(item, ctx) {
  const size = item.head.size;
  const result = { lines: [], crossed: false, pendingOnly: false, unchecked: false, verified: false, height: null, time: null, reasons: [] };
  const cross = (line) => { result.lines.push(line); result.crossed = true; return result; };

  // 3. The entry, exactly as given, hashes to its leaf hash.
  if (entryLeafHash(item.entry, ctx.hashFn) !== item.leafHash) return cross('✗ Entry was changed');
  result.lines.push('✓ Entry contents match its fingerprint');

  // 4. The entry is in its log summary.
  const included = merkleVerifyInclusion(item.index, size, hexToBytes(item.leafHash), item.inclusionProof.map(h => hexToBytes(h)), hexToBytes(item.head.root), ctx.hashFn);
  if (!included) return cross('✗ Entry is not in its log summary');
  result.lines.push(`✓ Entry is in log summary ${size}`);

  // 5. The OpenTimestamps proof: parse first, then judge.
  const parsed = otsParseFile(base64ToBytes(item.ots) || new Uint8Array(0));
  if (!parsed.ok) return cross('✗ Bitcoin proof is malformed');
  if (otsHasUnsupported(parsed.tree)) return cross('✗ Bitcoin proof uses an unsupported operation');
  if (bytesToHex(parsed.digest) !== item.head.root) return cross('✗ Bitcoin proof is for another summary');
  const attestations = otsAttestations(parsed.tree, parsed.digest, ctx.hashFn);
  const bitcoin = attestations.filter(a => a.type === 'bitcoin');
  const pending = attestations.filter(a => a.type === 'pending');
  if (bitcoin.length === 0 && pending.length === 0) return cross('✗ Bitcoin proof has no attestation');
  result.pendingOnly = bitcoin.length === 0;
  result.lines.push(result.pendingOnly ? '– Not yet anchored' : `✓ Bitcoin proof is for log summary ${size}`);

  // 6. Bitcoin blocks confirm the summary.
  let counting = null;
  if (!result.pendingOnly) {
    const judged = [];
    for (const att of bitcoin) {
      const expected = att.msg.length === 32 ? otsBitcoinRootHex(att.msg) : '';
      judged.push({ height: att.height, ...verifyJudgeBlock(await ctx.lookup(att.height), expected) });
    }
    const verified = judged.filter(j => j.kind === 'pass' || j.kind === 'pass-one');
    if (verified.length > 0) {
      counting = verified.reduce((low, j) => (j.height < low.height ? j : low), verified[0]);
      result.lines.push(counting.kind === 'pass-one'
        ? `! Bitcoin block ${counting.height} confirms log summary ${size} (checked against one explorer only)`
        : `✓ Bitcoin block ${counting.height} confirms log summary ${size}`);
      for (const j of judged) if (j.kind === 'mismatch' || j.kind === 'nosuch') result.lines.push('! One Bitcoin attestation no longer matches its block');
      for (const j of judged) {
        if (j.kind === 'disagree') {
          result.lines.push(`✗ Explorers disagree about Bitcoin block ${j.height}`);
          result.crossed = true;
        }
      }
    } else {
      for (const j of judged) {
        if (j.kind === 'mismatch') result.lines.push(`✗ Bitcoin block ${j.height} does not match`);
        else if (j.kind === 'nosuch') result.lines.push(`✗ Bitcoin block ${j.height} does not exist`);
        else if (j.kind === 'disagree') result.lines.push(`✗ Explorers disagree about Bitcoin block ${j.height}`);
        else {
          result.lines.push(`? Could not check Bitcoin block ${j.height} (${j.reason})`);
          result.reasons.push(j.reason);
          continue;
        }
        result.crossed = true;
      }
    }
    if (counting) {
      result.height = counting.height;
      result.time = counting.time;
    }
  }

  // 7. The summary is signed by CertVerify.
  const signature = await ctx.signature(item.head, counting ? counting.time : null);
  result.lines.push(signature.line);
  if (signature.mark === '✗') result.crossed = true;
  if (signature.mark === '?') result.reasons.push(signature.reason);

  if (!result.crossed && !result.pendingOnly) {
    if (counting && signature.mark === '✓') result.verified = true;
    else result.unchecked = true;
  }
  // Only an unchecked entry's "?" lines ever supply a reason.
  if (!result.unchecked) result.reasons = [];
  return result;
}

/** The result lines of one record (only when the verdict is not "NOT valid"). */
function verifyResultLines(rec) {
  const lines = [];
  const entries = rec.checked;
  const registered = entries[0];
  const later = entries.slice(1);
  const firstReason = (list) => {
    for (const e of list) if (e.unchecked && e.reasons.length) return e.reasons[0];
    return '';
  };
  if (registered.verified) {
    lines.push(`This document was registered on or before ${verifyDay(registered.time)} (Bitcoin block ${registered.height}).`);
    if (registered.issuerDomain) {
      lines.push(`Issuer's domain in the proof: ${registered.issuerDomain} (checked by CertVerify when the document was registered).`);
    }
  } else if (registered.pendingOnly) {
    lines.push('Not yet anchored in Bitcoin; download the receipt again later.');
  } else {
    lines.push(`Could not check this record (${firstReason([registered])}).`);
  }
  if (registered.verified) {
    const withdrawals = later.filter(e => e.type === 'revoked' || e.type === 'restored');
    if (withdrawals.some(e => e.unchecked)) {
      lines.push(`Could not check this record's withdrawals (${firstReason(withdrawals)}).`);
    } else if (withdrawals.some(e => e.pendingOnly)) {
      lines.push('Withdrawal status not yet anchored in Bitcoin; download the receipt again later.');
    } else {
      const latest = withdrawals.filter(e => e.verified).sort((a, b) => b.index - a.index)[0];
      if (!latest) lines.push('Status in the proof: not withdrawn.');
      else if (latest.type === 'revoked') lines.push(`Status in the proof: withdrawn on or before ${verifyDay(latest.time)}.`);
      else lines.push(`Status in the proof: reinstated on or before ${verifyDay(latest.time)}.`);
    }
  }
  if (rec.pdfMatch) {
    let line = rec.pdfMatch === 'revision' ? 'The PDF matches this record, through an earlier revision.' : 'The PDF matches this record.';
    if (registered.pendingOnly) line += ' (This record is not yet anchored in Bitcoin.)';
    else if (registered.unchecked) line += ' (This record\'s anchor could not be checked.)';
    lines.push(line);
  }
  if (later.some(e => e.pendingOnly)) lines.push('Some entries of this record are not yet anchored in Bitcoin.');
  if (registered.verified) {
    const changes = later.filter(e => e.type === 'expiry_changed');
    if (changes.some(e => e.unchecked)) {
      lines.push(`Could not check this record's expiry date (${firstReason(changes)}).`);
    } else if (changes.some(e => e.pendingOnly)) {
      lines.push('Expiry date not yet anchored in Bitcoin; download the receipt again later.');
    } else {
      const latest = [registered, ...changes].filter(e => e.verified && e.carriesExpiry).sort((a, b) => b.index - a.index)[0];
      if (latest) {
        const today = new Date().toISOString().slice(0, 10);
        if (latest.expirationDate === null) lines.push('Expiry date in the proof: none.');
        else if (latest.expirationDate < today) lines.push(`Expiry date in the proof: ${latest.expirationDate} (expired).`);
        else lines.push(`Expiry date in the proof: ${latest.expirationDate}.`);
      }
    }
  }
  return lines;
}

async function verifyReceipt(text, options) {
  const hashFn = typeof options.sha256 === 'function' ? options.sha256 : sha256;
  const keys = Array.isArray(options.keys) ? options.keys : [];
  const lookupBlock = typeof options.lookupBlock === 'function' ? options.lookupBlock : createExplorerLookup();
  const pdfBytes = options.pdfBytes instanceof Uint8Array ? options.pdfBytes : null;
  const invalid = (reason) => ({ verdict: 'invalid', lines: [`✗ This receipt is NOT valid: ${reason}.`] });

  let receipt;
  try {
    receipt = JSON.parse(String(text));
  } catch {
    return invalid('File is not JSON');
  }
  if (!verifyIsObject(receipt) || receipt.format !== VERIFY_FORMAT) return invalid('Not a CertVerify proof receipt');
  if (!verifyHas(receipt, 'code')) return invalid('Receipt is malformed: code is missing');
  if (!verifyIsText(receipt.code)) return invalid('Receipt is malformed: code is invalid');
  if (!verifyHas(receipt, 'records')) return invalid('Receipt is malformed: records is missing');
  if (!Array.isArray(receipt.records)) return invalid('Receipt is malformed: records is invalid');
  if (receipt.records.length === 0) return invalid('Receipt contains no records');

  const blockCache = new Map();
  const signatureCache = new Map();
  const ctx = {
    hashFn,
    lookup: (height) => {
      if (!blockCache.has(height)) {
        blockCache.set(height, Promise.resolve().then(() => lookupBlock(height)).catch(() => []));
      }
      return blockCache.get(height);
    },
    signature: (head, countingTime) => {
      const id = JSON.stringify([head.size, head.root, head.createdAt, head.keyId, head.signature, countingTime]);
      if (!signatureCache.has(id)) signatureCache.set(id, verifyHeadSignature(head, keys, options.verifySignature, countingTime));
      return signatureCache.get(id);
    },
  };

  let pdfHash = null;
  let pdfRevisions = null;
  if (pdfBytes) {
    pdfHash = bytesToHex(hashFn(pdfBytes));
    pdfRevisions = verifyEarlierRevisionHashes(pdfBytes, hashFn);
  }

  const seenIds = new Set();
  const seenIndexes = new Set();
  const records = [];
  for (let r = 0; r < receipt.records.length; r++) {
    const raw = receipt.records[r];
    const rec = {
      heading: verifyIsObject(raw) && verifyIsText(raw.recordId) ? `Record ${r + 1}: ${raw.recordId}` : `Record ${r + 1}`,
      passed: false, check2Line: '', pdfMatch: null, checked: [],
    };
    const schema = verifyRecordSchema(raw, r);
    if (schema) {
      rec.check2Line = `✗ Receipt is malformed: ${schema}`;
    } else {
      const problem = verifyRecordConsistency(raw, receipt.code, seenIds, seenIndexes);
      seenIds.add(raw.recordId);
      for (const it of raw.entries) seenIndexes.add(it.index);
      rec.passed = !problem;
      rec.check2Line = problem ? `✗ ${problem}` : '✓ Receipt entries are consistent';
    }
    if (rec.passed && pdfBytes && raw.fileHash !== '') {
      if (pdfHash === raw.fileHash) rec.pdfMatch = 'exact';
      else if (pdfRevisions.has(raw.fileHash)) rec.pdfMatch = 'revision';
    }
    if (rec.passed) {
      for (const item of raw.entries) {
        const checked = await verifyEntry(item, ctx);
        checked.index = item.index;
        checked.type = item.entry.type;
        checked.carriesExpiry = verifyHas(item.entry, 'expirationDate');
        checked.expirationDate = item.entry.expirationDate;
        checked.issuerDomain = item.entry.issuerDomain;
        rec.checked.push(checked);
      }
    }
    records.push(rec);
  }

  const pdfMatchedNone = pdfBytes !== null && !records.some(rec => rec.pdfMatch);
  const checkLines = [];
  for (const rec of records) {
    const lines = [rec.heading];
    if (rec.pdfMatch) lines.push(rec.pdfMatch === 'revision' ? '✓ PDF matches an earlier revision of this record' : '✓ PDF matches this record');
    lines.push(rec.check2Line);
    rec.checked.forEach(e => {
      lines.push(`Entry ${e.index} (${e.type})`);
      lines.push(...e.lines);
    });
    checkLines.push(lines);
  }
  const allEntries = records.flatMap(rec => rec.checked);

  const firstCross = [pdfMatchedNone ? '✗ The PDF matches no record in this receipt' : null, ...checkLines.flat()]
    .find(line => typeof line === 'string' && line.startsWith('✗ '));
  if (firstCross) {
    const lines = [`✗ This receipt is NOT valid: ${firstCross.slice(2)}.`];
    if (pdfMatchedNone) lines.push('✗ The PDF matches no record in this receipt');
    for (const group of checkLines) lines.push(...group);
    return { verdict: 'invalid', lines };
  }

  const unchecked = allEntries.filter(e => e.unchecked);
  let verdict;
  const lines = [];
  if (unchecked.length > 0) {
    verdict = 'incomplete';
    const reason = unchecked.find(e => e.reasons.length)?.reasons[0] || '';
    lines.push(`? This receipt could not be checked completely: ${reason}.`, 'Incomplete check');
  } else if (!allEntries.some(e => e.verified)) {
    verdict = 'nothing_anchored';
    lines.push('– Nothing in this receipt is anchored in Bitcoin yet; download it again later.');
  } else {
    verdict = 'valid';
    lines.push('✓ This receipt is valid.');
  }
  records.forEach((rec, r) => {
    lines.push(...checkLines[r]);
    lines.push(...verifyResultLines(rec));
  });
  lines.push(VERIFY_CLOSING);
  return { verdict, lines };
}

/**
 * Checks a proof receipt.
 * @param {string} text the receipt file's text
 * @param {{
 *   pdfBytes?: Uint8Array,
 *   lookupBlock?: (height: number) => Promise<Array<{ source: string, status: string, hash?: string, merkleRoot?: string, time?: number, reason?: string }>>,
 *   sha256?: (bytes: Uint8Array) => Uint8Array,
 *   keys?: Array<{ keyId: string, publicKey: string, validFrom: string, validTo: string | null }>,
 *   verifySignature?: (publicKeyRaw: Uint8Array, message: Uint8Array, signature: Uint8Array) => Promise<boolean | null>,
 * }} [options]
 * @returns {Promise<{ verdict: 'valid' | 'invalid' | 'incomplete' | 'nothing_anchored', lines: string[] }>}
 */
export async function verify(text, options) {
  try {
    return await verifyReceipt(text, options || {});
  } catch {
    return { verdict: 'invalid', lines: ['✗ This receipt is NOT valid: Receipt is malformed.'] };
  }
}
