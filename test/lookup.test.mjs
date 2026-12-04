import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fetchReceiptForPdf, checkPdf, mirrorName, mirrorKey, decryptMirrorFile, lookupFirstLine } from '../src/lookup.js';
import { bytesToHex } from '../src/sha256.js';
import { nodeSha256 } from './helpers.mjs';
import { makeMirrorFile } from './helpers/mirrorFile.mjs';

const API = 'https://api.northwind.example';
const PREFIX = `${API}/api/log/receipt?hash=`;
const bytesOf = (text) => new Uint8Array(Buffer.from(text, 'latin1'));
const hashOf = (bytes) => bytesToHex(nodeSha256(bytes));
const json = (status, body) => ({ status, text: async () => JSON.stringify(body) });
const NOT_REGISTERED = json(404, { error: 'not_registered' });

/**
 * A fake fetch that records the URLs it is asked for and answers from a table keyed by hash;
 * unknown hashes answer not_registered. An answer may be a function (to throw).
 */
function fakeFetch(table = {}) {
  const urls = [];
  const fetchFn = async (url) => {
    urls.push(url);
    const hash = url.slice(url.indexOf('?hash=') + 6);
    const answer = table[hash];
    if (typeof answer === 'function') return answer();
    return answer || NOT_REGISTERED;
  };
  return { urls, fetchFn };
}

const lookup = (bytes, fetchFn, apiBase = API) => fetchReceiptForPdf(bytes, { sha256: nodeSha256, apiBase, fetchFn });

test('1. a registered whole file is found with one request', async () => {
  const bytes = bytesOf('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
  const body = JSON.stringify({ format: 'certverify-proof/1', code: 'CERT-AB12CD' });
  const { urls, fetchFn } = fakeFetch({ [hashOf(bytes)]: { status: 200, text: async () => body } });
  const result = await lookup(bytes, fetchFn);
  assert.equal(urls[0], `${PREFIX}${hashOf(bytes)}`);
  assert.deepEqual(result, { kind: 'found', text: body, hash: hashOf(bytes) });
  assert.equal(urls.length, 1);
});

test('2. a signed copy finds the registered original, longest prefix first', async () => {
  const original = '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n';
  const text = `${original}2 0 obj\n<< /Sig 1 >>\nendobj\n%%EOF\n`;
  const bytes = bytesOf(text);
  const withLf = bytesOf(original);
  const withoutFinalLf = bytesOf(text.slice(0, -1));
  const { urls, fetchFn } = fakeFetch({ [hashOf(withLf)]: json(200, { format: 'certverify-proof/1', code: 'CERT-AB12CD' }) });
  const result = await lookup(bytes, fetchFn);
  assert.equal(result.kind, 'found');
  assert.equal(result.hash, hashOf(withLf));
  assert.deepEqual(urls, [
    `${PREFIX}${hashOf(bytes)}`,
    `${PREFIX}${hashOf(withoutFinalLf)}`,
    `${PREFIX}${hashOf(withLf)}`,
  ]);
});

test('3. not_in_log_yet returns the code and stops', async () => {
  const bytes = bytesOf('%PDF-1.4\n%%EOF\nmore\n%%EOF\n');
  const { urls, fetchFn } = fakeFetch({ [hashOf(bytes)]: json(404, { error: 'not_in_log_yet', code: 'CERT-AB12CD' }) });
  assert.deepEqual(await lookup(bytes, fetchFn), { kind: 'not_in_log_yet', code: 'CERT-AB12CD' });
  assert.equal(urls.length, 1);

  // Without a string code the code is null.
  const other = fakeFetch({ [hashOf(bytes)]: json(404, { error: 'not_in_log_yet' }) });
  assert.deepEqual(await lookup(bytes, other.fetchFn), { kind: 'not_in_log_yet', code: null });
});

test('4. when no candidate is registered, every distinct candidate is asked once, at most 11', async () => {
  // Two markers: the whole file, then (longest first) the file without its final \n, the first
  // prefix with its \n and without it.
  const small = bytesOf('%PDF-1.4\n%%EOF\nmore\n%%EOF\n');
  const a = fakeFetch();
  assert.deepEqual(await lookup(small, a.fetchFn), { kind: 'not_registered' });
  assert.equal(a.urls.length, 4);
  assert.equal(new Set(a.urls).size, 4);

  // Ten markers, the last at the very end: 19 prefixes, of which only the 10 longest are asked.
  let text = '%PDF-1.4\n';
  for (let i = 1; i <= 10; i++) text += `${i} 0 obj\n<<>>\nendobj\n%%EOF\n`;
  const bytes = bytesOf(text);
  const b = fakeFetch();
  assert.deepEqual(await lookup(bytes, b.fetchFn), { kind: 'not_registered' });
  assert.equal(b.urls.length, 11);
  assert.equal(new Set(b.urls).size, 11);
  assert.equal(b.urls[0], `${PREFIX}${hashOf(bytes)}`);
  assert.equal(b.urls[1], `${PREFIX}${hashOf(bytes.subarray(0, bytes.length - 1))}`);
});

test('5. a failed request makes the result unreachable, with the first reason', async () => {
  const bytes = bytesOf('%PDF-1.4\n%%EOF\nmore');
  const thrown = fakeFetch({ [hashOf(bytes)]: () => { throw new TypeError('Failed to fetch'); } });
  assert.deepEqual(await lookup(bytes, thrown.fetchFn), { kind: 'unreachable', reason: 'network error' });
  assert.ok(thrown.urls.length >= 2, 'the next candidate is still asked');

  const failed = fakeFetch({ [hashOf(bytes)]: json(500, { error: 'server_error' }) });
  assert.deepEqual(await lookup(bytes, failed.fetchFn), { kind: 'unreachable', reason: 'HTTP 500' });
  assert.ok(failed.urls.length >= 2);
});

test('6. with apiBase "" the URLs are on the same site', async () => {
  const bytes = bytesOf('%PDF-1.4\n%%EOF\n');
  const { urls, fetchFn } = fakeFetch();
  await lookup(bytes, fetchFn, '');
  assert.ok(urls.length >= 1);
  for (const url of urls) assert.ok(url.startsWith('/api/log/receipt?hash='), url);
});

test('7. the most recent registered revision wins', async () => {
  const first = '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n';
  const second = `${first}2 0 obj\n<< /Sig 1 >>\nendobj\n%%EOF\n`;
  const text = `${second}3 0 obj\n<< /Sig 2 >>\nendobj\n%%EOF\n`;
  const { fetchFn } = fakeFetch({
    [hashOf(bytesOf(first))]: json(200, { format: 'certverify-proof/1', code: 'CERT-AB12CD' }),
    [hashOf(bytesOf(second))]: json(200, { format: 'certverify-proof/1', code: 'CERT-CD34EF' }),
  });
  const result = await lookup(bytesOf(text), fetchFn);
  assert.equal(result.kind, 'found');
  assert.equal(JSON.parse(result.text).code, 'CERT-CD34EF');
});

// ---- Plan B: the independent copy (docs/design/2026-12-03-plan-b-checking-without-certverify.md, §6)

const MIRROR = 'https://proofs.northwind.example';
const vector = JSON.parse(fs.readFileSync(new URL('./vectors/mirror.json', import.meta.url), 'utf8'));
/** Bytes whose SHA-256 is the vector's fingerprint: no %%EOF, so the only candidate is the whole file. */
const DIPLOMA = bytesOf('Example diploma');
const RECEIPT = JSON.stringify({ format: 'certverify-proof/1', code: 'CERT-AB12CD' });
const text200 = (text) => ({ status: 200, text: async () => text });
const NOT_FOUND = { status: 404, text: async () => 'Not Found' };
const THROWS = () => { throw new TypeError('Failed to fetch'); };

/**
 * A fake fetch for both CertVerify (by hash) and the independent copy (by fingerprint, translated to
 * the file's name). Unknown hashes: `cvDefault` (not_registered) and `mirrorDefault` (404).
 */
function fakeBoth({ cv = {}, cvDefault = NOT_REGISTERED, mirror = {}, mirrorDefault = NOT_FOUND } = {}) {
  const byName = new Map(Object.entries(mirror).map(([hash, answer]) => [mirrorName(hash), answer]));
  const urls = [];
  const fetchFn = async (url) => {
    urls.push(url);
    let answer;
    if (url.startsWith(PREFIX)) {
      answer = cv[url.slice(PREFIX.length)] ?? cvDefault;
    } else if (url.startsWith(`${MIRROR}/r/`)) {
      const m = url.match(/\/r\/([0-9a-f]{2})\/([0-9a-f]{64})\.json$/);
      assert.ok(m && m[1] === m[2].slice(0, 2), url);
      answer = byName.get(m[2]) ?? mirrorDefault;
    } else {
      throw new Error(`unexpected URL ${url}`);
    }
    return typeof answer === 'function' ? answer() : answer;
  };
  return { urls, fetchFn, mirrorUrls: () => urls.filter(u => u.startsWith(MIRROR)), cvUrls: () => urls.filter(u => u.startsWith(API)) };
}

/** A stub verify: the verdict chosen per text (default valid); the verdict 'throw' throws. */
function stubVerify(verdicts = {}) {
  const calls = [];
  const fn = async (text, options) => {
    calls.push({ text, options });
    const verdict = verdicts[text] ?? 'valid';
    if (verdict === 'throw') throw new Error('stub exploded');
    return { verdict, lines: [`line for ${verdict}`] };
  };
  return { fn, calls };
}

const check = (bytes, fake, { verify = stubVerify(), ...extra } = {}) => checkPdf(bytes, {
  sha256: nodeSha256, apiBase: API, fetchFn: fake.fetchFn, mirrorBase: MIRROR, verify: verify.fn, verifyOptions: { keys: [] }, ...extra,
});

/** A receipt-like text for a copy. */
const copyText = (label) => JSON.stringify({ code: 'CERT-AB12CD', copy: label });
/** A PDF with one earlier revision: candidates the whole file, it without its final \n, and the original. */
const REVISED = (() => {
  const original = '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n';
  const text = `${original}2 0 obj\n<< /Sig 1 >>\nendobj\n%%EOF\n`;
  return { bytes: bytesOf(text), whole: hashOf(bytesOf(text)), middle: hashOf(bytesOf(text.slice(0, -1))), original: hashOf(bytesOf(original)) };
})();
const nameIn = (url) => url.slice(-69, -5);

test('8. the shared vector: mirrorName, mirrorKey and decryptMirrorFile', async () => {
  assert.equal(hashOf(DIPLOMA), vector.fHex);
  assert.equal(mirrorName(vector.fHex), vector.name);
  assert.equal(bytesToHex(mirrorKey(vector.fHex)), vector.keyHex);
  const file = JSON.parse(vector.file);
  assert.deepEqual(await decryptMirrorFile(vector.file, vector.fHex), { text: vector.plaintext, mirroredAt: file.mirroredAt });

  assert.equal(await decryptMirrorFile(vector.file, hashOf(bytesOf('Example transcript'))), null, 'wrong fingerprint');
  assert.equal(await decryptMirrorFile('not json', vector.fHex), null, 'not JSON');
  assert.equal(await decryptMirrorFile(JSON.stringify({ ...file, format: 'certverify-mirror/2' }), vector.fHex), null, 'wrong format');
  assert.equal(await decryptMirrorFile(JSON.stringify({ ...file, mirroredAt: '2026-12-04T07:41:00.000Z' }), vector.fHex), null, 'changed mirroredAt');
  const { mirroredAt: _date, ...withoutDate } = file;
  assert.equal(await decryptMirrorFile(JSON.stringify(withoutDate), vector.fHex), null, 'no mirroredAt');
});

test('9. CertVerify unreachable: the copy is used, or not_in_mirror when it has none', async () => {
  const hit = fakeBoth({ cvDefault: THROWS, mirror: { [vector.fHex]: text200(vector.file) } });
  const out = await check(DIPLOMA, hit);
  assert.equal(out.kind, 'checked');
  assert.equal(out.source, 'mirror');
  assert.equal(out.certverify, 'unreachable');
  assert.equal(out.text, vector.plaintext);
  assert.equal(out.hash, vector.fHex);
  assert.equal(out.mirroredAt, '2026-12-03T07:41:00.000Z');
  assert.equal(lookupFirstLine(out), 'CertVerify could not be reached. Public proof fetched from the independent copy for CERT-AB12CD, copied on 2026-12-03. Changes after that date, such as a withdrawal, are not included.');

  const none = fakeBoth({ cvDefault: THROWS });
  assert.deepEqual(await check(DIPLOMA, none), { kind: 'not_in_mirror' });
});

test('10. not_registered: the copy is asked once per candidate; its proof wins when it has one', async () => {
  const bytes = bytesOf('%PDF-1.4\n%%EOF\nmore\n%%EOF\n');
  const none = fakeBoth();
  assert.deepEqual(await check(bytes, none), { kind: 'not_registered' });
  assert.equal(none.mirrorUrls().length, 4);
  assert.equal(new Set(none.mirrorUrls()).size, 4);

  const hit = fakeBoth({ mirror: { [vector.fHex]: text200(vector.file) } });
  const out = await check(DIPLOMA, hit);
  assert.equal(out.source, 'mirror');
  assert.equal(out.certverify, 'not_registered');
  assert.match(lookupFirstLine(out), /^CertVerify says this file is not registered, but the independent copy has its proof, copied on 2026-12-03\./);
});

test('11. not_in_log_yet: the copy wins when it has one; otherwise the code comes back', async () => {
  const notYet = json(404, { error: 'not_in_log_yet', code: 'CERT-AB12CD' });
  const hit = fakeBoth({ cvDefault: notYet, mirror: { [vector.fHex]: text200(vector.file) } });
  const out = await check(DIPLOMA, hit);
  assert.equal(out.source, 'mirror');
  assert.equal(out.certverify, 'not_in_log_yet');
  assert.match(lookupFirstLine(out), /^CertVerify says this file's proof is not ready yet, but the independent copy has its proof, copied on 2026-12-03\./);

  const none = fakeBoth({ cvDefault: notYet, mirrorDefault: { status: 500, text: async () => '' } });
  assert.deepEqual(await check(DIPLOMA, none), { kind: 'not_in_log_yet', code: 'CERT-AB12CD' }, 'mirror failures are ignored');
});

test('12. an invalid CertVerify receipt: a valid copy wins, any other copy only adds a line', async () => {
  // CertVerify matches the whole file; the copy is under the original's prefix.
  const prefixHit = fakeBoth({
    cv: { [REVISED.whole]: text200(RECEIPT) },
    mirror: { [REVISED.original]: text200(makeMirrorFile(copyText('original'), REVISED.original)) },
  });
  let out = await check(REVISED.bytes, prefixHit, { verify: stubVerify({ [RECEIPT]: 'invalid', [copyText('original')]: 'valid' }) });
  assert.equal(out.source, 'mirror');
  assert.equal(out.certverify, 'not_valid');
  assert.equal(out.hash, REVISED.original);
  assert.deepEqual(prefixHit.mirrorUrls().map(nameIn), [REVISED.whole, REVISED.middle, REVISED.original].map(mirrorName));
  assert.match(lookupFirstLine(out), /^CertVerify's proof for this file did not check out, but the independent copy, made on 2026-12-03, does\./);

  // The copy is invalid too: CertVerify's result, with one more line.
  const bad = fakeBoth({ cv: { [vector.fHex]: text200(RECEIPT) }, mirror: { [vector.fHex]: text200(vector.file) } });
  out = await check(DIPLOMA, bad, { verify: stubVerify({ [RECEIPT]: 'invalid', [vector.plaintext]: 'invalid' }) });
  assert.equal(out.source, 'certverify');
  assert.equal(out.result.verdict, 'invalid');
  assert.deepEqual(out.result.lines, ['line for invalid', 'An independent copy exists but could not be fully confirmed (invalid).']);

  // No copy: CertVerify's result as it is.
  const none = fakeBoth({ cv: { [vector.fHex]: text200(RECEIPT) } });
  out = await check(DIPLOMA, none, { verify: stubVerify({ [RECEIPT]: 'invalid' }) });
  assert.equal(out.source, 'certverify');
  assert.deepEqual(out.result.lines, ['line for invalid']);

  // A forged invalid copy under the first candidate, a valid one under the second: the valid one.
  const two = fakeBoth({
    cv: { [REVISED.whole]: text200(RECEIPT) },
    mirror: {
      [REVISED.whole]: text200(makeMirrorFile(copyText('forged'), REVISED.whole)),
      [REVISED.middle]: text200(makeMirrorFile(copyText('good'), REVISED.middle)),
    },
  });
  out = await check(REVISED.bytes, two, { verify: stubVerify({ [RECEIPT]: 'invalid', [copyText('forged')]: 'invalid', [copyText('good')]: 'valid' }) });
  assert.equal(out.source, 'mirror');
  assert.equal(out.text, copyText('good'));
  assert.equal(two.mirrorUrls().length, 2);

  // CertVerify unreachable, copies incomplete then invalid: the first is kept.
  const kept = fakeBoth({
    cvDefault: THROWS,
    mirror: {
      [REVISED.whole]: text200(makeMirrorFile(copyText('a'), REVISED.whole)),
      [REVISED.middle]: text200(makeMirrorFile(copyText('b'), REVISED.middle)),
    },
  });
  out = await check(REVISED.bytes, kept, { verify: stubVerify({ [copyText('a')]: 'incomplete', [copyText('b')]: 'invalid' }) });
  assert.equal(out.source, 'mirror');
  assert.equal(out.result.verdict, 'incomplete');
  assert.equal(out.text, copyText('a'));
});

test('13. a verify() that throws counts as invalid, with its message', async () => {
  const withCopy = fakeBoth({ cv: { [vector.fHex]: text200(RECEIPT) }, mirror: { [vector.fHex]: text200(vector.file) } });
  let out = await check(DIPLOMA, withCopy, { verify: stubVerify({ [RECEIPT]: 'throw' }) });
  assert.equal(out.source, 'mirror');
  assert.equal(out.certverify, 'not_valid');

  const without = fakeBoth({ cv: { [vector.fHex]: text200(RECEIPT) } });
  out = await check(DIPLOMA, without, { verify: stubVerify({ [RECEIPT]: 'throw' }) });
  assert.equal(out.source, 'certverify');
  assert.deepEqual(out.result, { verdict: 'invalid', lines: ['could not check the proof: stub exploded'] });

  const onCopy = fakeBoth({ cvDefault: THROWS, mirror: { [vector.fHex]: text200(vector.file) } });
  out = await check(DIPLOMA, onCopy, { verify: stubVerify({ [vector.plaintext]: 'throw' }) });
  assert.equal(out.source, 'mirror');
  assert.deepEqual(out.result, { verdict: 'invalid', lines: ['could not check the proof: stub exploded'] });
});

test('14. a usable CertVerify answer (valid, incomplete, nothing_anchored) never asks the copy', async () => {
  for (const verdict of ['valid', 'incomplete', 'nothing_anchored']) {
    const fake = fakeBoth({ cv: { [vector.fHex]: text200(RECEIPT) }, mirror: { [vector.fHex]: text200(vector.file) } });
    const verify = stubVerify({ [RECEIPT]: verdict });
    const out = await check(DIPLOMA, fake, { verify });
    assert.equal(out.source, 'certverify', verdict);
    assert.equal(out.result.verdict, verdict);
    assert.equal(fake.mirrorUrls().length, 0, verdict);
    assert.equal(lookupFirstLine(out), 'Public proof fetched from CertVerify for CERT-AB12CD.');
    assert.equal(verify.calls[0].options.pdfBytes, DIPLOMA, 'checkPdf adds the PDF to the verify options');
    assert.deepEqual(verify.calls[0].options.keys, []);
  }
});

test('15. an answer that is not the expected JSON counts as unreachable, and the copy is asked', async () => {
  const html = { status: 200, text: async () => '<!doctype html><title>Parked domain</title>' };
  assert.deepEqual(await lookup(DIPLOMA, fakeBoth({ cvDefault: html }).fetchFn), { kind: 'unreachable', reason: 'unexpected answer' });
  const odd404 = { status: 404, text: async () => '<h1>Not Found</h1>' };
  assert.deepEqual(await lookup(DIPLOMA, fakeBoth({ cvDefault: odd404 }).fetchFn), { kind: 'unreachable', reason: 'unexpected answer' });
  const noFormat = json(200, { code: 'CERT-AB12CD' });
  assert.deepEqual(await lookup(DIPLOMA, fakeBoth({ cvDefault: noFormat }).fetchFn), { kind: 'unreachable', reason: 'unexpected answer' });

  const fake = fakeBoth({ cvDefault: html, mirror: { [vector.fHex]: text200(vector.file) } });
  const out = await check(DIPLOMA, fake);
  assert.equal(out.source, 'mirror');
  assert.equal(out.certverify, 'unreachable');
  assert.equal(fake.mirrorUrls().length, 1);
});

test('16. mirrorOnly: CertVerify is never asked', async () => {
  const hit = fakeBoth({ mirror: { [vector.fHex]: text200(vector.file) } });
  const out = await check(DIPLOMA, hit, { mirrorOnly: true });
  assert.equal(out.certverify, 'not_asked');
  assert.equal(hit.cvUrls().length, 0);
  assert.equal(lookupFirstLine(out), 'Public proof fetched from the independent copy (made on 2026-12-03); CertVerify was not asked. Changes after that date, such as a withdrawal, are not included.');

  const failing = fakeBoth({ mirrorDefault: { status: 500, text: async () => '' } });
  assert.deepEqual(await check(DIPLOMA, failing, { mirrorOnly: true }), { kind: 'unreachable', reason: 'HTTP 500' });
  assert.equal(failing.cvUrls().length, 0);
});

test('17. mirrorBase null: the copy is never asked, and CertVerify\'s answers come back as they are', async () => {
  const cases = [
    { cvDefault: NOT_REGISTERED },
    { cvDefault: json(404, { error: 'not_in_log_yet', code: 'CERT-AB12CD' }) },
    { cvDefault: THROWS },
    { cvDefault: json(500, { error: 'server_error' }) },
  ];
  for (const c of cases) {
    const fake = fakeBoth(c);
    const out = await check(DIPLOMA, fake, { mirrorBase: null });
    assert.deepEqual(out, await lookup(DIPLOMA, fakeBoth(c).fetchFn));
    assert.equal(fake.mirrorUrls().length, 0);
  }
  const invalid = fakeBoth({ cv: { [vector.fHex]: text200(RECEIPT) } });
  const out = await check(DIPLOMA, invalid, { mirrorBase: null, verify: stubVerify({ [RECEIPT]: 'invalid' }) });
  assert.equal(out.source, 'certverify');
  assert.equal(out.result.verdict, 'invalid');
  assert.equal(invalid.mirrorUrls().length, 0);
});

test('18. mirrorOnly without mirrorBase is a programming error, before any request', async () => {
  const fake = fakeBoth();
  await assert.rejects(check(DIPLOMA, fake, { mirrorOnly: true, mirrorBase: null }), (err) => err instanceof TypeError && err.message === 'mirrorOnly needs mirrorBase');
  await assert.rejects(checkPdf(DIPLOMA, { sha256: nodeSha256, apiBase: API, fetchFn: fake.fetchFn, mirrorOnly: true, verify: stubVerify().fn }), TypeError);
  assert.equal(fake.urls.length, 0);
});

test('19. a copy that cannot be decrypted is unreadable', async () => {
  const file = JSON.parse(vector.file);
  const data = Buffer.from(file.data, 'base64');
  data[0] ^= 0x01;
  const changed = JSON.stringify({ ...file, data: data.toString('base64') });
  const fake = fakeBoth({ cvDefault: THROWS, mirror: { [vector.fHex]: text200(changed) } });
  assert.deepEqual(await check(DIPLOMA, fake), { kind: 'unreachable', reason: 'CertVerify: network error; copy: independent copy unreadable' });
});

test('20. a copy whose date cannot be read says so', () => {
  const out = { kind: 'checked', source: 'mirror', certverify: 'unreachable', text: 'not json', hash: vector.fHex, mirroredAt: 'yesterday', result: { verdict: 'invalid', lines: [] } };
  assert.equal(lookupFirstLine(out), 'CertVerify could not be reached. Public proof fetched from the independent copy for this document, copied on an unknown date. Changes after that date, such as a withdrawal, are not included.');
});
