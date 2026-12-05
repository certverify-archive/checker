import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { verify } from '../src/verify.js';
import { buildReceipt, defaultOptions, fakeLookup, nodeSha256 } from './helpers.mjs';
import { testKey } from './vectors/test-key.mjs';

const FH = crypto.createHash('sha256').update('the registered example pdf').digest('hex');
const CLOSING = 'This proof covers the entries it contains. Newer changes may exist: check the document on certverify.app or download a fresh receipt.';
const oneRecord = (entries = [{ type: 'registered', expirationDate: '2099-01-01' }], extra = {}) =>
  buildReceipt({ records: [{ recordId: 'rec-example-1', fileHash: FH, entries }], ...extra });
const mutate = (receipt, fn) => { const copy = JSON.parse(JSON.stringify(receipt)); fn(copy); return JSON.stringify(copy); };

test('a complete receipt gives all ticks and the result lines', async () => {
  const { text, blocks } = oneRecord([{ type: 'registered', expirationDate: '2099-01-01' }, { type: 'revoked' }, { type: 'restored' }]);
  const r = await verify(text, defaultOptions(blocks));
  assert.equal(r.verdict, 'valid');
  const entry = (i, type) => [
    `Entry ${i} (${type})`, '✓ Entry contents match its fingerprint', '✓ Entry is in log summary 6', '✓ Bitcoin proof is for log summary 6',
    '✓ Bitcoin block 870000 confirms log summary 6', `✓ Log summary 6 signed by CertVerify (key ${testKey.keyId})`,
  ];
  assert.deepEqual(r.lines, [
    '✓ This receipt is valid.',
    'Record 1: rec-example-1',
    '✓ Receipt entries are consistent',
    ...entry(3, 'registered'), ...entry(4, 'revoked'), ...entry(5, 'restored'),
    'This document was registered on or before 2025-12-01 (Bitcoin block 870000).',
    'Status in the proof: reinstated on or before 2025-12-01.',
    'Expiry date in the proof: 2099-01-01.',
    CLOSING,
  ]);
});

test('each kind of tampering gives the matching cross', async () => {
  const { receipt, blocks } = oneRecord([{ type: 'registered' }, { type: 'revoked' }]);
  const cases = [
    [r => { r.records[0].entries[1].entry.nonce = 'ff'.repeat(16); }, 'Entry was changed'],
    [r => { r.records[0].entries[1].entry.extra = 'added'; }, 'Entry was changed'],
    [r => { r.records[0].entries[1].entry.code = 'CERT-OTHER1'; }, 'Entry code does not match the receipt code'],
    [r => { r.records[0].entries[1].entry.recordId = 'rec-other'; }, 'Entry record id or fingerprint does not match its record'],
    [r => { r.records[0].entries[1].inclusionProof[0] = '00'.repeat(32); }, 'Entry is not in its log summary'],
    [r => { r.records[0].entries[0].index = 0; }, 'Entry is not in its log summary'],
    [r => { r.records[0].entries.reverse(); }, 'Registered entry is not first'],
    [r => { r.records[0].entries[1].index = 3; }, 'Log index 3 appears twice'],
  ];
  for (const [fn, reason] of cases) {
    const r = await verify(mutate(receipt, fn), defaultOptions(blocks));
    assert.equal(r.verdict, 'invalid', reason);
    assert.equal(r.lines[0], `✗ This receipt is NOT valid: ${reason}.`);
    assert.ok(!r.lines.includes(CLOSING), 'no closing line under NOT valid');
  }
});

test('a wrong PDF matches no record; the registered PDF and an earlier revision of it match', async () => {
  const pdf = Buffer.from('%PDF-1.7\nthe original body\n%%EOF\n');
  const { text, blocks } = buildReceipt({ records: [{ recordId: 'rec-pdf', fileHash: crypto.createHash('sha256').update(pdf).digest('hex'), entries: [{ type: 'registered' }] }] });
  const wrong = await verify(text, defaultOptions(blocks, { pdfBytes: new Uint8Array(Buffer.from('%PDF-1.7 something else')) }));
  assert.equal(wrong.verdict, 'invalid');
  assert.deepEqual(wrong.lines.slice(0, 2), ['✗ This receipt is NOT valid: The PDF matches no record in this receipt.', '✗ The PDF matches no record in this receipt']);

  const exact = await verify(text, defaultOptions(blocks, { pdfBytes: new Uint8Array(pdf) }));
  assert.equal(exact.verdict, 'valid');
  assert.deepEqual(exact.lines.slice(1, 4), ['Record 1: rec-pdf', '✓ PDF matches this record', '✓ Receipt entries are consistent']);
  assert.ok(exact.lines.includes('The PDF matches this record.'));

  // Signed after issue: an incremental update appended to the registered bytes.
  const signed = Buffer.concat([pdf, Buffer.from('1 0 obj << /Sig true >> endobj\ntrailer\n%%EOF\n')]);
  const later = await verify(text, defaultOptions(blocks, { pdfBytes: new Uint8Array(signed) }));
  assert.equal(later.verdict, 'valid');
  assert.ok(later.lines.includes('✓ PDF matches an earlier revision of this record'));
  assert.ok(later.lines.includes('The PDF matches this record, through an earlier revision.'));
});

test('Bitcoin data: a wrong block root, explorers disagreeing, no such block, one explorer down', async () => {
  const { text, blocks } = oneRecord();
  const other = { merkleRoot: '11'.repeat(32) };
  const wrongRoot = await verify(text, defaultOptions(blocks, { lookupBlock: fakeLookup(blocks, { 'blockstream.info': other, 'mempool.space': other }) }));
  assert.equal(wrongRoot.lines[0], '✗ This receipt is NOT valid: Bitcoin block 870000 does not match.');
  assert.ok(wrongRoot.lines.includes(`✓ Log summary 4 signed by CertVerify (key ${testKey.keyId})`), 'line 7 still shown after a check-6 cross');

  const disagree = await verify(text, defaultOptions(blocks, { lookupBlock: fakeLookup(blocks, { 'mempool.space': other }) }));
  assert.equal(disagree.lines[0], '✗ This receipt is NOT valid: Explorers disagree about Bitcoin block 870000.');

  const none = await verify(text, defaultOptions(blocks, { lookupBlock: fakeLookup(new Map()) }));
  assert.equal(none.lines[0], '✗ This receipt is NOT valid: Bitcoin block 870000 does not exist.');

  const oneDown = await verify(text, defaultOptions(blocks, { lookupBlock: fakeLookup(blocks, { 'mempool.space': 'error' }) }));
  assert.equal(oneDown.verdict, 'valid');
  assert.ok(oneDown.lines.includes('! Bitcoin block 870000 confirms log summary 4 (checked against one explorer only)'));

  const lagging = await verify(text, defaultOptions(blocks, { lookupBlock: fakeLookup(blocks, { 'blockstream.info': 'missing' }) }));
  assert.equal(lagging.verdict, 'valid', 'an explorer a block behind never makes a genuine block forged');
});

test('explorers that cannot answer give "could not check", never a pass', async () => {
  const { text, blocks } = oneRecord();
  const both = await verify(text, defaultOptions(blocks, { lookupBlock: fakeLookup(blocks, { 'blockstream.info': 'error', 'mempool.space': 'error' }) }));
  assert.equal(both.verdict, 'incomplete');
  assert.deepEqual(both.lines.slice(0, 2), ['? This receipt could not be checked completely: neither explorer answered.', 'Incomplete check']);
  assert.ok(both.lines.includes('? Could not check Bitcoin block 870000 (neither explorer answered)'));
  assert.ok(both.lines.includes('Could not check this record (neither explorer answered).'));
  assert.ok(!both.lines.some(l => l.startsWith('Status in the proof')), 'no status line');

  const mixed = await verify(text, defaultOptions(blocks, { lookupBlock: fakeLookup(blocks, { 'blockstream.info': 'error', 'mempool.space': 'missing' }) }));
  assert.equal(mixed.lines[0], '? This receipt could not be checked completely: one explorer did not answer and the other does not know this block yet.');
});

test('two attestations: the lowest verified counts, a mismatching one is ignored with an amber line', async () => {
  const { text, blocks } = oneRecord(undefined, { heights: [870010, 870003] });
  const lookup = fakeLookup(blocks, { 'blockstream.info': h => (h === 870010 ? { merkleRoot: '22'.repeat(32) } : undefined), 'mempool.space': h => (h === 870010 ? { merkleRoot: '22'.repeat(32) } : undefined) });
  const r = await verify(text, defaultOptions(blocks, { lookupBlock: lookup }));
  assert.equal(r.verdict, 'valid');
  assert.ok(r.lines.includes('✓ Bitcoin block 870003 confirms log summary 4'));
  assert.ok(r.lines.includes('! One Bitcoin attestation no longer matches its block'));
  assert.ok(r.lines.includes('This document was registered on or before 2025-12-01 (Bitcoin block 870003).'));
});

test('block lookups are cached per block within one check', async () => {
  const { text, blocks } = oneRecord([{ type: 'registered' }, { type: 'revoked' }, { type: 'restored' }]);
  const lookup = fakeLookup(blocks);
  await verify(text, defaultOptions(blocks, { lookupBlock: lookup }));
  assert.deepEqual(lookup.calls, [870000]);
});

test('an expired expiry date is reported, and "none" when there is none', async () => {
  const expired = oneRecord([{ type: 'registered', expirationDate: '2020-01-01' }]);
  assert.ok((await verify(expired.text, defaultOptions(expired.blocks))).lines.includes('Expiry date in the proof: 2020-01-01 (expired).'));
  const changed = oneRecord([{ type: 'registered', expirationDate: '2020-01-01' }, { type: 'expiry_changed', expirationDate: null }]);
  assert.ok((await verify(changed.text, defaultOptions(changed.blocks))).lines.includes('Expiry date in the proof: none.'));
});

// Design: docs/design/2026-12-05-issuer-domain-in-log-entries.md
const DOMAIN_LINE = 'Issuer\'s domain in the proof: northwind.example (checked by CertVerify when the document was registered).';

test('the issuer\'s domain in a registered entry is shown right after the registration line', async () => {
  const { text, blocks } = oneRecord([{ type: 'registered', expirationDate: '2099-01-01', issuerDomain: 'northwind.example' }]);
  const r = await verify(text, defaultOptions(blocks));
  assert.equal(r.verdict, 'valid');
  const at = r.lines.indexOf('This document was registered on or before 2025-12-01 (Bitcoin block 870000).');
  assert.ok(at > 0);
  assert.equal(r.lines[at + 1], DOMAIN_LINE);
  const without = oneRecord();
  assert.ok(!(await verify(without.text, defaultOptions(without.blocks))).lines.some(l => l.startsWith('Issuer\'s domain')));
});

test('an issuer\'s domain that is misplaced or malformed makes the receipt invalid', async () => {
  const cases = [
    [{ type: 'registered' }, { type: 'revoked', issuerDomain: 'northwind.example' }],
    [{ type: 'registered', issuerDomain: 'Northwind.Example' }],
    [{ type: 'registered', issuerDomain: '' }],
    [{ type: 'registered', issuerDomain: `${'a'.repeat(246)}.example` }],
  ];
  assert.equal(cases[3][0].issuerDomain.length, 254);
  for (const entries of cases) {
    const { text, blocks } = oneRecord(entries);
    const r = await verify(text, defaultOptions(blocks));
    assert.equal(r.verdict, 'invalid', JSON.stringify(entries));
    assert.ok(r.lines[0].endsWith('.issuerDomain is invalid.'), r.lines[0]);
  }
});

test('changing the issuer\'s domain in a receipt crosses the entry', async () => {
  const { receipt, blocks } = oneRecord([{ type: 'registered', issuerDomain: 'northwind.example' }]);
  const r = await verify(mutate(receipt, c => { c.records[0].entries[0].entry.issuerDomain = 'other.example'; }), defaultOptions(blocks));
  assert.equal(r.verdict, 'invalid');
  assert.equal(r.lines[0], '✗ This receipt is NOT valid: Entry was changed.');
});

test('no domain line when the registered entry is only pending', async () => {
  const { text, blocks } = oneRecord([{ type: 'registered', issuerDomain: 'northwind.example' }], { heights: [] });
  const r = await verify(text, defaultOptions(blocks));
  assert.equal(r.verdict, 'nothing_anchored');
  assert.ok(!r.lines.includes(DOMAIN_LINE));
});

test('a receipt with only pending proofs is "nothing anchored yet", not a pass', async () => {
  const { text, blocks } = oneRecord(undefined, { heights: [] });
  const r = await verify(text, defaultOptions(blocks));
  assert.equal(r.verdict, 'nothing_anchored');
  assert.equal(r.lines[0], '– Nothing in this receipt is anchored in Bitcoin yet; download it again later.');
  assert.ok(r.lines.includes('– Not yet anchored'));
  assert.ok(r.lines.includes('Not yet anchored in Bitcoin; download the receipt again later.'));
  assert.ok(r.lines.includes(CLOSING));
});

test('a later withdrawal not yet anchored, or not checkable, replaces the status line', async () => {
  const anchored = buildReceipt({ fillers: 3, records: [{ recordId: 'rec-mix', fileHash: FH, entries: [{ type: 'registered' }] }] });
  const later = buildReceipt({ fillers: 10, heights: [], records: [{ recordId: 'rec-mix', fileHash: FH, entries: [{ type: 'registered' }, { type: 'revoked' }] }] });
  const receipt = anchored.receipt;
  receipt.records[0].entries.push(later.receipt.records[0].entries[1]);
  const r = await verify(JSON.stringify(receipt), defaultOptions(anchored.blocks));
  assert.equal(r.verdict, 'valid');
  assert.ok(r.lines.includes('Withdrawal status not yet anchored in Bitcoin; download the receipt again later.'));
  assert.ok(r.lines.includes('Some entries of this record are not yet anchored in Bitcoin.'));
  assert.ok(!r.lines.some(l => l.startsWith('Status in the proof')));

  const unchecked = buildReceipt({ fillers: 10, heights: [880000], records: [{ recordId: 'rec-mix', fileHash: FH, entries: [{ type: 'registered' }, { type: 'revoked' }] }] });
  const receipt2 = JSON.parse(JSON.stringify(anchored.receipt));
  receipt2.records[0].entries = [receipt2.records[0].entries[0], unchecked.receipt.records[0].entries[1]];
  const blocks = new Map([...anchored.blocks]);
  const r2 = await verify(JSON.stringify(receipt2), defaultOptions(blocks, { lookupBlock: fakeLookup(blocks, { 'blockstream.info': h => (h === 880000 ? 'error' : undefined), 'mempool.space': h => (h === 880000 ? 'error' : undefined) }) }));
  assert.equal(r2.verdict, 'incomplete');
  assert.ok(r2.lines.includes('Could not check this record\'s withdrawals (neither explorer answered).'));
});

test('check 7: unknown key, wrong signature, key not valid at that time, no Ed25519 in the browser', async () => {
  const { text, blocks, receipt } = oneRecord();
  const unknown = await verify(text, defaultOptions(blocks, { keys: [] }));
  assert.equal(unknown.verdict, 'incomplete');
  assert.equal(unknown.lines[0], '? This receipt could not be checked completely: signed with a key this checker does not know; download the latest checker.');

  const otherKey = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
  const forged = oneRecord(undefined, { privateKey: otherKey });
  const wrong = await verify(forged.text, defaultOptions(forged.blocks));
  assert.equal(wrong.lines[0], '✗ This receipt is NOT valid: Log summary 4 was not signed by CertVerify.');

  const notYet = await verify(text, defaultOptions(blocks, { keys: [{ ...testKey, validFrom: '2027-01-01T00:00:00.000Z' }] }));
  assert.equal(notYet.lines[0], '✗ This receipt is NOT valid: Log summary 4 was signed with a key that was not valid at that time.');
  const retired = await verify(text, defaultOptions(blocks, { keys: [{ ...testKey, validTo: '2026-12-01T09:00:00.000Z' }] }));
  assert.equal(retired.lines[0], '✗ This receipt is NOT valid: Log summary 4 was signed with a key that was not valid at that time.');
  // (c): anchored more than 21 days after the key's validTo.
  const late = await verify(text, defaultOptions(blocks, { keys: [{ ...testKey, validTo: '2026-12-02T00:00:00.000Z' }] }));
  assert.equal(late.verdict, 'valid', 'block time 2025-12-01 is well before validTo + 21 days');
  const lateBlocks = new Map([[870000, { ...blocks.get(870000), time: Date.parse('2027-01-01T00:00:00Z') / 1000 }]]);
  const tooLate = await verify(text, defaultOptions(lateBlocks, { keys: [{ ...testKey, validTo: '2026-12-02T00:00:00.000Z' }] }));
  assert.equal(tooLate.lines[0], '✗ This receipt is NOT valid: Log summary 4 was signed with a key that was not valid at that time.');

  const noEd25519 = await verify(text, defaultOptions(blocks, { verifySignature: async () => null }));
  assert.equal(noEd25519.verdict, 'incomplete');
  assert.equal(noEd25519.lines[0], '? This receipt could not be checked completely: this browser cannot check signatures; use the command-line checker.');
  assert.ok(receipt);
});

test('check 5: malformed, unsupported and foreign proofs, and a proof with no attestation', async () => {
  const { receipt, blocks } = oneRecord();
  const otsBytes = Buffer.from(receipt.records[0].entries[0].ots, 'base64');
  const withByte = (i, b) => { const c = Buffer.from(otsBytes); c[i] = b; return c.toString('base64'); };
  const firstOp = 31 + 1 + 1 + 32;
  const cases = [
    [Buffer.from(otsBytes.subarray(0, otsBytes.length - 1)).toString('base64'), 'Bitcoin proof is malformed'],
    [withByte(firstOp, 0x55), 'Bitcoin proof is malformed'],
    [withByte(firstOp + 4, 0x02), 'Bitcoin proof uses an unsupported operation'],
    [withByte(firstOp - 1, otsBytes[firstOp - 1] ^ 1), 'Bitcoin proof is for another summary'],
  ];
  for (const [ots, reason] of cases) {
    const r = await verify(mutate(receipt, c => { c.records[0].entries[0].ots = ots; }), defaultOptions(blocks));
    assert.equal(r.lines[0], `✗ This receipt is NOT valid: ${reason}.`, reason);
  }
});

test('malformed receipts never crash the checker, and report the first problem by path', async () => {
  const { receipt, blocks } = oneRecord([{ type: 'registered' }, { type: 'revoked' }]);
  const receiptLevel = [
    ['{not json', 'File is not JSON'],
    ['null', 'Not a CertVerify proof receipt'],
    ['[1]', 'Not a CertVerify proof receipt'],
    [mutate(receipt, r => { r.format = 'other/1'; }), 'Not a CertVerify proof receipt'],
    [mutate(receipt, r => { delete r.code; }), 'Receipt is malformed: code is missing'],
    [mutate(receipt, r => { r.code = ''; }), 'Receipt is malformed: code is invalid'],
    [mutate(receipt, r => { r.records = {}; }), 'Receipt is malformed: records is invalid'],
    [mutate(receipt, r => { r.records = []; }), 'Receipt contains no records'],
  ];
  for (const [text, reason] of receiptLevel) {
    const r = await verify(text, defaultOptions(blocks, { pdfBytes: new Uint8Array(1) }));
    assert.deepEqual(r.lines, [`✗ This receipt is NOT valid: ${reason}.`], reason);
  }
  const paths = [
    [r => { r.records[0].entries[1].head.root = 'XYZ'; }, 'records[0].entries[1].head.root is invalid'],
    [r => { delete r.records[0].entries[1].head; }, 'records[0].entries[1].head is missing'],
    [r => { r.records[0].entries[1].head = [1]; }, 'records[0].entries[1].head is invalid'],
    [r => { r.records[0].entries[1] = 'x'; }, 'records[0].entries[1] is invalid'],
    [r => { r.records[0].entries[0].inclusionProof[1] = 7; }, 'records[0].entries[0].inclusionProof[1] is invalid'],
    [r => { r.records[0].entries[1].entry.expirationDate = null; }, 'records[0].entries[1].entry.expirationDate is invalid'],
    [r => { r.records[0].entries[1].head.size = r.records[0].entries[1].index; }, 'records[0].entries[1].head.size is invalid'],
    [r => { r.records[0].entries[0].head.signature = 'AAAA'; }, 'records[0].entries[0].head.signature is invalid'],
    [r => { delete r.records[0].recordId; r.records[0].fileHash = 'zz'; }, 'records[0].recordId is missing'],
  ];
  for (const [fn, path] of paths) {
    const r = await verify(mutate(receipt, fn), defaultOptions(blocks));
    assert.equal(r.lines[0], `✗ This receipt is NOT valid: Receipt is malformed: ${path}.`, path);
    assert.ok(r.lines.includes(`✗ Receipt is malformed: ${path}`));
  }
  const thrown = await verify(JSON.stringify(receipt), defaultOptions(blocks, { sha256: () => { throw new Error('boom'); } }));
  assert.deepEqual(thrown.lines, ['✗ This receipt is NOT valid: Receipt is malformed.']);
});

test('records are checked on their own; duplicates cross only the second record', async () => {
  const { receipt, blocks } = buildReceipt({ records: [
    { recordId: 'rec-a', fileHash: FH, entries: [{ type: 'registered' }] },
    { recordId: 'rec-b', fileHash: '', entries: [{ type: 'registered' }] },
  ] });
  const ok = await verify(JSON.stringify(receipt), defaultOptions(blocks));
  assert.equal(ok.verdict, 'valid');
  assert.ok(ok.lines.includes('Record 2: rec-b'));
  const twice = JSON.parse(JSON.stringify(receipt));
  twice.records.push(JSON.parse(JSON.stringify(receipt.records[0])));
  const r = await verify(JSON.stringify(twice), defaultOptions(blocks));
  assert.equal(r.lines[0], '✗ This receipt is NOT valid: Record id rec-a appears twice.');
  const lines = r.lines.join('\n');
  assert.match(lines, /Record 1: rec-a\n✓ Receipt entries are consistent/);
  assert.match(lines, /Record 3: rec-a\n✗ Record id rec-a appears twice$/);
  // A malformed earlier record contributes nothing to "seen"; a later record is still checked.
  const broken = JSON.parse(JSON.stringify(twice));
  broken.records[0].fileHash = 'not a hash';
  const b = await verify(JSON.stringify(broken), defaultOptions(blocks));
  assert.equal(b.lines[0], '✗ This receipt is NOT valid: Receipt is malformed: records[0].fileHash is invalid.');
  assert.match(b.lines.join('\n'), /Record 3: rec-a\n✓ Receipt entries are consistent/);
});

test('nodeSha256 and the built-in SHA-256 give the same verdict', async () => {
  const { text, blocks } = oneRecord();
  const a = await verify(text, defaultOptions(blocks));
  const b = await verify(text, { ...defaultOptions(blocks), sha256: undefined });
  assert.deepEqual(a, b);
  assert.ok(nodeSha256);
});
