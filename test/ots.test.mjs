import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  OTS_MAGIC, otsParseFile, otsParseTimestamp, otsWriteFile, otsWriteTimestamp, otsBitcoinAttestation, otsPendingAttestation,
  otsHasUnsupported, otsAttestations, otsBitcoinRootHex, otsMerge, otsPrune, otsRemoveUnsupported, otsCloneNode,
} from '../src/ots.js';
import { sha256, bytesToHex, hexToBytes } from '../src/sha256.js';

const op = (tag, child, arg = null) => ({ kind: 'op', tag, arg, child });
const node = (...items) => ({ items });
const bytes = (...b) => Uint8Array.from(b);

// The calendars could not be reached while building, so the round-trip vector is a pending proof
// for hello.txt that the module writes itself, shaped like a real calendar answer (see vectors/NOTICE.md).
const hello = new Uint8Array(fs.readFileSync(new URL('./vectors/hello.txt', import.meta.url)));
const helloDigest = sha256(hello);
const calendarPath = (salt, url) => op(0xf0, node(op(0x08, node(op(0xf1, node(op(0xf0, node(op(0x08, node(otsPendingAttestation(url)))), bytes(0x99, salt))), bytes(0x65, 0x4c, 0x2a, salt))))), new Uint8Array(16).fill(salt));
const helloPending = () => node(
  calendarPath(1, 'https://alice.btc.calendar.opentimestamps.org'),
  calendarPath(2, 'https://bob.btc.calendar.opentimestamps.org'),
  calendarPath(3, 'https://finney.calendar.eternitywall.com'),
);

test('an .ots file round-trips byte for byte, and parses to the same tree', () => {
  const file = otsWriteFile(helloDigest, helloPending());
  assert.deepEqual([...file.slice(0, OTS_MAGIC.length)], [...OTS_MAGIC]);
  const parsed = otsParseFile(file);
  assert.ok(parsed.ok);
  assert.equal(bytesToHex(parsed.digest), bytesToHex(helloDigest));
  assert.deepEqual([...otsWriteFile(parsed.digest, parsed.tree)], [...file]);
  const pending = otsAttestations(parsed.tree, parsed.digest).filter(a => a.type === 'pending').map(a => a.url);
  assert.deepEqual(pending, ['https://alice.btc.calendar.opentimestamps.org', 'https://bob.btc.calendar.opentimestamps.org', 'https://finney.calendar.eternitywall.com']);
});

test('a bare timestamp (a calendar answer) round-trips too', () => {
  const tree = helloPending();
  const bare = otsWriteTimestamp(tree);
  const parsed = otsParseTimestamp(bare);
  assert.ok(parsed.ok);
  assert.deepEqual([...otsWriteTimestamp(parsed.tree)], [...bare]);
});

test('a synthetic proof ending in a Bitcoin attestation reaches the made-up block\'s Merkle root', () => {
  // A few append, prepend and SHA-256 operations, then a Bitcoin attestation for block 800123.
  const tree = node(op(0xf0, node(op(0x08, node(op(0xf1, node(op(0x08, node(op(0xf2, node(otsBitcoinAttestation(800123)))))), hexToBytes('ab'.repeat(32)))))), bytes(1, 2, 3)));
  const file = otsWriteFile(helloDigest, tree);
  const parsed = otsParseFile(file);
  assert.ok(parsed.ok);
  const [att] = otsAttestations(parsed.tree, parsed.digest);
  assert.equal(att.type, 'bitcoin');
  assert.equal(att.height, 800123);
  // The block's Merkle root, as an explorer shows it, is the reverse of the message reached.
  let msg = new Uint8Array([...helloDigest, 1, 2, 3]);
  msg = sha256(msg);
  msg = sha256(new Uint8Array([...hexToBytes('ab'.repeat(32)), ...msg]));
  msg = msg.slice().reverse();
  const madeUpBlockRoot = bytesToHex(msg.slice().reverse());
  assert.equal(otsBitcoinRootHex(att.msg), madeUpBlockRoot);
});

test('the four parsed-but-not-executed operations are unsupported, and their branches can be removed', () => {
  for (const tag of [0x02, 0x03, 0x67, 0xf3]) {
    const tree = node(op(0x08, node(otsBitcoinAttestation(1))), op(tag, node(otsBitcoinAttestation(2))));
    const parsed = otsParseFile(otsWriteFile(helloDigest, tree));
    assert.ok(parsed.ok, `tag ${tag} parses`);
    assert.ok(otsHasUnsupported(parsed.tree));
    assert.ok(otsRemoveUnsupported(parsed.tree));
    assert.ok(!otsHasUnsupported(parsed.tree));
    assert.deepEqual(otsAttestations(parsed.tree, helloDigest).map(a => a.height), [1]);
  }
  // With no fork, the whole remaining path goes, and nothing may be left.
  const chain = node(op(0x08, node(op(0x02, node(otsBitcoinAttestation(3))))));
  assert.equal(otsRemoveUnsupported(chain), false);
});

test('anything that does not parse is malformed', () => {
  const good = otsWriteFile(helloDigest, node(otsBitcoinAttestation(5)));
  const cases = {
    'wrong magic': (() => { const b = good.slice(); b[1] = 0x41; return b; })(),
    'version 2': (() => { const b = good.slice(); b[OTS_MAGIC.length] = 2; return b; })(),
    'file hash not SHA-256': (() => { const b = good.slice(); b[OTS_MAGIC.length + 1] = 0x02; return b; })(),
    'unknown operation tag': otsWriteFile(helloDigest, node(op(0x08, node(otsBitcoinAttestation(5))))).map((b, i, a) => (i === OTS_MAGIC.length + 2 + 32 ? 0x55 : b)),
    'ends early': good.slice(0, good.length - 1),
    'bytes left over': new Uint8Array([...good, 0]),
    'short digest': good.slice(0, OTS_MAGIC.length + 2 + 20),
    'empty': new Uint8Array(0),
  };
  for (const [name, b] of Object.entries(cases)) assert.equal(otsParseFile(b).ok, false, name);
  assert.equal(otsParseTimestamp(bytes(0xff, 0xff, 0x00)).ok, false, 'a fork marker at an operation position');
});

test('merging keeps each operation and attestation once, and keeps pending beside Bitcoin', () => {
  const a = node(op(0xf0, node(op(0x08, node(otsPendingAttestation('https://alice.btc.calendar.opentimestamps.org')))), bytes(1)));
  const upgrade = node(op(0xf0, node(op(0x08, node(op(0xf1, node(op(0x08, node(otsBitcoinAttestation(900)))), bytes(9))))), bytes(1)));
  otsMerge(a, upgrade);
  otsMerge(a, otsCloneNode(upgrade));
  const atts = otsAttestations(a, helloDigest);
  assert.deepEqual(atts.map(x => x.type), ['pending', 'bitcoin']);
  // Merging at the node of a pending attestation, as an upgrade does.
  const tree = helloPending();
  const pending = otsAttestations(tree, helloDigest).find(x => x.type === 'pending');
  otsMerge(pending.node, node(op(0x08, node(otsBitcoinAttestation(901)))));
  assert.ok(otsAttestations(tree, helloDigest).some(x => x.type === 'bitcoin' && x.height === 901));
});

test('pruning removes an attestation and every operation left empty, nothing else', () => {
  const tree = node(op(0x08, node(
    op(0xf0, node(op(0x08, node(otsBitcoinAttestation(10)))), bytes(1)),
    op(0xf0, node(op(0x08, node(otsBitcoinAttestation(11)))), bytes(2)),
  )));
  const bad = otsAttestations(tree, helloDigest).find(x => x.height === 10);
  assert.ok(otsPrune(tree, new Set([bad.item])));
  assert.deepEqual(otsAttestations(tree, helloDigest).map(x => x.height), [11]);
  assert.equal(tree.items.length, 1, 'the shared SHA-256 step stays');
  const last = otsAttestations(tree, helloDigest)[0];
  assert.equal(otsPrune(tree, new Set([last.item])), false, 'nothing left');
});
