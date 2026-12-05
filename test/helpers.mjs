// Builds complete, signed fake receipts for the tests: a log of made-up entries, one signed log
// summary (head) holding them, and a synthetic OpenTimestamps proof ending in Bitcoin attestations
// for made-up blocks whose Merkle roots are exactly what the proof reaches.

import crypto from 'node:crypto';
import { canonicalBytes, entryLeafHash, bytesToBase64 } from '../src/canonical.js';
import { merkleLevels, merkleInclusionProof, merkleRootOfLevels } from '../src/merkle.js';
import { otsWriteFile, otsBitcoinAttestation, otsPendingAttestation, otsAttestations, otsBitcoinRootHex } from '../src/ots.js';
import { bytesToHex, hexToBytes } from '../src/sha256.js';
import { TEST_PRIVATE_KEY_PKCS8, testKey } from './vectors/test-key.mjs';

export const nodeSha256 = (bytes) => new Uint8Array(crypto.createHash('sha256').update(bytes).digest());

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
export async function nodeVerifySignature(publicKeyRaw, message, signature) {
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKeyRaw)]), format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(message), key, Buffer.from(signature));
  } catch {
    return false;
  }
}

export function signHead(head, privateKeyPkcs8 = TEST_PRIVATE_KEY_PKCS8) {
  const key = crypto.createPrivateKey({ key: Buffer.from(privateKeyPkcs8, 'base64'), format: 'der', type: 'pkcs8' });
  return crypto.sign(null, Buffer.from(canonicalBytes({ v: 1, size: head.size, root: head.root, createdAt: head.createdAt })), key).toString('base64');
}

const nonceFor = (n) => crypto.createHash('sha256').update(`nonce-${n}`).digest('hex').slice(0, 32);

/** A made-up block for a height: its hash, and a time (Unix seconds). */
export const blockHashFor = (height) => crypto.createHash('sha256').update(`block-${height}`).digest('hex');

/**
 * A complete receipt.
 * records: [{ recordId, fileHash, entries: [{ type, expirationDate?, recordedAt?, issuerDomain? }] }]
 * heights: Bitcoin attestations (one branch each); pending: add a pending attestation too.
 */
export function buildReceipt({
  code = 'CERT-AB12CD',
  records,
  createdAt = '2026-12-01T10:00:00.000Z',
  heights = [870000],
  pending = false,
  fillers = 3,
  blockTime = 1764590000,
  keyId = testKey.keyId,
  privateKey = TEST_PRIVATE_KEY_PKCS8,
} = {}) {
  const leaves = [];
  for (let i = 0; i < fillers; i++) leaves.push(nodeSha256(Buffer.from(`filler-${i}`)));
  const placed = [];
  records.forEach((rec, r) => {
    rec.entries.forEach((e) => {
      const entry = { v: 1, type: e.type, recordId: rec.recordId, code, fileHash: rec.fileHash, recordedAt: e.recordedAt === undefined ? createdAt : e.recordedAt };
      if (e.type === 'registered' || e.type === 'expiry_changed') entry.expirationDate = e.expirationDate === undefined ? null : e.expirationDate;
      // On any entry type and with any value (even ''), so the tests can build invalid ones too.
      if (e.issuerDomain !== undefined) entry.issuerDomain = e.issuerDomain;
      entry.nonce = nonceFor(leaves.length);
      const leafHash = entryLeafHash(entry, nodeSha256);
      placed.push({ r, index: leaves.length, entry, leafHash });
      leaves.push(hexToBytes(leafHash));
    });
  });
  const levels = merkleLevels(leaves, nodeSha256);
  const root = merkleRootOfLevels(levels);
  const head = { size: leaves.length, root: bytesToHex(root), createdAt, keyId };
  head.signature = signHead(head, privateKey);

  const tree = { items: [] };
  for (const height of heights) {
    tree.items.push({ kind: 'op', tag: 0xf0, arg: Uint8Array.from([height % 251, 7]), child: { items: [{ kind: 'op', tag: 0x08, arg: null, child: { items: [otsBitcoinAttestation(height)] } }] } });
  }
  if (pending || heights.length === 0) tree.items.push(otsPendingAttestation('https://alice.btc.calendar.opentimestamps.org'));
  const ots = otsWriteFile(root, tree);
  const blocks = new Map();
  for (const att of otsAttestations(tree, root, nodeSha256)) {
    if (att.type === 'bitcoin') blocks.set(att.height, { hash: blockHashFor(att.height), merkleRoot: otsBitcoinRootHex(att.msg), time: blockTime });
  }

  const receipt = {
    format: 'certverify-proof/1',
    code,
    firstRegisteredAt: createdAt,
    records: records.map((rec, r) => ({
      recordId: rec.recordId,
      fileHash: rec.fileHash,
      entries: placed.filter(p => p.r === r).map(p => ({
        index: p.index,
        entry: p.entry,
        leafHash: p.leafHash,
        head: { ...head },
        inclusionProof: merkleInclusionProof(levels, p.index).map(h => bytesToHex(h)),
        ots: bytesToBase64(ots),
        bitcoin: null,
      })),
    })),
    checker: 'https://www.certverify.app/checker/',
  };
  return { receipt, text: JSON.stringify(receipt, null, 2), blocks, head, ots, tree, root };
}

/**
 * A fake lookupBlock over made-up blocks. `behaviour` may set, per source, 'error', 'missing',
 * or { merkleRoot } to answer a different root.
 */
export function fakeLookup(blocks, behaviour = {}) {
  const calls = [];
  const lookup = async (height) => {
    calls.push(height);
    return ['blockstream.info', 'mempool.space'].map(source => {
      const b = typeof behaviour[source] === 'function' ? behaviour[source](height) : behaviour[source];
      if (b === 'error') return { source, status: 'error', reason: 'HTTP 503' };
      const block = blocks.get(height);
      if (b === 'missing' || !block) return { source, status: 'missing' };
      return { source, status: 'found', hash: block.hash, merkleRoot: (b && b.merkleRoot) || block.merkleRoot, time: block.time };
    });
  };
  lookup.calls = calls;
  return lookup;
}

export const defaultOptions = (blocks, extra = {}) => ({
  lookupBlock: fakeLookup(blocks),
  sha256: nodeSha256,
  keys: [testKey],
  verifySignature: nodeVerifySignature,
  ...extra,
});
