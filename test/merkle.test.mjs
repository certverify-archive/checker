import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { merkleLeafHash, merkleLevels, merkleRoot, merkleRootOfLevels, merkleInclusionProof, merkleConsistencyProof, merkleVerifyInclusion, merkleVerifyConsistency } from '../src/merkle.js';
import { bytesToHex, hexToBytes } from '../src/sha256.js';

// The published Certificate Transparency test vectors (see vectors/NOTICE.md).
const vectors = JSON.parse(fs.readFileSync(new URL('./vectors/ct-merkle.json', import.meta.url), 'utf8'));
const leaves = vectors.leaves.map(h => merkleLeafHash(hexToBytes(h)));

test('roots of trees of size 1 to 8 match the CT vectors', () => {
  for (let n = 1; n <= 8; n++) assert.equal(bytesToHex(merkleRoot(leaves.slice(0, n))), vectors.roots[n - 1], `size ${n}`);
});

test('inclusion proofs match the CT vectors and verify', () => {
  for (const v of vectors.inclusionProofs) {
    const levels = merkleLevels(leaves.slice(0, v.size));
    const proof = merkleInclusionProof(levels, v.leaf - 1);
    assert.deepEqual(proof.map(bytesToHex), v.proof, `leaf ${v.leaf} of ${v.size}`);
    assert.ok(merkleVerifyInclusion(v.leaf - 1, v.size, leaves[v.leaf - 1], proof, hexToBytes(vectors.roots[v.size - 1])));
  }
});

test('every inclusion proof of trees of size 1 to 8 verifies, and a changed one does not', () => {
  for (let n = 1; n <= 8; n++) {
    const levels = merkleLevels(leaves.slice(0, n));
    const root = merkleRootOfLevels(levels);
    for (let i = 0; i < n; i++) {
      const proof = merkleInclusionProof(levels, i);
      assert.ok(merkleVerifyInclusion(i, n, leaves[i], proof, root), `${i} of ${n}`);
      assert.ok(!merkleVerifyInclusion(i, n, leaves[(i + 1) % 8], proof, root), `wrong leaf ${i} of ${n}`);
      if (proof.length) assert.ok(!merkleVerifyInclusion(i, n, leaves[i], proof.slice(1), root), `short proof ${i} of ${n}`);
      assert.ok(!merkleVerifyInclusion(i, n, leaves[i], proof, merkleRoot(leaves.slice(0, n === 8 ? 7 : n + 1))), `wrong root ${i} of ${n}`);
      assert.ok(!merkleVerifyInclusion(n, n, leaves[i], proof, root), `index outside the tree ${n}`);
    }
  }
});

test('consistency proofs match the CT vectors and verify', () => {
  const levels = merkleLevels(leaves);
  for (const v of vectors.consistencyProofs) {
    const proof = merkleConsistencyProof(levels, v.size1, v.size2);
    assert.deepEqual(proof.map(bytesToHex), v.proof, `${v.size1} → ${v.size2}`);
    assert.ok(merkleVerifyConsistency(v.size1, v.size2, hexToBytes(vectors.roots[v.size1 - 1]), hexToBytes(vectors.roots[v.size2 - 1]), proof));
  }
  for (let a = 1; a <= 8; a++) {
    for (let b = a; b <= 8; b++) {
      const proof = merkleConsistencyProof(levels, a, b);
      const ra = hexToBytes(vectors.roots[a - 1]);
      const rb = hexToBytes(vectors.roots[b - 1]);
      assert.ok(merkleVerifyConsistency(a, b, ra, rb, proof), `${a} → ${b}`);
      if (a < b) assert.ok(!merkleVerifyConsistency(a, b, rb, ra, proof), `swapped roots ${a} → ${b}`);
    }
  }
});
