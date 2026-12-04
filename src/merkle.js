// The log's Merkle tree, exactly as RFC 6962 section 2.1 (Certificate Transparency) defines it:
// leaf hash = SHA-256(0x00 ‖ entry), inner node = SHA-256(0x01 ‖ left ‖ right), with inclusion
// and consistency proofs. Shared by the server and the checker.

import { sha256, bytesToHex, hexToBytes } from './sha256.js';

/**
 * Hash of an inner node.
 * @param {Uint8Array} left
 * @param {Uint8Array} right
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {Uint8Array}
 */
export function merkleNodeHash(left, right, hashFn = sha256) {
  const input = new Uint8Array(1 + left.length + right.length);
  input[0] = 0x01;
  input.set(left, 1);
  input.set(right, 1 + left.length);
  return hashFn(input);
}

/**
 * Hash of a leaf from its raw bytes.
 * @param {Uint8Array} data
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {Uint8Array}
 */
export function merkleLeafHash(data, hashFn = sha256) {
  const input = new Uint8Array(1 + data.length);
  input[0] = 0x00;
  input.set(data, 1);
  return hashFn(input);
}

/**
 * The tree's levels for the given leaf hashes: level 0 is the leaves, each next level pairs the one
 * below, and an unpaired last node moves up unchanged. The complete subtrees this holds are exactly
 * RFC 6962's, and the single node of the top level is the root.
 * @param {Uint8Array[]} leaves
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {Uint8Array[][]}
 */
export function merkleLevels(leaves, hashFn = sha256) {
  if (leaves.length === 0) throw new Error('an empty tree has no levels');
  const levels = [leaves.slice()];
  while (levels[levels.length - 1].length > 1) {
    const below = levels[levels.length - 1];
    const level = [];
    for (let i = 0; i + 1 < below.length; i += 2) level.push(merkleNodeHash(below[i], below[i + 1], hashFn));
    if (below.length % 2 === 1) level.push(below[below.length - 1]);
    levels.push(level);
  }
  return levels;
}

/**
 * The root of a tree from its levels.
 * @param {Uint8Array[][]} levels
 * @returns {Uint8Array}
 */
export function merkleRootOfLevels(levels) {
  return levels[levels.length - 1][0];
}

/**
 * The root (Merkle tree hash) of the given leaf hashes.
 * @param {Uint8Array[]} leaves
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {Uint8Array}
 */
export function merkleRoot(leaves, hashFn = sha256) {
  if (leaves.length === 0) return hashFn(new Uint8Array(0));
  return merkleRootOfLevels(merkleLevels(leaves, hashFn));
}

/**
 * The inclusion proof (RFC 6962 PATH) of leaf `index` in the tree the levels describe.
 * @param {Uint8Array[][]} levels
 * @param {number} index
 * @returns {Uint8Array[]}
 */
export function merkleInclusionProof(levels, index) {
  if (!Number.isInteger(index) || index < 0 || index >= levels[0].length) throw new Error('index outside the tree');
  const proof = [];
  let i = index;
  for (let k = 0; k < levels.length - 1; k++) {
    const sibling = i ^ 1;
    if (sibling < levels[k].length) proof.push(levels[k][sibling]);
    i >>= 1;
  }
  return proof;
}

/** Largest power of two strictly smaller than n (n ≥ 2). */
function merkleSplit(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/** Hash of the leaves [start, end) from the levels of a tree that contains them. */
function merkleRangeHash(levels, start, end, hashFn) {
  const n = end - start;
  if ((n & (n - 1)) === 0 && start % n === 0) {
    const level = Math.log2(n);
    return levels[level][start / n];
  }
  const k = merkleSplit(n);
  return merkleNodeHash(merkleRangeHash(levels, start, start + k, hashFn), merkleRangeHash(levels, start + k, end, hashFn), hashFn);
}

/**
 * The consistency proof (RFC 6962 PROOF) that the tree of size `first` is a prefix of the tree of
 * size `second`. `levels` must describe a tree of at least `second` leaves (complete subtrees of a
 * bigger tree are the same nodes).
 * @param {Uint8Array[][]} levels
 * @param {number} first
 * @param {number} second
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {Uint8Array[]}
 */
export function merkleConsistencyProof(levels, first, second, hashFn = sha256) {
  if (!(Number.isInteger(first) && Number.isInteger(second) && first >= 1 && first <= second && second <= levels[0].length)) {
    throw new Error('sizes outside the tree');
  }
  const proof = [];
  const subproof = (m, start, end, complete) => {
    const n = end - start;
    if (m === n) {
      if (!complete) proof.push(merkleRangeHash(levels, start, end, hashFn));
      return;
    }
    const k = merkleSplit(n);
    if (m <= k) {
      subproof(m, start, start + k, complete);
      proof.push(merkleRangeHash(levels, start + k, end, hashFn));
    } else {
      subproof(m - k, start + k, end, false);
      proof.push(merkleRangeHash(levels, start, start + k, hashFn));
    }
  };
  if (first < second) subproof(first, 0, second, true);
  return proof;
}

/** Whether two byte arrays are equal. */
export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Verifies an inclusion proof (RFC 9162 section 2.1.3.2, the same algorithm as RFC 6962).
 * @param {number} index
 * @param {number} size
 * @param {Uint8Array} leafHash
 * @param {Uint8Array[]} proof
 * @param {Uint8Array} root
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {boolean}
 */
export function merkleVerifyInclusion(index, size, leafHash, proof, root, hashFn = sha256) {
  if (!(Number.isInteger(index) && Number.isInteger(size) && index >= 0 && index < size)) return false;
  let fn = index;
  let sn = size - 1;
  let r = leafHash;
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = merkleNodeHash(p, r, hashFn);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
      }
    } else {
      r = merkleNodeHash(r, p, hashFn);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesEqual(r, root);
}

/**
 * Verifies a consistency proof (RFC 9162 section 2.1.4.2).
 * @param {number} first
 * @param {number} second
 * @param {Uint8Array} firstRoot
 * @param {Uint8Array} secondRoot
 * @param {Uint8Array[]} proof
 * @param {(bytes: Uint8Array) => Uint8Array} [hashFn]
 * @returns {boolean}
 */
export function merkleVerifyConsistency(first, second, firstRoot, secondRoot, proof, hashFn = sha256) {
  if (!(Number.isInteger(first) && Number.isInteger(second) && first >= 1 && first <= second)) return false;
  if (first === second) return proof.length === 0 && bytesEqual(firstRoot, secondRoot);
  if (proof.length === 0) return false;
  let path = proof.slice();
  if ((first & (first - 1)) === 0) path = [firstRoot, ...path];
  let fn = first - 1;
  let sn = second - 1;
  while (fn % 2 === 1) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
  let fr = path[0];
  let sr = path[0];
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = merkleNodeHash(c, fr, hashFn);
      sr = merkleNodeHash(c, sr, hashFn);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2); }
      }
    } else {
      sr = merkleNodeHash(sr, c, hashFn);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && bytesEqual(fr, firstRoot) && bytesEqual(sr, secondRoot);
}

/**
 * Hex form of a list of hashes.
 * @param {Uint8Array[]} hashes
 * @returns {string[]}
 */
export function hashesToHex(hashes) {
  return hashes.map(h => bytesToHex(h));
}

/**
 * Hashes from their hex form.
 * @param {string[]} hexes
 * @returns {Uint8Array[]}
 */
export function hexToHashes(hexes) {
  return hexes.map(h => hexToBytes(h));
}
