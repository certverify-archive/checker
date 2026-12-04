import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { sha256, bytesToHex, hexToBytes } from '../src/sha256.js';

test('sha256 matches node:crypto for many lengths, including the padding boundaries', () => {
  for (const n of [0, 1, 3, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 1000, 70000]) {
    const bytes = crypto.randomBytes(n);
    assert.equal(bytesToHex(sha256(new Uint8Array(bytes))), crypto.createHash('sha256').update(bytes).digest('hex'), `length ${n}`);
  }
});

test('sha256 of the empty string and of "abc" (FIPS 180-4 examples)', () => {
  assert.equal(bytesToHex(sha256(new Uint8Array(0))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(bytesToHex(sha256(new TextEncoder().encode('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('hex round trip', () => {
  assert.equal(bytesToHex(hexToBytes('00ff10ab')), '00ff10ab');
  assert.throws(() => hexToBytes('abc'));
  assert.throws(() => hexToBytes('zz'));
});
