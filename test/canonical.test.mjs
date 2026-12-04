import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { canonicalJson, entryLeafHash, base64ToBytes, bytesToBase64 } from '../src/canonical.js';

test('canonical JSON sorts keys by UTF-16 code units and leaves out spaces (RFC 8785)', () => {
  assert.equal(canonicalJson({ b: 1, a: [true, false, null], c: { z: 'x', y: 'é' } }), '{"a":[true,false,null],"b":1,"c":{"y":"é","z":"x"}}');
  // RFC 8785 section 3.2.3: sorting by UTF-16 code units.
  const sorted = canonicalJson({ '€': 'Euro Sign', '\r': 'Carriage Return', 'דּ': 'Hebrew Letter Dalet With Dagesh', '1': 'One', '😀': 'Emoji: Grinning Face', '\u0080': 'Control', 'ö': 'Latin Small Letter O With Diaeresis' });
  assert.equal(sorted, '{"\\r":"Carriage Return","1":"One","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis","\u20ac":"Euro Sign","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh"}');
});

test('canonical JSON numbers and string escapes follow ECMAScript (RFC 8785 section 3.2.2)', () => {
  assert.equal(canonicalJson([1e21, 1e-7, -0, 0.1, 333333333.3333333, 4.5, 2 ** 53]), '[1e+21,1e-7,0,0.1,333333333.3333333,4.5,9007199254740992]');
  assert.equal(canonicalJson('\u0000\b\f\n\r\t"\\\u001f/'), '"\\u0000\\b\\f\\n\\r\\t\\"\\\\\\u001f/"');
  assert.throws(() => canonicalJson(NaN));
});

test('the leaf hash of a fixed entry is SHA-256(0x00 ‖ canonical bytes)', () => {
  const entry = { v: 1, type: 'registered', recordId: 'rec-example-1', code: 'CERT-AB12CD', fileHash: '', recordedAt: '2026-12-01T10:00:00.000Z', expirationDate: null, nonce: '00112233445566778899aabbccddeeff' };
  const text = '{"code":"CERT-AB12CD","expirationDate":null,"fileHash":"","nonce":"00112233445566778899aabbccddeeff","recordId":"rec-example-1","recordedAt":"2026-12-01T10:00:00.000Z","type":"registered","v":1}';
  assert.equal(canonicalJson(entry), text);
  const expected = crypto.createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(text)])).digest('hex');
  assert.equal(entryLeafHash(entry), expected);
  assert.equal(expected, 'd5cbb274f0307e65830bf711a4ff68bf2471a4f8c7ce3f756d0249960f973dc2');
  // An added field changes the hash.
  assert.notEqual(entryLeafHash({ ...entry, extra: 1 }), expected);
});

test('base64 is standard with padding, and anything else is refused', () => {
  for (const n of [0, 1, 2, 3, 4, 31, 32, 64]) {
    const bytes = crypto.randomBytes(n);
    assert.equal(bytesToBase64(new Uint8Array(bytes)), bytes.toString('base64'));
    assert.deepEqual(Buffer.from(base64ToBytes(bytes.toString('base64'))), bytes);
  }
  assert.equal(base64ToBytes('abc'), null, 'no padding');
  assert.equal(base64ToBytes('ab-_'), null, 'URL-safe alphabet');
  assert.equal(base64ToBytes(42), null);
});
