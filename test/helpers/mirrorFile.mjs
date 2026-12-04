// Tests only: builds a file of the independent copy for any fingerprint, with node:crypto, exactly as
// the server does (AES-256-GCM with the checker's own mirrorKey and mirrorName, and
// `<name>|<mirroredAt>` as additional data). Not part of the bundle.

import crypto from 'node:crypto';
import { mirrorKey, mirrorName } from '../../src/lookup.js';

/**
 * @param {string} plaintext the receipt text
 * @param {string} fHex the fingerprint, hex
 * @param {string} [mirroredAt]
 * @returns {string} the file's JSON text
 */
export function makeMirrorFile(plaintext, fHex, mirroredAt = '2026-12-03T07:41:00.000Z') {
  const name = mirrorName(fHex);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(mirrorKey(fHex)), iv);
  cipher.setAAD(Buffer.from(`${name}|${mirroredAt}`, 'utf8'));
  const data = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return JSON.stringify({ format: 'certverify-mirror/1', mirroredAt, iv: iv.toString('base64'), data: data.toString('base64') });
}
