#!/usr/bin/env node
// The CertVerify proof checker on the command line (Node 20 or later, no dependencies).
//
//   node cli.js document.pdf [--api URL]
//     --mirror URL     ask this address for the independent copy instead of the usual one
//     --no-mirror      never ask the independent copy
//     --mirror-only    ask only the independent copy, never CertVerify
//   node cli.js receipt.json [document.pdf]
//   either form, plus: --bitcoin-rpc URL [--rpc-user NAME --rpc-password PASSWORD | --rpc-cookie PATH]
//   The PDF form sends only the file's SHA-256 fingerprint to CertVerify (or to the --api address)
//   and, when CertVerify gives no valid proof, asks the independent copy for an encrypted copy by
//   a name derived from that fingerprint.
//
// Prints the same lines as the checker page. Exit code: 0 valid, 1 NOT valid, 2 could not be
// checked completely, 3 nothing anchored yet, 4 usage error or unreadable file, 5 no record of
// this file, 6 proof not ready yet, 7 could not reach CertVerify.

import fs from 'node:fs';
import crypto from 'node:crypto';
import { verify } from './src/verify.js';
import { createExplorerLookup, createNodeLookup } from './src/explorers.js';
import { checkPdf, lookupFirstLine } from './src/lookup.js';
import { LOG_KEYS, CERTVERIFY_API, MIRROR_URL } from './src/config.js';

const USAGE = [
  'Usage: node cli.js document.pdf [--api URL] | node cli.js receipt.json [document.pdf]   (both forms also take --bitcoin-rpc URL [--rpc-user NAME --rpc-password PASSWORD | --rpc-cookie PATH])',
  '  --mirror URL     ask this address for the independent copy instead of the usual one',
  '  --no-mirror      never ask the independent copy',
  '  --mirror-only    ask only the independent copy, never CertVerify',
].join('\n');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function fail(message) {
  console.error(message);
  process.exit(4);
}

/** SHA-256 on node:crypto, the same shape as src/sha256.js. */
const nodeSha256 = (bytes) => new Uint8Array(crypto.createHash('sha256').update(bytes).digest());

/** Ed25519 on node:crypto: the raw key wrapped in the fixed SPKI prefix. Never rejects. */
async function nodeVerifySignature(publicKeyRaw, message, signature) {
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyRaw)]), format: 'der', type: 'spki' });
    return crypto.verify(null, Buffer.from(message), key, Buffer.from(signature));
  } catch {
    return false;
  }
}

const args = process.argv.slice(2);
const files = [];
const opts = {};
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--api' || a === '--mirror') {
    // A missing value is reported with the other checks of the option, after the form.
    opts[a] = i + 1 < args.length ? args[++i] : '';
  } else if (a === '--no-mirror' || a === '--mirror-only') {
    opts[a] = true;
  } else if (a === '--bitcoin-rpc' || a === '--rpc-user' || a === '--rpc-password' || a === '--rpc-cookie') {
    if (i + 1 >= args.length) fail(`${a} needs a value.\n${USAGE}`);
    opts[a] = args[++i];
  } else if (a.startsWith('--')) {
    fail(`Unknown option ${a}.\n${USAGE}`);
  } else {
    files.push(a);
  }
}

// Every argument is checked before any network request, in this order: the form, --api, the
// independent-copy options, then --bitcoin-rpc and its options.
if (files.length < 1 || files.length > 2) fail(USAGE);
let firstBytes;
let pdfBytes;
try {
  firstBytes = new Uint8Array(fs.readFileSync(files[0]));
} catch (err) {
  fail(`Could not read ${files[0]}: ${err.message}`);
}
const startsAsPdf = Buffer.from(firstBytes.subarray(0, 5)).toString('latin1') === '%PDF-';
if (files.length === 2 && startsAsPdf) fail(`Give the receipt first: node cli.js receipt.json document.pdf\n${USAGE}`);
const pdfForm = files.length === 1 && startsAsPdf;
if (files[1]) {
  try {
    pdfBytes = new Uint8Array(fs.readFileSync(files[1]));
  } catch (err) {
    fail(`Could not read ${files[1]}: ${err.message}`);
  }
}

let apiBase = CERTVERIFY_API;
let source = 'CertVerify';
if (opts['--api'] !== undefined) {
  if (!/^https?:\/\//.test(opts['--api'])) fail(`--api needs an address starting with http:// or https://.\n${USAGE}`);
  if (!pdfForm) fail(`--api works only with a PDF on its own.\n${USAGE}`);
  apiBase = opts['--api'].replace(/\/+$/, '');
  source = apiBase;
}

let mirrorBase = MIRROR_URL;
const mirrorOnly = opts['--mirror-only'] === true;
const noMirror = opts['--no-mirror'] === true;
if (opts['--mirror'] !== undefined || noMirror || mirrorOnly) {
  if (!pdfForm) fail(`--mirror, --no-mirror and --mirror-only work only with a PDF on its own.\n${USAGE}`);
  if (opts['--mirror'] !== undefined && noMirror) fail(`Give either --mirror or --no-mirror.\n${USAGE}`);
  if (mirrorOnly && (noMirror || opts['--api'] !== undefined)) fail(`--mirror-only cannot be combined with --no-mirror or --api.\n${USAGE}`);
  if (opts['--mirror'] !== undefined) {
    if (!/^https?:\/\//.test(opts['--mirror'])) fail(`--mirror needs an address starting with http:// or https://.\n${USAGE}`);
    mirrorBase = opts['--mirror'].replace(/\/+$/, '');
  }
  if (noMirror) mirrorBase = null;
}

if (!opts['--bitcoin-rpc'] && (opts['--rpc-user'] || opts['--rpc-password'] || opts['--rpc-cookie'])) fail(`The RPC options need --bitcoin-rpc.\n${USAGE}`);
if (opts['--rpc-cookie'] && (opts['--rpc-user'] || opts['--rpc-password'])) fail(`Give either --rpc-cookie or --rpc-user and --rpc-password.\n${USAGE}`);

let lookupBlock = createExplorerLookup();
if (opts['--bitcoin-rpc']) {
  let url;
  try {
    url = new URL(opts['--bitcoin-rpc']);
  } catch {
    fail(`--bitcoin-rpc must be a URL, for example the address of your node's RPC port.\n${USAGE}`);
  }
  if (url.username || url.password) fail('Give the node\'s address without credentials; use --rpc-user and --rpc-password, or --rpc-cookie.');
  let credentials = '';
  if (opts['--rpc-cookie']) {
    try {
      credentials = fs.readFileSync(opts['--rpc-cookie'], 'utf8').trim();
    } catch (err) {
      fail(`Could not read the RPC cookie ${opts['--rpc-cookie']}: ${err.message}`);
    }
    if (!credentials.includes(':')) fail(`The RPC cookie ${opts['--rpc-cookie']} is not a user:password file.`);
  } else if (opts['--rpc-user'] || opts['--rpc-password']) {
    credentials = `${opts['--rpc-user'] || ''}:${opts['--rpc-password'] || ''}`;
  }
  lookupBlock = createNodeLookup({
    url: url.href,
    authorization: credentials ? `Basic ${Buffer.from(credentials).toString('base64')}` : undefined,
  });
}

// The independent copy is decrypted with WebCrypto (a global from Node 19 on); only a PDF-only
// check that may ask it needs it.
if (pdfForm && mirrorBase !== null && !globalThis.crypto?.subtle) {
  console.error('This checker needs Node 20 or later.');
  process.exit(4);
}

const verifyOptions = { lookupBlock, sha256: nodeSha256, keys: LOG_KEYS, verifySignature: nodeVerifySignature };
let result;
const lines = [];
if (pdfForm) {
  // The PDF on its own: fetch its public proof by fingerprint (from CertVerify, or from the
  // independent copy when CertVerify gives no valid proof), then check it with the PDF.
  pdfBytes = firstBytes;
  const out = await checkPdf(pdfBytes, { sha256: nodeSha256, apiBase, fetchFn: fetch, mirrorBase, mirrorOnly, verify, verifyOptions });
  if (out.kind === 'not_registered') {
    console.log('✗ No record of this exact file at CertVerify. If it was changed in any way, even re-saved, its fingerprint no longer matches.');
    process.exit(5);
  }
  if (out.kind === 'not_in_log_yet') {
    console.log(`– This file is registered as ${out.code === null ? 'this document' : out.code}, but its public proof is not ready yet: the public log is published once a day. Check again within a day.`);
    process.exit(6);
  }
  if (out.kind === 'unreachable') {
    console.log(mirrorOnly ? `? The independent copy could not be read: ${out.reason}.` : `? Could not reach CertVerify to fetch the public proof: ${out.reason}.`);
    process.exit(7);
  }
  if (out.kind === 'not_in_mirror') {
    console.log(mirrorOnly ? '? The independent copy has no proof for this exact file.' : '? CertVerify could not be reached, and the independent copy has no proof for this exact file.');
    process.exit(2);
  }
  lines.push(lookupFirstLine(out, source));
  result = out.result;
} else {
  const text = Buffer.from(firstBytes).toString('utf8');
  result = await verify(text, { ...verifyOptions, pdfBytes });
}

lines.push(...result.lines);
console.log(lines.join('\n'));
process.exit({ valid: 0, invalid: 1, incomplete: 2, nothing_anchored: 3 }[result.verdict]);
