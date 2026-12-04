import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import { buildReceipt } from './helpers.mjs';
import { makeMirrorFile } from './helpers/mirrorFile.mjs';
import { mirrorName } from '../src/lookup.js';

const CLI = new URL('../cli.js', import.meta.url).pathname;
const run = (args) => new Promise(resolve => {
  execFile(process.execPath, [CLI, ...args], (err, stdout, stderr) => resolve({ code: err ? err.code : 0, stdout, stderr }));
});

test('the command line checks a receipt against a Bitcoin node and exits by verdict', async () => {
  const { text, blocks } = buildReceipt({ records: [{ recordId: 'rec-cli', fileHash: '', entries: [{ type: 'registered' }] }] });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certverify-cli-'));
  const file = path.join(dir, 'receipt.json');
  fs.writeFileSync(file, text);
  const cookie = path.join(dir, '.cookie');
  fs.writeFileSync(cookie, '__cookie__:secret');
  let auth = '';
  // A local fake of Bitcoin Core's RPC: no real network is used.
  const server = http.createServer((req, res) => {
    auth = req.headers.authorization || '';
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      const { method, params } = JSON.parse(body);
      const block = blocks.get(params[0]) || [...blocks.values()].find(b => b.hash === params[0]);
      res.setHeader('Content-Type', 'application/json');
      if (method === 'getblockhash' && !block) { res.statusCode = 500; return res.end(JSON.stringify({ result: null, error: { code: -8, message: 'Block height out of range' } })); }
      if (method === 'getblockhash') return res.end(JSON.stringify({ result: block.hash, error: null }));
      res.end(JSON.stringify({ result: { merkleroot: block.merkleRoot, time: block.time }, error: null }));
    });
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${server.address().port}/`;
  try {
    // The test key is not in LOG_KEYS, so the signature cannot be checked: exit 2.
    const r = await run([file, '--bitcoin-rpc', url, '--rpc-cookie', cookie]);
    assert.equal(r.code, 2, r.stdout + r.stderr);
    assert.match(r.stdout, /^\? This receipt could not be checked completely: signed with a key this checker does not know; download the latest checker\./);
    assert.match(r.stdout, /✓ Bitcoin block 870000 confirms log summary 4\n/);
    assert.equal(auth, `Basic ${Buffer.from('__cookie__:secret').toString('base64')}`);

    const forged = JSON.parse(text);
    forged.records[0].entries[0].entry.nonce = '00'.repeat(16);
    fs.writeFileSync(file, JSON.stringify(forged));
    assert.equal((await run([file, '--bitcoin-rpc', url])).code, 1);
  } finally {
    server.close();
  }
  assert.equal((await run([])).code, 4, 'usage');
  assert.equal((await run([path.join(dir, 'missing.json')])).code, 4, 'unreadable file');
  assert.equal((await run([file, '--bitcoin-rpc', url, '--rpc-cookie', path.join(dir, 'nope')])).code, 4, 'bad cookie');
});

test('the command line checks a PDF on its own by fetching its public proof', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certverify-cli-pdf-'));
  // One %%EOF, at the end: the candidates are the whole file and the file without its final \n.
  const pdf = path.join(dir, 'document.pdf');
  fs.writeFileSync(pdf, '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
  const receipt = path.join(dir, 'receipt.json');
  fs.writeFileSync(receipt, buildReceipt({ records: [{ recordId: 'rec-cli', fileHash: '', entries: [{ type: 'registered' }] }] }).text);

  // A local fake of CertVerify's receipt route: no real network is used.
  let answer = { status: 404, body: { error: 'not_registered' } };
  let requests = 0;
  const server = http.createServer((req, res) => {
    requests++;
    if (answer === 'close') return req.socket.destroy();
    res.statusCode = /^\/api\/log\/receipt\?hash=[0-9a-f]{64}$/.test(req.url) ? answer.status : 400;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(answer.body));
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const api = `http://127.0.0.1:${server.address().port}`;
  try {
    let r = await run([pdf, '--api', api, '--no-mirror']);
    assert.equal(r.code, 5, r.stdout + r.stderr);
    assert.equal(r.stdout, '✗ No record of this exact file at CertVerify. If it was changed in any way, even re-saved, its fingerprint no longer matches.\n');

    // The server closes the connection at once (a trailing slash on --api is removed).
    answer = 'close';
    r = await run([pdf, '--api', `${api}/`, '--no-mirror']);
    assert.equal(r.code, 7, r.stdout + r.stderr);
    assert.equal(r.stdout, '? Could not reach CertVerify to fetch the public proof: network error.\n');

    answer = { status: 404, body: { error: 'not_in_log_yet', code: 'CERT-AB12CD' } };
    r = await run([pdf, '--api', api, '--no-mirror']);
    assert.equal(r.code, 6, r.stdout + r.stderr);
    assert.match(r.stdout, /^– This file is registered as CERT-AB12CD, but its public proof is not ready yet/);

    // Usage errors never send a request.
    requests = 0;
    r = await run([receipt, '--api', api]);
    assert.equal(r.code, 4, '--api with a receipt');
    assert.match(r.stderr, /^--api works only with a PDF on its own\.\nUsage: /);
    r = await run([pdf, receipt]);
    assert.equal(r.code, 4, 'two files, the PDF first');
    assert.match(r.stderr, /^Give the receipt first: node cli\.js receipt\.json document\.pdf\nUsage: /);
    r = await run([pdf, '--api', 'ftp://northwind.example']);
    assert.equal(r.code, 4, '--api without http(s)');
    assert.match(r.stderr, /^--api needs an address starting with http:\/\/ or https:\/\/\.\nUsage: /);
    assert.equal(requests, 0);
  } finally {
    server.close();
  }
});

test('the command line falls back to the independent copy, and refuses wrong mirror options', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certverify-cli-mirror-'));
  // The CLI reads a file without a %PDF- header as a receipt, so this is a small PDF, not the
  // shared vector's bytes: its mirror file is built with the test-only helper.
  const text = '%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n';
  const pdf = path.join(dir, 'document.pdf');
  fs.writeFileSync(pdf, text);
  const receipt = path.join(dir, 'receipt.json');
  fs.writeFileSync(receipt, buildReceipt({ records: [{ recordId: 'rec-cli', fileHash: '', entries: [{ type: 'registered' }] }] }).text);
  const whole = crypto.createHash('sha256').update(text).digest('hex');
  const name = mirrorName(whole);
  const file = makeMirrorFile('{"code":"CERT-AB12CD"}', whole);
  const filePath = `/proofs/r/${name.slice(0, 2)}/${name}.json`;

  // A local fake of both CertVerify (always 500) and the independent copy: no real network is used.
  let mirrorFails = false;
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push(req.url);
    if (req.url.startsWith('/api/') || mirrorFails) { res.statusCode = 500; return res.end(''); }
    if (req.url === filePath) { res.setHeader('Content-Type', 'application/json'); return res.end(file); }
    res.statusCode = 404;
    res.end('Not Found');
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    // CertVerify answers 500; the copy has the file (trailing slash removed); verify() finds the text invalid.
    let r = await run([pdf, '--api', base, '--mirror', `${base}/proofs/`]);
    assert.equal(r.code, 1, r.stdout + r.stderr);
    assert.ok(r.stdout.startsWith('CertVerify could not be reached. Public proof fetched from the independent copy for CERT-AB12CD, copied on 2026-12-03. Changes after that date, such as a withdrawal, are not included.\n'), r.stdout);
    assert.ok(requests.includes(filePath));

    mirrorFails = true;
    requests.length = 0;
    r = await run([pdf, '--mirror-only', '--mirror', `${base}/proofs/`]);
    assert.equal(r.code, 7, r.stdout + r.stderr);
    assert.equal(r.stdout, '? The independent copy could not be read: HTTP 500.\n');
    assert.ok(requests.length > 0 && requests.every(u => u.startsWith('/proofs/r/')), 'CertVerify is not asked');

    // Usage errors never send a request.
    requests.length = 0;
    const onlyPdf = /^--mirror, --no-mirror and --mirror-only work only with a PDF on its own\.\nUsage: /;
    const usage = [
      [[pdf, '--mirror', base, '--no-mirror'], /^Give either --mirror or --no-mirror\.\nUsage: /],
      [[pdf, '--mirror', 'ftp://x'], /^--mirror needs an address starting with http:\/\/ or https:\/\/\.\nUsage: /],
      [[pdf, '--mirror-only', '--api', base], /^--mirror-only cannot be combined with --no-mirror or --api\.\nUsage: /],
      [[receipt, '--mirror', base], onlyPdf],
      [[receipt, '--no-mirror'], onlyPdf],
      [[receipt, '--mirror-only'], onlyPdf],
    ];
    for (const [args, message] of usage) {
      r = await run(args);
      assert.equal(r.code, 4, args.join(' '));
      assert.match(r.stderr, message);
    }
    assert.equal(requests.length, 0);
  } finally {
    server.close();
  }
});
