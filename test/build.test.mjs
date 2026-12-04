import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildBundle, writeAll } from '../build.mjs';
import { buildReceipt, fakeLookup, nodeVerifySignature } from './helpers.mjs';
import { testKey } from './vectors/test-key.mjs';
import { REPO_URL } from '../src/config.js';

test('the bundled script runs with no DOM and verifies a receipt signed with the test key', async () => {
  const { script, offlineHtml, hostedHtml } = buildBundle({ extraKeys: [testKey] });
  const context = vm.createContext({ crypto: crypto.webcrypto, TextEncoder, TextDecoder, setTimeout, clearTimeout, AbortController, console });
  vm.runInContext(script, context);
  const { verify, LOG_KEYS } = context.CertVerifyChecker;
  assert.ok(LOG_KEYS.some(k => k.keyId === testKey.keyId), 'extraKeys are added in memory');
  const { text, blocks } = buildReceipt({ records: [{ recordId: 'rec-bundle', fileHash: 'ab'.repeat(32), entries: [{ type: 'registered' }] }] });
  const result = await verify(text, { lookupBlock: fakeLookup(blocks), keys: LOG_KEYS, verifySignature: nodeVerifySignature });
  assert.equal(result.verdict, 'valid', result.lines.join('\n'));

  assert.ok(offlineHtml.includes(script.replace(/<\/script/gi, '<\\/script')), 'the offline file inlines the same script');
  assert.match(hostedHtml, /<script src="checker\.js"><\/script>/);
  assert.doesNotMatch(hostedHtml, /<script>/, 'the hosted page has no inline script');
  assert.match(offlineHtml, /<title>CertVerify proof checker<\/title>/);
});

test('without extraKeys the bundle holds only the real LOG_KEYS', async () => {
  const { script } = buildBundle();
  assert.ok(!script.includes(testKey.publicKey));
  assert.ok(!script.includes('LOG_KEYS.push('));
  assert.ok(!/^\s*import\s/m.test(script) && !/^export /m.test(script));
});

test('the hosted page links to the source code, the offline version and GitHub; the offline file has none of those links', () => {
  const { offlineHtml, hostedHtml } = buildBundle();
  const repo = REPO_URL.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const anchors = [
    `<a href="${repo}">Source code on GitHub</a>`,
    '<a href="certverify-checker.html">Download the offline version</a>',
    `<a href="${repo}">GitHub</a>`,
  ];
  for (const anchor of anchors) {
    assert.ok(hostedHtml.includes(anchor), `the hosted page has ${anchor}`);
    assert.ok(!offlineHtml.includes(anchor), `the offline file does not have ${anchor}`);
  }
  for (const html of [hostedHtml, offlineHtml]) assert.ok(!/<!-- (TRUST_LINKS|FOOTER_LINKS|GITHUB_LINE) -->/.test(html), 'no placeholder is left');
});

test('writeAll writes index.html with the same bytes as the offline file, for GitHub Pages', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certverify-build-'));
  const written = writeAll(dir);
  assert.ok(!written.some(p => path.basename(p) === 'checker.js'), 'no hosted files without publicDir');
  const index = fs.readFileSync(path.join(dir, 'index.html'));
  const offline = fs.readFileSync(path.join(dir, 'certverify-checker.html'));
  assert.ok(index.length > 0);
  assert.ok(index.equals(offline), 'index.html is the offline file, byte for byte');
});
