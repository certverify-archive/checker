// Builds the checker page without any dependencies: the modules in src/ are concatenated in a fixed
// order into one function scope (their `import` lines removed and their `export ` keywords
// dropped), followed by the page's own script from page.html.
//
//   node build.mjs   writes dist/certverify-checker.html (everything inlined, for offline use), the
//                    same file again as dist/index.html (the copy served by GitHub Pages) and,
//                    inside the CertVerify repository (a `public` folder next to this one), the
//                    hosted copy: public/checker/index.html, checker.js and certverify-checker.html.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { REPO_URL } from './src/config.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MODULES = ['sha256', 'canonical', 'merkle', 'ots', 'explorers', 'verify', 'lookup', 'config'];

function moduleSource(name) {
  const text = fs.readFileSync(path.join(HERE, 'src', `${name}.js`), 'utf8');
  return text
    .split('\n')
    .filter(line => !/^import\s.*;\s*$/.test(line))
    .map(line => line.replace(/^export (?=(const|let|function|async function|class) )/, ''))
    .join('\n');
}

const escapeHtml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/**
 * The bundled script and the two HTML pages, as strings (nothing is written).
 * @param {{ extraKeys?: object[] }} [options] extraKeys: tests only, keys added to LOG_KEYS in memory
 * @returns {{ script: string, offlineHtml: string, hostedHtml: string }}
 */
export function buildBundle(options = {}) {
  const page = fs.readFileSync(path.join(HERE, 'page.html'), 'utf8');
  const match = page.match(/<script>\n?([\s\S]*?)<\/script>/);
  if (!match) throw new Error('page.html has no inline <script>');
  const parts = [];
  for (const name of MODULES) {
    parts.push(`// ---- ${name}.js`, moduleSource(name));
    if (name === 'config' && options.extraKeys && options.extraKeys.length) {
      parts.push(`LOG_KEYS.push(...${JSON.stringify(options.extraKeys)});`);
    }
  }
  parts.push('globalThis.CertVerifyChecker = { verify, LOG_KEYS };', '// ---- page script', match[1]);
  const script = `// CertVerify proof checker. MIT licence.\n(function () {\n'use strict';\n${parts.join('\n')}\n})();\n`;

  // The links after "…your own Bitcoin node." and after the footer text: on the hosted page only
  // (the offline file shows neither). Each replacement carries its own leading space.
  const repo = REPO_URL ? escapeHtml(REPO_URL) : '';
  const offlineLink = '<a href="certverify-checker.html">Download the offline version</a>';
  const trustLinks = repo ? ` <a href="${repo}">Source code on GitHub</a> · ${offlineLink}` : ` ${offlineLink}`;
  const footerLinks = repo ? ` · <a href="${repo}">GitHub</a>` : '';

  const offlineHtml = page
    .replace(match[0], () => `<script>\n${script.replace(/<\/script/gi, '<\\/script')}</script>`)
    .replace('<!-- TRUST_LINKS -->', '')
    .replace('<!-- FOOTER_LINKS -->', '');
  const hostedHtml = page
    .replace(match[0], () => '<script src="checker.js"></script>')
    .replace('<!-- TRUST_LINKS -->', () => trustLinks)
    .replace('<!-- FOOTER_LINKS -->', () => footerLinks);
  return { script, offlineHtml, hostedHtml };
}

/**
 * Writes the offline file into `outDir` twice, as certverify-checker.html and index.html (the same
 * bytes), and, when `publicDir` is given, the hosted files into `<publicDir>/checker/`.
 * @param {string} outDir
 * @param {{ publicDir?: string }} [options]
 * @returns {string[]} the paths written
 */
export function writeAll(outDir, { publicDir } = {}) {
  const { script, offlineHtml, hostedHtml } = buildBundle();
  fs.mkdirSync(outDir, { recursive: true });
  const written = [];
  for (const name of ['certverify-checker.html', 'index.html']) {
    fs.writeFileSync(path.join(outDir, name), offlineHtml);
    written.push(path.join(outDir, name));
  }
  if (publicDir) {
    const hosted = path.join(publicDir, 'checker');
    fs.mkdirSync(hosted, { recursive: true });
    fs.writeFileSync(path.join(hosted, 'index.html'), hostedHtml);
    fs.writeFileSync(path.join(hosted, 'checker.js'), script);
    fs.writeFileSync(path.join(hosted, 'certverify-checker.html'), offlineHtml);
    written.push(path.join(hosted, 'index.html'), path.join(hosted, 'checker.js'), path.join(hosted, 'certverify-checker.html'));
  }
  return written;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const publicDir = path.join(HERE, '..', 'public');
  const hasPublic = fs.existsSync(publicDir) && fs.statSync(publicDir).isDirectory();
  const written = writeAll(path.join(HERE, 'dist'), hasPublic ? { publicDir } : {});
  console.log(`[checker] wrote ${written.map(p => path.relative(HERE, p)).join(', ')}`);
}
