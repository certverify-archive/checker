// Where the checker gets Bitcoin block data: the two public explorers (the Esplora API both
// offer), or, in the command-line tool only, the person's own Bitcoin node over RPC. Each source's
// answer is classified as found, missing or error; verify.js combines them. These functions never
// reject: every failure becomes an `error` result.

const EXPLORER_SOURCES = [
  { source: 'blockstream.info', site: 'https://blockstream.info' },
  { source: 'mempool.space', site: 'https://mempool.space' },
];
const EXPLORER_TIMEOUT_MS = 10000;

/**
 * @typedef {{ source: string, status: 'found', hash: string, merkleRoot: string, time: number }
 *   | { source: string, status: 'missing' }
 *   | { source: string, status: 'error', reason: string }} BlockResult
 */

async function explorerFetch(fetchImpl, url, init) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const timer = setTimeout(() => controller && controller.abort(), EXPLORER_TIMEOUT_MS);
  try {
    return await fetchImpl(url, { ...(init || {}), ...(controller ? { signal: controller.signal } : {}) });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * One explorer's answer about the block at a height.
 * @param {typeof fetch} fetchImpl
 * @param {{ source: string, site: string }} explorer
 * @param {number} height
 * @returns {Promise<BlockResult>}
 */
async function explorerLookup(fetchImpl, explorer, height) {
  const source = explorer.source;
  if (!Number.isInteger(height) || height < 0) return { source, status: 'missing' };
  try {
    const first = await explorerFetch(fetchImpl, `${explorer.site}/api/block-height/${height}`);
    if (first.status === 404) return { source, status: 'missing' };
    if (first.status !== 200) return { source, status: 'error', reason: `HTTP ${first.status}` };
    const hash = String(await first.text()).trim();
    if (!/^[0-9a-fA-F]{64}$/.test(hash)) return { source, status: 'error', reason: 'unreadable block hash' };
    const second = await explorerFetch(fetchImpl, `${explorer.site}/api/block/${hash}`);
    if (second.status !== 200) return { source, status: 'error', reason: `HTTP ${second.status} for the block` };
    const block = await second.json();
    if (!block || typeof block.merkle_root !== 'string' || !/^[0-9a-fA-F]{64}$/.test(block.merkle_root)
      || typeof block.timestamp !== 'number' || !Number.isFinite(block.timestamp)) {
      return { source, status: 'error', reason: 'unreadable block' };
    }
    return { source, status: 'found', hash: hash.toLowerCase(), merkleRoot: block.merkle_root.toLowerCase(), time: block.timestamp };
  } catch (err) {
    return { source, status: 'error', reason: String((err && err.message) || err) };
  }
}

/**
 * A `lookupBlock(height)` that asks both public explorers.
 * @param {typeof fetch} [fetchImpl]
 * @returns {(height: number) => Promise<BlockResult[]>}
 */
export function createExplorerLookup(fetchImpl) {
  const f = fetchImpl || globalThis.fetch.bind(globalThis);
  return (height) => Promise.all(EXPLORER_SOURCES.map(explorer => explorerLookup(f, explorer, height)));
}

async function nodeCall(fetchImpl, url, authorization, method, params) {
  const headers = { 'Content-Type': 'application/json' };
  if (authorization) headers.Authorization = authorization;
  const res = await explorerFetch(fetchImpl, url, {
    method: 'POST', headers, body: JSON.stringify({ jsonrpc: '1.0', id: 'certverify', method, params }),
  });
  let body = null;
  try { body = await res.json(); } catch { body = null; }
  return { status: res.status, body };
}

/**
 * A `lookupBlock(height)` that asks the person's own Bitcoin node (Bitcoin Core RPC:
 * getblockhash, then getblockheader). The node is then the only source.
 * @param {{ url: string, authorization?: string, fetchImpl?: typeof fetch }} options
 * @returns {(height: number) => Promise<BlockResult[]>}
 */
export function createNodeLookup(options) {
  const f = options.fetchImpl || globalThis.fetch.bind(globalThis);
  return async (height) => {
    const source = 'node';
    if (!Number.isInteger(height) || height < 0) return [{ source, status: 'missing' }];
    try {
      const first = await nodeCall(f, options.url, options.authorization, 'getblockhash', [height]);
      if (first.body && first.body.error && first.body.error.code === -8) return [{ source, status: 'missing' }];
      if (first.status !== 200 || !first.body || first.body.error || typeof first.body.result !== 'string' || !/^[0-9a-fA-F]{64}$/.test(first.body.result)) {
        return [{ source, status: 'error', reason: `getblockhash failed (HTTP ${first.status})` }];
      }
      const hash = first.body.result.toLowerCase();
      const second = await nodeCall(f, options.url, options.authorization, 'getblockheader', [hash, true]);
      const header = second.body && second.body.result;
      if (second.status !== 200 || !header || second.body.error || typeof header.merkleroot !== 'string'
        || !/^[0-9a-fA-F]{64}$/.test(header.merkleroot) || typeof header.time !== 'number') {
        return [{ source, status: 'error', reason: `getblockheader failed (HTTP ${second.status})` }];
      }
      return [{ source, status: 'found', hash, merkleRoot: header.merkleroot.toLowerCase(), time: header.time }];
    } catch (err) {
      return [{ source, status: 'error', reason: String((err && err.message) || err) }];
    }
  };
}
