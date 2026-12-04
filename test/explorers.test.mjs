import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createExplorerLookup, createNodeLookup } from '../src/explorers.js';

const HASH = 'ab'.repeat(32);
const ROOT = 'cd'.repeat(32);
const reply = (status, body) => ({ status, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)), json: async () => (typeof body === 'string' ? JSON.parse(body) : body) });

/** A fake fetch: `routes` maps a URL to a reply (or a function throwing for a network error). */
function fakeFetch(routes) {
  const calls = [];
  const f = async (url, init) => {
    calls.push({ url, init });
    const r = routes[url];
    if (typeof r === 'function') return r();
    return r || reply(500, 'no route');
  };
  f.calls = calls;
  return f;
}

test('each explorer answer is classified as found, missing or error', async () => {
  const f = fakeFetch({
    'https://blockstream.info/api/block-height/7': reply(200, HASH),
    [`https://blockstream.info/api/block/${HASH}`]: reply(200, { merkle_root: ROOT.toUpperCase(), timestamp: 1700000000 }),
    'https://mempool.space/api/block-height/7': reply(404, 'Block not found'),
  });
  const [blockstream, mempool] = await createExplorerLookup(f)(7);
  assert.deepEqual(blockstream, { source: 'blockstream.info', status: 'found', hash: HASH, merkleRoot: ROOT, time: 1700000000 });
  assert.deepEqual(mempool, { source: 'mempool.space', status: 'missing' });
});

test('429, a bad body, a failed second call and a network error are errors, never missing', async () => {
  const cases = [
    { 'https://blockstream.info/api/block-height/8': reply(429, 'slow down') },
    { 'https://blockstream.info/api/block-height/8': reply(200, 'not a hash') },
    { 'https://blockstream.info/api/block-height/8': reply(200, HASH), [`https://blockstream.info/api/block/${HASH}`]: reply(404, 'gone') },
    { 'https://blockstream.info/api/block-height/8': reply(200, HASH), [`https://blockstream.info/api/block/${HASH}`]: reply(200, { merkle_root: ROOT }) },
    { 'https://blockstream.info/api/block-height/8': () => { throw new Error('network down'); } },
  ];
  for (const routes of cases) {
    const [blockstream] = await createExplorerLookup(fakeFetch(routes))(8);
    assert.equal(blockstream.status, 'error', JSON.stringify(Object.keys(routes)));
  }
});

test('a height that is not a whole number is missing, decided before any call', async () => {
  const f = fakeFetch({});
  const answers = await createExplorerLookup(f)(-1);
  assert.deepEqual(answers.map(a => a.status), ['missing', 'missing']);
  assert.equal(f.calls.length, 0);
});

test('the node source: -8 is missing, other RPC errors are errors, credentials go in a header', async () => {
  const url = 'http://127.0.0.1:8332/';
  const calls = [];
  const node = (answers) => async (u, init) => {
    const body = JSON.parse(init.body);
    calls.push({ u, init, body });
    return answers[body.method];
  };
  const found = createNodeLookup({ url, authorization: 'Basic dTpw', fetchImpl: node({
    getblockhash: reply(200, { result: HASH, error: null }),
    getblockheader: reply(200, { result: { merkleroot: ROOT, time: 1700000001 }, error: null }),
  }) });
  assert.deepEqual(await found(9), [{ source: 'node', status: 'found', hash: HASH, merkleRoot: ROOT, time: 1700000001 }]);
  assert.equal(calls[0].init.headers.Authorization, 'Basic dTpw');
  assert.deepEqual(calls[1].body.params, [HASH, true]);
  const missing = createNodeLookup({ url, fetchImpl: node({ getblockhash: reply(500, { result: null, error: { code: -8, message: 'Block height out of range' } }) }) });
  assert.deepEqual(await missing(99999999), [{ source: 'node', status: 'missing' }]);
  const broken = createNodeLookup({ url, fetchImpl: node({ getblockhash: reply(401, '') }) });
  assert.equal((await broken(9))[0].status, 'error');
});
