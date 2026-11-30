// Pins what the REAL-mode line may say about the network: the real netguard (not a stub) refuses a gateway that is not on this machine, and the
// one exception is a gateway on loopback. The page's REAL line (web/src/App.jsx MODE_LINES.real) states exactly this.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { installNetguard } from '../src/netguard.js';
import { post, withServer } from './helpers.js';

const NO_ENV = '/nonexistent/none.env'; // the shared settings file is never the owner's
const KEY = ['fake-agent-key-', 'zzzzzzzzzz', '-end'].join('');

async function loopbackGateway() {
  const server = http.createServer((req, res) => {
    let body = ''; req.on('data', (c) => { body += c; });
    req.on('end', () => {
      if (req.method === 'DELETE') { res.writeHead(200); return res.end(); }
      let m; try { m = JSON.parse(body); } catch { res.writeHead(400); return res.end(); }
      const json = (obj, headers = {}) => { res.writeHead(200, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(obj)); };
      if (m.method === 'initialize') return json({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', serverInfo: { name: 'fake-gateway' }, capabilities: {} } }, { 'mcp-session-id': 's1' });
      if (m.method === 'notifications/initialized') { res.writeHead(202); return res.end(); }
      if (m.method === 'tools/list') return json({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'tool_0', description: 'a tool' }] } });
      return json({ jsonrpc: '2.0', id: m.id, error: { code: -32000, message: 'refused by policy' } });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r); }) };
}

const envFor = (url) => ({ STANDALONE_ENV: NO_ENV, SVL_GW_URL: url, SVL_GW_APPS: 'door-a', SVL_GW_KEY_LAB_AGENT: KEY });
const toReal = (url) => post(url, '/api/mode', { source: 'real' }, null);
const check = async (url) => (await post(url, '/api/gateway-check', {}, null)).json();

test('with the real netguard on, a gateway that is not on this machine is refused: the check answers unreachable and the attempt is recorded', async () => {
  const guard = installNetguard();
  try {
    await withServer(async (url) => {
      assert.equal((await toReal(url)).status, 200);
      const out = await check(url);
      assert.equal(out.listing.ok, false);
      assert.equal(out.listing.refusal.layer, 'unreachable');
      assert.ok(guard.attempts.some((a) => a.endsWith(':gw.example.invalid')), `attempts: ${guard.attempts.join(', ')}`);
    }, { env: envFor('https://gw.example.invalid') });
  } finally { guard.restore(); }
});

test('with the real netguard on, a gateway running on this machine (loopback) is the one exception: the check lists its tools and nothing is recorded as blocked', async () => {
  const guard = installNetguard();
  const gw = await loopbackGateway();
  try {
    await withServer(async (url) => {
      assert.equal((await toReal(url)).status, 200);
      const out = await check(url);
      assert.equal(out.listing.ok, true, JSON.stringify(out.listing));
      assert.equal(out.listing.tools.length, 1);
      assert.deepEqual(guard.attempts, []);
    }, { env: envFor(gw.url) });
  } finally { await gw.close(); guard.restore(); }
});
