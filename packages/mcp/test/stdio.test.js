import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createServer } from 'node:https';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

test('real stdio transport: authenticated pinned HTTPS, no write tools or data leak', async (t) => {
  if (spawnSync('openssl', ['version'], { stdio: 'ignore' }).status !== 0) {
    t.skip('openssl unavailable');
    return;
  }
  const dir = await mkdtemp(join(tmpdir(), 'ucm-mcp-test-'));
  const key = join(dir, 'key.pem'),
    crt = join(dir, 'cert.pem');
  const generated = spawnSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=synthetic-pbx.invalid',
      '-keyout',
      key,
      '-out',
      crt,
    ],
    { stdio: 'ignore' },
  );
  assert.equal(generated.status, 0);
  const seen = [];
  let cookie = 'session-A',
    expired = false;
  const api = createServer(
    { key: await readFile(key), cert: await readFile(crt) },
    (req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        assert.equal(req.url, '/api');
        const r = JSON.parse(body).request;
        seen.push(r.action);
        const respond = (status, response = {}) =>
          res.end(JSON.stringify({ status, response }));
        if (r.action === 'challenge')
          return respond(0, { challenge: 'fake-challenge' });
        if (r.action === 'login') {
          if (
            r.token !==
            createHash('md5')
              .update('fake-challenge' + 'fake-pw')
              .digest('hex')
          )
            return respond(-37);
          cookie = expired ? 'session-B' : 'session-A';
          return respond(0, { cookie });
        }
        if (r.action === 'getSystemStatus' && !expired) {
          expired = true;
          return respond(-8);
        }
        if (r.cookie !== cookie) return respond(-6);
        if (r.action === 'getSystemStatus')
          return respond(0, { 'up-time': '00:12:34' });
        if (r.action === 'listAccount') {
          const p = Number(r.page ?? 1);
          return respond(0, {
            account: [
              {
                extension: String(1000 + p),
                fullname: 'Synthetic',
                secret: 'never-expose',
              },
            ],
            total_page: 2,
            page: p,
          });
        }
        if (r.action === 'getSystemGeneralStatus')
          return respond(0, { 'product-model': 'TEST-UCM' });
        return respond(0, {});
      });
    },
  );
  await new Promise((resolve) => api.listen(0, '127.0.0.1', resolve));
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [fileURLToPath(new URL('../src/server.js', import.meta.url))],
    env: {
      UCM_HOST: 'https://127.0.0.1:' + api.address().port,
      UCM_USER: 'api',
      UCM_PASSWORD: 'fake-pw',
      UCM_CA_FILE: crt,
      UCM_ALLOW_WRITES: 'dialExtension,applyChanges',
    },
  });
  const mcp = new Client({ name: 'stdio-test', version: '1' });
  try {
    await mcp.connect(transport);
    const { tools } = await mcp.listTools();
    assert.ok(tools.every((t) => t.annotations.readOnlyHint === true));
    assert.ok(!tools.some((t) => t.name === 'test_call'));
    const status = await mcp.callTool({ name: 'system_status', arguments: {} });
    assert.equal(status.structuredContent.uptimeSeconds, 754);
    assert.equal(seen.filter((x) => x === 'login').length, 2);
    const extensions = await mcp.callTool({
      name: 'list_extensions',
      arguments: {},
    });
    assert.equal(extensions.structuredContent.count, 2);
    assert.ok(!JSON.stringify(extensions).includes('never-expose'));
    const denied = await mcp.callTool({
      name: 'update_extension',
      arguments: { confirm: true },
    });
    assert.equal(denied.isError, true);
    assert.ok(!seen.includes('dialExtension'));
    assert.ok(!seen.includes('applyChanges'));
  } finally {
    await mcp.close();
    api.closeAllConnections();
    await new Promise((resolve) => api.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});
