import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ReadOnlyClient, READ_ACTIONS } from '../src/readonly-client.js';
import { createServer } from '../src/server.js';

let client, mcp, server;
const seen = [];
const calls = [];
const response = (data) => ({ status: 0, response: data });
const testTransport = async (r) => {
  seen.push(r.action);
  calls.push(r);
  if (r.action === 'challenge') return response({ challenge: 'challenge' });
  if (r.action === 'login') return response({ cookie: 'private-cookie' });
  if (r.action === 'logout') return response({});
  if (r.action === 'getSystemStatus')
    return response({
      'up-time': '2 03:04:05',
      'system-time': '2026-01-01 00:00:00',
      password: 'never-disclose',
    });
  if (r.action === 'getSystemGeneralStatus')
    return response({
      'product-model': 'UCM6301',
      'prog-version': '1.0.35.20',
    });
  if (r.action === 'listAccount')
    return response({
      account: [
        {
          extension: '1001',
          fullname: 'Room A',
          status: 'Idle',
          newmsg: 1,
          secret: 'never-disclose',
        },
        { extension: '1002', fullname: 'Room B' },
      ],
      total_page: 1,
    });
  if (r.action === 'getSIPAccount')
    return response({
      extension: {
        extension: r.extension,
        permission: 'internal',
        secret: 'never-disclose',
        vmsecret: 'never-disclose',
        password: 'never-disclose',
        nested: { secret: 'never-disclose' },
      },
    });
  if (r.action === 'listOutboundRoute')
    return response({
      outbound_route: [
        {
          outbound_rt_index: 1,
          permission: 'internal',
          password: 'never-disclose',
          pattern: [{ match: '_1XXX', password: 'never-disclose' }],
          members: [{ trunk_index: 3, secret: 'never-disclose' }],
        },
      ],
    });
  if (r.action === 'getOutboundRoute')
    return response({
      outbound_route: {
        outbound_rt_index: 1,
        members: 'group-1',
        enable_wlist: 'yes',
        password: 'never-disclose',
        pin_sets_id: '2',
      },
      pattern: [{ match: '_1XXX', secret: 'never-disclose' }],
      failover_outbound_data: [
        { trunk_index: 3, strip: 1, password: 'never-disclose' },
      ],
    });
  if (r.action === 'listPaginggroup')
    return response({
      paginggroup: [
        {
          extension: '8300',
          paginggroup_name: 'Page',
          paginggroup_type: '1way',
          members: '1001,1002',
        },
      ],
    });
  if (r.action === 'listVoIPTrunk')
    return response({
      voip_trunk: [
        { trunk_index: 1, trunk_name: 'Trunk', secret: 'never-disclose' },
      ],
    });
  if (r.action === 'listTrunkGroup')
    return response({
      trunk: [
        { group_index: 2, group_name: 'Synthetic', username: 'never-disclose' },
      ],
    });
  if (r.action === 'listAnalogTrunk') return response({ analogtrunk: [] });
  if (
    r.action === 'listBridgedChannels' ||
    r.action === 'listUnBridgedChannels'
  )
    return response({ channel: [] });
  if (r.action === 'cdrapi')
    return {
      cdr_root: [
        {
          main_cdr: {
            src: '5551234567',
            dst: '1001',
            disposition: 'ANSWERED',
            billsec: 10,
          },
        },
      ],
    };
  if (r.action === 'listInboundRoute')
    return response({
      inbound_route: [{ inbound_rt_index: 1, trunk_index: r.trunk_index }],
    });
  return { status: -47 };
};
before(async () => {
  client = new ReadOnlyClient({
    host: 'https://test.invalid:8089',
    user: 'api',
    password: 'synthetic',
    testTransport,
  });
  server = await createServer({ client });
  const [a, b] = InMemoryTransport.createLinkedPair();
  mcp = new Client({ name: 'test', version: '1' });
  await Promise.all([server.connect(a), mcp.connect(b)]);
});
after(async () => {
  await mcp.close();
  await client.close();
});
const call = async (name, args = {}) => {
  const r = await mcp.callTool({ name, arguments: args });
  assert.notEqual(r.isError, true, r.content[0].text);
  const s = JSON.stringify(r);
  assert.ok(!s.includes('never-disclose'));
  assert.ok(!s.includes('private-cookie'));
  return JSON.parse(r.content[0].text);
};
test('all tools are read only; no call control or generic API', async () => {
  const { tools } = await mcp.listTools();
  assert.ok(tools.length >= 20);
  for (const t of tools) assert.equal(t.annotations.readOnlyHint, true);
  for (const forbidden of [
    'test_call',
    'update_extension',
    'raw_request',
    'dial_extension',
    'get_recording',
  ])
    assert.ok(!tools.some((t) => t.name === forbidden));
  const r = await mcp.callTool({
    name: 'test_call',
    arguments: { confirm: true, from: '1001', to: '1002' },
  });
  assert.equal(r.isError, true);
});
test('system and status distinguish missing state from offline', async () => {
  const s = await call('pbx_status');
  assert.equal(s.extensions.states.Unknown, 1);
  assert.equal(s.extensions.count, 2);
  assert.equal(s.bridged, 0);
  assert.equal((await call('system_status')).uptimeSeconds, 183845);
});
test('list and detail project fields, never return credentials', async () => {
  const ext = await call('list_extensions');
  assert.equal(ext.rows[0].newmsg, 1);
  assert.equal(
    (await call('extension_settings', { extension: '1001' })).settings
      .permission,
    'internal',
  );
  const r = await call('list_outbound_routes');
  assert.deepEqual(r.rows[0].members, [{ trunk_index: 3 }]);
  assert.deepEqual(r.rows[0].pattern, [{ match: '_1XXX' }]);
  assert.equal(
    (await call('list_paging_groups')).rows[0].paginggroup_type,
    '1way',
  );
});
test('explicit inbound index, validation and CDR aggregate only', async () => {
  assert.equal(
    (await call('list_inbound_routes', { trunk_index: '3' })).rows[0]
      .trunk_index,
    '3',
  );
  const r = await mcp.callTool({
    name: 'list_inbound_routes',
    arguments: { trunk_index: 'not-an-index' },
  });
  assert.equal(r.isError, true);
  const stats = await call('call_statistics', { days: 1 });
  assert.equal(stats.calls, 1);
  assert.equal(stats.talkSeconds, 10);
  assert.ok(!JSON.stringify(stats).includes('5551234567'));
});
test('outbound route detail exposes safe source filters and failover metadata without passwords', async () => {
  const r = (await call('outbound_route_settings', { route_index: '1' })).route;
  assert.equal(r.members, 'group-1');
  assert.deepEqual(r.pattern, [{ match: '_1XXX' }]);
  assert.deepEqual(r.failover, [{ trunk_index: 3, strip: 1 }]);
  assert.equal(r.failover_count, 1);
  assert.equal(r.password_configured, true);
  assert.equal(r.pin_set_configured, true);
});
test('trunk groups use documented trunk response key', async () => {
  assert.deepEqual((await call('list_trunk_groups')).rows, [
    { group_index: 2, group_name: 'Synthetic' },
  ]);
});

test('unsupported firmware and permission failures are errors, not fake empty data', async () => {
  const r = await mcp.callTool({ name: 'list_ring_groups', arguments: {} });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /permission denied/);
});
test('hard allowlist rejects unknown get/list, writes, action override and proto keys', async () => {
  const before = seen.length;
  await assert.rejects(client.list('listNotDocumented'));
  await assert.rejects(client.detail('getNotDocumented'));
  await assert.rejects(client.list('updateSIPAccount'));
  await assert.rejects(
    client.list('listAccount', { action: 'dialExtension', cookie: 'bad' }),
  );
  await assert.rejects(client.list('__proto__'));
  assert.equal(seen.length, before);
  assert.ok(
    seen.every((a) =>
      ['challenge', 'login', 'logout', ...READ_ACTIONS].includes(a),
    ),
  );
  assert.throws(
    () =>
      new ReadOnlyClient({
        host: 'http://test.invalid',
        user: 'api',
        password: 'test',
      }),
    /HTTPS/,
  );
});
