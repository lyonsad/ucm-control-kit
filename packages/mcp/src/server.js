#!/usr/bin/env node
import { realpath } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { createClient } from './readonly-client.js';
import { parseUptime } from '../../core/src/monitor.js';
import { ucmTime } from '../../core/src/cdr.js';

const number = z.string().regex(/^\d{1,16}$/);
const lists = {
  list_extensions: [
    'listAccount',
    'Extensions and their names, status, presence and voicemail counts.',
  ],
  list_voip_trunks: [
    'listVoIPTrunk',
    'SIP trunks, names and API-reported state. Missing status is unknown.',
  ],
  list_analog_trunks: [
    'listAnalogTrunk',
    'Analog trunks and their API-reported state.',
  ],
  list_digital_trunks: [
    'listDigitalTrunk',
    'Digital trunks if supported by the model.',
  ],
  list_trunk_groups: [
    'listTrunkGroup',
    'Configured trunk groups if supported.',
  ],
  list_outbound_routes: [
    'listOutboundRoute',
    'Outbound routing rules and permissions.',
  ],
  list_ring_groups: [
    'listRingGroup',
    'Ring groups if supported by the firmware.',
  ],
  list_queues: ['listQueue', 'Call queues and agent configuration.'],
  list_ivrs: ['listIVR', 'Interactive voice response menus.'],
  list_paging_groups: [
    'listPaginggroup',
    'Paging/intercom groups with members and mode.',
  ],
  list_voicemail_groups: [
    'listVoicemailGroup',
    'Voicemail groups if supported.',
  ],
  list_conferences: ['listConference', 'Conference rooms if supported.'],
  list_departments: ['listDepartment', 'PBX departments if supported.'],
  list_ipc: ['listIPC', 'Configured IPC devices if supported.'],
  list_zero_config: [
    'listZeroConfig',
    'Zero Config devices if exposed by the HTTPS API.',
  ],
};
const safe = async (fn) => {
  try {
    return { ok: true, data: await fn() };
  } catch (e) {
    return { ok: false, error: e.message };
  }
};
const result = (rows) => ({ count: rows.length, rows });
export async function createServer({ client = createClient() } = {}) {
  const server = new McpServer({ name: 'ucm-readonly', version: '0.2.0' });
  const register = (name, description, inputSchema, run) =>
    server.registerTool(
      name,
      {
        description,
        inputSchema,
        annotations: {
          readOnlyHint: true,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: false,
        },
      },
      async (args) => {
        try {
          const data = await run(args);
          return {
            content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
            structuredContent: data,
          };
        } catch (e) {
          return {
            isError: true,
            content: [{ type: 'text', text: e.message }],
          };
        }
      },
    );
  for (const [name, [action, desc]] of Object.entries(lists))
    register(name, desc, {}, async () => result(await client.list(action)));
  register(
    'system_status',
    'Read system uptime, time, firmware and HTTPS health. CPU, RAM and disk are only shown if returned by API.',
    {},
    async () => {
      const [status, info] = await Promise.all([
        safe(() => client.detail('getSystemStatus')),
        safe(() => client.detail('getSystemGeneralStatus')),
      ]);
      return {
        status,
        info,
        uptimeSeconds: status.ok ? parseUptime(status.data['up-time']) : null,
      };
    },
  );
  register(
    'pbx_status',
    'Summarize system, extensions, trunks and channel counts; unknown values remain unknown.',
    {},
    async () => {
      const [status, info, ext, voip, analog, bridged, unbridged] =
        await Promise.all([
          safe(() => client.detail('getSystemStatus')),
          safe(() => client.detail('getSystemGeneralStatus')),
          safe(() => client.list('listAccount')),
          safe(() => client.list('listVoIPTrunk')),
          safe(() => client.list('listAnalogTrunk')),
          safe(() => client.list('listBridgedChannels')),
          safe(() => client.list('listUnBridgedChannels')),
        ]);
      const states = ext.ok
        ? ext.data.reduce((out, r) => {
            const k = r.status ?? 'Unknown';
            out[k] = (out[k] ?? 0) + 1;
            return out;
          }, Object.create(null))
        : null;
      return {
        status,
        info,
        extensions: ext.ok ? { count: ext.data.length, states } : ext,
        voip: voip.ok ? result(voip.data) : voip,
        analog: analog.ok ? result(analog.data) : analog,
        bridged: bridged.ok ? bridged.data.length : bridged,
        unbridged: unbridged.ok ? unbridged.data.length : unbridged,
      };
    },
  );
  register(
    'extension_status',
    'Find one extension by number or exact name and report registration/presence/voicemail.',
    { extension: z.string().min(1).max(120) },
    async ({ extension }) => {
      const q = extension.toLowerCase(),
        rows = await client.list('listAccount');
      const hits = rows.filter(
        (r) =>
          String(r.extension) === extension ||
          String(r.fullname ?? '').toLowerCase() === q,
      );
      if (hits.length !== 1)
        throw new Error(
          hits.length
            ? 'Ambiguous extension name; use the extension number'
            : 'Extension not found',
        );
      return { extension: hits[0] };
    },
  );
  register(
    'extension_settings',
    'Read allowlisted SIP extension settings without credentials or PINs. Requires getSIPAccount permission.',
    { extension: number },
    async ({ extension }) => ({
      settings: await client.detail('getSIPAccount', { extension }),
    }),
  );
  register(
    'list_inbound_routes',
    'Inbound routing rules for an explicit trunk index.',
    { trunk_index: number },
    async ({ trunk_index }) =>
      result(await client.list('listInboundRoute', { trunk_index })),
  );
  register(
    'outbound_route_settings',
    'Inspect an outbound route by index, excluding passwords and PIN sets.',
    { route_index: number },
    async ({ route_index }) => ({
      route: await client.detail('getOutboundRoute', {
        outbound_route: route_index,
      }),
    }),
  );
  register(
    'paging_group_settings',
    'Inspect a paging group, including allowed callers.',
    { extension: number },
    async ({ extension }) => ({
      paging: await client.detail('getPaginggroup', { paginggroup: extension }),
    }),
  );
  register(
    'active_calls',
    'Read aggregate counts of bridged and unbridged channels. No caller IDs, numbers or recordings.',
    {},
    async () => {
      const [b, u] = await Promise.all([
        client.list('listBridgedChannels'),
        client.list('listUnBridgedChannels'),
      ]);
      return { bridged: b.length, unbridged: u.length };
    },
  );
  register(
    'call_statistics',
    'Aggregate call counts for a bounded period, no individual call records. Optional CDR permission.',
    { days: z.number().int().min(1).max(31).default(1) },
    async ({ days }) => {
      const end = new Date(),
        start = new Date(end);
      start.setDate(start.getDate() - days);
      return {
        from: ucmTime(start),
        to: ucmTime(end),
        ...(await client.cdrCounts({
          startTime: ucmTime(start),
          endTime: ucmTime(end),
        })),
      };
    },
  );
  register(
    'api_audit',
    'Check which configured inventory endpoints can be queried. Returns counts and failures, not raw configuration.',
    {},
    async () => {
      const operations = [
        ['getSystemStatus', () => client.detail('getSystemStatus')],
        [
          'getSystemGeneralStatus',
          () => client.detail('getSystemGeneralStatus'),
        ],
        ...Object.values(lists).map(([action]) => [
          action,
          () => client.list(action),
        ]),
      ];
      const checks = [];
      for (const [action, fn] of operations) {
        const r = await safe(fn);
        checks.push(
          r.ok
            ? {
                action,
                ok: true,
                count: Array.isArray(r.data) ? r.data.length : null,
              }
            : { action, ok: false, error: r.error },
        );
      }
      return { checks };
    },
  );
  return server;
}
const invoked =
  process.argv[1] && pathToFileURL(await realpath(process.argv[1])).href;
if (invoked === import.meta.url) {
  const client = createClient(),
    server = await createServer({ client });
  const close = () => {
    void client.close().finally(() => process.exit(0));
  };
  process.once('SIGTERM', close);
  process.once('SIGINT', close);
  await server.connect(new StdioServerTransport());
}
