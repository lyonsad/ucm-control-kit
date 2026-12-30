// Based on the MIT-licensed UCM Control Kit client. This transport deliberately
// has no write mode, arbitrary action tool, or HTTP fallback in production.
import { createHash, X509Certificate } from 'node:crypto';
import { Agent, request } from 'node:https';
import { readFileSync } from 'node:fs';

const spec = (key, fields, nested = {}) =>
  Object.freeze({ key, fields: fields.split(' '), nested });
const DEST =
  'destination_type account extension ringgroup queue ivr paginggroup vmgroup voicemail fax directory external_number outbound_rt_index inbound_rt_index trunk_index default_trunk_index match allow strip_prefix prepend';
const ACTIONS = Object.freeze({
  getSystemStatus: spec(
    null,
    'up-time idle-time system-time part-number cpu_usage memory_usage disk_usage',
  ),
  getSystemGeneralStatus: spec(
    null,
    'product-model prog-version base-version boot-version core-version rcvr-version lang-version gswave-version',
  ),
  listAccount: spec(
    'account',
    'extension account_type fullname out_of_service status addr presence_status newmsg newms oldmsg urgmsg urgemsg',
  ),
  getSIPAccount: spec(
    'extension',
    'extension fullname account_type permission out_of_service dnd hasvoicemail call_waiting ring_timeout max_contacts enable_qualify qualifyfreq allow transport encryption media_encryption nat directmedia auto_record enable_ldap enable_webrtc presence_status',
  ),
  listVoIPTrunk: spec(
    'voip_trunk',
    'trunk_index trunk_name description trunk_description trunk_type out_of_service status technology',
  ),
  listAnalogTrunk: spec(
    'analogtrunk',
    'trunk_index trunk_name description trunk_description chans out_of_service trunkmode status',
  ),
  listDigitalTrunk: spec(
    'digital_trunks',
    'trunk_index trunk_name description trunk_type status out_of_service',
  ),
  listTrunkGroup: spec(
    'trunk',
    'group_index group_name trunk_type technology out_of_service users_num ldap_sync_enable',
  ),
  listInboundRoute: spec(
    'inbound_route',
    'inbound_rt_index inbound_rt_name trunk_index did_pattern_match did_pattern_allow out_of_service permission enable_wlist destination_type',
    { members: DEST, did_pattern_match: 'did_pattern_match match allow' },
  ),
  listOutboundRoute: spec(
    'outbound_route',
    'outbound_rt_index outbound_rt_name permission sequence pattern out_of_service default_trunk_index strip prepend enable_wlist',
    { members: DEST, pattern: 'match allow strip_prefix' },
  ),
  getOutboundRoute: spec(
    'outbound_route',
    'outbound_rt_index outbound_rt_name default_trunk_index permission sequence pattern out_of_service strip prepend enable_wlist time_mode members custom_member limitime',
    { members: DEST, pattern: 'match allow strip_prefix' },
  ),
  listRingGroup: spec(
    'ringgroup',
    'extension ringgroup_name strategy members ring_timeout destination_type',
  ),
  listQueue: spec(
    'queue',
    'extension queue_name strategy queue_chairmans static_members dynamic_members members live_chat_mode',
  ),
  listIVR: spec(
    'ivr',
    'extension ivr_name name permission dial_trunk dial_local dial_ringgroup dial_queue dial_paginggroup language',
  ),
  listPaginggroup: spec(
    'paginggroup',
    'extension paginggroup_name paginggroup_type custom_prompt members enable limitime multicast_ip multicast_port',
  ),
  getPaginggroup: spec(
    'paginggroup',
    'extension paginggroup_name paginggroup_type custom_prompt members enable limitime multicast_ip multicast_port number_allowed replace_caller_id',
  ),
  listVoicemailGroup: spec('vmgroup', 'extension vmgroup_name name members'),
  listConference: spec('conference', 'extension conference_name name'),
  listDepartment: spec(
    'local_department_info',
    'department_id department_name parent_id name',
  ),
  listBridgedChannels: spec('channel', 'channel1 channel2 bridge_id state'),
  listUnBridgedChannels: spec('channel', 'channel state'),
  listIPC: spec('ipc', 'name model ip status device_name'),
  listZeroConfig: spec(
    null,
    'mac model ip firmware version status name extension',
  ),
  cdrapi: spec(null, ''),
});
const PARAMS = {
  listInboundRoute: ['trunk_index'],
  getOutboundRoute: ['outbound_route'],
  getSIPAccount: ['extension'],
  getPaginggroup: ['paginggroup'],
  cdrapi: ['format', 'startTime', 'endTime', 'numRecords', 'offset'],
};
const SESSION = new Set(['challenge', 'login', 'logout']);
export const READ_ACTIONS = Object.freeze(Object.keys(ACTIONS));
function hasAction(action) {
  return Object.hasOwn(ACTIONS, action);
}
function statusOf(response) {
  const raw = response?.status;
  return (typeof raw === 'number' ||
    (typeof raw === 'string' && /^-?\d+$/.test(raw))) &&
    Number.isSafeInteger(Number(raw))
    ? Number(raw)
    : null;
}
function primitive(v) {
  return (
    v === null ||
    typeof v === 'boolean' ||
    (typeof v === 'number' && Number.isFinite(v)) ||
    typeof v === 'string'
  );
}
function clean(v) {
  return typeof v === 'string' ? v.slice(0, 4096) : v;
}
export function project(row, descriptor) {
  if (!row || typeof row !== 'object' || Array.isArray(row))
    throw new Error('Invalid UCM object');
  const out = {};
  for (const k of descriptor.fields) {
    if (Object.hasOwn(row, k) && primitive(row[k])) out[k] = clean(row[k]);
    else if (
      Object.hasOwn(row, k) &&
      Array.isArray(row[k]) &&
      row[k].every(primitive)
    )
      out[k] = row[k].slice(0, 1000).map(clean);
  }
  for (const [k, keys] of Object.entries(descriptor.nested)) {
    if (Array.isArray(row[k]))
      out[k] = row[k]
        .slice(0, 1000)
        .map((x) =>
          primitive(x)
            ? clean(x)
            : project(x, { fields: keys.split(' '), nested: {} }),
        );
  }
  return out;
}
const STATUS = {
  '-6': 'session expired',
  '-8': 'session timeout',
  '-37': 'invalid credentials',
  '-47': 'API permission denied',
  '-68': 'login restricted',
};
class ApiError extends Error {
  constructor(action, status) {
    super(
      action +
        ' failed: UCM status ' +
        status +
        (STATUS[status] ? ' (' + STATUS[status] + ')' : ''),
    );
    this.status = status;
  }
}
export class ReadOnlyClient {
  #url;
  #user;
  #password;
  #cookie = null;
  #queue = Promise.resolve();
  #agent;
  #timeout;
  #transport;
  constructor({
    host,
    user,
    password,
    caFile,
    timeoutMs = 8000,
    testTransport,
  } = {}) {
    if (!host || !user || !password)
      throw new Error('Missing UCM host, username or credential');
    this.#url = new URL(host.includes('://') ? host : 'https://' + host);
    if (
      this.#url.protocol !== 'https:' ||
      this.#url.username ||
      this.#url.password ||
      this.#url.search ||
      this.#url.hash
    )
      throw new Error('HTTPS UCM origin required');
    this.#url.pathname = '/api';
    this.#user = user;
    this.#password = password;
    this.#timeout = timeoutMs;
    this.#transport = testTransport;
    // A locally supplied leaf certificate is an explicit trust anchor. Pin the
    // leaf for private-IP UCM certificates without a matching SAN.
    const ca = caFile ? readFileSync(caFile) : null;
    const fingerprint = ca ? new X509Certificate(ca).fingerprint256 : null;
    this.#agent = new Agent({
      keepAlive: true,
      rejectUnauthorized: true,
      ...(ca
        ? {
            ca,
            allowPartialTrustChain: true,
            checkServerIdentity: (_host, cert) =>
              cert.fingerprint256 === fingerprint
                ? undefined
                : new Error('UCM certificate pin mismatch'),
          }
        : {}),
    });
  }
  async #post(action, fields) {
    if (!SESSION.has(action) && !hasAction(action))
      throw new Error('Action not permitted by read-only policy');
    const body = { ...fields, action };
    if (this.#transport) return this.#transport(body);
    const payload = JSON.stringify({ request: body });
    return new Promise((resolve, reject) => {
      const req = request(
        this.#url,
        {
          method: 'POST',
          agent: this.#agent,
          headers: {
            'content-type': 'application/json;charset=UTF-8',
            'content-length': Buffer.byteLength(payload),
          },
          timeout: this.#timeout,
        },
        (res) => {
          let buf = [],
            size = 0;
          if (res.statusCode !== 200) {
            res.resume();
            reject(new Error('UCM returned HTTP ' + res.statusCode));
            return;
          }
          res.on('data', (chunk) => {
            size += chunk.length;
            if (size > 8 * 1024 * 1024) {
              req.destroy(new Error('UCM response exceeds 8 MiB'));
              return;
            }
            buf.push(chunk);
          });
          res.on('error', reject);
          res.on('end', () => {
            try {
              resolve(JSON.parse(Buffer.concat(buf).toString('utf8')));
            } catch {
              reject(new Error('Invalid JSON from UCM'));
            }
          });
        },
      );
      const timer = setTimeout(
        () => req.destroy(new Error('UCM request deadline exceeded')),
        this.#timeout,
      );
      req.on('timeout', () =>
        req.destroy(new Error('UCM connection timed out')),
      );
      req.on('error', reject);
      req.on('close', () => clearTimeout(timer));
      req.end(payload);
    });
  }
  async #login() {
    const ch = await this.#post('challenge', {
      user: this.#user,
      version: '1.0',
    });
    if (statusOf(ch) !== 0 || typeof ch.response?.challenge !== 'string')
      throw new ApiError('challenge', statusOf(ch) ?? 'invalid');
    const token = createHash('md5')
      .update(ch.response.challenge + this.#password)
      .digest('hex');
    const data = await this.#post('login', { user: this.#user, token });
    if (statusOf(data) !== 0 || typeof data.response?.cookie !== 'string')
      throw new ApiError('login', statusOf(data) ?? 'invalid');
    this.#cookie = data.response.cookie;
  }
  #serialize(fn) {
    const next = this.#queue.then(fn, fn);
    this.#queue = next.catch(() => {});
    return next;
  }
  async #query(action, params = {}) {
    if (!hasAction(action))
      throw new Error('Action not permitted by read-only policy: ' + action);
    const allowed = new Set(PARAMS[action] ?? []);
    if (ACTIONS[action].key && action.startsWith('list')) {
      allowed.add('page');
      allowed.add('item_num');
    }
    for (const [k, v] of Object.entries(params))
      if (!allowed.has(k) || !primitive(v))
        throw new Error('Parameter not permitted: ' + k);
    return this.#serialize(async () => {
      if (!this.#cookie) await this.#login();
      let res = await this.#post(action, { ...params, cookie: this.#cookie });
      if ([-6, -8].includes(statusOf(res))) {
        await this.#login();
        res = await this.#post(action, { ...params, cookie: this.#cookie });
      }
      if (
        action === 'cdrapi' &&
        res.status === undefined &&
        Array.isArray(res.cdr_root)
      )
        return res;
      if (statusOf(res) !== 0)
        throw new ApiError(action, statusOf(res) ?? 'invalid');
      if (!res.response || typeof res.response !== 'object')
        throw new Error(action + ' returned invalid response');
      return res.response;
    });
  }
  async detail(action, params = {}) {
    if (!hasAction(action) || !action.startsWith('get'))
      throw new Error('Not a permitted detail action');
    const d = ACTIONS[action],
      res = await this.#query(action, params);
    const raw = d.key ? res[d.key] : res;
    const result = project(raw, d);
    if (action === 'getOutboundRoute') {
      const patterns = project(res, {
        fields: [],
        nested: { pattern: 'match allow strip_prefix outbound_rt_index' },
      });
      if (patterns.pattern) result.pattern = patterns.pattern;
      if (Array.isArray(res.failover_outbound_data)) {
        result.failover_count = res.failover_outbound_data.length;
        result.failover = project(res, {
          fields: [],
          nested: {
            failover_outbound_data:
              'trunk_index failover_trunk_index default_trunk_index trunk_name strip prepend failover_strip failover_prepend sequence',
          },
        }).failover_outbound_data;
      }
      result.password_configured = Boolean(raw.password);
      result.pin_set_configured = Boolean(
        raw.pin_sets_id && raw.pin_sets_id !== '0',
      );
    }
    return result;
  }
  async list(action, params = {}) {
    if (!hasAction(action) || !action.startsWith('list'))
      throw new Error('Not a permitted list action');
    const d = ACTIONS[action],
      out = [];
    for (let p = 1; p <= 100; p++) {
      const res = await this.#query(action, {
        ...params,
        ...(p === 1 ? {} : { page: String(p) }),
      });
      const arr = d.key ? res[d.key] : Object.values(res).find(Array.isArray);
      if (!Array.isArray(arr))
        throw new Error(action + ' returned no recognized list');
      out.push(...arr.map((r) => project(r, d)));
      const pages = Number(res.total_page ?? 1);
      if (!Number.isInteger(pages) || pages < 0 || pages > 100)
        throw new Error(action + ' invalid pagination');
      if (p >= pages) return out;
      if (!arr.length) throw new Error(action + ' incomplete pagination');
    }
    throw new Error(action + ' pagination limit exceeded');
  }
  async cdrCounts({ startTime, endTime }) {
    // Only aggregate counts; never return call records, caller IDs or phone numbers.
    const totals = {
      calls: 0,
      answered: 0,
      missed: 0,
      busy: 0,
      failed: 0,
      talkSeconds: 0,
    };
    for (let offset = 0; offset < 10000; offset += 500) {
      const res = await this.#query('cdrapi', {
        format: 'json',
        startTime,
        endTime,
        numRecords: '500',
        offset: String(offset),
      });
      const rows = res.cdr_root ?? res.cdr;
      if (!Array.isArray(rows)) throw new Error('cdrapi returned invalid list');
      for (const item of rows) {
        const r = item.main_cdr ?? item;
        totals.calls++;
        const d = String(r.disposition ?? '').toUpperCase();
        if (d === 'ANSWERED') totals.answered++;
        else if (d === 'BUSY') totals.busy++;
        else if (d === 'FAILED') totals.failed++;
        else totals.missed++;
        const sec = Number(r.billsec);
        if (Number.isFinite(sec) && sec >= 0) totals.talkSeconds += sec;
      }
      if (rows.length < 500) return { ...totals, truncated: false };
    }
    return { ...totals, truncated: true };
  }
  async close() {
    await this.#serialize(async () => {
      if (this.#cookie)
        await this.#post('logout', { cookie: this.#cookie }).catch(() => {});
      this.#cookie = null;
      this.#agent.destroy();
    });
  }
}
export function createClient(env = process.env) {
  // Explicitly ignore UCM_ALLOW_WRITES, UCM_DRY_RUN and NODE_TLS_REJECT_UNAUTHORIZED.
  return new ReadOnlyClient({
    host: env.UCM_HOST,
    user: env.UCM_USER,
    password: env.UCM_PASSWORD,
    caFile: env.UCM_CA_FILE,
  });
}
