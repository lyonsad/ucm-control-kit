# Read-only Grandstream UCM MCP (fork)

This branch replaces the MCP entry point only. The original CLI and voice-console
packages remain upstream reference implementations; they are not installed as
MCP tools or started by the read-only MCP. No raw API request, test call, paging,
recording download, SIP registration, transfer, edit, reboot, or apply action is
exposed. The MCP does not depend on SNMP, AMI, or the UCM web UI.

The read-only transport is separately implemented from the upstream
challenge-response HTTPS client, with a closed action allowlist, fixed per-action
parameters, TLS verification, deadline and size limits, serialized requests,
bounded pagination, and allowlisted output fields. Unknown or unsupported actions
fail closed. The server ignores write-enabling environment flags. CDR is optional;
only aggregate counts are returned. Extension, routing, paging, and trunk
inventories omit sensitive secret/PIN fields even when the PBX returns them.
Inventory metadata is still private: do not publish real results.

## Configure

1. In the UCM under Integrations > API Configuration > HTTPS API Settings (New),
   create a dedicated account. Permit only inventory/query operations your firmware
   supports from the following list. Do not grant the whole API, call control, or
   write privileges. Restrict the user to the MCP host's address.
2. Permit that address to reach the PBX's HTTPS API port (8089 by default) only.
3. Obtain and verify the PBX's TLS certificate. When the appliance uses a private
   self-signed certificate, save its leaf certificate locally and set
   `UCM_CA_FILE` to that file. The client validates and pins that leaf; certificate
   rotation requires a deliberate replacement. Without this file standard TLS
   certificate validation applies.
4. Install locked dependencies with `corepack pnpm install --frozen-lockfile`.
5. Add a local stdio MCP named `ucm_readonly` with command `node` and argument
   `/path/to/ucm-control-kit/packages/mcp/src/server.js`. Set the environment
   variables `UCM_HOST` (HTTPS origin), `UCM_USER`, and `UCM_CA_FILE` if needed.
   Supply `UCM_PASSWORD` only to the child process via a local secret store, never
   in chat, source, git, or an MCP configuration file. On macOS a local launch
   script can read a dedicated generic-password item from Keychain.

## API permissions and coverage

Core:
`getSystemStatus`, `getSystemGeneralStatus`, `listAccount`,
`listVoIPTrunk`, `listAnalogTrunk`, `listBridgedChannels`,
`listUnBridgedChannels`.

Configuration inventory (grant as supported):
`listInboundRoute`, `listOutboundRoute`, `getOutboundRoute`,
`listPaginggroup`, `getPaginggroup`, `listQueue`, `listIVR`,
`listRingGroup`, `listTrunkGroup`, `listVoicemailGroup`, `listConference`,
`listDepartment`, `listIPC`, `listZeroConfig`, `listDigitalTrunk`.

Optional: `getSIPAccount` for allowlisted SIP settings; `cdrapi` for aggregate call
counts. Both can return sensitive data at the PBX API boundary, so leave these
permissions off unless needed. Summary counts do not equate unknown state with
offline; API-returned firmware and health are reported, metrics omitted by the
API remain unavailable. Not every API action exists on every UCM firmware.
`api_audit` checks supported inventory operations and reports permission errors
without disclosing records. No unsupported endpoint is claimed to work.

Reference: https://documentation.grandstream.com/knowledge-base/https-api/

## Verify

Run `corepack pnpm --filter @ucm-control-kit/mcp test`.
The synthetic suite checks tool registration, action/parameter enforcement,
field projection, permissions, and aggregate call data. Real acceptance requires
a dedicated account, validated certificate, and read-only tool calls to the live
PBX. Never test write actions against actual equipment.

### Hardware verification

Read-only stdio queries were verified against UCM6301 firmware 1.0.35.20:
system information, extensions and SIP settings, analog/SIP trunk inventories,
trunk groups, inbound and outbound routes and outbound route details, queues,
IVRs, paging group inventory/details, departments, IPC and Zero Config
inventories, active channel counts, and aggregate CDR statistics. The device
returned API permission-denied for digital trunks, ring groups, voicemail groups
and conference lists under the restricted account; these are not verified.
No household records, IPs, screenshots, or credentials are included.
