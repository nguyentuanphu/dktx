import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_ALWAYS_FREE_QUOTA,
  type AccountUsageReport,
  type VpsInstance,
} from '@dktx/shared';
import {
  buildAccountQuotaMetrics,
  buildOciIamPolicySnippets,
  computeFleetTotals,
  computeQuotaPercent,
  filterInstances,
  formatBytesPerSec,
  formatCurrency,
  formatPercent,
  gbToTb,
  getBestManagementIp,
  getQuotaPreset,
  getQuotaSeverity,
  sortInstances,
} from '../src/utils/dashboardFilters.js';

function makeInstance(overrides: Partial<VpsInstance> = {}): VpsInstance {
  return {
    id: 'inst-1',
    oracleAccountId: 'acc-linux',
    accountLabel: 'Personal Linux',
    compartmentId: 'comp-root',
    compartmentName: 'root',
    region: 'ap-singapore-1',
    ociInstanceId: 'mock-oci-instance-1',
    displayName: 'app-arm-01',
    shape: 'VM.Standard.A1.Flex',
    ocpus: 4,
    memoryGb: 24,
    osType: 'linux',
    osName: 'Oracle Linux 9',
    lifecycleState: 'RUNNING',
    tailscaleIp: '100.64.0.10',
    tailscaleHostname: 'app-arm-01.tailnet.ts.net',
    tailscaleNodeId: null,
    privateIp: '10.0.0.10',
    publicIp: '198.51.100.10',
    sshPort: 22,
    sshUsername: 'opc',
    rdpPort: 3389,
    rdpUsername: 'Administrator',
    isAlwaysFreeCandidate: true,
    windowsLicenseNotice: null,
    tlsCheckUrl: null,
    tlsCertExpiresAt: null,
    hnmoLinked: false,
    lastSeenAt: '2026-01-01T00:00:00.000Z',
    latestMetric: {
      timestampUtc: '2026-01-01T00:00:00.000Z',
      cpuPercent: 22.5,
      memoryPercent: 48.0,
      diskUsedPercent: 35.0,
      diskReadBytesPerSec: 1024,
      diskWriteBytesPerSec: 2048,
      netInBytesPerSec: 4096,
      netOutBytesPerSec: 8192,
      uptimeSeconds: 86400,
    },
    volumes: [],
    idleRisk: null,
    ...overrides,
  };
}

const SAMPLE_FLEET: VpsInstance[] = [
  makeInstance({
    id: 'inst-1',
    oracleAccountId: 'acc-linux',
    accountLabel: 'Personal Linux',
    displayName: 'edge-arm-01',
    shape: 'VM.Standard.A1.Flex',
    osType: 'linux',
    lifecycleState: 'RUNNING',
    tailscaleIp: '100.64.0.11',
    hnmoLinked: false,
    latestMetric: {
      timestampUtc: '2026-01-01T00:00:00.000Z',
      cpuPercent: 18,
      memoryPercent: 40,
      diskUsedPercent: 30,
      diskReadBytesPerSec: 0,
      diskWriteBytesPerSec: 0,
      netInBytesPerSec: 1000,
      netOutBytesPerSec: 2000,
      uptimeSeconds: 3600,
    },
  }),
  makeInstance({
    id: 'inst-2',
    oracleAccountId: 'acc-win',
    accountLabel: 'Work Windows',
    displayName: 'hnmo-realm-win',
    shape: 'VM.Standard.E4.Flex',
    osType: 'windows',
    osName: 'Windows Server 2022',
    lifecycleState: 'RUNNING',
    tailscaleIp: '100.64.0.22',
    privateIp: '10.0.1.22',
    publicIp: '198.51.100.22',
    isAlwaysFreeCandidate: false,
    windowsLicenseNotice: 'Windows Server licensing billed per OCPU.',
    hnmoLinked: true,
    latestMetric: {
      timestampUtc: '2026-01-01T00:00:00.000Z',
      cpuPercent: 64,
      memoryPercent: 72,
      diskUsedPercent: 58,
      diskReadBytesPerSec: 5000,
      diskWriteBytesPerSec: 7000,
      netInBytesPerSec: 25000,
      netOutBytesPerSec: 40000,
      uptimeSeconds: 90000,
    },
  }),
  makeInstance({
    id: 'inst-3',
    oracleAccountId: 'acc-linux',
    accountLabel: 'Personal Linux',
    displayName: 'idle-micro-02',
    shape: 'VM.Standard.E2.1.Micro',
    ocpus: 1,
    memoryGb: 1,
    osType: 'linux',
    lifecycleState: 'STOPPED',
    tailscaleIp: null,
    privateIp: '10.0.0.30',
    publicIp: null,
    hnmoLinked: false,
    latestMetric: null,
    idleRisk: {
      atRisk: true,
      cpuP95_7d: 2.1,
      memoryP95_7d: 10.4,
      networkUtilP95_7d: 0.5,
      reason: '7-day CPU/Mem/Net P95 below Oracle 20% Always Free idle reclamation threshold.',
    },
  }),
];

test('filterInstances filters across account, OS, state, HNMO, idle risk, and search', () => {
  assert.equal(filterInstances(SAMPLE_FLEET, {}).length, 3);

  const accFiltered = filterInstances(SAMPLE_FLEET, { oracleAccountId: 'acc-linux' });
  assert.deepEqual(
    accFiltered.map((i) => i.id),
    ['inst-1', 'inst-3'],
  );

  const winHnmo = filterInstances(SAMPLE_FLEET, {
    osType: 'windows',
    hnmo: 'hnmo_linked',
    lifecycleState: 'RUNNING',
  });
  assert.deepEqual(
    winHnmo.map((i) => i.id),
    ['inst-2'],
  );

  const idleOnly = filterInstances(SAMPLE_FLEET, { atIdleRiskOnly: true });
  assert.deepEqual(
    idleOnly.map((i) => i.id),
    ['inst-3'],
  );

  const ipSearch = filterInstances(SAMPLE_FLEET, { search: '100.64.0.22' });
  assert.deepEqual(
    ipSearch.map((i) => i.id),
    ['inst-2'],
  );

  const shapeSearch = filterInstances(SAMPLE_FLEET, { search: 'e2.1.micro' });
  assert.deepEqual(
    shapeSearch.map((i) => i.id),
    ['inst-3'],
  );
});

test('sortInstances orders by state, cpu, and account cleanly', () => {
  const byState = sortInstances(SAMPLE_FLEET, 'state');
  assert.equal(byState[0].id, 'inst-1');
  assert.equal(byState[1].id, 'inst-2');
  assert.equal(byState[2].id, 'inst-3');

  const byCpu = sortInstances(SAMPLE_FLEET, 'cpu');
  assert.deepEqual(
    byCpu.map((i) => i.id),
    ['inst-2', 'inst-1', 'inst-3'],
  );

  const byAccount = sortInstances(SAMPLE_FLEET, 'account');
  assert.deepEqual(
    byAccount.map((i) => i.accountLabel),
    ['Personal Linux', 'Personal Linux', 'Work Windows'],
  );
});

test('computeQuotaPercent and getQuotaSeverity handle thresholds and edge cases', () => {
  assert.equal(computeQuotaPercent(0, 1500), 0);
  assert.equal(computeQuotaPercent(-5, 1500), 0);
  assert.equal(computeQuotaPercent(100, 0), 100);
  assert.equal(computeQuotaPercent(1200, 1500), 80);
  assert.equal(computeQuotaPercent(1650, 1500), 110);

  assert.equal(getQuotaSeverity(50), 'normal');
  assert.equal(getQuotaSeverity(80), 'warning');
  assert.equal(getQuotaSeverity(95), 'critical');
  assert.equal(getQuotaSeverity(102), 'exceeded');
});

test('buildAccountQuotaMetrics computes all 6 Always Free meters including TB egress conversion', () => {
  const usage: AccountUsageReport = {
    accountId: 'acc-linux',
    accountLabel: 'Personal Linux',
    periodStart: '2026-01-01T00:00:00.000Z',
    periodEnd: '2026-01-31T23:59:59.000Z',
    totalCostUsd: 0,
    forecastMonthEndUsd: 0,
    currency: 'USD',
    ampereOcpuHoursUsed: 1200,
    ampereGbHoursUsed: 8600,
    amdMicroCountUsed: 2,
    blockStorageGbUsed: 150,
    volumeBackupsCountUsed: 4,
    outboundEgressGbUsed: 5120,
    quota: DEFAULT_ALWAYS_FREE_QUOTA,
    usageSource: 'estimated_from_inventory',
  };

  assert.equal(gbToTb(5120), 5);
  assert.equal(gbToTb(10240), 10);

  const metrics = buildAccountQuotaMetrics(usage);
  assert.equal(metrics.length, 6);

  const byKey = new Map(metrics.map((m) => [m.key, m]));
  assert.equal(byKey.get('ampereOcpuHours')?.percent, 80);
  assert.equal(byKey.get('ampereOcpuHours')?.severity, 'warning');
  assert.equal(byKey.get('ampereGbHours')?.severity, 'critical');
  assert.equal(byKey.get('amdMicroCount')?.severity, 'exceeded');
  assert.equal(byKey.get('amdMicroCount')?.barPercent, 100);
  assert.equal(byKey.get('blockStorageGb')?.percent, 75);
  assert.equal(byKey.get('blockStorageGb')?.severity, 'normal');
  assert.equal(byKey.get('volumeBackupsCount')?.percent, 80);
  assert.equal(byKey.get('outboundEgressTb')?.used, 5);
  assert.equal(byKey.get('outboundEgressTb')?.percent, 50);

  const legacy = getQuotaPreset('legacy_oci');
  assert.equal(legacy.ampereOcpuHoursLimit, 3000);
  assert.equal(legacy.ampereGbHoursLimit, 18000);

  const current = getQuotaPreset('current_oci');
  assert.equal(current.ampereOcpuHoursLimit, 1500);
  assert.equal(current.ampereGbHoursLimit, 9000);
});

test('getBestManagementIp prefers Tailscale, then RFC1918 private, then public', () => {
  assert.deepEqual(getBestManagementIp(SAMPLE_FLEET[0]), {
    ip: '100.64.0.11',
    kind: 'tailscale',
  });
  assert.deepEqual(getBestManagementIp(SAMPLE_FLEET[2]), {
    ip: '10.0.0.30',
    kind: 'private',
  });
  const publicOnly = makeInstance({
    tailscaleIp: null,
    privateIp: null,
    publicIp: '198.51.100.50',
  });
  assert.deepEqual(getBestManagementIp(publicOnly), {
    ip: '198.51.100.50',
    kind: 'public',
  });
  const none = makeInstance({
    tailscaleIp: null,
    privateIp: null,
    publicIp: null,
  });
  assert.deepEqual(getBestManagementIp(none), { ip: null, kind: 'none' });
});

test('computeFleetTotals and formatters summarize fleet and numbers cleanly', () => {
  const totals = computeFleetTotals(SAMPLE_FLEET);
  assert.deepEqual(totals, {
    total: 3,
    running: 2,
    stopped: 1,
    unhealthy: 0,
    linux: 2,
    windows: 1,
    hnmoLinked: 1,
    atIdleRisk: 1,
  });

  assert.equal(formatCurrency(12.5, 'USD'), '$12.50');
  assert.equal(formatCurrency(null), '—');
  assert.equal(formatPercent(42.36), '42.4%');
  assert.equal(formatPercent(null), '—');
  assert.equal(formatBytesPerSec(512), '512 B/s');
  assert.equal(formatBytesPerSec(2048), '2.0 KB/s');
  assert.equal(formatBytesPerSec(2 * 1024 * 1024), '2.00 MB/s');

  const policies = buildOciIamPolicySnippets('dktx-readers');
  assert.match(policies.readOnly, /Allow group dktx-readers to read instances in tenancy/);
  assert.doesNotMatch(policies.readOnly, /INSTANCE_POWER_ACTIONS/);
  assert.match(policies.operator, /INSTANCE_POWER_ACTIONS/);
});
