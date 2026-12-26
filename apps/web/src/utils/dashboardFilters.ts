import {
  DEFAULT_ALWAYS_FREE_QUOTA,
  isRfc1918Ipv4,
  isTailscaleIpv4,
  mergeOciRegionCatalog,
  type AccountUsageReport,
  type OracleFreeTierQuota,
  type VpsInstance,
  type VpsLifecycleState,
  type VpsOsType,
} from '@dktx/shared';

export type InstanceOsFilter = 'all' | VpsOsType;
export type InstanceStateFilter = 'all' | VpsLifecycleState;
export type InstanceHnmoFilter = 'all' | 'hnmo_linked' | 'non_hnmo';
export type InstanceSortKey = 'state' | 'name' | 'cpu' | 'memory' | 'account';
export type QuotaSeverity = 'normal' | 'warning' | 'critical' | 'exceeded';
export type QuotaPresetId = 'current_oci' | 'legacy_oci';

export interface InstanceFilterCriteria {
  search?: string;
  oracleAccountId?: string;
  osType?: InstanceOsFilter;
  lifecycleState?: InstanceStateFilter;
  hnmo?: InstanceHnmoFilter;
  atIdleRiskOnly?: boolean;
}

export interface QuotaMetricSummary {
  key:
    | 'ampereOcpuHours'
    | 'ampereGbHours'
    | 'amdMicroCount'
    | 'blockStorageGb'
    | 'volumeBackupsCount'
    | 'outboundEgressTb';
  label: string;
  used: number;
  limit: number;
  unit: string;
  /** Raw usage percentage rounded to 1 decimal place (may exceed 100 when over cap). */
  percent: number;
  /** Clamped 0..100 percentage for SVG/CSS progress bars. */
  barPercent: number;
  severity: QuotaSeverity;
}

export interface FleetTotals {
  total: number;
  running: number;
  stopped: number;
  unhealthy: number;
  linux: number;
  windows: number;
  hnmoLinked: number;
  atIdleRisk: number;
}

export const COMMON_OCI_REGIONS: readonly string[] = mergeOciRegionCatalog().map(
  (entry) => entry.id,
);

const STATE_SORT_PRIORITY: Record<VpsLifecycleState, number> = {
  RUNNING: 1,
  STARTING: 2,
  STOPPING: 3,
  PROVISIONING: 4,
  STOPPED: 5,
  TERMINATING: 6,
  TERMINATED: 7,
  UNKNOWN: 8,
};

/**
 * Filters a multi-account VPS fleet by search query, Oracle account, OS, lifecycle state,
 * HNMO host link status, and idle reclamation risk flag.
 */
export function filterInstances(
  instances: readonly VpsInstance[],
  criteria: InstanceFilterCriteria,
): VpsInstance[] {
  const query = criteria.search?.trim().toLowerCase() ?? '';
  const accountId = criteria.oracleAccountId && criteria.oracleAccountId !== 'all'
    ? criteria.oracleAccountId
    : null;
  const osType = criteria.osType && criteria.osType !== 'all' ? criteria.osType : null;
  const state =
    criteria.lifecycleState && criteria.lifecycleState !== 'all'
      ? criteria.lifecycleState
      : null;
  const hnmo = criteria.hnmo ?? 'all';

  return instances.filter((inst) => {
    if (accountId && inst.oracleAccountId !== accountId) {
      return false;
    }
    if (osType && inst.osType !== osType) {
      return false;
    }
    if (state && inst.lifecycleState !== state) {
      return false;
    }
    if (hnmo === 'hnmo_linked' && !inst.hnmoLinked) {
      return false;
    }
    if (hnmo === 'non_hnmo' && inst.hnmoLinked) {
      return false;
    }
    if (criteria.atIdleRiskOnly && !inst.idleRisk?.atRisk) {
      return false;
    }
    if (query) {
      const haystacks = [
        inst.displayName,
        inst.accountLabel,
        inst.shape,
        inst.region,
        inst.compartmentName,
        inst.osName,
        inst.tailscaleIp,
        inst.tailscaleHostname,
        inst.privateIp,
        inst.publicIp,
        inst.ociInstanceId,
      ];
      const matched = haystacks.some((item) => item && item.toLowerCase().includes(query));
      if (!matched) {
        return false;
      }
    }
    return true;
  });
}

/**
 * Returns a sorted copy of the instance list for consistent multi-account fleet display.
 */
export function sortInstances(
  instances: readonly VpsInstance[],
  sortBy: InstanceSortKey = 'state',
): VpsInstance[] {
  const copy = [...instances];
  copy.sort((a, b) => {
    if (sortBy === 'cpu') {
      return (b.latestMetric?.cpuPercent ?? -1) - (a.latestMetric?.cpuPercent ?? -1);
    }
    if (sortBy === 'memory') {
      return (b.latestMetric?.memoryPercent ?? -1) - (a.latestMetric?.memoryPercent ?? -1);
    }
    if (sortBy === 'account') {
      const accCmp = a.accountLabel.localeCompare(b.accountLabel);
      if (accCmp !== 0) return accCmp;
      return a.displayName.localeCompare(b.displayName);
    }
    if (sortBy === 'name') {
      return a.displayName.localeCompare(b.displayName);
    }
    const prioCmp = STATE_SORT_PRIORITY[a.lifecycleState] - STATE_SORT_PRIORITY[b.lifecycleState];
    if (prioCmp !== 0) return prioCmp;
    return a.displayName.localeCompare(b.displayName);
  });
  return copy;
}

/**
 * Calculates quota usage percentage rounded to 1 decimal place.
 */
export function computeQuotaPercent(used: number, limit: number): number {
  if (!Number.isFinite(used) || used <= 0) {
    return 0;
  }
  if (!Number.isFinite(limit) || limit <= 0) {
    return 100;
  }
  return Math.round((used / limit) * 1000) / 10;
}

/**
 * Maps a percentage value into a visual warning severity tier.
 */
export function getQuotaSeverity(percent: number, warningThreshold = 80): QuotaSeverity {
  if (!Number.isFinite(percent) || percent < warningThreshold) {
    return 'normal';
  }
  if (percent >= 100) {
    return 'exceeded';
  }
  if (percent >= 95) {
    return 'critical';
  }
  return 'warning';
}

/**
 * Converts outbound egress from GB to TB (binary 1024 GiB/TiB scale) rounded to 2 decimals.
 */
export function gbToTb(gb: number): number {
  if (!Number.isFinite(gb) || gb <= 0) {
    return 0;
  }
  return Math.round((gb / 1024) * 100) / 100;
}

function makeQuotaMetric(
  key: QuotaMetricSummary['key'],
  label: string,
  used: number,
  limit: number,
  unit: string,
  warningThreshold: number,
): QuotaMetricSummary {
  const safeUsed = Number.isFinite(used) && used > 0 ? Math.round(used * 100) / 100 : 0;
  const safeLimit = Number.isFinite(limit) && limit >= 0 ? limit : 0;
  const percent = computeQuotaPercent(safeUsed, safeLimit);
  return {
    key,
    label,
    used: safeUsed,
    limit: safeLimit,
    unit,
    percent,
    barPercent: Math.min(100, Math.max(0, percent)),
    severity: getQuotaSeverity(percent, warningThreshold),
  };
}

/**
 * Builds the 6 OCI Always Free quota progress meters for a single Oracle account usage report.
 */
export function buildAccountQuotaMetrics(
  usage: AccountUsageReport,
  warningThreshold = 80,
): QuotaMetricSummary[] {
  const q = usage.quota;
  return [
    makeQuotaMetric(
      'ampereOcpuHours',
      'Ampere A1 OCPU Hours',
      usage.ampereOcpuHoursUsed,
      q.ampereOcpuHoursLimit,
      'OCPU hrs',
      warningThreshold,
    ),
    makeQuotaMetric(
      'ampereGbHours',
      'Ampere A1 Memory Hours',
      usage.ampereGbHoursUsed,
      q.ampereGbHoursLimit,
      'GB hrs',
      warningThreshold,
    ),
    makeQuotaMetric(
      'amdMicroCount',
      'AMD E2.1.Micro VMs',
      usage.amdMicroCountUsed,
      q.amdMicroCountLimit,
      'VMs',
      warningThreshold,
    ),
    makeQuotaMetric(
      'blockStorageGb',
      'Boot + Block Storage',
      usage.blockStorageGbUsed,
      q.blockStorageGbLimit,
      'GB',
      warningThreshold,
    ),
    makeQuotaMetric(
      'volumeBackupsCount',
      'Volume Backups',
      usage.volumeBackupsCountUsed,
      q.volumeBackupsCountLimit,
      'backups',
      warningThreshold,
    ),
    makeQuotaMetric(
      'outboundEgressTb',
      'Outbound Egress',
      gbToTb(usage.outboundEgressGbUsed),
      q.outboundEgressTbLimit,
      'TB',
      warningThreshold,
    ),
  ];
}

/**
 * Returns standard OCI Always Free quota presets: current (1500/9000) or legacy (3000/18000).
 */
export function getQuotaPreset(preset: QuotaPresetId): OracleFreeTierQuota {
  if (preset === 'legacy_oci') {
    return {
      ...DEFAULT_ALWAYS_FREE_QUOTA,
      ampereOcpuHoursLimit: 3000,
      ampereGbHoursLimit: 18000,
    };
  }
  return { ...DEFAULT_ALWAYS_FREE_QUOTA };
}

/**
 * Picks the preferred private management IP for display (Tailscale mesh first, then RFC1918, then public).
 */
export function getBestManagementIp(instance: VpsInstance): {
  ip: string | null;
  kind: 'tailscale' | 'private' | 'public' | 'none';
} {
  if (instance.tailscaleIp && isTailscaleIpv4(instance.tailscaleIp)) {
    return { ip: instance.tailscaleIp, kind: 'tailscale' };
  }
  if (instance.tailscaleIp) {
    return { ip: instance.tailscaleIp, kind: 'tailscale' };
  }
  if (instance.privateIp && isRfc1918Ipv4(instance.privateIp)) {
    return { ip: instance.privateIp, kind: 'private' };
  }
  if (instance.privateIp) {
    return { ip: instance.privateIp, kind: 'private' };
  }
  if (instance.publicIp) {
    return { ip: instance.publicIp, kind: 'public' };
  }
  return { ip: null, kind: 'none' };
}

/**
 * Computes fleet counts across all instances or a filtered subset.
 */
export function computeFleetTotals(instances: readonly VpsInstance[]): FleetTotals {
  let running = 0;
  let stopped = 0;
  let unhealthy = 0;
  let linux = 0;
  let windows = 0;
  let hnmoLinked = 0;
  let atIdleRisk = 0;

  for (const inst of instances) {
    if (inst.lifecycleState === 'RUNNING') {
      running += 1;
    } else if (inst.lifecycleState === 'STOPPED') {
      stopped += 1;
    } else if (inst.lifecycleState === 'UNKNOWN' || inst.lifecycleState === 'TERMINATING') {
      unhealthy += 1;
    }
    if (inst.osType === 'linux') linux += 1;
    if (inst.osType === 'windows') windows += 1;
    if (inst.hnmoLinked) hnmoLinked += 1;
    if (inst.idleRisk?.atRisk) atIdleRisk += 1;
  }

  return {
    total: instances.length,
    running,
    stopped,
    unhealthy,
    linux,
    windows,
    hnmoLinked,
    atIdleRisk,
  };
}

export function formatCurrency(amount: number | null | undefined, currency = 'USD'): string {
  if (amount === null || amount === undefined || !Number.isFinite(amount)) {
    return '—';
  }
  try {
    return new Intl.NumberFormat('en-US', {
      style: 'currency',
      currency: currency || 'USD',
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    }).format(amount);
  } catch {
    return `$${amount.toFixed(2)}`;
  }
}

export function formatPercent(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return '—';
  }
  return `${value.toFixed(1)}%`;
}

export function formatBytesPerSec(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value) || value < 0) {
    return '—';
  }
  if (value < 1024) return `${Math.round(value)} B/s`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB/s`;
  if (value < 1024 * 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(2)} MB/s`;
  return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB/s`;
}

export function formatShortTimestamp(
  iso: string | null | undefined,
  lang: 'vi' | 'en' = 'en',
): string {
  if (!iso) return lang === 'vi' ? 'Chưa có' : 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  if (lang === 'vi') {
    const dd = String(date.getDate()).padStart(2, '0');
    const mm = String(date.getMonth() + 1).padStart(2, '0');
    const hh = String(date.getHours()).padStart(2, '0');
    const min = String(date.getMinutes()).padStart(2, '0');
    return `${dd}/${mm}, ${hh}:${min}`;
  }
  return date.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Generates minimum-privilege OCI IAM policy statements for Read-Only monitoring
 * and optional Phase 2 Operator power/backup actions.
 */
export function buildOciIamPolicySnippets(groupName = 'dktx-control-plane'): {
  readOnly: string;
  operator: string;
} {
  const safeGroup = groupName.trim() || 'dktx-control-plane';
  const readOnly = [
    `Allow group ${safeGroup} to inspect compartments in tenancy`,
    `Allow group ${safeGroup} to read instances in tenancy`,
    `Allow group ${safeGroup} to read vnic-attachments in tenancy`,
    `Allow group ${safeGroup} to read vnics in tenancy`,
    `Allow group ${safeGroup} to read private-ips in tenancy`,
    `Allow group ${safeGroup} to read public-ips in tenancy`,
    `Allow group ${safeGroup} to read volumes in tenancy`,
    `Allow group ${safeGroup} to read boot-volume-attachments in tenancy`,
    `Allow group ${safeGroup} to read volume-backups in tenancy`,
    `Allow group ${safeGroup} to read metrics in tenancy`,
    `Allow group ${safeGroup} to read usage-reports in tenancy`,
    `Allow group ${safeGroup} to read usage-budgets in tenancy`,
  ].join('\n');

  const operator = [
    readOnly,
    `# Phase 2 Operator actions (optional, enable only when ready for remote power/backup):`,
    `Allow group ${safeGroup} to manage instance-family in tenancy where any {request.permission='INSTANCE_POWER_ACTIONS', request.permission='INSTANCE_UPDATE'}`,
    `Allow group ${safeGroup} to manage volume-backups in tenancy`,
  ].join('\n');

  return { readOnly, operator };
}

export interface BillableCostSummary {
  isFree: boolean;
  label: string;
  headline: string;
  reason: string | null;
}

/**
 * Labels tracked monthly cost as charges outside Always Free (with a one-line
 * reason derived from the fleet) and shows "$0 – trong gói miễn phí" when free.
 */
export function buildBillableCostSummary(
  input: {
    combinedMonthlyCostUsd: number;
    currency: string;
    instances: readonly Pick<
      VpsInstance,
      'osType' | 'windowsLicenseNotice' | 'isAlwaysFreeCandidate'
    >[];
    accountUsages?: readonly AccountUsageReport[];
  },
  lang: 'vi' | 'en',
): BillableCostSummary {
  const vi = lang === 'vi';
  const totalCost = Number.isFinite(input.combinedMonthlyCostUsd)
    ? input.combinedMonthlyCostUsd
    : 0;
  const currency = input.currency || 'USD';
  const label = vi
    ? 'Chi phí ngoài gói miễn phí tháng này'
    : 'Cost outside Free Tier (this month)';

  if (totalCost <= 0.01) {
    return {
      isFree: true,
      label,
      headline: vi ? '$0 – trong gói miễn phí' : '$0 – within Free Tier',
      reason: null,
    };
  }

  const hasWindowsLicense = input.instances.some(
    (inst) => Boolean(inst.windowsLicenseNotice) || inst.osType === 'windows',
  );
  const hasPaidShape = input.instances.some(
    (inst) => !inst.isAlwaysFreeCandidate && !inst.windowsLicenseNotice && inst.osType !== 'windows',
  );
  const quotaExceeded = (input.accountUsages ?? []).some((u) =>
    buildAccountQuotaMetrics(u).some((m) => m.severity === 'exceeded'),
  );

  let reason: string;
  if (hasWindowsLicense && (hasPaidShape || quotaExceeded)) {
    reason = vi
      ? 'Bản quyền Windows & tài nguyên ngoài gói miễn phí'
      : 'Windows license & usage outside Free Tier';
  } else if (hasWindowsLicense) {
    reason = vi
      ? 'Bản quyền Windows không nằm trong gói miễn phí'
      : 'Windows OS license is outside Always Free';
  } else if (quotaExceeded) {
    reason = vi
      ? 'Vượt hạn mức tài nguyên Gói Miễn phí'
      : 'Usage exceeded Always Free quota';
  } else {
    reason = vi
      ? 'Máy hoặc tài nguyên ngoài Gói Miễn phí'
      : 'Paid machine shape or non-free add-ons';
  }

  return {
    isFree: false,
    label,
    headline: `⚠ ${formatCurrency(totalCost, currency)}`,
    reason,
  };
}
