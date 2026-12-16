import {
  DEFAULT_ALERT_RULES,
  type AccountUsageReport,
  type IdleReclamationRisk,
  type InstanceMetricPoint,
} from '@dktx/shared';

const MS_PER_HOUR = 3_600_000;
const MS_PER_DAY = 86_400_000;
const MIN_CONTIGUOUS_7D_SPAN_MS = 6 * MS_PER_DAY;
const MAX_SAMPLE_GAP_MS = 36 * MS_PER_HOUR;
const GB_PER_TB = 1000;

// OCI Always Free VM shape network link caps in bytes/sec:
// - VM.Standard.E2.1.Micro: 0.48 Gbps = 60,000,000 B/s
// - VM.Standard.A1.Flex: 1 Gbps per OCPU baseline = 125,000,000 B/s
const E2_MICRO_MAX_BYTES_PER_SEC = (480_000_000) / 8;
const A1_BASELINE_MAX_BYTES_PER_SEC = (1_000_000_000) / 8;

export interface FreeTierEvaluation {
  accountId: string;
  a1OcpuPct: number;
  a1GbPct: number;
  amdMicroPct: number;
  storagePct: number;
  backupsPct: number;
  egressPct: number;
  warnings: string[];
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function calcQuotaPct(used: number, limit: number): number {
  if (!Number.isFinite(used) || used <= 0) return 0;
  if (!Number.isFinite(limit) || limit <= 0) return 100;
  return round2((used / limit) * 100);
}

function checkQuotaWarning(
  warnings: string[],
  accountLabel: string,
  metricLabel: string,
  pct: number,
  used: number,
  limit: number,
  unit: string,
  warningPct: number,
): void {
  if (pct >= 100) {
    warnings.push(
      `[${accountLabel}] ${metricLabel} exceeded Always Free quota (${pct}%: ${round2(used)}/${limit} ${unit}).`,
    );
  } else if (pct >= warningPct) {
    warnings.push(
      `[${accountLabel}] ${metricLabel} approaching Always Free quota (${pct}%: ${round2(used)}/${limit} ${unit}).`,
    );
  }
}

/**
 * Evaluates an account's monthly OCI usage against its configured Always Free quota limits
 * (supporting both 1500/9000 current and 3000/18000 legacy A1 caps).
 */
export function evaluateFreeTierUsage(
  accountLabel: string,
  usage: AccountUsageReport,
): FreeTierEvaluation {
  const label = accountLabel.trim() || usage.accountLabel || usage.accountId;
  const q = usage.quota;
  const warningThreshold = DEFAULT_ALERT_RULES.freeTierWarningPercent;

  const a1OcpuPct = calcQuotaPct(usage.ampereOcpuHoursUsed, q.ampereOcpuHoursLimit);
  const a1GbPct = calcQuotaPct(usage.ampereGbHoursUsed, q.ampereGbHoursLimit);
  const amdMicroPct = calcQuotaPct(usage.amdMicroCountUsed, q.amdMicroCountLimit);
  const storagePct = calcQuotaPct(usage.blockStorageGbUsed, q.blockStorageGbLimit);
  const backupsPct = calcQuotaPct(usage.volumeBackupsCountUsed, q.volumeBackupsCountLimit);
  const egressLimitGb = q.outboundEgressTbLimit * GB_PER_TB;
  const egressPct = calcQuotaPct(usage.outboundEgressGbUsed, egressLimitGb);

  const warnings: string[] = [];

  checkQuotaWarning(
    warnings,
    label,
    'Ampere A1 OCPU-hours',
    a1OcpuPct,
    usage.ampereOcpuHoursUsed,
    q.ampereOcpuHoursLimit,
    'OCPU-hrs',
    warningThreshold,
  );
  checkQuotaWarning(
    warnings,
    label,
    'Ampere A1 memory GB-hours',
    a1GbPct,
    usage.ampereGbHoursUsed,
    q.ampereGbHoursLimit,
    'GB-hrs',
    warningThreshold,
  );
  checkQuotaWarning(
    warnings,
    label,
    'AMD E2.1.Micro instances',
    amdMicroPct,
    usage.amdMicroCountUsed,
    q.amdMicroCountLimit,
    'VMs',
    warningThreshold,
  );
  checkQuotaWarning(
    warnings,
    label,
    'Block & Boot volume storage',
    storagePct,
    usage.blockStorageGbUsed,
    q.blockStorageGbLimit,
    'GB',
    warningThreshold,
  );
  checkQuotaWarning(
    warnings,
    label,
    'Volume backups',
    backupsPct,
    usage.volumeBackupsCountUsed,
    q.volumeBackupsCountLimit,
    'backups',
    warningThreshold,
  );
  checkQuotaWarning(
    warnings,
    label,
    'Outbound data egress',
    egressPct,
    usage.outboundEgressGbUsed,
    egressLimitGb,
    'GB',
    warningThreshold,
  );

  if (usage.totalCostUsd > 0) {
    warnings.push(
      `[${label}] Non-zero OCI charges detected (${usage.totalCostUsd.toFixed(2)} ${usage.currency}).`,
    );
  }

  return {
    accountId: usage.accountId,
    a1OcpuPct,
    a1GbPct,
    amdMicroPct,
    storagePct,
    backupsPct,
    egressPct,
    warnings,
  };
}

function percentile95(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(0.95 * sorted.length) - 1));
  return round2(sorted[index]);
}

function hasContiguous7dCoverage(timestampsMs: number[]): boolean {
  if (timestampsMs.length < 7) return false;
  const spanMs = timestampsMs[timestampsMs.length - 1] - timestampsMs[0];
  if (spanMs < MIN_CONTIGUOUS_7D_SPAN_MS) return false;

  for (let i = 1; i < timestampsMs.length; i++) {
    if (timestampsMs[i] - timestampsMs[i - 1] > MAX_SAMPLE_GAP_MS) {
      return false;
    }
  }
  return true;
}

function getNetworkBaselineBytesPerSec(shape: string): number {
  const upper = shape.toUpperCase();
  if (upper.includes('MICRO')) {
    return E2_MICRO_MAX_BYTES_PER_SEC;
  }
  return A1_BASELINE_MAX_BYTES_PER_SEC;
}

/**
 * Evaluates OCI Always Free 7-day contiguous idle reclamation risk.
 *
 * OCI documented rule: an Always Free compute instance is considered idle if over a contiguous
 * 7-day window the 95th percentile of CPU utilization is < 20% AND network utilization is < 20%,
 * AND for Ampere A1 shapes memory utilization is also < 20%.
 */
export function evaluateIdleReclamationRisk(opts: {
  isAlwaysFreeCandidate: boolean;
  shape: string;
  metricHistory7d: InstanceMetricPoint[];
}): IdleReclamationRisk {
  const sorted = opts.metricHistory7d
    .map((point) => ({ point, ts: Date.parse(point.timestampUtc) }))
    .filter((entry) => Number.isFinite(entry.ts))
    .sort((a, b) => a.ts - b.ts);

  const netBaseline = getNetworkBaselineBytesPerSec(opts.shape);
  const isA1Shape = opts.shape.toUpperCase().includes('A1');

  const cpuTimestamps: number[] = [];
  const cpuValues: number[] = [];

  const memTimestamps: number[] = [];
  const memValues: number[] = [];

  const netTimestamps: number[] = [];
  const netValues: number[] = [];

  for (const { point, ts } of sorted) {
    if (point.cpuPercent !== null && Number.isFinite(point.cpuPercent)) {
      cpuTimestamps.push(ts);
      cpuValues.push(Math.max(0, point.cpuPercent));
    }

    if (point.memoryPercent !== null && Number.isFinite(point.memoryPercent)) {
      memTimestamps.push(ts);
      memValues.push(Math.max(0, point.memoryPercent));
    }

    const hasNetIn = point.netInBytesPerSec !== null && Number.isFinite(point.netInBytesPerSec);
    const hasNetOut = point.netOutBytesPerSec !== null && Number.isFinite(point.netOutBytesPerSec);
    if (hasNetIn || hasNetOut) {
      const totalBytes =
        Math.max(0, hasNetIn ? (point.netInBytesPerSec as number) : 0) +
        Math.max(0, hasNetOut ? (point.netOutBytesPerSec as number) : 0);
      const utilPct = Math.min(100, (totalBytes / netBaseline) * 100);
      netTimestamps.push(ts);
      netValues.push(utilPct);
    }
  }

  const cpuP95_7d = percentile95(cpuValues);
  const memoryP95_7d = percentile95(memValues);
  const networkUtilP95_7d = percentile95(netValues);

  if (!opts.isAlwaysFreeCandidate) {
    return {
      atRisk: false,
      cpuP95_7d,
      memoryP95_7d,
      networkUtilP95_7d,
      reason: null,
    };
  }

  const hasCpuWindow = hasContiguous7dCoverage(cpuTimestamps);
  const hasNetWindow = hasContiguous7dCoverage(netTimestamps);
  const hasMemWindow = !isA1Shape || hasContiguous7dCoverage(memTimestamps);

  if (!hasCpuWindow || !hasNetWindow || !hasMemWindow) {
    return {
      atRisk: false,
      cpuP95_7d,
      memoryP95_7d,
      networkUtilP95_7d,
      reason: null,
    };
  }

  const cpuIdle = cpuP95_7d !== null && cpuP95_7d < 20;
  const netIdle = networkUtilP95_7d !== null && networkUtilP95_7d < 20;
  const memIdle = !isA1Shape || (memoryP95_7d !== null && memoryP95_7d < 20);

  if (!cpuIdle || !netIdle || !memIdle) {
    return {
      atRisk: false,
      cpuP95_7d,
      memoryP95_7d,
      networkUtilP95_7d,
      reason: null,
    };
  }

  const reason = isA1Shape
    ? `OCI Always Free 7-day idle reclamation risk: CPU p95 ${cpuP95_7d}% < 20%, Memory p95 ${memoryP95_7d}% < 20%, Network p95 ${networkUtilP95_7d}% < 20%.`
    : `OCI Always Free 7-day idle reclamation risk: CPU p95 ${cpuP95_7d}% < 20%, Network p95 ${networkUtilP95_7d}% < 20%.`;

  return {
    atRisk: true,
    cpuP95_7d,
    memoryP95_7d,
    networkUtilP95_7d,
    reason,
  };
}
