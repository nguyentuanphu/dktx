import crypto from 'node:crypto';
import {
  mergeOciRegionCatalog,
  type AccountUsageReport,
  type DiscoveredAccountRegionsResponse,
  type InstanceMetricPoint,
  type InstancePowerAction,
  type OciRegionSubscriptionDto,
  type OracleCompartment,
  type OracleFreeTierQuota,
  type OracleProviderMode,
  type VolumeBackupSummary,
  type VolumeSummary,
  type VpsInstance,
  type VpsLifecycleState,
  type VpsOsType,
} from '@dktx/shared';
import {
  OciApiError,
  OciRestClient,
  type OciBootVolumeBackupDto,
  type OciCompartmentDto,
  type OciInstanceDto,
  type OciMetricDataDto,
  type OciRegionApiDto,
  type OciTenancyDto,
} from './client.js';
import { evaluateIdleReclamationRisk } from './freeTier.js';
import type { OciSigningCredentials } from './signer.js';

export interface OciSyncedData {
  compartments: OracleCompartment[];
  instances: Array<
    Omit<VpsInstance, 'id' | 'oracleAccountId' | 'accountLabel' | 'hnmoLinked' | 'lastSeenAt'>
  >;
  usage: Omit<AccountUsageReport, 'accountId' | 'accountLabel'>;
  discoveredRegions?: string[];
  detectedHomeRegion?: string;
  discoveredApiRegions?: OciRegionApiDto[];
}

export interface IOciProvider {
  testConnection(
    creds: OciSigningCredentials,
    region: string,
  ): Promise<{ ok: boolean; tenancyName?: string; compartmentCount?: number; message: string }>;
  discoverRegions(
    creds: OciSigningCredentials,
    homeRegion: string,
    currentMonitoredRegions?: string[],
  ): Promise<DiscoveredAccountRegionsResponse>;
  syncAccount(
    creds: OciSigningCredentials,
    account: {
      id: string;
      label: string;
      homeRegion: string;
      regions: string[];
      quota: OracleFreeTierQuota;
    },
  ): Promise<OciSyncedData>;
  performPowerAction(
    creds: OciSigningCredentials,
    region: string,
    ociInstanceId: string,
    action: InstancePowerAction,
  ): Promise<{ lifecycleState: VpsLifecycleState }>;
  listBackups(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
    bootVolumeId: string,
  ): Promise<VolumeBackupSummary[]>;
  createBackup(
    creds: OciSigningCredentials,
    region: string,
    bootVolumeId: string,
    displayName: string,
  ): Promise<VolumeBackupSummary>;
}

const KNOWN_LIFECYCLE_STATES = new Set<VpsLifecycleState>([
  'RUNNING',
  'STOPPED',
  'STARTING',
  'STOPPING',
  'TERMINATING',
  'TERMINATED',
  'PROVISIONING',
  'UNKNOWN',
]);

function normalizeLifecycleState(raw: string | undefined): VpsLifecycleState {
  if (!raw) return 'UNKNOWN';
  const upper = raw.toUpperCase();
  if (upper === 'RESETTING') return 'STARTING';
  if (KNOWN_LIFECYCLE_STATES.has(upper as VpsLifecycleState)) {
    return upper as VpsLifecycleState;
  }
  return 'UNKNOWN';
}

function isAlwaysFreeShape(shape: string): boolean {
  const upper = shape.toUpperCase();
  return upper === 'VM.STANDARD.E2.1.MICRO' || upper === 'VM.STANDARD.A1.FLEX';
}

function detectOs(
  operatingSystem: string | undefined,
  imageDisplayName: string | undefined,
  instance: OciInstanceDto,
): { osType: VpsOsType; osName: string; sshUsername: string } {
  const combined = `${operatingSystem ?? ''} ${imageDisplayName ?? ''}`.trim();
  const lower = combined.toLowerCase();

  if (lower.includes('windows')) {
    return {
      osType: 'windows',
      osName: combined || 'Windows Server',
      sshUsername: 'opc',
    };
  }

  if (
    lower.includes('ubuntu') ||
    lower.includes('linux') ||
    lower.includes('oracle') ||
    lower.includes('centos') ||
    lower.includes('alma') ||
    lower.includes('rocky') ||
    lower.includes('debian') ||
    lower.includes('fedora') ||
    Boolean(instance.metadata?.ssh_authorized_keys)
  ) {
    return {
      osType: 'linux',
      osName: combined || 'Oracle Linux',
      sshUsername: lower.includes('ubuntu') ? 'ubuntu' : 'opc',
    };
  }

  return {
    osType: 'unknown',
    osName: combined || 'Unknown OS',
    sshUsername: 'opc',
  };
}

function normalizeCompartments(
  tenancy: OciTenancyDto,
  rawCompartments: OciCompartmentDto[],
): OracleCompartment[] {
  const byId = new Map<string, OracleCompartment>();
  byId.set(tenancy.id, {
    id: tenancy.id,
    name: tenancy.name ? `${tenancy.name} (root)` : 'root',
    description: tenancy.description ?? 'Tenancy root compartment',
    lifecycleState: 'ACTIVE',
  });

  for (const c of rawCompartments) {
    if (c.lifecycleState === 'DELETED' || c.lifecycleState === 'DELETING') {
      continue;
    }
    byId.set(c.id, {
      id: c.id,
      name: c.name,
      description: c.description,
      lifecycleState: c.lifecycleState,
    });
  }

  return Array.from(byId.values());
}

function mapBackupDto(b: OciBootVolumeBackupDto): VolumeBackupSummary {
  return {
    id: b.id,
    volumeId: b.bootVolumeId,
    isBootVolume: true,
    displayName: b.displayName,
    lifecycleState: b.lifecycleState,
    type: b.type === 'FULL' ? 'FULL' : 'INCREMENTAL',
    sizeGb: b.sizeInGBs ?? 0,
    uniqueSizeGb: b.uniqueSizeInGBs ?? null,
    timeCreated: b.timeCreated,
  };
}

function mergeMetricSeries(
  instanceId: string,
  cpuSeries: OciMetricDataDto[],
  memSeries: OciMetricDataDto[],
  netInSeries: OciMetricDataDto[],
  netOutSeries: OciMetricDataDto[],
): InstanceMetricPoint[] {
  const byTimestamp = new Map<string, InstanceMetricPoint>();

  const ensurePoint = (timestampUtc: string): InstanceMetricPoint => {
    let pt = byTimestamp.get(timestampUtc);
    if (!pt) {
      pt = {
        timestampUtc,
        cpuPercent: null,
        memoryPercent: null,
        diskUsedPercent: null,
        diskReadBytesPerSec: null,
        diskWriteBytesPerSec: null,
        netInBytesPerSec: null,
        netOutBytesPerSec: null,
        uptimeSeconds: null,
      };
      byTimestamp.set(timestampUtc, pt);
    }
    return pt;
  };

  const applySeries = (
    seriesList: OciMetricDataDto[],
    setter: (point: InstanceMetricPoint, value: number) => void,
  ): void => {
    for (const series of seriesList) {
      const resourceId = series.dimensions?.resourceId;
      if (resourceId && resourceId !== instanceId) continue;
      for (const dp of series.aggregatedDatapoints ?? []) {
        if (!dp.timestamp || !Number.isFinite(dp.value)) continue;
        setter(ensurePoint(dp.timestamp), dp.value);
      }
    }
  };

  applySeries(cpuSeries, (p, v) => {
    p.cpuPercent = Math.round(v * 100) / 100;
  });
  applySeries(memSeries, (p, v) => {
    p.memoryPercent = Math.round(v * 100) / 100;
  });
  applySeries(netInSeries, (p, v) => {
    p.netInBytesPerSec = Math.round(v * 100) / 100;
  });
  applySeries(netOutSeries, (p, v) => {
    p.netOutBytesPerSec = Math.round(v * 100) / 100;
  });

  return Array.from(byTimestamp.values()).sort(
    (a, b) => Date.parse(a.timestampUtc) - Date.parse(b.timestampUtc),
  );
}

function getCurrentMonthBoundsUtc(now: Date): {
  monthStart: Date;
  tomorrowStart: Date;
  daysInMonth: number;
  elapsedDays: number;
  elapsedHours: number;
} {
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth();
  const monthStart = new Date(Date.UTC(year, month, 1, 0, 0, 0, 0));
  const nextMonthStart = new Date(Date.UTC(year, month + 1, 1, 0, 0, 0, 0));
  const tomorrowStart = new Date(
    Date.UTC(year, month, now.getUTCDate() + 1, 0, 0, 0, 0),
  );
  const daysInMonth = Math.round((nextMonthStart.getTime() - monthStart.getTime()) / 86_400_000);
  const elapsedMs = Math.max(3_600_000, now.getTime() - monthStart.getTime());
  return {
    monthStart,
    tomorrowStart,
    daysInMonth,
    elapsedDays: Math.max(1, elapsedMs / 86_400_000),
    elapsedHours: elapsedMs / 3_600_000,
  };
}

/**
 * Production OCI provider using signed REST calls via `OciRestClient`.
 */
export class RealOciProvider implements IOciProvider {
  private readonly client: OciRestClient;

  constructor(client: OciRestClient = new OciRestClient()) {
    this.client = client;
  }

  async testConnection(
    creds: OciSigningCredentials,
    region: string,
  ): Promise<{ ok: boolean; tenancyName?: string; compartmentCount?: number; message: string }> {
    try {
      const [tenancy, rawCompartments] = await Promise.all([
        this.client.getTenancy(creds, region),
        this.client.listCompartments(creds, region),
      ]);
      const compartments = normalizeCompartments(tenancy, rawCompartments);
      return {
        ok: true,
        tenancyName: tenancy.name,
        compartmentCount: compartments.length,
        message: `Connected to OCI tenancy "${tenancy.name}" in ${region} (${compartments.length} compartment(s)).`,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        message,
      };
    }
  }

  async discoverRegions(
    creds: OciSigningCredentials,
    homeRegion: string,
    currentMonitoredRegions: string[] = [],
  ): Promise<DiscoveredAccountRegionsResponse> {
    const cleanHome = homeRegion.trim().toLowerCase() || 'ap-singapore-1';
    const [regionsRes, subsRes] = await Promise.allSettled([
      this.client.listRegions(creds, cleanHome),
      this.client.listRegionSubscriptions(creds, cleanHome, creds.tenancyOcid),
    ]);

    const apiRegions = regionsRes.status === 'fulfilled' ? regionsRes.value : [];
    const rawSubs = subsRes.status === 'fulfilled' ? subsRes.value : [];
    const subscribedRegions: OciRegionSubscriptionDto[] = rawSubs
      .map((s) => ({
        regionKey: s.regionKey,
        regionName: String(s.regionName ?? '').trim().toLowerCase(),
        status: String(s.status ?? 'READY').toUpperCase(),
        isHomeRegion: Boolean(s.isHomeRegion),
      }))
      .filter((s) => Boolean(s.regionName));

    const detectedHome =
      subscribedRegions.find((s) => s.isHomeRegion)?.regionName || cleanHome;
    const readySubs = subscribedRegions
      .filter((s) => s.status === 'READY' || !s.status)
      .map((s) => s.regionName);

    const existing = currentMonitoredRegions
      .map((r) => r.trim().toLowerCase())
      .filter(Boolean);
    const shouldAutoExpand = existing.length <= 1;
    const combined = Array.from(
      new Set([
        detectedHome,
        ...existing,
        ...(shouldAutoExpand ? readySubs : []),
      ]),
    );

    const apiRegionInputs = [
      ...apiRegions,
      ...subscribedRegions.map((s) => ({ key: s.regionKey, name: s.regionName })),
    ];

    return {
      homeRegion: detectedHome,
      subscribedRegions,
      monitoredRegions: combined.length > 0 ? combined : [detectedHome],
      defaultMonitoredApplied: shouldAutoExpand && readySubs.length > 1,
      source: apiRegions.length > 0 || subscribedRegions.length > 0 ? 'oci_identity_api' : 'sdk_catalog',
      catalog: mergeOciRegionCatalog(apiRegionInputs),
    };
  }

  async syncAccount(
    creds: OciSigningCredentials,
    account: {
      id: string;
      label: string;
      homeRegion: string;
      regions: string[];
      quota: OracleFreeTierQuota;
    },
  ): Promise<OciSyncedData> {
    const [tenancy, rawCompartments] = await Promise.all([
      this.client.getTenancy(creds, account.homeRegion),
      this.client.listCompartments(creds, account.homeRegion),
    ]);
    const compartments = normalizeCompartments(tenancy, rawCompartments);
    const activeCompartments = compartments.filter((c) => c.lifecycleState === 'ACTIVE');

    let regions = account.regions.length > 0 ? [...account.regions] : [account.homeRegion];
    let detectedHomeRegion: string | undefined;
    let discoveredRegions: string[] | undefined;
    let discoveredApiRegions: OciRegionApiDto[] | undefined;

    if (regions.length <= 1) {
      try {
        const discovered = await this.discoverRegions(creds, account.homeRegion, regions);
        detectedHomeRegion = discovered.homeRegion;
        discoveredApiRegions = discovered.catalog.map((c) => ({ key: c.code, name: c.id }));
        if (discovered.monitoredRegions.length > regions.length) {
          regions = discovered.monitoredRegions;
          discoveredRegions = discovered.monitoredRegions;
        }
      } catch {
        // Non-fatal: continue syncing configured region even if regionSubscriptions is restricted.
      }
    }
    const now = new Date();
    const sevenDaysAgo = new Date(now.getTime() - 7 * 86_400_000);
    const imageCache = new Map<string, { osType: VpsOsType; osName: string; sshUsername: string }>();

    const instances: OciSyncedData['instances'] = [];
    let totalBackupsCount = 0;

    for (const region of regions) {
      for (const compartment of activeCompartments) {
        let rawInstances: OciInstanceDto[] = [];
        try {
          rawInstances = await this.client.listInstances(creds, region, compartment.id);
        } catch (err) {
          if (err instanceof OciApiError && (err.status === 404 || err.status === 403)) {
            continue;
          }
          throw err;
        }

        for (const inst of rawInstances) {
          const lifecycleState = normalizeLifecycleState(inst.lifecycleState);
          if (lifecycleState === 'TERMINATED') {
            continue;
          }

          // Primary VNIC IP resolution
          let privateIp: string | null = null;
          let publicIp: string | null = null;
          try {
            const vnicAttachments = await this.client.listVnicAttachments(
              creds,
              region,
              compartment.id,
              inst.id,
            );
            const activeAttachments = vnicAttachments.filter(
              (a) => a.lifecycleState === 'ATTACHED' && Boolean(a.vnicId),
            );
            for (const att of activeAttachments) {
              const vnic = await this.client.getVnic(creds, region, att.vnicId as string);
              if (vnic.isPrimary || privateIp === null) {
                privateIp = vnic.privateIp ?? privateIp;
                publicIp = vnic.publicIp ?? publicIp;
              }
              if (vnic.isPrimary) break;
            }
          } catch {
            // Preserve instance sync even if VNIC lookup is restricted
          }

          // Boot & block volumes + backups
          const volumes: VolumeSummary[] = [];
          try {
            const bootAttachments = await this.client.listBootVolumeAttachments(
              creds,
              region,
              compartment.id,
              inst.availabilityDomain,
              inst.id,
            );
            for (const att of bootAttachments) {
              if (att.lifecycleState !== 'ATTACHED') continue;
              const bv = await this.client.getBootVolume(creds, region, att.bootVolumeId);
              let backups: OciBootVolumeBackupDto[] = [];
              try {
                backups = await this.client.listBootVolumeBackups(
                  creds,
                  region,
                  compartment.id,
                  att.bootVolumeId,
                );
              } catch {
                backups = [];
              }
              const activeBackups = backups.filter((b) => b.lifecycleState !== 'TERMINATED');
              totalBackupsCount += activeBackups.length;
              const latestBackup = activeBackups
                .map((b) => b.timeCreated)
                .sort()
                .at(-1) ?? null;

              volumes.push({
                id: bv.id,
                displayName: bv.displayName,
                sizeGb: bv.sizeInGBs,
                isBootVolume: true,
                state: bv.lifecycleState,
                backupsCount: activeBackups.length,
                lastBackupAt: latestBackup,
              });
            }
          } catch {
            // Ignore restricted volume inspection
          }

          try {
            const blockAttachments = await this.client.listVolumeAttachments(
              creds,
              region,
              compartment.id,
              inst.id,
            );
            for (const att of blockAttachments) {
              if (att.lifecycleState !== 'ATTACHED') continue;
              const vol = await this.client.getVolume(creds, region, att.volumeId);
              volumes.push({
                id: vol.id,
                displayName: vol.displayName,
                sizeGb: vol.sizeInGBs,
                isBootVolume: false,
                state: vol.lifecycleState,
                backupsCount: 0,
                lastBackupAt: null,
              });
            }
          } catch {
            // Ignore restricted block volume inspection
          }

          // OS detection via image lookup (cached per region+imageId)
          let osInfo = { osType: 'unknown' as VpsOsType, osName: 'Oracle Compute', sshUsername: 'opc' };
          if (inst.imageId) {
            const cacheKey = `${region}:${inst.imageId}`;
            const cached = imageCache.get(cacheKey);
            if (cached) {
              osInfo = cached;
            } else {
              try {
                const img = await this.client.getImage(creds, region, inst.imageId);
                osInfo = detectOs(img.operatingSystem, img.displayName, inst);
                imageCache.set(cacheKey, osInfo);
              } catch {
                osInfo = detectOs(undefined, undefined, inst);
              }
            }
          } else {
            osInfo = detectOs(undefined, undefined, inst);
          }

          // 7-day telemetry for latestMetric & idle reclamation risk
          const safeQuery = async (metricExpr: string): Promise<OciMetricDataDto[]> => {
            try {
              return await this.client.summarizeMetricsData(
                creds,
                region,
                compartment.id,
                'oci_computeagent',
                metricExpr,
                sevenDaysAgo,
                now,
                '1h',
              );
            } catch {
              return [];
            }
          };

          const [cpuSeries, memSeries, netInSeries, netOutSeries] = await Promise.all([
            safeQuery(`CpuUtilization[1h]{resourceId = "${inst.id}"}.mean()`),
            safeQuery(`MemoryUtilization[1h]{resourceId = "${inst.id}"}.mean()`),
            safeQuery(`NetworksBytesIn[1h]{resourceId = "${inst.id}"}.rate()`),
            safeQuery(`NetworksBytesOut[1h]{resourceId = "${inst.id}"}.rate()`),
          ]);

          const metricHistory7d = mergeMetricSeries(
            inst.id,
            cpuSeries,
            memSeries,
            netInSeries,
            netOutSeries,
          );
          const latestMetric = metricHistory7d.length > 0 ? metricHistory7d[metricHistory7d.length - 1] : null;
          const freeCandidate = isAlwaysFreeShape(inst.shape);
          const idleRisk = evaluateIdleReclamationRisk({
            isAlwaysFreeCandidate: freeCandidate,
            shape: inst.shape,
            metricHistory7d,
          });

          const ocpus = inst.shapeConfig?.ocpus ?? (inst.shape.toUpperCase().includes('MICRO') ? 1 : 1);
          const memoryGb =
            inst.shapeConfig?.memoryInGBs ?? (inst.shape.toUpperCase().includes('MICRO') ? 1 : 6);

          instances.push({
            compartmentId: compartment.id,
            compartmentName: compartment.name,
            region,
            ociInstanceId: inst.id,
            displayName: inst.displayName,
            shape: inst.shape,
            ocpus,
            memoryGb,
            osType: osInfo.osType,
            osName: osInfo.osName,
            lifecycleState,
            tailscaleIp: null,
            tailscaleHostname: null,
            tailscaleNodeId: null,
            privateIp,
            publicIp,
            sshPort: 22,
            sshUsername: osInfo.sshUsername,
            rdpPort: 3389,
            rdpUsername: 'Administrator',
            isAlwaysFreeCandidate: freeCandidate,
            windowsLicenseNotice:
              osInfo.osType === 'windows'
                ? 'Windows Server license fees apply even on Always Free shapes.'
                : null,
            tlsCheckUrl: null,
            tlsCertExpiresAt: null,
            latestMetric,
            volumes,
            idleRisk,
          });
        }
      }
    }

    const bounds = getCurrentMonthBoundsUtc(now);
    const blockStorageGbUsed = instances.reduce(
      (sum, inst) => sum + inst.volumes.reduce((vSum, vol) => vSum + vol.sizeGb, 0),
      0,
    );
    const amdMicroCountUsed = instances.filter(
      (inst) => inst.shape.toUpperCase() === 'VM.STANDARD.E2.1.MICRO',
    ).length;

    let usageSource: OciSyncedData['usage']['usageSource'] = 'oci_usage_api';
    let totalCostUsd = 0;
    let forecastMonthEndUsd: number | null = 0;
    let currency = 'USD';
    let ampereOcpuHoursUsed = 0;
    let ampereGbHoursUsed = 0;
    let outboundEgressGbUsed = 0;

    try {
      const usageResp = await this.client.requestSummarizedUsages(
        creds,
        account.homeRegion,
        creds.tenancyOcid,
        bounds.monthStart,
        bounds.tomorrowStart,
      );

      for (const item of usageResp.items) {
        if (typeof item.computedAmount === 'number' && Number.isFinite(item.computedAmount)) {
          totalCostUsd += item.computedAmount;
        }
        if (item.currency) {
          currency = item.currency;
        }
        const sku = `${item.service ?? ''} ${item.skuName ?? ''}`.toUpperCase();
        const qty = typeof item.computedQuantity === 'number' && Number.isFinite(item.computedQuantity)
          ? item.computedQuantity
          : 0;
        const unit = (item.unit ?? '').toUpperCase();

        if (sku.includes('A1') && (sku.includes('OCPU') || unit.includes('OCPU'))) {
          ampereOcpuHoursUsed += qty;
        } else if (sku.includes('A1') && (sku.includes('MEMORY') || unit.includes('GB'))) {
          ampereGbHoursUsed += qty;
        } else if (sku.includes('DATA TRANSFER') || sku.includes('OUTBOUND')) {
          outboundEgressGbUsed += qty;
        }
      }

      totalCostUsd = Math.round(totalCostUsd * 100) / 100;
      forecastMonthEndUsd =
        Math.round((totalCostUsd / bounds.elapsedDays) * bounds.daysInMonth * 100) / 100;
      ampereOcpuHoursUsed = Math.round(ampereOcpuHoursUsed * 100) / 100;
      ampereGbHoursUsed = Math.round(ampereGbHoursUsed * 100) / 100;
      outboundEgressGbUsed = Math.round(outboundEgressGbUsed * 100) / 100;
    } catch {
      usageSource = 'estimated_from_inventory';
      for (const inst of instances) {
        if (inst.shape.toUpperCase().includes('A1') && inst.lifecycleState === 'RUNNING') {
          ampereOcpuHoursUsed += inst.ocpus * bounds.elapsedHours;
          ampereGbHoursUsed += inst.memoryGb * bounds.elapsedHours;
        }
      }
      ampereOcpuHoursUsed = Math.round(ampereOcpuHoursUsed * 100) / 100;
      ampereGbHoursUsed = Math.round(ampereGbHoursUsed * 100) / 100;
      totalCostUsd = 0;
      forecastMonthEndUsd = 0;
    }

    return {
      compartments,
      instances,
      discoveredRegions,
      detectedHomeRegion,
      discoveredApiRegions,
      usage: {
        periodStart: bounds.monthStart.toISOString(),
        periodEnd: now.toISOString(),
        totalCostUsd,
        forecastMonthEndUsd,
        currency,
        ampereOcpuHoursUsed,
        ampereGbHoursUsed,
        amdMicroCountUsed,
        blockStorageGbUsed,
        volumeBackupsCountUsed: totalBackupsCount,
        outboundEgressGbUsed,
        quota: account.quota,
        usageSource,
      },
    };
  }

  async performPowerAction(
    creds: OciSigningCredentials,
    region: string,
    ociInstanceId: string,
    action: InstancePowerAction,
  ): Promise<{ lifecycleState: VpsLifecycleState }> {
    const updated = await this.client.instanceAction(creds, region, ociInstanceId, action);
    return {
      lifecycleState: normalizeLifecycleState(updated.lifecycleState),
    };
  }

  async listBackups(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
    bootVolumeId: string,
  ): Promise<VolumeBackupSummary[]> {
    const raw = await this.client.listBootVolumeBackups(creds, region, compartmentId, bootVolumeId);
    return raw.map(mapBackupDto);
  }

  async createBackup(
    creds: OciSigningCredentials,
    region: string,
    bootVolumeId: string,
    displayName: string,
  ): Promise<VolumeBackupSummary> {
    const created = await this.client.createBootVolumeBackup(
      creds,
      region,
      bootVolumeId,
      displayName,
    );
    return mapBackupDto(created);
  }
}

interface MockAccountState {
  tenancyName: string;
  compartments: OracleCompartment[];
  instances: OciSyncedData['instances'];
  backupsByBootVolumeId: Map<string, VolumeBackupSummary[]>;
}

const sharedMockStore = new Map<string, MockAccountState>();

function buildAccountSlug(tenancyOcid: string): string {
  return crypto.createHash('sha256').update(tenancyOcid).digest('hex').slice(0, 8);
}

function buildActive7dHistory(cpuBase: number, memBase: number, netInBase: number): InstanceMetricPoint[] {
  const now = Date.now();
  const points: InstanceMetricPoint[] = [];
  for (let dayOffset = 6; dayOffset >= 0; dayOffset--) {
    const ts = new Date(now - dayOffset * 86_400_000).toISOString();
    points.push({
      timestampUtc: ts,
      cpuPercent: cpuBase + ((6 - dayOffset) % 3) * 2.5,
      memoryPercent: memBase + ((6 - dayOffset) % 2) * 1.5,
      diskUsedPercent: 34.5,
      diskReadBytesPerSec: 120_000,
      diskWriteBytesPerSec: 85_000,
      netInBytesPerSec: netInBase,
      netOutBytesPerSec: Math.round(netInBase * 1.4),
      uptimeSeconds: (14 - dayOffset) * 86_400,
    });
  }
  return points;
}

/**
 * Stateful in-memory OCI sandbox mock keyed per `tenancyOcid`, supporting multiple isolated
 * mock accounts, Linux ARM Ampere + Windows x86 VMs, power transitions, and boot backups.
 */
export class SandboxMockOciProvider implements IOciProvider {
  private readonly store: Map<string, MockAccountState>;

  constructor(store: Map<string, MockAccountState> = sharedMockStore) {
    this.store = store;
  }

  reset(): void {
    this.store.clear();
  }

  private getOrSeedAccount(tenancyOcid: string, region: string): MockAccountState {
    const existing = this.store.get(tenancyOcid);
    if (existing) {
      return existing;
    }

    const slug = buildAccountSlug(tenancyOcid);
    const rootCompId = tenancyOcid;
    const workloadCompId = `ocid1.compartment.oc1..mock${slug}prod`;

    const armBootVolId = `ocid1.bootvolume.oc1.mock.${slug}arm01`;
    const winBootVolId = `ocid1.bootvolume.oc1.mock.${slug}win01`;
    const initialCreated = new Date(Date.now() - 2 * 86_400_000).toISOString();

    const armMetrics = buildActive7dHistory(28, 44, 950_000);
    const winMetrics = buildActive7dHistory(32, 58, 620_000);

    const armShape = 'VM.Standard.A1.Flex';
    const winShape = 'VM.Standard.E4.Flex';

    const state: MockAccountState = {
      tenancyName: `sandbox-${slug}`,
      compartments: [
        {
          id: rootCompId,
          name: `sandbox-${slug} (root)`,
          description: 'Mock OCI tenancy root compartment',
          lifecycleState: 'ACTIVE',
        },
        {
          id: workloadCompId,
          name: 'dktx-workloads',
          description: 'Mock OCI compute workloads compartment',
          lifecycleState: 'ACTIVE',
        },
      ],
      instances: [
        {
          compartmentId: workloadCompId,
          compartmentName: 'dktx-workloads',
          region,
          ociInstanceId: `ocid1.instance.oc1.mock.${slug}arm01`,
          displayName: `arm-core-${slug.slice(0, 4)}`,
          shape: armShape,
          ocpus: 2,
          memoryGb: 12,
          osType: 'linux',
          osName: 'Canonical Ubuntu 24.04 Minimal aarch64',
          lifecycleState: 'RUNNING',
          tailscaleIp: '100.64.10.11',
          tailscaleHostname: `arm-core-${slug.slice(0, 4)}.tailnet.ts.net`,
          tailscaleNodeId: null,
          privateIp: '10.0.1.11',
          publicIp: '198.51.100.11',
          sshPort: 22,
          sshUsername: 'ubuntu',
          rdpPort: 3389,
          rdpUsername: 'Administrator',
          isAlwaysFreeCandidate: true,
          windowsLicenseNotice: null,
          tlsCheckUrl: null,
          tlsCertExpiresAt: null,
          latestMetric: armMetrics[armMetrics.length - 1],
          volumes: [
            {
              id: armBootVolId,
              displayName: `boot-arm-${slug.slice(0, 4)}`,
              sizeGb: 100,
              isBootVolume: true,
              state: 'AVAILABLE',
              backupsCount: 1,
              lastBackupAt: initialCreated,
            },
          ],
          idleRisk: evaluateIdleReclamationRisk({
            isAlwaysFreeCandidate: true,
            shape: armShape,
            metricHistory7d: armMetrics,
          }),
        },
        {
          compartmentId: workloadCompId,
          compartmentName: 'dktx-workloads',
          region,
          ociInstanceId: `ocid1.instance.oc1.mock.${slug}win01`,
          displayName: `win-node-${slug.slice(0, 4)}`,
          shape: winShape,
          ocpus: 1,
          memoryGb: 8,
          osType: 'windows',
          osName: 'Windows Server 2022 Standard',
          lifecycleState: 'RUNNING',
          tailscaleIp: '100.64.10.12',
          tailscaleHostname: `win-node-${slug.slice(0, 4)}.tailnet.ts.net`,
          tailscaleNodeId: null,
          privateIp: '10.0.1.12',
          publicIp: '198.51.100.12',
          sshPort: 22,
          sshUsername: 'opc',
          rdpPort: 3389,
          rdpUsername: 'Administrator',
          isAlwaysFreeCandidate: false,
          windowsLicenseNotice:
            'Windows Server OS license billing applies (~$0.092/OCPU/hr; not covered by Always Free).',
          tlsCheckUrl: null,
          tlsCertExpiresAt: null,
          latestMetric: winMetrics[winMetrics.length - 1],
          volumes: [
            {
              id: winBootVolId,
              displayName: `boot-win-${slug.slice(0, 4)}`,
              sizeGb: 60,
              isBootVolume: true,
              state: 'AVAILABLE',
              backupsCount: 1,
              lastBackupAt: initialCreated,
            },
          ],
          idleRisk: evaluateIdleReclamationRisk({
            isAlwaysFreeCandidate: false,
            shape: winShape,
            metricHistory7d: winMetrics,
          }),
        },
      ],
      backupsByBootVolumeId: new Map<string, VolumeBackupSummary[]>([
        [
          armBootVolId,
          [
            {
              id: `ocid1.bootvolumebackup.oc1.mock.${slug}armb1`,
              volumeId: armBootVolId,
              isBootVolume: true,
              displayName: 'baseline-arm-snapshot',
              lifecycleState: 'AVAILABLE',
              type: 'INCREMENTAL',
              sizeGb: 100,
              uniqueSizeGb: 14,
              timeCreated: initialCreated,
            },
          ],
        ],
        [
          winBootVolId,
          [
            {
              id: `ocid1.bootvolumebackup.oc1.mock.${slug}winb1`,
              volumeId: winBootVolId,
              isBootVolume: true,
              displayName: 'baseline-win-snapshot',
              lifecycleState: 'AVAILABLE',
              type: 'INCREMENTAL',
              sizeGb: 60,
              uniqueSizeGb: 22,
              timeCreated: initialCreated,
            },
          ],
        ],
      ]),
    };

    this.store.set(tenancyOcid, state);
    return state;
  }

  async testConnection(
    creds: OciSigningCredentials,
    region: string,
  ): Promise<{ ok: boolean; tenancyName?: string; compartmentCount?: number; message: string }> {
    const state = this.getOrSeedAccount(creds.tenancyOcid, region);
    return {
      ok: true,
      tenancyName: state.tenancyName,
      compartmentCount: state.compartments.length,
      message: `Connected to sandbox mock tenancy "${state.tenancyName}" in ${region}.`,
    };
  }

  async discoverRegions(
    _creds: OciSigningCredentials,
    homeRegion: string,
    currentMonitoredRegions: string[] = [],
  ): Promise<DiscoveredAccountRegionsResponse> {
    const cleanHome = homeRegion.trim().toLowerCase() || 'ap-singapore-1';
    const existing = currentMonitoredRegions
      .map((r) => r.trim().toLowerCase())
      .filter(Boolean);
    const mockSecondary =
      cleanHome === 'ap-singapore-1'
        ? ['ap-sydney-1']
        : cleanHome === 'ap-sydney-1'
          ? ['ap-singapore-1']
          : [];
    const subscribedNames = Array.from(new Set([cleanHome, ...existing, ...mockSecondary]));
    const subscribedRegions: OciRegionSubscriptionDto[] = subscribedNames.map((name) => ({
      regionName: name,
      status: 'READY',
      isHomeRegion: name === cleanHome,
    }));
    const shouldAutoExpand = existing.length <= 1;
    const monitoredRegions = shouldAutoExpand
      ? subscribedNames
      : Array.from(new Set([cleanHome, ...existing]));

    return {
      homeRegion: cleanHome,
      subscribedRegions,
      monitoredRegions,
      defaultMonitoredApplied: shouldAutoExpand && subscribedNames.length > 1,
      source: 'sdk_catalog',
      catalog: mergeOciRegionCatalog(),
    };
  }

  async syncAccount(
    creds: OciSigningCredentials,
    account: {
      id: string;
      label: string;
      homeRegion: string;
      regions: string[];
      quota: OracleFreeTierQuota;
    },
  ): Promise<OciSyncedData> {
    const primaryRegion = account.regions[0] ?? account.homeRegion;
    const state = this.getOrSeedAccount(creds.tenancyOcid, primaryRegion);

    const instances = state.instances.map((inst, idx) => ({
      ...inst,
      region:
        account.regions.length > 1
          ? account.regions[idx % account.regions.length]!
          : account.regions.includes(inst.region)
            ? inst.region
            : primaryRegion,
      volumes: inst.volumes.map((v) => ({ ...v })),
      latestMetric: inst.latestMetric ? { ...inst.latestMetric } : null,
      idleRisk: inst.idleRisk ? { ...inst.idleRisk } : null,
    }));

    const now = new Date();
    const bounds = getCurrentMonthBoundsUtc(now);
    const hours = Math.round(bounds.elapsedHours * 100) / 100;

    let ampereOcpuHoursUsed = 0;
    let ampereGbHoursUsed = 0;
    let amdMicroCountUsed = 0;
    let blockStorageGbUsed = 0;
    let volumeBackupsCountUsed = 0;

    for (const inst of instances) {
      if (inst.shape.toUpperCase().includes('A1')) {
        const multiplier = inst.lifecycleState === 'RUNNING' ? 1 : 0.4;
        ampereOcpuHoursUsed += Math.round(inst.ocpus * hours * multiplier * 100) / 100;
        ampereGbHoursUsed += Math.round(inst.memoryGb * hours * multiplier * 100) / 100;
      }
      if (inst.shape.toUpperCase() === 'VM.STANDARD.E2.1.MICRO') {
        amdMicroCountUsed += 1;
      }
      for (const vol of inst.volumes) {
        blockStorageGbUsed += vol.sizeGb;
        volumeBackupsCountUsed += vol.backupsCount;
      }
    }

    // Windows paid E4.Flex estimated compute + license hourly accrual in mock
    const winRunning = instances.some(
      (i) => i.osType === 'windows' && i.lifecycleState === 'RUNNING',
    );
    const totalCostUsd = winRunning ? Math.round(hours * 0.122 * 100) / 100 : 0;
    const forecastMonthEndUsd = winRunning
      ? Math.round((totalCostUsd / bounds.elapsedDays) * bounds.daysInMonth * 100) / 100
      : 0;

    return {
      compartments: state.compartments.map((c) => ({ ...c })),
      instances,
      usage: {
        periodStart: bounds.monthStart.toISOString(),
        periodEnd: now.toISOString(),
        totalCostUsd,
        forecastMonthEndUsd,
        currency: 'USD',
        ampereOcpuHoursUsed,
        ampereGbHoursUsed,
        amdMicroCountUsed,
        blockStorageGbUsed,
        volumeBackupsCountUsed,
        outboundEgressGbUsed: 48.5,
        quota: account.quota,
        usageSource: 'sandbox_mock',
      },
    };
  }

  async performPowerAction(
    creds: OciSigningCredentials,
    region: string,
    ociInstanceId: string,
    action: InstancePowerAction,
  ): Promise<{ lifecycleState: VpsLifecycleState }> {
    const state = this.getOrSeedAccount(creds.tenancyOcid, region);
    const target = state.instances.find((inst) => inst.ociInstanceId === ociInstanceId);
    if (!target) {
      throw new OciApiError(
        404,
        'NotAuthorizedOrNotFound',
        `Mock OCI instance "${ociInstanceId}" was not found for tenancy.`,
      );
    }

    if (action === 'STOP' || action === 'SOFTSTOP') {
      target.lifecycleState = 'STOPPED';
      if (target.latestMetric) {
        target.latestMetric = {
          ...target.latestMetric,
          timestampUtc: new Date().toISOString(),
          cpuPercent: 0,
          memoryPercent: 0,
          netInBytesPerSec: 0,
          netOutBytesPerSec: 0,
          uptimeSeconds: 0,
        };
      }
    } else if (action === 'START' || action === 'RESET' || action === 'SOFTRESET') {
      target.lifecycleState = 'RUNNING';
      if (target.latestMetric) {
        target.latestMetric = {
          ...target.latestMetric,
          timestampUtc: new Date().toISOString(),
          cpuPercent: target.osType === 'windows' ? 32 : 28,
          memoryPercent: target.osType === 'windows' ? 58 : 44,
          netInBytesPerSec: 650_000,
          netOutBytesPerSec: 910_000,
          uptimeSeconds: action === 'START' ? 30 : 15,
        };
      }
    }

    return { lifecycleState: target.lifecycleState };
  }

  async listBackups(
    creds: OciSigningCredentials,
    region: string,
    _compartmentId: string,
    bootVolumeId: string,
  ): Promise<VolumeBackupSummary[]> {
    const state = this.getOrSeedAccount(creds.tenancyOcid, region);
    const list = state.backupsByBootVolumeId.get(bootVolumeId) ?? [];
    return list.map((b) => ({ ...b }));
  }

  async createBackup(
    creds: OciSigningCredentials,
    region: string,
    bootVolumeId: string,
    displayName: string,
  ): Promise<VolumeBackupSummary> {
    const state = this.getOrSeedAccount(creds.tenancyOcid, region);
    let volumeSizeGb = 0;
    let matchedVolume: VolumeSummary | undefined;

    for (const inst of state.instances) {
      const vol = inst.volumes.find((v) => v.id === bootVolumeId && v.isBootVolume);
      if (vol) {
        matchedVolume = vol;
        volumeSizeGb = vol.sizeGb;
        break;
      }
    }

    if (!matchedVolume) {
      throw new OciApiError(
        404,
        'NotAuthorizedOrNotFound',
        `Mock boot volume "${bootVolumeId}" was not found for tenancy.`,
      );
    }

    const nowIso = new Date().toISOString();
    const existingList = state.backupsByBootVolumeId.get(bootVolumeId) ?? [];
    const suffix = crypto.randomBytes(4).toString('hex');
    const created: VolumeBackupSummary = {
      id: `ocid1.bootvolumebackup.oc1.mock.${suffix}`,
      volumeId: bootVolumeId,
      isBootVolume: true,
      displayName,
      lifecycleState: 'AVAILABLE',
      type: 'INCREMENTAL',
      sizeGb: volumeSizeGb,
      uniqueSizeGb: 4,
      timeCreated: nowIso,
    };

    existingList.push(created);
    state.backupsByBootVolumeId.set(bootVolumeId, existingList);
    matchedVolume.backupsCount = existingList.length;
    matchedVolume.lastBackupAt = nowIso;

    return { ...created };
  }
}

export function createOciProvider(mode: OracleProviderMode): IOciProvider {
  if (mode === 'sandbox_mock') {
    return new SandboxMockOciProvider();
  }
  return new RealOciProvider();
}
