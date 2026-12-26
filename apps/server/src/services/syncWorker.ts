import {
  DEFAULT_ALERT_RULES,
  type AccountUsageReport,
  type AlertItem,
  type AlertRuleConfig,
  type OracleAccountSummary,
  type OracleProviderMode,
  type VpsInstance,
} from '@dktx/shared';
import type { DktxRepositories } from '../db/repositories.js';
import {
  createOciProvider,
  type IOciProvider,
  type OciSyncedData,
} from '../oci/provider.js';
import type { OciSigningCredentials } from '../oci/signer.js';
import type { AuditLogInput, AuditLogger } from '../security/audit.js';
import type { AlertEngine } from './alertEngine.js';
import type { HnmoBridgeClient } from './hnmoBridge.js';
import { runNightlyEncryptedBackupsIfDue } from './hnmoEncryptedBackup.js';

export interface SyncWorkerRepositories {
  oracleAccounts: Pick<
    DktxRepositories['oracleAccounts'],
    | 'listAccounts'
    | 'getAccountById'
    | 'getDecryptedAccountCredentials'
    | 'updateSyncStatus'
    | 'upsertCompartments'
  > & Partial<Pick<DktxRepositories['oracleAccounts'], 'updateAccount'>>;
  instances: Pick<
    DktxRepositories['instances'],
    | 'upsertInstance'
    | 'getInstanceById'
    | 'recordMetric'
    | 'replaceVolumes'
  >;
  accountUsages: Pick<DktxRepositories['accountUsages'], 'upsertUsage'>;
  alerts: Partial<Pick<DktxRepositories['alerts'], 'getAlertRules' | 'createAlert' | 'hasRecentUnackedAlert'>>;
  kvConfig?: Partial<Pick<DktxRepositories['kvConfig'], 'get' | 'set' | 'delete'>>;
  hnmoLinks: Pick<
    DktxRepositories['hnmoLinks'],
    'getDecryptedCredentials' | 'getDecryptedHostToken' | 'updatePollResult'
  > &
    Partial<Pick<DktxRepositories['hnmoLinks'], 'getLinkByInstanceId'>>;
}

export interface SyncWorkerAuditLogger {
  log(input: AuditLogInput): unknown;
}

export interface SyncWorkerOptions {
  providerFactory?: (mode: OracleProviderMode) => Pick<IOciProvider, 'syncAccount'>;
  backupsRootDir?: string;
}

export interface SyncAccountResult {
  accountId: string;
  accountLabel: string;
  ok: boolean;
  instanceCount: number;
  runningCount: number;
  alertsTriggered: number;
  hnmoPolledCount: number;
  error: string | null;
}

export interface SyncAllResult {
  startedAt: string;
  finishedAt: string;
  accountsProcessed: number;
  succeeded: number;
  failed: number;
  results: SyncAccountResult[];
}

/**
 * Background multi-account OCI sync worker that refreshes compartments, instances,
 * metrics, volumes, Always Free usage, evaluates alerts, and polls linked HNMO Bridges.
 */
export class SyncWorker {
  private readonly repos: SyncWorkerRepositories;
  private readonly alertEngine: AlertEngine;
  private readonly hnmoBridge: HnmoBridgeClient;
  private readonly auditLogger: SyncWorkerAuditLogger;
  private readonly intervalMs: number;
  private readonly providerFactory: (
    mode: OracleProviderMode,
  ) => Pick<IOciProvider, 'syncAccount'>;
  private readonly backupsRootDir: string | null;

  private timer: NodeJS.Timeout | null = null;
  private allSyncInFlight: Promise<SyncAllResult> | null = null;
  private nightlyBackupInFlight: Promise<unknown> | null = null;
  private readonly activeAccountSyncs = new Map<string, Promise<SyncAccountResult>>();

  constructor(
    repos: DktxRepositories | SyncWorkerRepositories,
    alertEngine: AlertEngine,
    hnmoBridge: HnmoBridgeClient,
    auditLogger: AuditLogger | SyncWorkerAuditLogger,
    intervalMs = 60_000,
    options: SyncWorkerOptions = {},
  ) {
    this.repos = repos;
    this.alertEngine = alertEngine;
    this.hnmoBridge = hnmoBridge;
    this.auditLogger = auditLogger;
    this.intervalMs = Math.max(1_000, Math.floor(intervalMs));
    this.providerFactory = options.providerFactory ?? createOciProvider;
    this.backupsRootDir = options.backupsRootDir ?? null;
  }

  private safeAudit(input: AuditLogInput): void {
    try {
      this.auditLogger.log(input);
    } catch {
      // Audit storage errors must not crash background polling loops.
    }
  }

  private getRules(): AlertRuleConfig {
    return this.repos.alerts.getAlertRules?.() ?? { ...DEFAULT_ALERT_RULES };
  }

  /**
   * Synchronizes a single Oracle account by ID, deduplicating concurrent requests
   * for the same account.
   */
  async syncAccount(accountId: string): Promise<SyncAccountResult> {
    const existingInFlight = this.activeAccountSyncs.get(accountId);
    if (existingInFlight) {
      return existingInFlight;
    }

    const promise = this.runAccountSync(accountId).finally(() => {
      this.activeAccountSyncs.delete(accountId);
    });
    this.activeAccountSyncs.set(accountId, promise);
    return promise;
  }

  private async runAccountSync(accountId: string): Promise<SyncAccountResult> {
    const account = this.repos.oracleAccounts.getAccountById(accountId);
    if (!account) {
      throw new Error(`Oracle account "${accountId}" not found.`);
    }
    if (account.accountKind === 'hnmo_direct') {
      // Machines paired straight with HNMO have no Oracle side to sync.
      return {
        accountId: account.id,
        accountLabel: account.label,
        ok: true,
        instanceCount: account.instanceCount,
        runningCount: account.runningCount,
        alertsTriggered: 0,
        hnmoPolledCount: 0,
        error: null,
      };
    }

    const nowIso = new Date().toISOString();
    let alertsTriggered = 0;
    let hnmoPolledCount = 0;

    try {
      const creds =
        this.repos.oracleAccounts.getDecryptedAccountCredentials(accountId);
      if (!creds) {
        throw new Error(`Missing stored credentials for account "${account.label}".`);
      }
      if (
        account.providerMode === 'oci' &&
        (!creds.privateKeyPem || !creds.privateKeyPem.trim())
      ) {
        throw new Error(
          `Missing OCI API private key PEM for account "${account.label}".`,
        );
      }

      const signingCreds: OciSigningCredentials = {
        tenancyOcid: creds.tenancyOcid,
        userOcid: creds.userOcid,
        keyFingerprint: creds.keyFingerprint,
        privateKeyPem: creds.privateKeyPem ?? '',
      };

      const provider = this.providerFactory(account.providerMode);
      const synced: OciSyncedData = await provider.syncAccount(signingCreds, {
        id: account.id,
        label: account.label,
        homeRegion: account.homeRegion,
        regions: account.regions,
        quota: account.quota,
      });

      const discoveredRegions = Array.from(
        new Set(
          (synced.discoveredRegions ?? [])
            .map((r) => r.trim().toLowerCase())
            .filter(Boolean),
        ),
      );
      const missingRegions = discoveredRegions.filter((r) => !account.regions.includes(r));
      const suggestedHomeRegion =
        synced.detectedHomeRegion && synced.detectedHomeRegion !== account.homeRegion
          ? synced.detectedHomeRegion
          : null;

      if (missingRegions.length > 0 || suggestedHomeRegion) {
        const suggestionKey = `region_suggestion:${account.id}`;
        const suggestion = {
          suggestedRegions: Array.from(new Set([...account.regions, ...missingRegions])),
          suggestedHomeRegion,
          missingRegions,
          detectedAt: new Date().toISOString(),
        };
        this.repos.kvConfig?.set?.(suggestionKey, JSON.stringify(suggestion), false);

        const dedupeKey = `region-suggestion:${account.id}`;
        const alreadyAlerted = this.repos.alerts.hasRecentUnackedAlert?.(dedupeKey, 360) ?? false;
        if (!alreadyAlerted) {
          this.repos.alerts.createAlert?.({
            category: 'region_discovery',
            severity: 'info',
            oracleAccountId: account.id,
            title: `OCI region suggestion for ${account.label}`,
            message:
              `Detected ${missingRegions.length > 0 ? `unmonitored region(s): ${missingRegions.join(', ')}` : 'a home region update'}${suggestedHomeRegion ? ` (home region: ${suggestedHomeRegion})` : ''}. Review and apply via POST /api/accounts/${account.id}/discover-regions with 2FA step-up.`,
            dedupeKey,
          });
          this.auditLogger.log({
            actorLoginName: 'system:sync-worker',
            actorRole: 'Administrator',
            sourceIp: '127.0.0.1',
            operation: 'oci.account.regions_suggested',
            targetType: 'oracle_account',
            targetId: account.id,
            outcome: 'success',
            details: {
              missingRegions,
              suggestedHomeRegion,
            },
          });
        }
      } else {
        this.repos.kvConfig?.delete?.(`region_suggestion:${account.id}`);
      }

      this.repos.oracleAccounts.upsertCompartments(account.id, synced.compartments);

      const savedInstances: VpsInstance[] = [];
      for (const inst of synced.instances) {
        const upserted = this.repos.instances.upsertInstance({
          oracleAccountId: account.id,
          compartmentId: inst.compartmentId,
          compartmentName: inst.compartmentName,
          region: inst.region,
          ociInstanceId: inst.ociInstanceId,
          displayName: inst.displayName,
          shape: inst.shape,
          ocpus: inst.ocpus,
          memoryGb: inst.memoryGb,
          osType: inst.osType,
          osName: inst.osName,
          lifecycleState: inst.lifecycleState,
          tailscaleIp: inst.tailscaleIp,
          tailscaleHostname: inst.tailscaleHostname,
          privateIp: inst.privateIp,
          publicIp: inst.publicIp,
          sshPort: inst.sshPort,
          sshUsername: inst.sshUsername,
          rdpPort: inst.rdpPort,
          rdpUsername: inst.rdpUsername,
          isAlwaysFreeCandidate: inst.isAlwaysFreeCandidate,
          windowsLicenseNotice: inst.windowsLicenseNotice,
          tlsCheckUrl: inst.tlsCheckUrl,
          tlsCertExpiresAt: inst.tlsCertExpiresAt,
          idleRisk: inst.idleRisk,
          lastSeenAt: nowIso,
        });

        this.repos.instances.replaceVolumes(upserted.id, account.id, inst.volumes);
        if (
          inst.latestMetric &&
          upserted.latestMetric?.timestampUtc !== inst.latestMetric.timestampUtc
        ) {
          this.repos.instances.recordMetric(upserted.id, inst.latestMetric);
        }

        const refreshed = this.repos.instances.getInstanceById(upserted.id) ?? {
          ...upserted,
          latestMetric: inst.latestMetric,
          volumes: inst.volumes,
        };
        savedInstances.push(refreshed);
      }

      this.repos.accountUsages.upsertUsage({
        accountId: account.id,
        ...synced.usage,
      });

      this.repos.oracleAccounts.updateSyncStatus(account.id, 'ok', null, nowIso);
      const updatedAccount: OracleAccountSummary =
        this.repos.oracleAccounts.getAccountById(account.id) ?? {
          ...account,
          lastSyncAt: nowIso,
          lastSyncStatus: 'ok',
          lastError: null,
          instanceCount: savedInstances.length,
          runningCount: savedInstances.filter(
            (i) => i.lifecycleState === 'RUNNING',
          ).length,
          monthlyCostUsd: synced.usage.totalCostUsd,
        };

      const rules = this.getRules();
      const usageReport: AccountUsageReport = {
        accountId: account.id,
        accountLabel: updatedAccount.label,
        ...synced.usage,
      };
      const accountAlerts = await this.alertEngine.evaluateAccountAlerts(
        updatedAccount,
        usageReport,
        rules,
      );
      alertsTriggered += accountAlerts.length;

      for (const instance of savedInstances) {
        let evaluatedInstance = instance;
        const hnmoLink = this.repos.hnmoLinks.getLinkByInstanceId?.(instance.id) ?? null;
        if (hnmoLink && hnmoLink.enabled && (hnmoLink.rePairRequired || !hnmoLink.hasPairedDevice)) {
          this.repos.hnmoLinks.updatePollResult(
            instance.id,
            hnmoLink.lastStatus,
            hnmoLink.rePairReason ??
              'Re-pair required: legacy HNMO link has no paired device.',
            nowIso,
          );
          const instAlerts = await this.alertEngine.evaluateInstanceAlerts(
            evaluatedInstance,
            rules,
          );
          alertsTriggered += instAlerts.length;
          continue;
        }
        const hnmoCreds = this.repos.hnmoLinks.getDecryptedCredentials(instance.id);
        if (hnmoCreds && hnmoCreds.enabled) {
          hnmoPolledCount += 1;
          try {
            const hnmoStatus = await this.hnmoBridge.getStatus({
              bridgeBaseUrl: hnmoCreds.bridgeBaseUrl,
              bearerToken: hnmoCreds.bearerToken,
              mockMode: account.providerMode === 'sandbox_mock',
            });
            this.repos.hnmoLinks.updatePollResult(
              instance.id,
              hnmoStatus,
              null,
              nowIso,
            );

            if (
              hnmoStatus.disk &&
              typeof hnmoStatus.disk.usedPercent === 'number' &&
              Number.isFinite(hnmoStatus.disk.usedPercent)
            ) {
              const baseMetric = evaluatedInstance.latestMetric;
              const enrichedMetric = {
                timestampUtc: nowIso,
                cpuPercent: baseMetric?.cpuPercent ?? null,
                memoryPercent: baseMetric?.memoryPercent ?? null,
                diskUsedPercent: hnmoStatus.disk.usedPercent,
                diskReadBytesPerSec: baseMetric?.diskReadBytesPerSec ?? null,
                diskWriteBytesPerSec: baseMetric?.diskWriteBytesPerSec ?? null,
                netInBytesPerSec: baseMetric?.netInBytesPerSec ?? null,
                netOutBytesPerSec: baseMetric?.netOutBytesPerSec ?? null,
                uptimeSeconds: baseMetric?.uptimeSeconds ?? null,
              };
              this.repos.instances.recordMetric(instance.id, enrichedMetric);
              evaluatedInstance = {
                ...evaluatedInstance,
                latestMetric: enrichedMetric,
              };
            }

            const hnmoAlerts: AlertItem[] =
              await this.alertEngine.evaluateHnmoAlerts(
                evaluatedInstance,
                hnmoStatus,
              );
            alertsTriggered += hnmoAlerts.length;
          } catch (bridgeErr) {
            const errMsg =
              bridgeErr instanceof Error
                ? bridgeErr.message
                : String(bridgeErr);
            this.repos.hnmoLinks.updatePollResult(
              instance.id,
              null,
              errMsg,
              nowIso,
            );
          }
        }

        const instAlerts = await this.alertEngine.evaluateInstanceAlerts(
          evaluatedInstance,
          rules,
        );
        alertsTriggered += instAlerts.length;
      }

      const runningCount = savedInstances.filter(
        (i) => i.lifecycleState === 'RUNNING',
      ).length;

      this.safeAudit({
        actorUserId: null,
        actorLoginName: 'system:sync-worker',
        actorRole: 'System',
        sourceIp: '127.0.0.1',
        operation: 'oci.sync',
        targetType: 'oracle_account',
        targetId: account.id,
        outcome: 'success',
        details: {
          accountLabel: account.label,
          providerMode: account.providerMode,
          instanceCount: savedInstances.length,
          runningCount,
          alertsTriggered,
          hnmoPolledCount,
        },
      });

      return {
        accountId: account.id,
        accountLabel: account.label,
        ok: true,
        instanceCount: savedInstances.length,
        runningCount,
        alertsTriggered,
        hnmoPolledCount,
        error: null,
      };
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : String(err);
      this.repos.oracleAccounts.updateSyncStatus(
        account.id,
        'error',
        errorMessage,
        nowIso,
      );

      this.safeAudit({
        actorUserId: null,
        actorLoginName: 'system:sync-worker',
        actorRole: 'System',
        sourceIp: '127.0.0.1',
        operation: 'oci.sync',
        targetType: 'oracle_account',
        targetId: account.id,
        outcome: 'failed',
        details: {
          accountLabel: account.label,
          providerMode: account.providerMode,
          error: errorMessage,
        },
      });

      return {
        accountId: account.id,
        accountLabel: account.label,
        ok: false,
        instanceCount: 0,
        runningCount: 0,
        alertsTriggered,
        hnmoPolledCount,
        error: errorMessage,
      };
    }
  }

  /**
   * Synchronizes all enabled Oracle accounts concurrently with failure isolation
   * and an overlap guard so overlapping timer ticks coalesce cleanly.
   */
  async syncAllEnabledAccounts(): Promise<SyncAllResult> {
    if (this.allSyncInFlight) {
      return this.allSyncInFlight;
    }

    const run = async (): Promise<SyncAllResult> => {
      const startedAt = new Date().toISOString();
      const enabledAccounts = this.repos.oracleAccounts
        .listAccounts()
        .filter((acc) => acc.enabled);

      const settled = await Promise.allSettled(
        enabledAccounts.map((acc) => this.syncAccount(acc.id)),
      );

      const results: SyncAccountResult[] = settled.map((item, idx) => {
        if (item.status === 'fulfilled') {
          return item.value;
        }
        const acc = enabledAccounts[idx];
        const msg =
          item.reason instanceof Error
            ? item.reason.message
            : String(item.reason);
        return {
          accountId: acc.id,
          accountLabel: acc.label,
          ok: false,
          instanceCount: 0,
          runningCount: 0,
          alertsTriggered: 0,
          hnmoPolledCount: 0,
          error: msg,
        };
      });

      const succeeded = results.filter((r) => r.ok).length;
      const failed = results.length - succeeded;

      if (
        this.backupsRootDir &&
        !this.nightlyBackupInFlight &&
        'listLinks' in this.repos.hnmoLinks &&
        typeof this.repos.hnmoLinks.listLinks === 'function'
      ) {
        // Run beside sync without blocking syncAllEnabledAccounts or holding up other accounts.
        this.nightlyBackupInFlight = runNightlyEncryptedBackupsIfDue({
          hnmoBridge: this.hnmoBridge,
          hnmoLinks: this.repos.hnmoLinks as DktxRepositories['hnmoLinks'],
          instances: this.repos.instances,
          oracleAccounts: this.repos.oracleAccounts,
          backupsRootDir: this.backupsRootDir,
        })
          .catch(() => {
            // Nightly backup failures are isolated per link and recorded with exponential backoff.
          })
          .finally(() => {
            this.nightlyBackupInFlight = null;
          });
      }

      return {
        startedAt,
        finishedAt: new Date().toISOString(),
        accountsProcessed: results.length,
        succeeded,
        failed,
        results,
      };
    };

    this.allSyncInFlight = run().finally(() => {
      this.allSyncInFlight = null;
    });
    return this.allSyncInFlight;
  }

  /**
   * Starts periodic background synchronization across all enabled Oracle accounts.
   */
  start(runImmediately = false): void {
    if (this.timer) {
      return;
    }
    this.timer = setInterval(() => {
      void this.syncAllEnabledAccounts().catch(() => {
        // Per-account failures are isolated and recorded in account sync status.
      });
    }, this.intervalMs);
    this.timer.unref();

    if (runImmediately) {
      void this.syncAllEnabledAccounts().catch(() => {
        // Ignore unhandled rejections on fire-and-forget initial tick.
      });
    }
  }

  /**
   * Stops the periodic sync timer cleanly.
   */
  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}
