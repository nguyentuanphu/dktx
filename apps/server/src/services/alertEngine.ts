import { randomUUID } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import webpush, {
  type PushSubscription,
  type RequestOptions,
  type SendResult,
  type VapidKeys,
} from 'web-push';
import {
  type AccountUsageReport,
  type AlertCategory,
  type AlertItem,
  type AlertRuleConfig,
  type AlertSeverity,
  type HnmoControlStatus,
  type OracleAccountSummary,
  type VpsInstance,
} from '@dktx/shared';
import type { ServerConfig } from '../config.js';
import type {
  CreateAlertInput,
  DktxRepositories,
  PushSubscriptionRecord,
} from '../db/repositories.js';

const KV_VAPID_PUBLIC_KEY = 'vapid_public_key';
const KV_VAPID_PRIVATE_KEY = 'vapid_private_key';
const DEFAULT_VAPID_SUBJECT = 'mailto:admin@localhost.invalid';
const DEFAULT_ALERT_DEDUPE_MINUTES = 60;

export interface TlsCertProbeResult {
  expiresAt: string;
  daysRemaining: number;
  subject?: string;
  issuer?: string;
}

export interface AlertEngineRepositories {
  kvConfig: Pick<DktxRepositories['kvConfig'], 'get' | 'set'>;
  alerts: Pick<DktxRepositories['alerts'], 'createAlert' | 'hasRecentUnackedAlert'>;
  pushSubscriptions: Pick<
    DktxRepositories['pushSubscriptions'],
    'listAll' | 'deleteByEndpoint'
  > &
    Partial<Pick<DktxRepositories['pushSubscriptions'], 'markUsed'>>;
  instances?: Partial<Pick<DktxRepositories['instances'], 'updateConnectionInfo'>>;
}

export type AlertEngineConfig = Pick<ServerConfig, 'vapidSubject' | 'rpOrigin'>;

export interface AlertEngineOptions {
  sendNotification?: (
    subscription: PushSubscription,
    payload?: string | Buffer | null,
    options?: RequestOptions,
  ) => Promise<SendResult>;
  generateVapidKeys?: () => VapidKeys;
  probeTlsCert?: (url: string, timeoutMs?: number) => Promise<TlsCertProbeResult | null>;
  now?: () => Date;
  dedupeWindowMinutes?: number;
}

function resolveVapidSubject(config: AlertEngineConfig): string {
  const candidate = config.vapidSubject?.trim();
  if (candidate && (candidate.startsWith('mailto:') || candidate.startsWith('https://'))) {
    return candidate;
  }
  const origin = config.rpOrigin?.trim();
  if (origin && origin.startsWith('https://')) {
    return origin;
  }
  return DEFAULT_VAPID_SUBJECT;
}

function extractHttpStatusCode(err: unknown): number | null {
  if (!err || typeof err !== 'object') {
    return null;
  }
  const statusCode = (err as { statusCode?: unknown }).statusCode;
  return typeof statusCode === 'number' && Number.isFinite(statusCode)
    ? statusCode
    : null;
}

function formatPeerName(
  certField: tls.PeerCertificate['subject'] | tls.PeerCertificate['issuer'] | undefined,
): string | undefined {
  if (!certField) return undefined;
  if (typeof certField.CN === 'string' && certField.CN.trim().length > 0) {
    return certField.CN.trim();
  }
  if (typeof certField.O === 'string' && certField.O.trim().length > 0) {
    return certField.O.trim();
  }
  return undefined;
}

/**
 * Connects over TLS to inspect a live HTTPS endpoint certificate's `valid_to` date.
 * Returns `null` cleanly if the URL is not HTTPS or cannot be probed.
 */
export async function checkTlsCertExpiry(
  rawUrl: string,
  timeoutMs = 3_000,
): Promise<TlsCertProbeResult | null> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'https:' || !parsed.hostname) {
    return null;
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '');
  const port = parsed.port ? Number(parsed.port) : 443;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return null;
  }

  return await new Promise<TlsCertProbeResult | null>((resolve) => {
    let settled = false;
    const socket = tls.connect({
      host,
      port,
      servername: net.isIP(host) === 0 ? host : undefined,
      // Read peer validity dates even when a cert is expired or self-signed.
      rejectUnauthorized: false,
      timeout: timeoutMs,
    });

    const finish = (result: TlsCertProbeResult | null): void => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(result);
    };

    socket.once('secureConnect', () => {
      try {
        const cert = socket.getPeerCertificate(false);
        if (!cert || typeof cert.valid_to !== 'string' || !cert.valid_to.trim()) {
          finish(null);
          return;
        }
        const expiresMs = Date.parse(cert.valid_to);
        if (!Number.isFinite(expiresMs)) {
          finish(null);
          return;
        }
        const daysRemaining = (expiresMs - Date.now()) / 86_400_000;
        finish({
          expiresAt: new Date(expiresMs).toISOString(),
          daysRemaining: Math.round(daysRemaining * 100) / 100,
          subject: formatPeerName(cert.subject),
          issuer: formatPeerName(cert.issuer),
        });
      } catch {
        finish(null);
      }
    });

    socket.once('timeout', () => finish(null));
    socket.once('error', () => finish(null));
  });
}

/**
 * Evaluates fleet, account quota/billing, TLS certificate, and HNMO bridge alerts,
 * persists deduplicated alerts, and delivers Web Push notifications with VAPID custody.
 */
export class AlertEngine {
  private readonly repos: AlertEngineRepositories;
  private readonly vapidSubject: string;
  private readonly sendNotification: (
    subscription: PushSubscription,
    payload?: string | Buffer | null,
    options?: RequestOptions,
  ) => Promise<SendResult>;
  private readonly generateVapidKeys: () => VapidKeys;
  private readonly probeTlsCert: (
    url: string,
    timeoutMs?: number,
  ) => Promise<TlsCertProbeResult | null>;
  private readonly now: () => Date;
  private readonly dedupeWindowMinutes: number;
  private vapidKeys: VapidKeys | null = null;

  constructor(
    repos: DktxRepositories | AlertEngineRepositories,
    config: ServerConfig | AlertEngineConfig,
    options: AlertEngineOptions = {},
  ) {
    this.repos = repos;
    this.vapidSubject = resolveVapidSubject(config);
    this.sendNotification =
      options.sendNotification ??
      ((sub, payload, opts) => webpush.sendNotification(sub, payload, opts));
    this.generateVapidKeys =
      options.generateVapidKeys ?? (() => webpush.generateVAPIDKeys());
    this.probeTlsCert = options.probeTlsCert ?? checkTlsCertExpiry;
    this.now = options.now ?? (() => new Date());
    this.dedupeWindowMinutes =
      options.dedupeWindowMinutes ?? DEFAULT_ALERT_DEDUPE_MINUTES;

    this.ensureVapidKeys();
  }

  private ensureVapidKeys(): VapidKeys {
    if (this.vapidKeys) {
      return this.vapidKeys;
    }

    const storedPublic = this.repos.kvConfig.get(KV_VAPID_PUBLIC_KEY);
    const storedPrivate = this.repos.kvConfig.get(KV_VAPID_PRIVATE_KEY);
    if (storedPublic && storedPrivate) {
      this.vapidKeys = {
        publicKey: storedPublic,
        privateKey: storedPrivate,
      };
      return this.vapidKeys;
    }

    const generated = this.generateVapidKeys();
    this.repos.kvConfig.set(KV_VAPID_PUBLIC_KEY, generated.publicKey, false);
    this.repos.kvConfig.set(KV_VAPID_PRIVATE_KEY, generated.privateKey, true);
    this.vapidKeys = generated;
    return generated;
  }

  /**
   * Returns the persisted VAPID public key used by browser PWA PushManager subscriptions.
   */
  getVapidPublicKey(): string {
    return this.ensureVapidKeys().publicKey;
  }

  /**
   * Sends a Web Push notification for `alert` to all active subscribers,
   * automatically purging expired `410` / `404` subscriptions.
   */
  async sendPushToSubscribers(
    alert: AlertItem,
  ): Promise<{ sent: number; failed: number }> {
    const subscriptions = this.repos.pushSubscriptions.listAll();
    if (subscriptions.length === 0) {
      return { sent: 0, failed: 0 };
    }

    const keys = this.ensureVapidKeys();
    const payload = JSON.stringify({
      id: alert.id,
      category: alert.category,
      severity: alert.severity,
      title: alert.title,
      message: alert.message,
      oracleAccountId: alert.oracleAccountId,
      instanceId: alert.instanceId,
      instanceName: alert.instanceName,
      createdAt: alert.createdAt,
      url: alert.instanceId ? `/instances/${alert.instanceId}` : '/alerts',
    });

    const requestOptions: RequestOptions = {
      vapidDetails: {
        subject: this.vapidSubject,
        publicKey: keys.publicKey,
        privateKey: keys.privateKey,
      },
      TTL: 3_600,
      urgency: alert.severity === 'critical' ? 'high' : 'normal',
    };

    let sent = 0;
    let failed = 0;

    await Promise.all(
      subscriptions.map(async (record: PushSubscriptionRecord) => {
        const subscription: PushSubscription = {
          endpoint: record.endpoint,
          keys: {
            p256dh: record.p256dh,
            auth: record.auth,
          },
        };
        try {
          await this.sendNotification(subscription, payload, requestOptions);
          this.repos.pushSubscriptions.markUsed?.(record.endpoint);
          sent += 1;
        } catch (err) {
          failed += 1;
          const statusCode = extractHttpStatusCode(err);
          if (statusCode === 410 || statusCode === 404) {
            this.repos.pushSubscriptions.deleteByEndpoint(record.endpoint);
          }
        }
      }),
    );

    return { sent, failed };
  }

  private async raiseAlert(
    input: Omit<CreateAlertInput, 'id' | 'createdAt'> & { dedupeKey: string },
  ): Promise<AlertItem | null> {
    if (
      this.repos.alerts.hasRecentUnackedAlert(
        input.dedupeKey,
        this.dedupeWindowMinutes,
      )
    ) {
      return null;
    }

    const created = this.repos.alerts.createAlert({
      id: randomUUID(),
      createdAt: this.now().toISOString(),
      ...input,
    });

    if (created.severity === 'warning' || created.severity === 'critical') {
      try {
        await this.sendPushToSubscribers(created);
      } catch {
        // Push delivery failures must never abort alert persistence.
      }
    }

    return created;
  }

  /**
   * Evaluates health, utilization, idle reclamation risk, and TLS certificate expiry
   * for a single VPS instance against `rules`.
   */
  async evaluateInstanceAlerts(
    instance: VpsInstance,
    rules: AlertRuleConfig,
  ): Promise<AlertItem[]> {
    const raised: AlertItem[] = [];
    const pushIfNew = async (
      category: AlertCategory,
      severity: AlertSeverity,
      title: string,
      message: string,
      metricValue: number | null,
      thresholdValue: number | null,
    ): Promise<void> => {
      const alert = await this.raiseAlert({
        category,
        severity,
        oracleAccountId: instance.oracleAccountId,
        instanceId: instance.id,
        instanceName: instance.displayName,
        title,
        message,
        metricValue,
        thresholdValue,
        dedupeKey: `${category}:instance:${instance.id}`,
      });
      if (alert) raised.push(alert);
    };

    if (
      instance.lifecycleState !== 'RUNNING' &&
      instance.lifecycleState !== 'STARTING' &&
      instance.lifecycleState !== 'PROVISIONING'
    ) {
      await pushIfNew(
        'instance_down',
        'critical',
        `Instance down: ${instance.displayName}`,
        `${instance.displayName} (${instance.accountLabel || instance.region}) is in state ${instance.lifecycleState}.`,
        null,
        null,
      );
    }

    const metric = instance.latestMetric;
    if (metric) {
      if (metric.cpuPercent !== null && metric.cpuPercent >= rules.cpuHighPercent) {
        await pushIfNew(
          'high_cpu',
          metric.cpuPercent >= 98 ? 'critical' : 'warning',
          `High CPU on ${instance.displayName}`,
          `CPU utilization is ${metric.cpuPercent.toFixed(1)}% (threshold ${rules.cpuHighPercent}%).`,
          metric.cpuPercent,
          rules.cpuHighPercent,
        );
      }

      if (
        metric.memoryPercent !== null &&
        metric.memoryPercent >= rules.memoryHighPercent
      ) {
        await pushIfNew(
          'high_memory',
          metric.memoryPercent >= 96 ? 'critical' : 'warning',
          `High memory on ${instance.displayName}`,
          `Memory utilization is ${metric.memoryPercent.toFixed(1)}% (threshold ${rules.memoryHighPercent}%).`,
          metric.memoryPercent,
          rules.memoryHighPercent,
        );
      }

      if (
        metric.diskUsedPercent !== null &&
        metric.diskUsedPercent >= rules.diskAlmostFullPercent
      ) {
        await pushIfNew(
          'disk_almost_full',
          metric.diskUsedPercent >= 95 ? 'critical' : 'warning',
          `Disk almost full on ${instance.displayName}`,
          `Disk usage is ${metric.diskUsedPercent.toFixed(1)}% (threshold ${rules.diskAlmostFullPercent}%).`,
          metric.diskUsedPercent,
          rules.diskAlmostFullPercent,
        );
      }
    }

    if (instance.idleRisk?.atRisk) {
      await pushIfNew(
        'idle_reclamation_risk',
        'warning',
        `OCI idle reclamation risk: ${instance.displayName}`,
        instance.idleRisk.reason ??
          `${instance.displayName} is below OCI Always Free 7-day P95 activity thresholds and may be reclaimed.`,
        instance.idleRisk.cpuP95_7d,
        20,
      );
    }

    if (rules.certExpiryWarningDays > 0) {
      let expiresAtIso = instance.tlsCertExpiresAt;
      let daysRemaining: number | null = null;

      if (expiresAtIso) {
        const expiresMs = Date.parse(expiresAtIso);
        if (Number.isFinite(expiresMs)) {
          daysRemaining = (expiresMs - this.now().getTime()) / 86_400_000;
        }
      } else if (instance.tlsCheckUrl) {
        const probe = await this.probeTlsCert(instance.tlsCheckUrl);
        if (probe) {
          expiresAtIso = probe.expiresAt;
          daysRemaining = probe.daysRemaining;
          this.repos.instances?.updateConnectionInfo?.(instance.id, {
            tlsCertExpiresAt: probe.expiresAt,
          });
        }
      }

      if (daysRemaining !== null && daysRemaining < rules.certExpiryWarningDays) {
        const roundedDays = Math.round(daysRemaining * 10) / 10;
        await pushIfNew(
          'cert_expiring',
          daysRemaining <= 3 ? 'critical' : 'warning',
          `TLS certificate expiring on ${instance.displayName}`,
          daysRemaining <= 0
            ? `TLS certificate expired (${expiresAtIso}).`
            : `TLS certificate expires in ${roundedDays} day(s) (${expiresAtIso}).`,
          roundedDays,
          rules.certExpiryWarningDays,
        );
      }
    }

    return raised;
  }

  /**
   * Evaluates billing anomalies and Always Free quota saturation for an Oracle account.
   */
  async evaluateAccountAlerts(
    account: OracleAccountSummary,
    usage: AccountUsageReport,
    rules: AlertRuleConfig,
  ): Promise<AlertItem[]> {
    const raised: AlertItem[] = [];

    const periodStartMs = Date.parse(usage.periodStart);
    const nowMs = this.now().getTime();
    const elapsedDays =
      Number.isFinite(periodStartMs) && nowMs > periodStartMs
        ? Math.max(1, (nowMs - periodStartMs) / 86_400_000)
        : 1;
    const avgDailyUsd = usage.totalCostUsd / elapsedDays;
    const forecastDailyUsd =
      usage.forecastMonthEndUsd !== null && usage.forecastMonthEndUsd !== undefined
        ? usage.forecastMonthEndUsd / 30
        : 0;
    const effectiveDailyUsd = Math.max(avgDailyUsd, forecastDailyUsd);

    if (
      rules.unusualDailyCostUsd > 0 &&
      effectiveDailyUsd >= rules.unusualDailyCostUsd
    ) {
      const roundedDaily = Math.round(effectiveDailyUsd * 100) / 100;
      const alert = await this.raiseAlert({
        category: 'unusual_cost',
        severity:
          effectiveDailyUsd >= rules.unusualDailyCostUsd * 3
            ? 'critical'
            : 'warning',
        oracleAccountId: account.id,
        instanceId: null,
        instanceName: null,
        title: `Unusual OCI spend on ${account.label}`,
        message: `Estimated daily spend is ${roundedDaily.toFixed(2)} ${usage.currency}/day (period total ${usage.totalCostUsd.toFixed(2)} ${usage.currency}, threshold ${rules.unusualDailyCostUsd.toFixed(2)}/day).`,
        metricValue: roundedDaily,
        thresholdValue: rules.unusualDailyCostUsd,
        dedupeKey: `unusual_cost:account:${account.id}`,
      });
      if (alert) raised.push(alert);
    }

    const q = usage.quota;
    const quotaChecks: Array<{ label: string; used: number; limit: number }> = [
      {
        label: 'Ampere OCPU hrs',
        used: usage.ampereOcpuHoursUsed,
        limit: q.ampereOcpuHoursLimit,
      },
      {
        label: 'Ampere GB hrs',
        used: usage.ampereGbHoursUsed,
        limit: q.ampereGbHoursLimit,
      },
      {
        label: 'AMD E2.1.Micro VMs',
        used: usage.amdMicroCountUsed,
        limit: q.amdMicroCountLimit,
      },
      {
        label: 'Boot + Block storage GB',
        used: usage.blockStorageGbUsed,
        limit: q.blockStorageGbLimit,
      },
      {
        label: 'Volume backups',
        used: usage.volumeBackupsCountUsed,
        limit: q.volumeBackupsCountLimit,
      },
      {
        label: 'Outbound egress TB',
        used: usage.outboundEgressGbUsed / 1024,
        limit: q.outboundEgressTbLimit,
      },
    ];

    const breached = quotaChecks
      .filter((item) => item.limit > 0)
      .map((item) => ({
        label: item.label,
        percent: (item.used / item.limit) * 100,
      }))
      .filter((item) => item.percent >= rules.freeTierWarningPercent);

    if (breached.length > 0) {
      const maxPercent = Math.round(
        Math.max(...breached.map((b) => b.percent)) * 10,
      ) / 10;
      const summary = breached
        .map((b) => `${b.label} (${b.percent.toFixed(1)}%)`)
        .join(', ');
      const alert = await this.raiseAlert({
        category: 'free_tier_limit',
        severity: maxPercent >= 95 ? 'critical' : 'warning',
        oracleAccountId: account.id,
        instanceId: null,
        instanceName: null,
        title: `OCI Always Free quota warning on ${account.label}`,
        message: `Approaching/exceeding Always Free caps: ${summary}.`,
        metricValue: maxPercent,
        thresholdValue: rules.freeTierWarningPercent,
        dedupeKey: `free_tier_limit:account:${account.id}`,
      });
      if (alert) raised.push(alert);
    }

    return raised;
  }

  /**
   * Evaluates HNMO Bridge status for realm availability, crash loops, disk space, and backup integrity.
   */
  async evaluateHnmoAlerts(
    instance: VpsInstance,
    status: HnmoControlStatus,
  ): Promise<AlertItem[]> {
    const raised: AlertItem[] = [];

    const downItems: string[] = [];
    if (!status.database) downItems.push('Database');
    if (!status.gameServer) {
      downItems.push(
        status.gameServerDownReason
          ? `GameServer (${status.gameServerDownReason})`
          : 'GameServer',
      );
    }
    if (!status.webGame) {
      downItems.push(
        status.webGameReason ? `WebGame (${status.webGameReason})` : 'WebGame',
      );
    }
    for (const realm of status.realmStatuses ?? []) {
      if (
        realm.enabled &&
        (!realm.running || realm.state === 'stopped' || realm.state === 'off')
      ) {
        downItems.push(
          realm.downReason
            ? `${realm.name} [${realm.season}] (${realm.downReason})`
            : `${realm.name} [${realm.season}]`,
        );
      }
    }

    if (downItems.length > 0) {
      const alert = await this.raiseAlert({
        category: 'hnmo_realm_down',
        severity: 'critical',
        oracleAccountId: instance.oracleAccountId,
        instanceId: instance.id,
        instanceName: instance.displayName,
        title: `HNMO service/realm down on ${instance.displayName}`,
        message: `Unavailable components: ${downItems.join(', ')}.`,
        metricValue: downItems.length,
        thresholdValue: 0,
        dedupeKey: `hnmo_realm_down:hnmo:${instance.id}`,
      });
      if (alert) raised.push(alert);
    }

    const unackedIncidents =
      status.crashWatch?.incidents.filter((i) => !i.acknowledged) ?? [];
    const crashCount = Math.max(
      status.crashWatch?.unacknowledgedCount ?? 0,
      unackedIncidents.length,
    );
    if (crashCount > 0) {
      const latestReason = unackedIncidents[0]?.reason ?? 'crash detected';
      const alert = await this.raiseAlert({
        category: 'hnmo_crash_loop',
        severity: crashCount >= 3 ? 'critical' : 'warning',
        oracleAccountId: instance.oracleAccountId,
        instanceId: instance.id,
        instanceName: instance.displayName,
        title: `HNMO crash watch incident on ${instance.displayName}`,
        message: `${crashCount} unacknowledged crash incident(s); latest: ${latestReason}.`,
        metricValue: crashCount,
        thresholdValue: 1,
        dedupeKey: `hnmo_crash_loop:hnmo:${instance.id}`,
      });
      if (alert) raised.push(alert);
    }

    if (status.disk && (status.disk.lowDiskWarning || status.disk.usedPercent >= 85)) {
      const alert = await this.raiseAlert({
        category: 'disk_almost_full',
        severity: status.disk.usedPercent >= 95 ? 'critical' : 'warning',
        oracleAccountId: instance.oracleAccountId,
        instanceId: instance.id,
        instanceName: instance.displayName,
        title: `Low disk space on HNMO host ${instance.displayName}`,
        message: `HNMO host disk usage is ${status.disk.usedPercent.toFixed(1)}% (${status.disk.freeMb} MB free).`,
        metricValue: status.disk.usedPercent,
        thresholdValue: 85,
        dedupeKey: `disk_almost_full:instance:${instance.id}`,
      });
      if (alert) raised.push(alert);
    }

    const badBackups = (status.backups ?? []).filter(
      (b) => b.sizeBytes <= 0 || b.hasDatabaseDump === false,
    );
    if (badBackups.length > 0) {
      const alert = await this.raiseAlert({
        category: 'backup_failed',
        severity: 'warning',
        oracleAccountId: instance.oracleAccountId,
        instanceId: instance.id,
        instanceName: instance.displayName,
        title: `HNMO backup integrity warning on ${instance.displayName}`,
        message: `Detected ${badBackups.length} incomplete backup archive(s): ${badBackups.map((b) => b.fileName).join(', ')}.`,
        metricValue: badBackups.length,
        thresholdValue: 0,
        dedupeKey: `backup_failed:hnmo:${instance.id}`,
      });
      if (alert) raised.push(alert);
    }

    return raised;
  }
}
