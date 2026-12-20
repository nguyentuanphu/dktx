import { randomBytes } from 'node:crypto';
import { Router } from 'express';
import {
  canPerform,
  groupOciRegionsForSelect,
  hasRole,
  mergeOciRegionCatalog,
  type AccountUsageReport,
  type DashboardSummary,
  type OciApiRegionEntry,
  type OracleAccountCreateInput,
  type OracleAccountSummary,
  type OracleAccountUpdateInput,
  type OracleFreeTierQuota,
  type OraclePrivilegeMode,
  type OracleProviderMode,
  type OracleRegionSuggestion,
} from '@dktx/shared';
import { evaluateFreeTierUsage } from '../oci/freeTier.js';
import { createOciProvider } from '../oci/provider.js';
import { generateOciApiKeyPairAsync } from '../oci/signer.js';
import { withTransaction } from '../db/database.js';
import {
  asyncRoute,
  getParam,
  requireAuth,
  requireRole,
  sanitizeAccountSummary,
  sanitizeInstance,
  verifyStepUp,
  type AppServices,
  type RequestWithAuth,
} from './middleware.js';

const REGION_RE = /^[a-z0-9-]+$/i;
const discoveredApiRegionsCache = new Map<string, OciApiRegionEntry>();

function recordDiscoveredRegions(items: readonly OciApiRegionEntry[] | undefined): void {
  if (!Array.isArray(items)) return;
  for (const item of items) {
    const name = String(item?.name ?? '').trim().toLowerCase();
    if (!name || !REGION_RE.test(name)) continue;
    discoveredApiRegionsCache.set(name, {
      key: item?.key ? String(item.key).trim().toUpperCase() : undefined,
      name,
    });
  }
}

function sanitizeQuotaPatch(raw: unknown): Partial<OracleFreeTierQuota> | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const q = raw as Record<string, unknown>;
  const out: Partial<OracleFreeTierQuota> = {};
  const assignPositive = (key: keyof OracleFreeTierQuota): void => {
    const val = q[key];
    if (typeof val === 'number' && Number.isFinite(val) && val >= 0) {
      out[key] = val;
    }
  };
  assignPositive('ampereOcpuHoursLimit');
  assignPositive('ampereGbHoursLimit');
  assignPositive('amdMicroCountLimit');
  assignPositive('blockStorageGbLimit');
  assignPositive('volumeBackupsCountLimit');
  assignPositive('outboundEgressTbLimit');
  return Object.keys(out).length > 0 ? out : undefined;
}

function sanitizeRegions(rawRegions: unknown, homeRegion: string): string[] {
  const list = Array.isArray(rawRegions)
    ? rawRegions
        .filter((r): r is string => typeof r === 'string')
        .map((r) => r.trim().toLowerCase())
        .filter((r) => REGION_RE.test(r))
    : [];
  if (homeRegion && !list.includes(homeRegion)) {
    list.unshift(homeRegion);
  }
  return Array.from(new Set(list));
}

function buildAccountView(
  services: AppServices,
  account: OracleAccountSummary,
): OracleAccountSummary {
  const sanitized = sanitizeAccountSummary(account);
  const rawSuggestion = services.repos.kvConfig?.get(`region_suggestion:${account.id}`);
  if (!rawSuggestion) {
    return sanitized;
  }
  try {
    const parsed = JSON.parse(rawSuggestion) as OracleRegionSuggestion;
    const missing = Array.isArray(parsed.missingRegions)
      ? parsed.missingRegions.filter((r) => !account.regions.includes(r))
      : [];
    const suggestedHome =
      parsed.suggestedHomeRegion && parsed.suggestedHomeRegion !== account.homeRegion
        ? parsed.suggestedHomeRegion
        : null;
    if (missing.length === 0 && !suggestedHome) {
      return sanitized;
    }
    return {
      ...sanitized,
      regionSuggestion: {
        suggestedRegions: Array.isArray(parsed.suggestedRegions)
          ? parsed.suggestedRegions
          : account.regions,
        suggestedHomeRegion: suggestedHome,
        missingRegions: missing,
        detectedAt: parsed.detectedAt || new Date().toISOString(),
      },
    };
  } catch {
    return sanitized;
  }
}

function buildEmptyUsageReport(
  accountId: string,
  accountLabel: string,
  currency: string,
  quota: OracleFreeTierQuota,
  providerMode: OracleProviderMode,
): AccountUsageReport {
  const now = new Date();
  const monthStart = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1, 0, 0, 0, 0),
  ).toISOString();
  return {
    accountId,
    accountLabel,
    periodStart: monthStart,
    periodEnd: now.toISOString(),
    totalCostUsd: 0,
    forecastMonthEndUsd: 0,
    currency: currency || 'USD',
    ampereOcpuHoursUsed: 0,
    ampereGbHoursUsed: 0,
    amdMicroCountUsed: 0,
    blockStorageGbUsed: 0,
    volumeBackupsCountUsed: 0,
    outboundEgressGbUsed: 0,
    quota,
    usageSource:
      providerMode === 'sandbox_mock'
        ? 'sandbox_mock'
        : 'estimated_from_inventory',
  };
}

/**
 * Unified Multi-Account Dashboard (`/api/dashboard`) and Oracle Cloud Accounts (`/api/accounts`) routes.
 */
export function createAccountRouter(services: AppServices): Router {
  const router = Router();

  router.get(
    '/dashboard',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((_req, res) => {
      const accounts = services.repos.oracleAccounts
        .listAccounts()
        .map((acc) => buildAccountView(services, acc));
      const instances = services.repos.instances
        .listInstances()
        .map(sanitizeInstance);
      const accountUsages = services.repos.accountUsages.listLatestUsages();
      const unackedAlerts = services.repos.alerts.listAlerts({
        unacknowledgedOnly: true,
        limit: 500,
      });
      const recentAlerts = services.repos.alerts.listAlerts({ limit: 25 });
      const pendingLocks = services.repos.safetyLocks.list({
        status: 'pending',
        limit: 200,
      });
      const hnmoLinks = services.repos.hnmoLinks.listLinks();

      const runningInstances = instances.filter(
        (i) => i.lifecycleState === 'RUNNING',
      ).length;
      const stoppedInstances = instances.filter(
        (i) => i.lifecycleState === 'STOPPED',
      ).length;
      const unhealthyInstances = instances.filter(
        (i) =>
          i.lifecycleState !== 'RUNNING' &&
          i.lifecycleState !== 'STOPPED' &&
          i.lifecycleState !== 'STARTING' &&
          i.lifecycleState !== 'PROVISIONING',
      ).length;

      const combinedMonthlyCostUsd =
        Math.round(
          accountUsages.reduce((sum, u) => sum + u.totalCostUsd, 0) * 100,
        ) / 100;

      const summary: DashboardSummary = {
        totalAccounts: accounts.length,
        enabledAccounts: accounts.filter((a) => a.enabled).length,
        totalInstances: instances.length,
        runningInstances,
        stoppedInstances,
        unhealthyInstances,
        activeAlertsCount: unackedAlerts.length,
        criticalAlertsCount: unackedAlerts.filter(
          (a) => a.severity === 'critical',
        ).length,
        pendingSafetyLocksCount: pendingLocks.length,
        combinedMonthlyCostUsd,
        currency: accountUsages[0]?.currency ?? accounts[0]?.currency ?? 'USD',
        accounts,
        accountUsages,
        instances,
        recentAlerts,
        hnmoLinks,
      };

      res.json(summary);
    }),
  );

  router.get(
    '/accounts',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((_req, res) => {
      res.json({
        accounts: services.repos.oracleAccounts
          .listAccounts()
          .map((acc) => buildAccountView(services, acc)),
      });
    }),
  );

  router.get(
    '/accounts/regions',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((_req, res) => {
      const apiList = Array.from(discoveredApiRegionsCache.values());
      const catalog = mergeOciRegionCatalog(apiList);
      const grouped = groupOciRegionsForSelect(apiList);
      res.json({
        ...grouped,
        catalog,
        apiDiscoveredCount: apiList.length,
      });
    }),
  );

  router.post(
    '/accounts/:id/discover-regions',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      if (!hasRole(auth.user.role, 'Operator')) {
        res.status(403).json({
          error: 'Operator role or higher required to discover Oracle subscribed regions.',
        });
        return;
      }

      const id = getParam(req, 'id');
      const existing = services.repos.oracleAccounts.getAccountById(id);
      const creds = services.repos.oracleAccounts.getDecryptedAccountCredentials(id);
      if (!existing || !creds) {
        res.status(404).json({ error: 'Oracle account not found.' });
        return;
      }
      if (creds.providerMode === 'oci' && !creds.privateKeyPem) {
        res.status(400).json({ error: 'Account has no OCI private key configured.' });
        return;
      }

      const body = (req.body ?? {}) as { apply?: unknown; replace?: unknown };
      const replaceMode = body.replace === true;
      const provider = createOciProvider(creds.providerMode);
      const discovered = await provider.discoverRegions(
        {
          tenancyOcid: creds.tenancyOcid,
          userOcid: creds.userOcid,
          keyFingerprint: creds.keyFingerprint,
          privateKeyPem: creds.privateKeyPem ?? '',
        },
        creds.homeRegion,
        replaceMode ? [] : existing.regions,
      );

      recordDiscoveredRegions(
        discovered.catalog.map((c) => ({ key: c.code, name: c.id })),
      );

      let updatedAccount = sanitizeAccountSummary(existing);
      let addedRegions: string[] = [];
      let removedRegions: string[] = [];
      if (body.apply === true) {
        if (!canPerform(auth.user.role, 'oci:account_write')) {
          res.status(403).json({ error: 'Administrator role required to update monitored regions.' });
          return;
        }
        const ok = await verifyStepUp(services, req, res, {
          action: 'oci:account_write',
          targetType: 'oracle_account',
          targetId: existing.id,
          targetName: existing.label,
        });
        if (!ok) return;

        // Re-read the account immediately before writing so regions added while
        // awaiting OCI discovery or 2FA step-up are never silently overwritten.
        const latest = services.repos.oracleAccounts.getAccountById(existing.id);
        if (!latest) {
          res.status(404).json({ error: 'Oracle account not found.' });
          return;
        }

        // In OCI, each tenancy has one authoritative homeRegion (isHomeRegion=true); update it
        // in both merge and replace modes when OCI reports it so suggestedHomeRegion fixes mistyped
        // initial setup, otherwise preserve latest.homeRegion.
        const authoritativeHome = discovered.subscribedRegions.some((s) => s.isHomeRegion);
        const nextHomeRegion = authoritativeHome ? discovered.homeRegion : latest.homeRegion;
        const readySubscribed = discovered.subscribedRegions
          .filter((s) => s.status === 'READY' || !s.status)
          .map((s) => s.regionName);
        const discoveredPool =
          readySubscribed.length > 0 ? readySubscribed : discovered.monitoredRegions;
        const discoveredRegions = sanitizeRegions(discoveredPool, nextHomeRegion);
        const nextRegions = replaceMode
          ? discoveredRegions
          : sanitizeRegions([...latest.regions, ...discoveredRegions], nextHomeRegion);
        addedRegions = nextRegions.filter((r) => !latest.regions.includes(r));
        removedRegions = latest.regions.filter((r) => !nextRegions.includes(r));

        const saved = services.repos.oracleAccounts.updateAccount(latest.id, {
          homeRegion: nextHomeRegion,
          regions: nextRegions,
        });
        services.repos.kvConfig.delete(`region_suggestion:${latest.id}`);
        if (saved) {
          updatedAccount = sanitizeAccountSummary(saved);
          services.repos.audit.log({
            actorUserId: auth.user.id,
            actorLoginName: auth.user.loginName,
            actorRole: auth.user.role,
            sourceIp: auth.sourceIp,
            operation: 'oci.account.regions_apply',
            targetType: 'oracle_account',
            targetId: latest.id,
            outcome: 'success',
            details: {
              previousHomeRegion: latest.homeRegion,
              homeRegion: saved.homeRegion,
              previousRegions: latest.regions,
              regions: saved.regions,
              addedRegions,
              removedRegions,
              replaceMode,
            },
          });
        }
      }

      const apiList = Array.from(discoveredApiRegionsCache.values());
      const grouped = groupOciRegionsForSelect(apiList);
      res.json({
        ...discovered,
        ...grouped,
        addedRegions,
        removedRegions,
        account: updatedAccount,
      });
    }),
  );

  router.post(
    '/accounts/seed-sandbox',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const ok = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: 'sandbox-seed',
        targetName: 'sandbox',
      });
      if (!ok) return;

      const seedSpecs: Array<{
        label: string;
        homeRegion: string;
        regions: string[];
        privilegeMode: OraclePrivilegeMode;
      }> = [
        {
          label: 'Sandbox Personal Linux',
          homeRegion: 'ap-singapore-1',
          regions: ['ap-singapore-1', 'ap-sydney-1'],
          privilegeMode: 'read_only',
        },
        {
          label: 'Sandbox Work Ops',
          homeRegion: 'us-ashburn-1',
          regions: ['us-ashburn-1'],
          privilegeMode: 'operator',
        },
      ];

      const createdIds: string[] = [];
      for (const spec of seedSpecs) {
        const suffix = randomBytes(4).toString('hex');
        const created = services.repos.oracleAccounts.createAccount({
          label: spec.label,
          tenancyOcid: `ocid1.tenancy.oc1..mock${suffix}`,
          userOcid: `ocid1.user.oc1..mock${suffix}`,
          homeRegion: spec.homeRegion,
          regions: spec.regions,
          keyFingerprint: '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff',
          privilegeMode: spec.privilegeMode,
          providerMode: 'sandbox_mock',
        });
        createdIds.push(created.id);
      }

      const syncResults = await Promise.all(
        createdIds.map((id) => services.syncWorker.syncAccount(id)),
      );
      const accounts = createdIds
        .map((id) => services.repos.oracleAccounts.getAccountById(id))
        .filter((a): a is NonNullable<typeof a> => Boolean(a))
        .map(sanitizeAccountSummary);

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'oci:account_seed_sandbox',
        targetType: 'oracle_account',
        targetId: createdIds.join(','),
        outcome: 'success',
        details: { count: accounts.length },
      });

      res.status(201).json({ accounts, syncResults });
    }),
  );

  router.post(
    '/accounts/oci-keys/generate',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;

      const keygenRate = services.stepUpLimiter.check(
        `oci_keygen:${auth.user.id}:${auth.sourceIp}`,
        10,
        5 * 60_000,
      );
      if (!keygenRate.allowed) {
        res.setHeader('Retry-After', String(Math.ceil(keygenRate.retryAfterMs / 1000)));
        res.status(429).json({
          error: 'Too many OCI key generation requests. Please wait before generating another key pair.',
        });
        return;
      }

      const stepUpOk = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'oci_api_key',
        targetId: 'generate-oci-key',
      });
      if (!stepUpOk) return;

      const generated = await generateOciApiKeyPairAsync();
      const summary = services.repos.oracleAccounts.storeGeneratedKey({
        fingerprint: generated.fingerprint,
        publicKeyPem: generated.publicKeyPem,
        privateKeyPem: generated.privateKeyPem,
        createdByUserId: auth.user.id,
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'oci:key_generate',
        targetType: 'oci_api_key',
        targetId: summary.keyId,
        outcome: 'success',
        details: { fingerprint: summary.fingerprint },
      });

      res.status(201).json({ key: summary });
    }),
  );

  router.post(
    '/accounts/test',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as Partial<OracleAccountCreateInput> & {
        accountId?: unknown;
      };

      if (typeof body.accountId === 'string' && body.accountId.trim()) {
        if (!hasRole(auth.user.role, 'Operator')) {
          res.status(403).json({ error: 'Operator role or higher required to test account connectivity.' });
          return;
        }
        const accountId = body.accountId.trim();
        const creds = services.repos.oracleAccounts.getDecryptedAccountCredentials(accountId);
        if (!creds) {
          res.status(404).json({ error: 'Oracle account not found.' });
          return;
        }
        if (creds.providerMode === 'oci' && !creds.privateKeyPem) {
          res.status(400).json({ error: 'Account has no OCI private key configured.' });
          return;
        }
        const provider = createOciProvider(creds.providerMode);
        const result = await provider.testConnection(
          {
            tenancyOcid: creds.tenancyOcid,
            userOcid: creds.userOcid,
            keyFingerprint: creds.keyFingerprint,
            privateKeyPem: creds.privateKeyPem ?? '',
          },
          creds.homeRegion,
        );
        res.json(result);
        return;
      }

      if (!canPerform(auth.user.role, 'oci:account_write')) {
        res.status(403).json({ error: 'Administrator role required to test unsaved OCI credentials.' });
        return;
      }

      const providerMode: OracleProviderMode =
        body.providerMode === 'sandbox_mock' ? 'sandbox_mock' : 'oci';
      const homeRegion =
        typeof body.homeRegion === 'string' && REGION_RE.test(body.homeRegion.trim())
          ? body.homeRegion.trim().toLowerCase()
          : 'ap-singapore-1';

      if (providerMode === 'sandbox_mock') {
        const suffix = randomBytes(4).toString('hex');
        const provider = createOciProvider('sandbox_mock');
        const result = await provider.testConnection(
          {
            tenancyOcid:
              typeof body.tenancyOcid === 'string' && body.tenancyOcid.trim()
                ? body.tenancyOcid.trim()
                : `ocid1.tenancy.oc1..mock${suffix}`,
            userOcid:
              typeof body.userOcid === 'string' && body.userOcid.trim()
                ? body.userOcid.trim()
                : `ocid1.user.oc1..mock${suffix}`,
            keyFingerprint:
              typeof body.keyFingerprint === 'string' && body.keyFingerprint.trim()
                ? body.keyFingerprint.trim()
                : '00:11:22:33:44:55:66:77',
            privateKeyPem: '',
          },
          homeRegion,
        );
        res.json(result);
        return;
      }

      const generatedKeyId =
        typeof body.generatedKeyId === 'string' && body.generatedKeyId.trim()
          ? body.generatedKeyId.trim()
          : '';
      const resolvedPendingKey = generatedKeyId
        ? services.repos.oracleAccounts.getPendingGeneratedKey(generatedKeyId)
        : null;
      if (generatedKeyId && !resolvedPendingKey) {
        res.status(400).json({
          error: 'Generated OCI key handle was not found or has already been used.',
        });
        return;
      }

      const effectiveKeyFingerprint =
        resolvedPendingKey?.fingerprint ??
        (typeof body.keyFingerprint === 'string' ? body.keyFingerprint.trim() : '');
      const effectivePrivateKeyPem =
        resolvedPendingKey?.privateKeyPem ??
        (typeof body.privateKeyPem === 'string' ? body.privateKeyPem : '');

      if (
        typeof body.tenancyOcid !== 'string' ||
        !body.tenancyOcid.trim() ||
        typeof body.userOcid !== 'string' ||
        !body.userOcid.trim() ||
        !effectiveKeyFingerprint ||
        !effectivePrivateKeyPem.trim()
      ) {
        res.status(400).json({
          error:
            'tenancyOcid, userOcid, and either generatedKeyId or keyFingerprint + privateKeyPem are required for real OCI connection tests.',
        });
        return;
      }

      const provider = createOciProvider('oci');
      const result = await provider.testConnection(
        {
          tenancyOcid: body.tenancyOcid.trim(),
          userOcid: body.userOcid.trim(),
          keyFingerprint: effectiveKeyFingerprint,
          privateKeyPem: effectivePrivateKeyPem,
        },
        homeRegion,
      );
      res.json(result);
    }),
  );

  router.post(
    '/accounts',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const body = (req.body ?? {}) as Record<string, unknown>;

      const label = typeof body.label === 'string' ? body.label.trim() : '';
      if (!label || label.length > 80) {
        res.status(400).json({ error: 'Account label (1-80 chars) is required.' });
        return;
      }

      const providerMode: OracleProviderMode =
        body.providerMode === 'sandbox_mock' ? 'sandbox_mock' : 'oci';
      const privilegeMode: OraclePrivilegeMode =
        body.privilegeMode === 'operator' ? 'operator' : 'read_only';
      const homeRegion =
        typeof body.homeRegion === 'string' ? body.homeRegion.trim().toLowerCase() : '';
      if (!homeRegion || !REGION_RE.test(homeRegion)) {
        res.status(400).json({ error: 'Valid homeRegion is required (e.g. ap-singapore-1).' });
        return;
      }

      const suffix = randomBytes(4).toString('hex');
      const tenancyOcid =
        typeof body.tenancyOcid === 'string' && body.tenancyOcid.trim()
          ? body.tenancyOcid.trim()
          : providerMode === 'sandbox_mock'
            ? `ocid1.tenancy.oc1..mock${suffix}`
            : '';
      const userOcid =
        typeof body.userOcid === 'string' && body.userOcid.trim()
          ? body.userOcid.trim()
          : providerMode === 'sandbox_mock'
            ? `ocid1.user.oc1..mock${suffix}`
            : '';
      const generatedKeyId =
        typeof body.generatedKeyId === 'string' && body.generatedKeyId.trim()
          ? body.generatedKeyId.trim()
          : '';
      const keyFingerprint =
        typeof body.keyFingerprint === 'string' && body.keyFingerprint.trim()
          ? body.keyFingerprint.trim()
          : providerMode === 'sandbox_mock'
            ? '00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff'
            : '';
      const privateKeyPem =
        typeof body.privateKeyPem === 'string' ? body.privateKeyPem : undefined;

      if (providerMode === 'oci') {
        if (!tenancyOcid || !userOcid) {
          res.status(400).json({
            error: 'Real OCI accounts require tenancyOcid and userOcid.',
          });
          return;
        }
        if (generatedKeyId) {
          if (!services.repos.oracleAccounts.getPendingGeneratedKey(generatedKeyId)) {
            res.status(400).json({
              error: 'Generated OCI key handle was not found or has already been used.',
            });
            return;
          }
        } else if (!keyFingerprint || !privateKeyPem?.trim()) {
          res.status(400).json({
            error:
              'Real OCI accounts require generatedKeyId or keyFingerprint and privateKeyPem.',
          });
          return;
        }
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: label,
        targetName: label,
      });
      if (!ok) return;

      const created = withTransaction(services.repos.db, () => {
        const consumedKey = generatedKeyId
          ? services.repos.oracleAccounts.consumeGeneratedKey(generatedKeyId)
          : null;
        return services.repos.oracleAccounts.createAccount({
          label,
          tenancyOcid,
          userOcid,
          homeRegion,
          regions: sanitizeRegions(body.regions, homeRegion),
          keyFingerprint: consumedKey?.fingerprint ?? keyFingerprint,
          privateKeyPem: consumedKey?.privateKeyPem ?? privateKeyPem,
          privilegeMode,
          providerMode,
          quota: sanitizeQuotaPatch(body.quota),
        });
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: created.id,
        outcome: 'success',
        details: {
          action: 'create',
          label: created.label,
          homeRegion: created.homeRegion,
          providerMode: created.providerMode,
          privilegeMode: created.privilegeMode,
        },
      });

      res.status(201).json({ account: sanitizeAccountSummary(created) });
    }),
  );

  router.patch(
    '/accounts/:id',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const existing = services.repos.oracleAccounts.getAccountById(id);
      if (!existing) {
        res.status(404).json({ error: 'Oracle account not found.' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const patch: OracleAccountUpdateInput = {};

      if (typeof body.label === 'string') {
        const trimmed = body.label.trim();
        if (!trimmed || trimmed.length > 80) {
          res.status(400).json({ error: 'Account label must be 1-80 characters.' });
          return;
        }
        patch.label = trimmed;
      }
      if (typeof body.homeRegion === 'string') {
        const r = body.homeRegion.trim().toLowerCase();
        if (!REGION_RE.test(r)) {
          res.status(400).json({ error: 'Invalid homeRegion.' });
          return;
        }
        patch.homeRegion = r;
      }
      if (body.regions !== undefined) {
        patch.regions = sanitizeRegions(
          body.regions,
          patch.homeRegion ?? existing.homeRegion,
        );
      }
      if (typeof body.keyFingerprint === 'string' && body.keyFingerprint.trim()) {
        patch.keyFingerprint = body.keyFingerprint.trim();
      }
      if (typeof body.privateKeyPem === 'string' && body.privateKeyPem.trim()) {
        patch.privateKeyPem = body.privateKeyPem;
      }
      if (body.privilegeMode === 'read_only' || body.privilegeMode === 'operator') {
        patch.privilegeMode = body.privilegeMode;
      }
      if (typeof body.enabled === 'boolean') {
        patch.enabled = body.enabled;
      }
      const quotaPatch = sanitizeQuotaPatch(body.quota);
      if (quotaPatch) {
        patch.quota = quotaPatch;
      }

      const generatedKeyId =
        typeof body.generatedKeyId === 'string' && body.generatedKeyId.trim()
          ? body.generatedKeyId.trim()
          : '';
      if (
        generatedKeyId &&
        !services.repos.oracleAccounts.getPendingGeneratedKey(generatedKeyId)
      ) {
        res.status(400).json({
          error: 'Generated OCI key handle was not found or has already been used.',
        });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: existing.id,
        targetName: existing.label,
      });
      if (!ok) return;

      const updated = withTransaction(services.repos.db, () => {
        if (generatedKeyId) {
          const consumedKey =
            services.repos.oracleAccounts.consumeGeneratedKey(generatedKeyId);
          patch.keyFingerprint = consumedKey.fingerprint;
          patch.privateKeyPem = consumedKey.privateKeyPem;
        }
        return services.repos.oracleAccounts.updateAccount(id, patch)!;
      });

      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: id,
        outcome: 'success',
        details: {
          action: 'update',
          label: updated.label,
          privilegeMode: updated.privilegeMode,
          enabled: updated.enabled,
          rotatedKey: Boolean(patch.privateKeyPem),
        },
      });

      res.json({ account: sanitizeAccountSummary(updated) });
    }),
  );

  router.delete(
    '/accounts/:id',
    requireAuth(services),
    requireRole(services, 'oci:account_write'),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      const id = getParam(req, 'id');
      const existing = services.repos.oracleAccounts.getAccountById(id);
      if (!existing) {
        res.status(404).json({ error: 'Oracle account not found.' });
        return;
      }

      const ok = await verifyStepUp(services, req, res, {
        action: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: existing.id,
        targetName: existing.label,
      });
      if (!ok) return;

      services.repos.oracleAccounts.deleteAccount(id);
      services.repos.audit.log({
        actorUserId: auth.user.id,
        actorLoginName: auth.user.loginName,
        actorRole: auth.user.role,
        sourceIp: auth.sourceIp,
        operation: 'oci:account_write',
        targetType: 'oracle_account',
        targetId: id,
        outcome: 'success',
        details: { action: 'delete', label: existing.label },
      });

      res.json({ ok: true, id });
    }),
  );

  router.post(
    '/accounts/:id/test',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      if (!hasRole(auth.user.role, 'Operator')) {
        res.status(403).json({
          error: 'Operator role or higher required to test Oracle account connectivity.',
        });
        return;
      }
      const id = getParam(req, 'id');
      const creds = services.repos.oracleAccounts.getDecryptedAccountCredentials(id);
      if (!creds) {
        res.status(404).json({ error: 'Oracle account not found.' });
        return;
      }
      if (creds.providerMode === 'oci' && !creds.privateKeyPem) {
        res.status(400).json({ error: 'Account has no OCI private key configured.' });
        return;
      }

      const provider = createOciProvider(creds.providerMode);
      const result = await provider.testConnection(
        {
          tenancyOcid: creds.tenancyOcid,
          userOcid: creds.userOcid,
          keyFingerprint: creds.keyFingerprint,
          privateKeyPem: creds.privateKeyPem ?? '',
        },
        creds.homeRegion,
      );
      res.json(result);
    }),
  );

  router.post(
    '/accounts/:id/sync',
    requireAuth(services),
    asyncRoute(async (req, res) => {
      const auth = (req as RequestWithAuth).auth!;
      if (!hasRole(auth.user.role, 'Operator')) {
        res.status(403).json({
          error: 'Operator role or higher required to trigger Oracle account sync.',
        });
        return;
      }

      const id = getParam(req, 'id');
      const existing = services.repos.oracleAccounts.getAccountById(id);
      if (!existing) {
        res.status(404).json({ error: 'Oracle account not found.' });
        return;
      }

      const syncResult = await services.syncWorker.syncAccount(id);
      const updatedAccount = sanitizeAccountSummary(
        services.repos.oracleAccounts.getAccountById(id)!,
      );

      if (!syncResult.ok) {
        res.status(502).json({
          error: syncResult.error ?? 'Failed to synchronize Oracle account.',
          account: updatedAccount,
          syncResult,
        });
        return;
      }

      res.json({
        account: updatedAccount,
        syncedAt: updatedAccount.lastSyncAt ?? new Date().toISOString(),
        syncResult,
      });
    }),
  );

  router.get(
    '/accounts/:id/usage',
    requireAuth(services),
    requireRole(services, 'fleet:read'),
    asyncRoute((req, res) => {
      const id = getParam(req, 'id');
      const account = services.repos.oracleAccounts.getAccountById(id);
      if (!account) {
        res.status(404).json({ error: 'Oracle account not found.' });
        return;
      }

      const usage =
        services.repos.accountUsages.getLatestUsage(id) ??
        buildEmptyUsageReport(
          account.id,
          account.label,
          account.currency,
          account.quota,
          account.providerMode,
        );
      const freeTier = evaluateFreeTierUsage(account.label, usage);

      res.json({
        ...usage,
        freeTier,
      });
    }),
  );

  return router;
}
