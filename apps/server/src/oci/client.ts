import type { InstancePowerAction } from '@dktx/shared';
import { signOciRequest, type OciSigningCredentials } from './signer.js';

const RETRYABLE_STATUSES = new Set([429, 500, 502, 503, 504]);
const MAX_PAGINATION_PAGES = 50;

/** Error thrown when an OCI REST API request fails after any eligible retries. */
export class OciApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.name = 'OciApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

export interface OciRestClientOptions {
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
  maxRetries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
}

export interface OciTenancyDto {
  id: string;
  name: string;
  description?: string;
  homeRegionKey?: string;
}

export interface OciRegionApiDto {
  key?: string;
  name: string;
}

export interface OciRegionSubscriptionApiDto {
  regionKey?: string;
  regionName: string;
  status: string;
  isHomeRegion: boolean;
}

export interface OciCompartmentDto {
  id: string;
  compartmentId?: string;
  name: string;
  description?: string;
  lifecycleState: string;
}

export interface OciInstanceDto {
  id: string;
  compartmentId: string;
  displayName: string;
  availabilityDomain: string;
  faultDomain?: string;
  region?: string;
  shape: string;
  shapeConfig?: {
    ocpus?: number;
    memoryInGBs?: number;
    processorDescription?: string;
  };
  imageId?: string;
  lifecycleState: string;
  timeCreated: string;
  metadata?: Record<string, string>;
}

export interface OciImageDto {
  id: string;
  displayName: string;
  operatingSystem?: string;
  operatingSystemVersion?: string;
}

export interface OciBootVolumeAttachmentDto {
  id: string;
  availabilityDomain: string;
  bootVolumeId: string;
  compartmentId: string;
  displayName?: string;
  instanceId: string;
  lifecycleState: string;
  timeCreated: string;
}

export interface OciVolumeAttachmentDto {
  id: string;
  attachmentType?: string;
  availabilityDomain: string;
  compartmentId: string;
  displayName?: string;
  instanceId: string;
  lifecycleState: string;
  timeCreated: string;
  volumeId: string;
}

export interface OciVolumeDto {
  id: string;
  availabilityDomain?: string;
  compartmentId: string;
  displayName: string;
  sizeInGBs: number;
  lifecycleState: string;
  timeCreated: string;
}

export interface OciBootVolumeBackupDto {
  id: string;
  bootVolumeId: string;
  compartmentId?: string;
  displayName: string;
  lifecycleState: string;
  sizeInGBs?: number;
  uniqueSizeInGBs?: number;
  type?: 'FULL' | 'INCREMENTAL' | string;
  timeCreated: string;
}

export interface OciVnicAttachmentDto {
  id: string;
  availabilityDomain?: string;
  compartmentId: string;
  displayName?: string;
  instanceId: string;
  lifecycleState: string;
  subnetId?: string;
  timeCreated: string;
  vnicId?: string;
}

export interface OciVnicDto {
  id: string;
  compartmentId: string;
  displayName?: string;
  hostnameLabel?: string;
  isPrimary?: boolean;
  lifecycleState: string;
  privateIp?: string;
  publicIp?: string;
  timeCreated?: string;
}

export interface OciMetricDataDto {
  namespace: string;
  compartmentId: string;
  name: string;
  dimensions: Record<string, string>;
  resolution?: string;
  aggregatedDatapoints: Array<{
    timestamp: string;
    value: number;
  }>;
}

export interface OciUsageSummaryItemDto {
  tenantId?: string;
  timeUsageStarted: string;
  timeUsageEnded: string;
  service?: string;
  skuName?: string;
  skuPartNumber?: string;
  unit?: string;
  computedAmount?: number | null;
  computedQuantity?: number | null;
  currency?: string | null;
}

export interface OciUsageSummaryResponseDto {
  groupBy?: string[];
  items: OciUsageSummaryItemDto[];
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function assertSafeRegion(region: string): string {
  const trimmed = region.trim();
  if (!/^[a-z0-9-]+$/i.test(trimmed)) {
    throw new Error(`Invalid OCI region identifier: "${region}"`);
  }
  return trimmed.toLowerCase();
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : new Date(value).toISOString();
}

function parseRetryAfterMs(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const seconds = Number(headerValue.trim());
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.round(seconds * 1000);
  }
  const dateMs = Date.parse(headerValue);
  if (!Number.isNaN(dateMs)) {
    return Math.max(0, dateMs - Date.now());
  }
  return null;
}

async function parseOciErrorBody(response: Response): Promise<{ code: string; message: string }> {
  let rawText = '';
  try {
    rawText = await response.text();
  } catch {
    rawText = '';
  }

  if (rawText) {
    try {
      const parsed = JSON.parse(rawText) as { code?: unknown; message?: unknown };
      const code = typeof parsed.code === 'string' && parsed.code ? parsed.code : `HTTP_${response.status}`;
      const message =
        typeof parsed.message === 'string' && parsed.message
          ? parsed.message
          : rawText;
      return { code, message };
    } catch {
      return { code: `HTTP_${response.status}`, message: rawText };
    }
  }

  return {
    code: `HTTP_${response.status}`,
    message: response.statusText || `OCI request failed with HTTP ${response.status}`,
  };
}

/**
 * Signed REST client for Oracle Cloud Infrastructure APIs using native `fetch`
 * and deterministic exponential backoff retries for 429 / 5xx responses.
 */
export class OciRestClient {
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;
  private readonly maxRetries: number;
  private readonly baseDelayMs: number;
  private readonly maxDelayMs: number;

  constructor(options: OciRestClientOptions = {}) {
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.sleepImpl = options.sleepImpl ?? defaultSleep;
    this.maxRetries = options.maxRetries ?? 3;
    this.baseDelayMs = options.baseDelayMs ?? 500;
    this.maxDelayMs = options.maxDelayMs ?? 15_000;
  }

  private computeRetryDelayMs(attempt: number, retryAfterHeader: string | null): number {
    const expDelay = Math.min(this.maxDelayMs, this.baseDelayMs * Math.pow(2, attempt));
    const retryAfter = parseRetryAfterMs(retryAfterHeader);
    if (retryAfter !== null) {
      return Math.min(this.maxDelayMs, Math.max(expDelay, retryAfter));
    }
    return expDelay;
  }

  private async requestWithResponse<T>(
    creds: OciSigningCredentials,
    method: string,
    url: string,
    bodyObj?: unknown,
  ): Promise<{ data: T; headers: Headers }> {
    const upperMethod = method.toUpperCase();
    const hasBodyMethod = upperMethod === 'POST' || upperMethod === 'PUT' || upperMethod === 'PATCH';
    const bodyString =
      bodyObj !== undefined
        ? typeof bodyObj === 'string'
          ? bodyObj
          : JSON.stringify(bodyObj)
        : hasBodyMethod
          ? ''
          : undefined;

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const signedHeaders = signOciRequest(creds, {
        method: upperMethod,
        url,
        body: bodyString,
      });

      let response: Response;
      try {
        response = await this.fetchImpl(url, {
          method: upperMethod,
          headers: {
            ...signedHeaders,
            accept: 'application/json',
          },
          body: hasBodyMethod ? (bodyString ?? '') : undefined,
        });
      } catch (err) {
        if (attempt < this.maxRetries) {
          await this.sleepImpl(this.computeRetryDelayMs(attempt, null));
          continue;
        }
        const message = err instanceof Error ? err.message : String(err);
        throw new OciApiError(0, 'NetworkError', message);
      }

      if (response.ok) {
        const text = await response.text();
        const data = (text ? JSON.parse(text) : undefined) as T;
        return { data, headers: response.headers };
      }

      const requestId = response.headers.get('opc-request-id') ?? undefined;
      const { code, message } = await parseOciErrorBody(response);

      if (RETRYABLE_STATUSES.has(response.status) && attempt < this.maxRetries) {
        const delayMs = this.computeRetryDelayMs(attempt, response.headers.get('retry-after'));
        await this.sleepImpl(delayMs);
        continue;
      }

      throw new OciApiError(response.status, code, message, requestId);
    }

    throw new OciApiError(500, 'RetryExhausted', 'OCI request exceeded maximum retry attempts');
  }

  private async requestJson<T>(
    creds: OciSigningCredentials,
    method: string,
    url: string,
    bodyObj?: unknown,
  ): Promise<T> {
    const result = await this.requestWithResponse<T>(creds, method, url, bodyObj);
    return result.data;
  }

  private async requestPaginated<T>(
    creds: OciSigningCredentials,
    baseUrl: string,
  ): Promise<T[]> {
    const allItems: T[] = [];
    let nextPage: string | null = null;

    for (let page = 0; page < MAX_PAGINATION_PAGES; page++) {
      const pageUrl: string = nextPage
        ? `${baseUrl}${baseUrl.includes('?') ? '&' : '?'}page=${encodeURIComponent(nextPage)}`
        : baseUrl;

      const response: { data: T[]; headers: Headers } = await this.requestWithResponse<T[]>(
        creds,
        'GET',
        pageUrl,
      );
      if (Array.isArray(response.data)) {
        allItems.push(...response.data);
      }

      const nextToken: string | null = response.headers.get('opc-next-page');
      if (!nextToken) {
        break;
      }
      nextPage = nextToken;
    }

    return allItems;
  }

  async getTenancy(creds: OciSigningCredentials, region: string): Promise<OciTenancyDto> {
    const r = assertSafeRegion(region);
    const url = `https://identity.${r}.oraclecloud.com/20160918/tenancies/${encodeURIComponent(creds.tenancyOcid)}`;
    return this.requestJson<OciTenancyDto>(creds, 'GET', url);
  }

  async listRegions(creds: OciSigningCredentials, region: string): Promise<OciRegionApiDto[]> {
    const r = assertSafeRegion(region);
    const url = `https://identity.${r}.oraclecloud.com/20160918/regions`;
    const result = await this.requestJson<OciRegionApiDto[]>(creds, 'GET', url);
    return Array.isArray(result) ? result : [];
  }

  async listRegionSubscriptions(
    creds: OciSigningCredentials,
    homeRegion: string,
    tenancyOcid = creds.tenancyOcid,
  ): Promise<OciRegionSubscriptionApiDto[]> {
    const r = assertSafeRegion(homeRegion);
    const url =
      `https://identity.${r}.oraclecloud.com/20160918/tenancies/${encodeURIComponent(tenancyOcid)}` +
      `/regionSubscriptions`;
    const result = await this.requestJson<OciRegionSubscriptionApiDto[]>(creds, 'GET', url);
    return Array.isArray(result) ? result : [];
  }

  async listCompartments(creds: OciSigningCredentials, region: string): Promise<OciCompartmentDto[]> {
    const r = assertSafeRegion(region);
    const url =
      `https://identity.${r}.oraclecloud.com/20160918/compartments` +
      `?compartmentId=${encodeURIComponent(creds.tenancyOcid)}` +
      `&compartmentIdInSubtree=true&accessLevel=ANY`;
    return this.requestPaginated<OciCompartmentDto>(creds, url);
  }

  async listInstances(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
  ): Promise<OciInstanceDto[]> {
    const r = assertSafeRegion(region);
    const url =
      `https://iaas.${r}.oraclecloud.com/20160918/instances` +
      `?compartmentId=${encodeURIComponent(compartmentId)}`;
    return this.requestPaginated<OciInstanceDto>(creds, url);
  }

  async getImage(
    creds: OciSigningCredentials,
    region: string,
    imageId: string,
  ): Promise<OciImageDto> {
    const r = assertSafeRegion(region);
    const url = `https://iaas.${r}.oraclecloud.com/20160918/images/${encodeURIComponent(imageId)}`;
    return this.requestJson<OciImageDto>(creds, 'GET', url);
  }

  async instanceAction(
    creds: OciSigningCredentials,
    region: string,
    instanceId: string,
    action: InstancePowerAction,
  ): Promise<OciInstanceDto> {
    const r = assertSafeRegion(region);
    const url =
      `https://iaas.${r}.oraclecloud.com/20160918/instances/${encodeURIComponent(instanceId)}` +
      `?action=${encodeURIComponent(action)}`;
    return this.requestJson<OciInstanceDto>(creds, 'POST', url, '');
  }

  async listBootVolumeAttachments(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
    availabilityDomain: string,
    instanceId: string,
  ): Promise<OciBootVolumeAttachmentDto[]> {
    const r = assertSafeRegion(region);
    const url =
      `https://iaas.${r}.oraclecloud.com/20160918/bootVolumeAttachments` +
      `?availabilityDomain=${encodeURIComponent(availabilityDomain)}` +
      `&compartmentId=${encodeURIComponent(compartmentId)}` +
      `&instanceId=${encodeURIComponent(instanceId)}`;
    return this.requestPaginated<OciBootVolumeAttachmentDto>(creds, url);
  }

  async getBootVolume(
    creds: OciSigningCredentials,
    region: string,
    bootVolumeId: string,
  ): Promise<OciVolumeDto> {
    const r = assertSafeRegion(region);
    const url = `https://iaas.${r}.oraclecloud.com/20160918/bootVolumes/${encodeURIComponent(bootVolumeId)}`;
    return this.requestJson<OciVolumeDto>(creds, 'GET', url);
  }

  async listVolumeAttachments(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
    instanceId: string,
  ): Promise<OciVolumeAttachmentDto[]> {
    const r = assertSafeRegion(region);
    const url =
      `https://iaas.${r}.oraclecloud.com/20160918/volumeAttachments` +
      `?compartmentId=${encodeURIComponent(compartmentId)}` +
      `&instanceId=${encodeURIComponent(instanceId)}`;
    return this.requestPaginated<OciVolumeAttachmentDto>(creds, url);
  }

  async getVolume(
    creds: OciSigningCredentials,
    region: string,
    volumeId: string,
  ): Promise<OciVolumeDto> {
    const r = assertSafeRegion(region);
    const url = `https://iaas.${r}.oraclecloud.com/20160918/volumes/${encodeURIComponent(volumeId)}`;
    return this.requestJson<OciVolumeDto>(creds, 'GET', url);
  }

  async listBootVolumeBackups(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
    bootVolumeId?: string,
  ): Promise<OciBootVolumeBackupDto[]> {
    const r = assertSafeRegion(region);
    let url =
      `https://iaas.${r}.oraclecloud.com/20160918/bootVolumeBackups` +
      `?compartmentId=${encodeURIComponent(compartmentId)}`;
    if (bootVolumeId) {
      url += `&bootVolumeId=${encodeURIComponent(bootVolumeId)}`;
    }
    return this.requestPaginated<OciBootVolumeBackupDto>(creds, url);
  }

  async createBootVolumeBackup(
    creds: OciSigningCredentials,
    region: string,
    bootVolumeId: string,
    displayName: string,
    type: 'FULL' | 'INCREMENTAL' = 'INCREMENTAL',
  ): Promise<OciBootVolumeBackupDto> {
    const r = assertSafeRegion(region);
    const url = `https://iaas.${r}.oraclecloud.com/20160918/bootVolumeBackups`;
    return this.requestJson<OciBootVolumeBackupDto>(creds, 'POST', url, {
      bootVolumeId,
      displayName,
      type,
    });
  }

  async listVnicAttachments(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
    instanceId: string,
  ): Promise<OciVnicAttachmentDto[]> {
    const r = assertSafeRegion(region);
    const url =
      `https://iaas.${r}.oraclecloud.com/20160918/vnicAttachments` +
      `?compartmentId=${encodeURIComponent(compartmentId)}` +
      `&instanceId=${encodeURIComponent(instanceId)}`;
    return this.requestPaginated<OciVnicAttachmentDto>(creds, url);
  }

  async getVnic(
    creds: OciSigningCredentials,
    region: string,
    vnicId: string,
  ): Promise<OciVnicDto> {
    const r = assertSafeRegion(region);
    const url = `https://iaas.${r}.oraclecloud.com/20160918/vnics/${encodeURIComponent(vnicId)}`;
    return this.requestJson<OciVnicDto>(creds, 'GET', url);
  }

  async summarizeMetricsData(
    creds: OciSigningCredentials,
    region: string,
    compartmentId: string,
    namespace: string,
    query: string,
    startTime: Date | string,
    endTime: Date | string,
    resolution = '1h',
  ): Promise<OciMetricDataDto[]> {
    const r = assertSafeRegion(region);
    const url =
      `https://telemetry-api.${r}.oraclecloud.com/20180401/metrics/actions/summarizeMetricsData` +
      `?compartmentId=${encodeURIComponent(compartmentId)}`;
    const result = await this.requestJson<OciMetricDataDto[]>(creds, 'POST', url, {
      namespace,
      query,
      startTime: toIsoTimestamp(startTime),
      endTime: toIsoTimestamp(endTime),
      resolution,
    });
    return Array.isArray(result) ? result : [];
  }

  async requestSummarizedUsages(
    creds: OciSigningCredentials,
    homeRegion: string,
    tenancyOcid: string,
    timeUsageStarted: Date | string,
    timeUsageEnded: Date | string,
  ): Promise<OciUsageSummaryResponseDto> {
    const r = assertSafeRegion(homeRegion);
    const url = `https://usageapi.${r}.oraclecloud.com/20200107/usageSummaries`;
    const result = await this.requestJson<OciUsageSummaryResponseDto | OciUsageSummaryItemDto[]>(
      creds,
      'POST',
      url,
      {
        tenantId: tenancyOcid,
        timeUsageStarted: toIsoTimestamp(timeUsageStarted),
        timeUsageEnded: toIsoTimestamp(timeUsageEnded),
        granularity: 'DAILY',
        queryType: 'COST',
        groupBy: ['service', 'skuName', 'unit'],
      },
    );

    if (Array.isArray(result)) {
      return { items: result };
    }
    return {
      groupBy: result?.groupBy,
      items: Array.isArray(result?.items) ? result.items : [],
    };
  }
}
