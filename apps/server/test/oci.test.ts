import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import { before, describe, it } from 'node:test';
import {
  DEFAULT_ALWAYS_FREE_QUOTA,
  type AccountUsageReport,
  type InstanceMetricPoint,
} from '@dktx/shared';
import { OciApiError, OciRestClient } from '../src/oci/client.js';
import {
  evaluateFreeTierUsage,
  evaluateIdleReclamationRisk,
} from '../src/oci/freeTier.js';
import {
  createOciProvider,
  RealOciProvider,
  SandboxMockOciProvider,
} from '../src/oci/provider.js';
import {
  computeOciPublicKeyFingerprint,
  generateOciApiKeyPair,
  signOciRequest,
  type OciSigningCredentials,
} from '../src/oci/signer.js';

const EMPTY_BODY_SHA256 = '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';

function parseAuthParams(authHeader: string): Record<string, string> {
  assert.ok(authHeader.startsWith('Signature '), `Unexpected auth header: ${authHeader}`);
  const rest = authHeader.slice('Signature '.length);
  const result: Record<string, string> = {};
  for (const part of rest.split(',')) {
    const eq = part.indexOf('=');
    assert.ok(eq > 0, `Invalid auth segment: ${part}`);
    const key = part.slice(0, eq).trim();
    const rawVal = part.slice(eq + 1).trim();
    result[key] = rawVal.replace(/^"|"$/g, '');
  }
  return result;
}

function verifySignatureWithPublicKey(
  publicKeyPem: string,
  method: string,
  url: string,
  headers: Record<string, string>,
): void {
  const params = parseAuthParams(headers.authorization);
  assert.equal(params.version, '1');
  assert.equal(params.algorithm, 'rsa-sha256');

  const signedHeaderNames = params.headers.split(' ');
  const parsedUrl = new URL(url);
  const requestTarget = `${method.toLowerCase()} ${parsedUrl.pathname}${parsedUrl.search}`;

  const signingLines = signedHeaderNames.map((name) => {
    if (name === '(request-target)') {
      return `(request-target): ${requestTarget}`;
    }
    const val = headers[name];
    assert.ok(val !== undefined, `Missing signed header "${name}"`);
    return `${name}: ${val}`;
  });

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(signingLines.join('\n'), 'utf8');
  verifier.end();
  const ok = verifier.verify(publicKeyPem, params.signature, 'base64');
  assert.equal(ok, true, 'RSA-SHA256 HTTP signature failed cryptographic verification');
}

function build7dMetrics(opts: {
  days?: number;
  intervalHours?: number;
  gapAtIndex?: number;
  gapHours?: number;
  cpu: number | ((idx: number) => number);
  mem: number | null | ((idx: number) => number | null);
  netIn: number | null | ((idx: number) => number | null);
  netOut: number | null | ((idx: number) => number | null);
}): InstanceMetricPoint[] {
  const days = opts.days ?? 7;
  const intervalHours = opts.intervalHours ?? 24;
  const totalPoints = days === 7 && intervalHours === 24 ? 7 : Math.floor((days * 24) / intervalHours);
  const startMs = Date.UTC(2026, 0, 1, 0, 0, 0, 0);
  const points: InstanceMetricPoint[] = [];
  let cursorMs = startMs;

  for (let i = 0; i < totalPoints; i++) {
    if (opts.gapAtIndex !== undefined && i === opts.gapAtIndex) {
      cursorMs += (opts.gapHours ?? 48) * 3_600_000;
    } else if (i > 0) {
      cursorMs += intervalHours * 3_600_000;
    }

    points.push({
      timestampUtc: new Date(cursorMs).toISOString(),
      cpuPercent: typeof opts.cpu === 'function' ? opts.cpu(i) : opts.cpu,
      memoryPercent: typeof opts.mem === 'function' ? opts.mem(i) : opts.mem,
      diskUsedPercent: 30,
      diskReadBytesPerSec: 1000,
      diskWriteBytesPerSec: 1000,
      netInBytesPerSec: typeof opts.netIn === 'function' ? opts.netIn(i) : opts.netIn,
      netOutBytesPerSec: typeof opts.netOut === 'function' ? opts.netOut(i) : opts.netOut,
      uptimeSeconds: (i + 1) * intervalHours * 3600,
    });
  }

  return points;
}

describe('OCI HTTP Signature v1 signer', () => {
  let publicKeyPem: string;
  let creds: OciSigningCredentials;

  before(() => {
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    publicKeyPem = pair.publicKey;
    creds = {
      tenancyOcid: 'ocid1.tenancy.oc1..testtenancy001',
      userOcid: 'ocid1.user.oc1..testuser001',
      keyFingerprint: '11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00',
      privateKeyPem: pair.privateKey,
    };
  });

  it('signs GET/HEAD/DELETE with (request-target) host date and verifies RSA-SHA256 signature', () => {
    const fixedDate = new Date('2026-01-15T12:30:00.000Z');
    for (const method of ['GET', 'HEAD', 'DELETE']) {
      const url =
        'https://iaas.us-ashburn-1.oraclecloud.com/20160918/instances?compartmentId=ocid1.compartment.oc1..abc&limit=50';
      const headers = signOciRequest(creds, { method, url, date: fixedDate });

      assert.equal(headers.host, 'iaas.us-ashburn-1.oraclecloud.com');
      assert.equal(headers.date, 'Thu, 15 Jan 2026 12:30:00 GMT');
      assert.equal(headers['x-content-sha256'], undefined);
      assert.equal(headers['content-type'], undefined);
      assert.equal(headers['content-length'], undefined);

      const params = parseAuthParams(headers.authorization);
      assert.equal(
        params.keyId,
        `${creds.tenancyOcid}/${creds.userOcid}/${creds.keyFingerprint}`,
      );
      assert.equal(params.headers, '(request-target) host date');
      verifySignatureWithPublicKey(publicKeyPem, method, url, headers);
    }
  });

  it('signs POST with empty body including SHA-256 of empty string and content-length: 0', () => {
    const fixedDate = new Date('2026-01-15T12:31:00.000Z');
    const url =
      'https://iaas.ap-singapore-1.oraclecloud.com/20160918/instances/ocid1.instance.oc1..xyz?action=STOP';

    for (const body of [undefined, '']) {
      const headers = signOciRequest(creds, {
        method: 'POST',
        url,
        body,
        date: fixedDate,
      });

      assert.equal(headers['x-content-sha256'], EMPTY_BODY_SHA256);
      assert.equal(headers['content-type'], 'application/json');
      assert.equal(headers['content-length'], '0');

      const params = parseAuthParams(headers.authorization);
      assert.equal(
        params.headers,
        '(request-target) host date x-content-sha256 content-type content-length',
      );
      verifySignatureWithPublicKey(publicKeyPem, 'POST', url, headers);
    }
  });

  it('signs POST/PUT/PATCH with UTF-8 JSON body using exact byte length and verifies signature', () => {
    const fixedDate = new Date('2026-01-15T12:32:00.000Z');
    const url = 'https://iaas.ap-singapore-1.oraclecloud.com/20160918/bootVolumeBackups';
    const body = JSON.stringify({ displayName: 'backup-việt-nam-01', type: 'INCREMENTAL' });
    const expectedByteLen = Buffer.byteLength(body, 'utf8');
    const expectedDigest = crypto.createHash('sha256').update(body, 'utf8').digest('base64');

    assert.notEqual(expectedByteLen, body.length);

    for (const method of ['POST', 'PUT', 'PATCH']) {
      const headers = signOciRequest(creds, { method, url, body, date: fixedDate });
      assert.equal(headers['content-length'], String(expectedByteLen));
      assert.equal(headers['x-content-sha256'], expectedDigest);
      verifySignatureWithPublicKey(publicKeyPem, method, url, headers);
    }
  });
});

describe('OciRestClient', () => {
  let creds: OciSigningCredentials;
  let publicKeyPem: string;

  before(() => {
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    publicKeyPem = pair.publicKey;
    creds = {
      tenancyOcid: 'ocid1.tenancy.oc1..clienttest01',
      userOcid: 'ocid1.user.oc1..clientuser01',
      keyFingerprint: 'aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99',
      privateKeyPem: pair.privateKey,
    };
  });

  it('retries 429 and 503 with exponential backoff and succeeds when upstream recovers', async () => {
    const sleeps: number[] = [];
    let calls = 0;

    const fetchImpl: typeof fetch = async (input, init) => {
      calls++;
      const url = typeof input === 'string' ? input : input.toString();
      const headers = (init?.headers ?? {}) as Record<string, string>;
      verifySignatureWithPublicKey(publicKeyPem, init?.method ?? 'GET', url, headers);

      if (calls === 1) {
        return new Response(
          JSON.stringify({ code: 'TooManyRequests', message: 'Rate limit exceeded' }),
          { status: 429, headers: { 'opc-request-id': 'req-1' } },
        );
      }
      if (calls === 2) {
        return new Response(
          JSON.stringify({ code: 'ServiceUnavailable', message: 'Try again' }),
          { status: 503, headers: { 'opc-request-id': 'req-2' } },
        );
      }
      return new Response(
        JSON.stringify({ id: creds.tenancyOcid, name: 'my-tenancy' }),
        { status: 200 },
      );
    };

    const client = new OciRestClient({
      fetchImpl,
      sleepImpl: async (ms) => {
        sleeps.push(ms);
      },
      baseDelayMs: 100,
      maxRetries: 3,
    });

    const tenancy = await client.getTenancy(creds, 'ap-singapore-1');
    assert.equal(tenancy.name, 'my-tenancy');
    assert.equal(calls, 3);
    assert.deepEqual(sleeps, [100, 200]);
  });

  it('throws OciApiError after exhausting 429 retries and does not retry 404', async () => {
    const sleeps: number[] = [];
    let calls = 0;

    const always429: typeof fetch = async () => {
      calls++;
      return new Response(
        JSON.stringify({ code: 'TooManyRequests', message: 'Throttled' }),
        { status: 429, headers: { 'opc-request-id': 'req-429' } },
      );
    };

    const retryClient = new OciRestClient({
      fetchImpl: always429,
      sleepImpl: async (ms) => {
        sleeps.push(ms);
      },
      baseDelayMs: 50,
      maxRetries: 2,
    });

    await assert.rejects(
      () => retryClient.getTenancy(creds, 'us-ashburn-1'),
      (err: unknown) => {
        assert.ok(err instanceof OciApiError);
        assert.equal(err.status, 429);
        assert.equal(err.code, 'TooManyRequests');
        assert.equal(err.requestId, 'req-429');
        return true;
      },
    );
    assert.equal(calls, 3);
    assert.deepEqual(sleeps, [50, 100]);

    const notFoundSleeps: number[] = [];
    let notFoundCalls = 0;
    const client404 = new OciRestClient({
      fetchImpl: async () => {
        notFoundCalls++;
        return new Response(
          JSON.stringify({ code: 'NotAuthorizedOrNotFound', message: 'Missing resource' }),
          { status: 404 },
        );
      },
      sleepImpl: async (ms) => {
        notFoundSleeps.push(ms);
      },
    });

    await assert.rejects(
      () => client404.getBootVolume(creds, 'us-ashburn-1', 'ocid1.bootvolume.oc1..missing'),
      (err: unknown) => err instanceof OciApiError && err.status === 404,
    );
    assert.equal(notFoundCalls, 1);
    assert.deepEqual(notFoundSleeps, []);
  });

  it('handles opc-next-page pagination, instanceAction empty POST signing, telemetry, and usage API', async () => {
    const requests: Array<{ method: string; url: string; body?: string }> = [];

    const fetchImpl: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method ?? 'GET';
      const body = typeof init?.body === 'string' ? init.body : undefined;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      verifySignatureWithPublicKey(publicKeyPem, method, url, headers);
      requests.push({ method, url, body });

      if (url.includes('/20160918/compartments') && !url.includes('page=')) {
        return new Response(
          JSON.stringify([{ id: 'ocid1.compartment.oc1..c1', name: 'c1', lifecycleState: 'ACTIVE' }]),
          { status: 200, headers: { 'opc-next-page': 'page-2-token' } },
        );
      }
      if (url.includes('/20160918/compartments') && url.includes('page=page-2-token')) {
        return new Response(
          JSON.stringify([{ id: 'ocid1.compartment.oc1..c2', name: 'c2', lifecycleState: 'ACTIVE' }]),
          { status: 200 },
        );
      }
      if (url.includes('/20160918/instances/') && url.includes('action=STOP')) {
        assert.equal(body, '');
        assert.equal(headers['x-content-sha256'], EMPTY_BODY_SHA256);
        assert.equal(headers['content-length'], '0');
        return new Response(
          JSON.stringify({ id: 'ocid1.instance.oc1..i1', lifecycleState: 'STOPPING' }),
          { status: 200 },
        );
      }
      if (url.includes('/20180401/metrics/actions/summarizeMetricsData')) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.includes('/20200107/usageSummaries')) {
        const parsedBody = JSON.parse(body ?? '{}') as { granularity?: string };
        assert.equal(parsedBody.granularity, 'DAILY');
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
      }
      return new Response(JSON.stringify([]), { status: 200 });
    };

    const client = new OciRestClient({ fetchImpl });

    const compartments = await client.listCompartments(creds, 'ap-singapore-1');
    assert.equal(compartments.length, 2);
    assert.deepEqual(
      compartments.map((c) => c.id),
      ['ocid1.compartment.oc1..c1', 'ocid1.compartment.oc1..c2'],
    );

    const acted = await client.instanceAction(
      creds,
      'ap-singapore-1',
      'ocid1.instance.oc1..i1',
      'STOP',
    );
    assert.equal(acted.lifecycleState, 'STOPPING');

    await client.summarizeMetricsData(
      creds,
      'ap-singapore-1',
      'ocid1.compartment.oc1..c1',
      'oci_computeagent',
      'CpuUtilization[1h].mean()',
      '2026-01-01T00:00:00.000Z',
      '2026-01-08T00:00:00.000Z',
    );

    const usage = await client.requestSummarizedUsages(
      creds,
      'ap-singapore-1',
      creds.tenancyOcid,
      '2026-01-01T00:00:00.000Z',
      '2026-01-08T00:00:00.000Z',
    );
    assert.deepEqual(usage.items, []);

    assert.ok(
      requests.some((r) =>
        r.url.startsWith('https://telemetry-api.ap-singapore-1.oraclecloud.com/20180401/metrics/actions/summarizeMetricsData'),
      ),
    );
    assert.ok(
      requests.some((r) =>
        r.url.startsWith('https://usageapi.ap-singapore-1.oraclecloud.com/20200107/usageSummaries'),
      ),
    );
  });

  it('sends signed headers cleanly over Node native fetch against a local HTTP server', async () => {
    let observedHeaders: http.IncomingHttpHeaders | undefined;
    const server = http.createServer((req, res) => {
      observedHeaders = req.headers;
      res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
      res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const url = `http://127.0.0.1:${addr.port}/20160918/tenancies/${creds.tenancyOcid}`;
      const signed = signOciRequest(creds, { method: 'GET', url });

      const resp = await globalThis.fetch(url, {
        method: 'GET',
        headers: { ...signed, accept: 'application/json' },
      });
      assert.equal(resp.status, 200);
      assert.ok(observedHeaders?.authorization);
      assert.ok(observedHeaders?.date);
      assert.equal(observedHeaders?.host, `127.0.0.1:${addr.port}`);
    } finally {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe('RealOciProvider & SandboxMockOciProvider', () => {
  let credsA: OciSigningCredentials;
  let credsB: OciSigningCredentials;

  before(() => {
    const pair = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    credsA = {
      tenancyOcid: 'ocid1.tenancy.oc1..mockaccountalpha',
      userOcid: 'ocid1.user.oc1..mockuseralpha',
      keyFingerprint: '10:20:30:40:50:60:70:80:90:a0:b0:c0:d0:e0:f0:01',
      privateKeyPem: pair.privateKey,
    };
    credsB = {
      tenancyOcid: 'ocid1.tenancy.oc1..mockaccountbravo',
      userOcid: 'ocid1.user.oc1..mockuserbravo',
      keyFingerprint: '10:20:30:40:50:60:70:80:90:a0:b0:c0:d0:e0:f0:02',
      privateKeyPem: pair.privateKey,
    };
  });

  it('createOciProvider selects RealOciProvider or SandboxMockOciProvider', () => {
    assert.ok(createOciProvider('oci') instanceof RealOciProvider);
    assert.ok(createOciProvider('sandbox_mock') instanceof SandboxMockOciProvider);
  });

  it('SandboxMockOciProvider isolates multiple accounts, toggles power state, and snapshots backups', async () => {
    const provider = new SandboxMockOciProvider(new Map());

    const connA = await provider.testConnection(credsA, 'ap-singapore-1');
    assert.equal(connA.ok, true);
    assert.equal(connA.compartmentCount, 2);

    const syncA1 = await provider.syncAccount(credsA, {
      id: 'acc-a',
      label: 'Mock Alpha',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1'],
      quota: DEFAULT_ALWAYS_FREE_QUOTA,
    });
    const syncB1 = await provider.syncAccount(credsB, {
      id: 'acc-b',
      label: 'Mock Bravo',
      homeRegion: 'us-ashburn-1',
      regions: ['us-ashburn-1'],
      quota: DEFAULT_ALWAYS_FREE_QUOTA,
    });

    assert.equal(syncA1.instances.length, 2);
    assert.equal(syncB1.instances.length, 2);
    assert.equal(syncA1.usage.usageSource, 'sandbox_mock');

    const armA = syncA1.instances.find((i) => i.osType === 'linux');
    const winA = syncA1.instances.find((i) => i.osType === 'windows');
    const armB = syncB1.instances.find((i) => i.osType === 'linux');
    assert.ok(armA && winA && armB);
    assert.notEqual(armA.ociInstanceId, armB.ociInstanceId);
    assert.equal(armA.shape, 'VM.Standard.A1.Flex');
    assert.equal(armA.isAlwaysFreeCandidate, true);
    assert.ok(winA.windowsLicenseNotice && winA.windowsLicenseNotice.includes('Windows'));

    // Stop ARM instance on account A; account B remains RUNNING
    const stopResult = await provider.performPowerAction(
      credsA,
      'ap-singapore-1',
      armA.ociInstanceId,
      'STOP',
    );
    assert.equal(stopResult.lifecycleState, 'STOPPED');

    const syncA2 = await provider.syncAccount(credsA, {
      id: 'acc-a',
      label: 'Mock Alpha',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1'],
      quota: DEFAULT_ALWAYS_FREE_QUOTA,
    });
    const syncB2 = await provider.syncAccount(credsB, {
      id: 'acc-b',
      label: 'Mock Bravo',
      homeRegion: 'us-ashburn-1',
      regions: ['us-ashburn-1'],
      quota: DEFAULT_ALWAYS_FREE_QUOTA,
    });

    assert.equal(
      syncA2.instances.find((i) => i.ociInstanceId === armA.ociInstanceId)?.lifecycleState,
      'STOPPED',
    );
    assert.equal(
      syncB2.instances.find((i) => i.ociInstanceId === armB.ociInstanceId)?.lifecycleState,
      'RUNNING',
    );

    // Start / Reset restores RUNNING
    const startResult = await provider.performPowerAction(
      credsA,
      'ap-singapore-1',
      armA.ociInstanceId,
      'START',
    );
    assert.equal(startResult.lifecycleState, 'RUNNING');

    // Snapshot boot volume on account A
    const bootVolId = armA.volumes.find((v) => v.isBootVolume)?.id;
    assert.ok(bootVolId);
    const beforeBackups = await provider.listBackups(
      credsA,
      'ap-singapore-1',
      armA.compartmentId,
      bootVolId,
    );
    const createdBackup = await provider.createBackup(
      credsA,
      'ap-singapore-1',
      bootVolId,
      'pre-upgrade-snap',
    );
    assert.equal(createdBackup.displayName, 'pre-upgrade-snap');
    assert.equal(createdBackup.lifecycleState, 'AVAILABLE');

    const afterBackups = await provider.listBackups(
      credsA,
      'ap-singapore-1',
      armA.compartmentId,
      bootVolId,
    );
    assert.equal(afterBackups.length, beforeBackups.length + 1);

    const syncA3 = await provider.syncAccount(credsA, {
      id: 'acc-a',
      label: 'Mock Alpha',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1'],
      quota: DEFAULT_ALWAYS_FREE_QUOTA,
    });
    assert.equal(syncA3.usage.volumeBackupsCountUsed, syncA1.usage.volumeBackupsCountUsed + 1);
  });

  it('RealOciProvider syncs inventory and falls back to estimated_from_inventory when Usage API returns 403', async () => {
    const fetchImpl: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/20160918/tenancies/')) {
        return new Response(JSON.stringify({ id: credsA.tenancyOcid, name: 'real-tenancy' }), { status: 200 });
      }
      if (url.includes('/20160918/compartments')) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.includes('/20160918/instances?')) {
        return new Response(
          JSON.stringify([
            {
              id: 'ocid1.instance.oc1..real1',
              compartmentId: credsA.tenancyOcid,
              displayName: 'real-arm',
              availabilityDomain: 'AD-1',
              shape: 'VM.Standard.A1.Flex',
              shapeConfig: { ocpus: 2, memoryInGBs: 12 },
              imageId: 'ocid1.image.oc1..img1',
              lifecycleState: 'RUNNING',
              timeCreated: '2026-01-01T00:00:00.000Z',
            },
          ]),
          { status: 200 },
        );
      }
      if (url.includes('/20160918/images/')) {
        return new Response(
          JSON.stringify({ id: 'ocid1.image.oc1..img1', displayName: 'Canonical-Ubuntu-24.04', operatingSystem: 'Canonical Ubuntu' }),
          { status: 200 },
        );
      }
      if (url.includes('/20160918/vnicAttachments')) {
        return new Response(
          JSON.stringify([{ id: 'va1', compartmentId: credsA.tenancyOcid, instanceId: 'ocid1.instance.oc1..real1', lifecycleState: 'ATTACHED', timeCreated: '2026-01-01T00:00:00Z', vnicId: 'vnic1' }]),
          { status: 200 },
        );
      }
      if (url.includes('/20160918/vnics/vnic1')) {
        return new Response(
          JSON.stringify({ id: 'vnic1', compartmentId: credsA.tenancyOcid, isPrimary: true, lifecycleState: 'AVAILABLE', privateIp: '10.0.0.5', publicIp: '203.0.113.5' }),
          { status: 200 },
        );
      }
      if (url.includes('/20160918/bootVolumeAttachments')) {
        return new Response(
          JSON.stringify([{ id: 'bva1', availabilityDomain: 'AD-1', bootVolumeId: 'bv1', compartmentId: credsA.tenancyOcid, instanceId: 'ocid1.instance.oc1..real1', lifecycleState: 'ATTACHED', timeCreated: '2026-01-01T00:00:00Z' }]),
          { status: 200 },
        );
      }
      if (url.includes('/20160918/bootVolumes/bv1')) {
        return new Response(
          JSON.stringify({ id: 'bv1', compartmentId: credsA.tenancyOcid, displayName: 'boot-1', sizeInGBs: 50, lifecycleState: 'AVAILABLE', timeCreated: '2026-01-01T00:00:00Z' }),
          { status: 200 },
        );
      }
      if (url.includes('/20200107/usageSummaries')) {
        return new Response(JSON.stringify({ code: 'NotAuthorized', message: 'No Usage API policy' }), { status: 403 });
      }
      return new Response(JSON.stringify([]), { status: 200 });
    };

    const realProvider = new RealOciProvider(new OciRestClient({ fetchImpl }));
    const conn = await realProvider.testConnection(credsA, 'ap-singapore-1');
    assert.equal(conn.ok, true);
    assert.equal(conn.tenancyName, 'real-tenancy');

    const synced = await realProvider.syncAccount(credsA, {
      id: 'real-acc',
      label: 'Real Account',
      homeRegion: 'ap-singapore-1',
      regions: ['ap-singapore-1'],
      quota: DEFAULT_ALWAYS_FREE_QUOTA,
    });

    assert.equal(synced.instances.length, 1);
    assert.equal(synced.instances[0].osType, 'linux');
    assert.equal(synced.instances[0].sshUsername, 'ubuntu');
    assert.equal(synced.instances[0].publicIp, '203.0.113.5');
    assert.equal(synced.instances[0].volumes[0].sizeGb, 50);
    assert.equal(synced.usage.usageSource, 'estimated_from_inventory');
    assert.equal(synced.usage.blockStorageGbUsed, 50);
  });
});

describe('Free Tier quota & 7-day idle reclamation evaluators', () => {
  it('evaluateFreeTierUsage calculates exact percentages and threshold warnings', () => {
    const healthyUsage: AccountUsageReport = {
      accountId: 'acc-1',
      accountLabel: 'Primary Free',
      periodStart: '2026-01-01T00:00:00.000Z',
      periodEnd: '2026-01-15T00:00:00.000Z',
      totalCostUsd: 0,
      forecastMonthEndUsd: 0,
      currency: 'USD',
      ampereOcpuHoursUsed: 750,
      ampereGbHoursUsed: 4500,
      amdMicroCountUsed: 1,
      blockStorageGbUsed: 100,
      volumeBackupsCountUsed: 2,
      outboundEgressGbUsed: 500,
      quota: DEFAULT_ALWAYS_FREE_QUOTA,
      usageSource: 'oci_usage_api',
    };

    const healthy = evaluateFreeTierUsage('Primary Free', healthyUsage);
    assert.equal(healthy.accountId, 'acc-1');
    assert.equal(healthy.a1OcpuPct, 50);
    assert.equal(healthy.a1GbPct, 50);
    assert.equal(healthy.amdMicroPct, 50);
    assert.equal(healthy.storagePct, 50);
    assert.equal(healthy.backupsPct, 40);
    assert.equal(healthy.egressPct, 5);
    assert.deepEqual(healthy.warnings, []);

    const highUsage: AccountUsageReport = {
      ...healthyUsage,
      totalCostUsd: 12.34,
      ampereOcpuHoursUsed: 1650,
      blockStorageGbUsed: 180,
      volumeBackupsCountUsed: 5,
      outboundEgressGbUsed: 8500,
    };

    const evaluated = evaluateFreeTierUsage('Primary Free', highUsage);
    assert.equal(evaluated.a1OcpuPct, 110);
    assert.equal(evaluated.storagePct, 90);
    assert.equal(evaluated.backupsPct, 100);
    assert.equal(evaluated.egressPct, 85);
    assert.ok(evaluated.warnings.some((w) => w.includes('exceeded Always Free quota')));
    assert.ok(evaluated.warnings.some((w) => w.includes('approaching Always Free quota')));
    assert.ok(evaluated.warnings.some((w) => w.includes('12.34 USD')));
  });

  it('evaluateIdleReclamationRisk enforces OCI 7-day contiguous rule per shape', () => {
    // 1. Non-Always-Free shape is never flagged
    const paidResult = evaluateIdleReclamationRisk({
      isAlwaysFreeCandidate: false,
      shape: 'VM.Standard.E4.Flex',
      metricHistory7d: build7dMetrics({ cpu: 1, mem: 5, netIn: 100, netOut: 100 }),
    });
    assert.equal(paidResult.atRisk, false);
    assert.equal(paidResult.reason, null);

    // 2. Less than 7 contiguous days -> not at risk
    const shortHistory = evaluateIdleReclamationRisk({
      isAlwaysFreeCandidate: true,
      shape: 'VM.Standard.A1.Flex',
      metricHistory7d: build7dMetrics({ days: 4, intervalHours: 24, cpu: 2, mem: 5, netIn: 100, netOut: 100 }),
    });
    assert.equal(shortHistory.atRisk, false);

    // 3. Multi-day telemetry gap -> not contiguous -> not at risk
    const gappedHistory = evaluateIdleReclamationRisk({
      isAlwaysFreeCandidate: true,
      shape: 'VM.Standard.A1.Flex',
      metricHistory7d: build7dMetrics({
        days: 7,
        intervalHours: 24,
        gapAtIndex: 3,
        gapHours: 72,
        cpu: 2,
        mem: 5,
        netIn: 100,
        netOut: 100,
      }),
    });
    assert.equal(gappedHistory.atRisk, false);

    // 4. A1.Flex with CPU < 20%, Net < 20%, AND Memory < 20% for 7 contiguous days -> AT RISK
    const a1Idle = evaluateIdleReclamationRisk({
      isAlwaysFreeCandidate: true,
      shape: 'VM.Standard.A1.Flex',
      metricHistory7d: build7dMetrics({
        days: 7,
        intervalHours: 1,
        cpu: 4.5,
        mem: 12.2,
        netIn: 500_000,
        netOut: 500_000,
      }),
    });
    assert.equal(a1Idle.atRisk, true);
    assert.ok(a1Idle.reason && a1Idle.reason.includes('Memory p95'));
    assert.ok((a1Idle.cpuP95_7d ?? 99) < 20);
    assert.ok((a1Idle.memoryP95_7d ?? 99) < 20);
    assert.ok((a1Idle.networkUtilP95_7d ?? 99) < 20);

    // 5. A1.Flex with CPU < 20% & Net < 20%, BUT Memory >= 20% -> SAFE (exempted by A1 memory rule)
    const a1MemActive = evaluateIdleReclamationRisk({
      isAlwaysFreeCandidate: true,
      shape: 'VM.Standard.A1.Flex',
      metricHistory7d: build7dMetrics({
        days: 7,
        intervalHours: 1,
        cpu: 3,
        mem: 28,
        netIn: 500_000,
        netOut: 500_000,
      }),
    });
    assert.equal(a1MemActive.atRisk, false);

    // 6. E2.1.Micro with CPU < 20% & Net < 20%, even with Memory null or 80% -> AT RISK
    const microIdle = evaluateIdleReclamationRisk({
      isAlwaysFreeCandidate: true,
      shape: 'VM.Standard.E2.1.Micro',
      metricHistory7d: build7dMetrics({
        days: 7,
        intervalHours: 24,
        cpu: 8,
        mem: null,
        netIn: 100_000,
        netOut: 200_000,
      }),
    });
    assert.equal(microIdle.atRisk, true);

    // 7. E2.1.Micro with high network utilization (> 20% of 0.48 Gbps = 12 MB/s) -> SAFE
    const microNetBusy = evaluateIdleReclamationRisk({
      isAlwaysFreeCandidate: true,
      shape: 'VM.Standard.E2.1.Micro',
      metricHistory7d: build7dMetrics({
        days: 7,
        intervalHours: 24,
        cpu: 5,
        mem: 10,
        netIn: 10_000_000,
        netOut: 8_000_000,
      }),
    });
    assert.equal(microNetBusy.atRisk, false);
    assert.equal(microNetBusy.networkUtilP95_7d, 30);
  });
});

describe('In-app OCI RSA API key generation (Code PR A)', () => {
  it('generates an RSA-2048 key pair whose public PEM & fingerprint verify OCI signatures', () => {
    const generated = generateOciApiKeyPair();
    assert.match(generated.publicKeyPem, /-----BEGIN PUBLIC KEY-----/);
    assert.ok(generated.privateKeyPem.includes('BEGIN ' + 'PRIVATE KEY'));
    assert.match(
      generated.fingerprint,
      /^([0-9a-f]{2}:){15}[0-9a-f]{2}$/,
      `Unexpected OCI MD5 fingerprint format: ${generated.fingerprint}`,
    );
    assert.equal(
      computeOciPublicKeyFingerprint(generated.publicKeyPem),
      generated.fingerprint,
    );

    const url = 'https://iaas.ap-singapore-1.oraclecloud.com/20160918/instances?compartmentId=ocid1.compartment.oc1..abc';
    const headers = signOciRequest(
      {
        tenancyOcid: 'ocid1.tenancy.oc1..testtenancy',
        userOcid: 'ocid1.user.oc1..testuser',
        keyFingerprint: generated.fingerprint,
        privateKeyPem: generated.privateKeyPem,
      },
      {
        method: 'GET',
        url,
        date: new Date('2026-12-18T00:00:00Z'),
      },
    );

    verifySignatureWithPublicKey(generated.publicKeyPem, 'GET', url, headers);
  });

  it('discovers subscribed Singapore + Sydney regions and live API regions via OCI Identity API', async () => {
    const client = new OciRestClient({
      fetchImpl: async (input) => {
        const url = String(input);
        if (url.endsWith('/20160918/regions')) {
          return new Response(
            JSON.stringify([
              { key: 'SIN', name: 'ap-singapore-1' },
              { key: 'SYD', name: 'ap-sydney-1' },
              { key: 'VNM', name: 'ap-hanoi-1' },
            ]),
            { status: 200 },
          );
        }
        if (url.includes('/regionSubscriptions')) {
          return new Response(
            JSON.stringify([
              { regionKey: 'SIN', regionName: 'ap-singapore-1', status: 'READY', isHomeRegion: true },
              { regionKey: 'SYD', regionName: 'ap-sydney-1', status: 'READY', isHomeRegion: false },
            ]),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify([]), { status: 200 });
      },
    });
    const generated = generateOciApiKeyPair();
    const provider = new RealOciProvider(client);
    const result = await provider.discoverRegions(
      {
        tenancyOcid: 'ocid1.tenancy.oc1..testtenancy',
        userOcid: 'ocid1.user.oc1..testuser',
        keyFingerprint: generated.fingerprint,
        privateKeyPem: generated.privateKeyPem,
      },
      'ap-singapore-1',
      ['ap-singapore-1'],
    );

    assert.equal(result.source, 'oci_identity_api');
    assert.equal(result.homeRegion, 'ap-singapore-1');
    assert.equal(result.defaultMonitoredApplied, true);
    assert.deepEqual(result.monitoredRegions, ['ap-singapore-1', 'ap-sydney-1']);
    assert.ok(result.catalog.some((r) => r.id === 'ap-hanoi-1' && r.code === 'VNM'));
  });
});
