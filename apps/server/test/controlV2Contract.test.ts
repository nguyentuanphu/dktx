import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { HnmoBridgeClient } from '../src/services/hnmoBridge.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveContractsDir(): string {
  // Handle running from either apps/server/dist/test or apps/server/test.
  const candidates = [
    path.resolve(__dirname, '../../../../contracts/control-v2'),
    path.resolve(__dirname, '../../../contracts/control-v2'),
    path.resolve(process.cwd(), 'contracts/control-v2'),
    path.resolve(process.cwd(), '../../contracts/control-v2'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return c;
    }
  }
  throw new Error('Could not locate contracts/control-v2 schema directory.');
}

interface JsonSchemaNode {
  type?: string | string[];
  const?: unknown;
  enum?: unknown[];
  required?: string[];
  additionalProperties?: boolean;
  properties?: Record<string, JsonSchemaNode>;
  items?: JsonSchemaNode;
  minItems?: number;
  minimum?: number;
  maximum?: number;
  format?: string;
  oneOf?: JsonSchemaNode[];
  $defs?: Record<string, JsonSchemaNode>;
  $ref?: string;
}

function resolveSchemaRef(schema: JsonSchemaNode, rootSchema: JsonSchemaNode): JsonSchemaNode {
  if (!schema.$ref) return schema;
  const prefix = '#/$defs/';
  if (schema.$ref.startsWith(prefix) && rootSchema.$defs) {
    const key = schema.$ref.slice(prefix.length);
    const resolved = rootSchema.$defs[key];
    if (resolved) return resolved;
  }
  throw new Error(`Unsupported or missing JSON schema $ref: ${schema.$ref}`);
}

const ISO_DATE_TIME_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function matchesSingleType(val: unknown, expectedType: string): boolean {
  if (expectedType === 'null') return val === null;
  if (expectedType === 'boolean') return typeof val === 'boolean';
  if (expectedType === 'string') return typeof val === 'string';
  if (expectedType === 'integer') return typeof val === 'number' && Number.isInteger(val);
  if (expectedType === 'number') return typeof val === 'number' && Number.isFinite(val);
  if (expectedType === 'array') return Array.isArray(val);
  if (expectedType === 'object') {
    return val !== null && typeof val === 'object' && !Array.isArray(val);
  }
  return false;
}

export function validateAgainstSchema(
  value: unknown,
  rawSchema: JsonSchemaNode,
  pointer = '$',
  rootSchema: JsonSchemaNode = rawSchema,
): string[] {
  const schema = resolveSchemaRef(rawSchema, rootSchema);
  const errors: string[] = [];

  if (schema.oneOf) {
    const branchErrors = schema.oneOf.map((branch) =>
      validateAgainstSchema(value, branch, pointer, rootSchema),
    );
    const matching = branchErrors.filter((errs) => errs.length === 0).length;
    if (matching !== 1) {
      errors.push(`${pointer}: expected exactly 1 oneOf branch match, got ${matching}`);
      return errors;
    }
  }

  if (schema.const !== undefined && value !== schema.const) {
    errors.push(`${pointer}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }

  if (schema.enum && !schema.enum.includes(value)) {
    errors.push(`${pointer}: expected one of ${JSON.stringify(schema.enum)}, got ${JSON.stringify(value)}`);
  }

  if (schema.type !== undefined) {
    const allowed = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!allowed.some((t) => matchesSingleType(value, t))) {
      errors.push(`${pointer}: expected type ${allowed.join('|')}, got ${value === null ? 'null' : typeof value}`);
      return errors;
    }
  }

  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${pointer}: expected >= ${schema.minimum}, got ${value}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${pointer}: expected <= ${schema.maximum}, got ${value}`);
    }
  }

  if (typeof value === 'string' && schema.format === 'date-time') {
    if (!ISO_DATE_TIME_RE.test(value) || Number.isNaN(Date.parse(value))) {
      errors.push(`${pointer}: invalid ISO date-time "${value}"`);
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      errors.push(`${pointer}: expected at least ${schema.minItems} items, got ${value.length}`);
    }
    if (schema.items) {
      for (let i = 0; i < value.length; i += 1) {
        errors.push(...validateAgainstSchema(value[i], schema.items, `${pointer}[${i}]`, rootSchema));
      }
    }
  } else if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    if (schema.required) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(obj, reqKey)) {
          errors.push(`${pointer}: missing required property "${reqKey}"`);
        }
      }
    }
    if (schema.properties) {
      for (const [k, propSchema] of Object.entries(schema.properties)) {
        if (Object.prototype.hasOwnProperty.call(obj, k)) {
          errors.push(...validateAgainstSchema(obj[k], propSchema, `${pointer}.${k}`, rootSchema));
        }
      }
      if (schema.additionalProperties === false) {
        for (const k of Object.keys(obj)) {
          if (!Object.prototype.hasOwnProperty.call(schema.properties, k)) {
            errors.push(`${pointer}: unexpected additional property "${k}"`);
          }
        }
      }
    }
  }

  return errors;
}

const CONTRACT_NAMES = [
  'backup-create',
  'backups',
  'emergency-lock',
  'error',
  'host-window',
  'logs',
  'operation',
  'players',
  'restore',
  'status',
  'update',
  'update-trigger',
] as const;

test('All 11 control-v2 fixtures validate strictly against their JSON schemas', () => {
  const dir = resolveContractsDir();
  for (const name of CONTRACT_NAMES) {
    const schema = JSON.parse(
      fs.readFileSync(path.join(dir, `${name}.schema.json`), 'utf8'),
    ) as JsonSchemaNode;
    const fixture = JSON.parse(
      fs.readFileSync(path.join(dir, `${name}.fixture.json`), 'utf8'),
    ) as unknown;

    const errs = validateAgainstSchema(fixture, schema, name);
    assert.deepEqual(errs, [], `Fixture ${name} failed schema validation: ${errs.join('; ')}`);
  }

  // Negative checks proving validator rejects schema drift.
  const statusSchema = JSON.parse(
    fs.readFileSync(path.join(dir, 'status.schema.json'), 'utf8'),
  ) as JsonSchemaNode;
  const statusFixture = JSON.parse(
    fs.readFileSync(path.join(dir, 'status.fixture.json'), 'utf8'),
  ) as {
    websiteAdminPath: string;
    hostWindow: { maintenance: boolean; weekendBoost: boolean; scheduledRestart: { active: boolean } };
    realms: Array<{ realm: string }>;
  };
  assert.ok(
    validateAgainstSchema({ ...statusFixture, realms: statusFixture.realms.slice(0, 2) }, statusSchema).length > 0,
  );
  assert.equal(statusFixture.websiteAdminPath, 'adminpanel');
  assert.equal(typeof statusFixture.hostWindow.maintenance, 'boolean');
  assert.ok(
    statusFixture.realms.some((r) => r.realm === 'classic'),
    'Canonical status fixture must include classic realm',
  );

  const errorSchema = JSON.parse(
    fs.readFileSync(path.join(dir, 'error.schema.json'), 'utf8'),
  ) as JsonSchemaNode;
  const errorFixture = JSON.parse(
    fs.readFileSync(path.join(dir, 'error.fixture.json'), 'utf8'),
  ) as Record<string, unknown>;
  assert.ok(
    validateAgainstSchema({ ...errorFixture, extraLeak: 'stack trace' }, errorSchema).length > 0,
  );
  for (const code of [
    'invalid_name',
    'invalid_pairing_code',
    'pairing_expired',
    'invalid_role',
    'device_not_found',
    'not_found',
    'backup_in_progress',
  ]) {
    assert.deepEqual(
      validateAgainstSchema({ ...errorFixture, error: code }, errorSchema),
      [],
      `Expected error code "${code}" to validate against error.schema.json`,
    );
  }
});

test('HnmoBridgeClient mockMode produces control-v2 schema-valid payloads across all 4 realms', async () => {
  const dir = resolveContractsDir();
  const loadSchema = (name: string) =>
    JSON.parse(fs.readFileSync(path.join(dir, `${name}.schema.json`), 'utf8')) as JsonSchemaNode;

  const client = new HnmoBridgeClient({ mockMode: true });
  const target = {
    bridgeBaseUrl: 'https://100.64.0.10:8080',
    bearerToken: 'paired-mock-bearer-token',
    mockMode: true,
  };

  const v2Status = await client.getV2Status(target);
  assert.deepEqual(validateAgainstSchema(v2Status, loadSchema('status')), []);
  assert.deepEqual(
    v2Status.realms.map((r) => r.realm),
    ['s6', 's9', 'arena', 'classic'],
  );

  const backups = await client.getBackups(target);
  assert.deepEqual(validateAgainstSchema(backups, loadSchema('backups')), []);

  const createdBackup = await client.triggerBackup(target, { includeDatabase: true });
  assert.deepEqual(validateAgainstSchema(createdBackup, loadSchema('backup-create')), []);

  const playersAll = await client.getPlayers(target);
  assert.deepEqual(validateAgainstSchema(playersAll, loadSchema('players')), []);
  const playersClassic = await client.getPlayers(target, 'classic');
  assert.deepEqual(validateAgainstSchema(playersClassic, loadSchema('players')), []);
  assert.ok(playersClassic.players.every((p) => p.realm === 'classic'));

  const logsClassic = await client.getLogs(target, { realm: 'classic', lines: 50, q: 'heartbeat' });
  assert.deepEqual(validateAgainstSchema(logsClassic, loadSchema('logs')), []);

  const realmOp = await client.controlRealm(target, 'classic', 'restart');
  assert.deepEqual(validateAgainstSchema(realmOp, loadSchema('operation')), []);

  const polledOp = await client.getOperationStatus(target, realmOp.operationId);
  assert.deepEqual(validateAgainstSchema(polledOp, loadSchema('operation')), []);

  const hostOp = await client.restartHost(target, { confirmText: 'win-hnmo-box' });
  assert.deepEqual(validateAgainstSchema(hostOp, loadSchema('operation')), []);

  const updateCheck = await client.checkUpdate(target, true);
  assert.deepEqual(validateAgainstSchema(updateCheck, loadSchema('update')), []);
  const updateRun = await client.triggerUpdate(target);
  assert.deepEqual(validateAgainstSchema(updateRun, loadSchema('update-trigger')), []);

  const hwMaint = await client.setMaintenance(target, { enabled: true });
  assert.deepEqual(validateAgainstSchema(hwMaint, loadSchema('host-window')), []);
  const hwBoost = await client.setWeekendBoost(target, { enabled: true });
  assert.deepEqual(validateAgainstSchema(hwBoost, loadSchema('host-window')), []);
  const hwCountdown = await client.startRestartCountdown(target, { minutes: 10 });
  assert.deepEqual(validateAgainstSchema(hwCountdown, loadSchema('host-window')), []);
  const updatedStatus = await client.getV2Status(target);
  assert.deepEqual(validateAgainstSchema(updatedStatus, loadSchema('status')), []);
  assert.equal(updatedStatus.hostWindow.maintenance, true);
  assert.equal(updatedStatus.hostWindow.weekendBoost, true);
  assert.equal(updatedStatus.hostWindow.scheduledRestart.active, true);
  assert.equal(updatedStatus.hostWindow.scheduledRestart.minutes, 10);
  const hwCancel = await client.cancelRestartCountdown(target);
  assert.deepEqual(validateAgainstSchema(hwCancel, loadSchema('host-window')), []);

  const restoreRes = await client.triggerRestore(target, {
    fileName: 'hnmo-backup-latest.zip',
    restoreDatabase: true,
    confirmText: 'win-hnmo-box',
  });
  assert.deepEqual(validateAgainstSchema(restoreRes, loadSchema('restore')), []);

  const lockRes = await client.emergencyLock(target, { confirmText: 'win-hnmo-box' });
  assert.deepEqual(validateAgainstSchema(lockRes, loadSchema('emergency-lock')), []);
});
