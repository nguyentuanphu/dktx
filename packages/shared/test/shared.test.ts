import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  isTailscaleIpv4,
  isRfc1918Ipv4,
  isLoopbackHost,
  isTailscaleHost,
  isPrivateMeshHost,
  validatePrivateBridgeUrl,
  hasRole,
  canPerform,
  requiresStepUp2FA,
  requiresTypedConfirmation,
  normalizeTargetMatch,
  type PermissionAction,
  type Role,
} from '../src/index.js';

describe('tailscale helpers', () => {
  describe('isTailscaleIpv4', () => {
    it('accepts addresses in 100.64.0.0/10 including boundaries and ::ffff: mapped format', () => {
      assert.equal(isTailscaleIpv4('100.64.0.0'), true);
      assert.equal(isTailscaleIpv4('100.64.0.1'), true);
      assert.equal(isTailscaleIpv4('100.100.100.100'), true);
      assert.equal(isTailscaleIpv4('100.127.255.255'), true);
      assert.equal(isTailscaleIpv4('  100.64.1.25  '), true);
      assert.equal(isTailscaleIpv4('::ffff:100.64.0.10'), true);
    });

    it('rejects addresses outside 100.64.0.0/10 and invalid inputs', () => {
      assert.equal(isTailscaleIpv4('100.63.255.255'), false);
      assert.equal(isTailscaleIpv4('100.128.0.0'), false);
      assert.equal(isTailscaleIpv4('10.0.0.1'), false);
      assert.equal(isTailscaleIpv4('192.168.1.1'), false);
      assert.equal(isTailscaleIpv4('127.0.0.1'), false);
      assert.equal(isTailscaleIpv4('203.0.113.10'), false);
      assert.equal(isTailscaleIpv4('::ffff:10.0.0.1'), false);
      assert.equal(isTailscaleIpv4('100.64.0.256'), false);
      assert.equal(isTailscaleIpv4('100.64.0'), false);
      assert.equal(isTailscaleIpv4('node.example.ts.net'), false);
      assert.equal(isTailscaleIpv4(''), false);
      assert.equal(isTailscaleIpv4('   '), false);
      assert.equal(isTailscaleIpv4(null), false);
      assert.equal(isTailscaleIpv4(undefined), false);
    });
  });

  describe('isRfc1918Ipv4', () => {
    it('accepts 10.0.0.0/8, 172.16.0.0/12, and 192.168.0.0/16 boundaries', () => {
      assert.equal(isRfc1918Ipv4('10.0.0.0'), true);
      assert.equal(isRfc1918Ipv4('10.255.255.255'), true);
      assert.equal(isRfc1918Ipv4(' 172.16.0.0 '), true);
      assert.equal(isRfc1918Ipv4('172.24.10.5'), true);
      assert.equal(isRfc1918Ipv4('172.31.255.255'), true);
      assert.equal(isRfc1918Ipv4('192.168.0.0'), true);
      assert.equal(isRfc1918Ipv4('192.168.255.254'), true);
    });

    it('rejects non-RFC1918 and malformed addresses', () => {
      assert.equal(isRfc1918Ipv4('9.255.255.255'), false);
      assert.equal(isRfc1918Ipv4('11.0.0.0'), false);
      assert.equal(isRfc1918Ipv4('172.15.255.255'), false);
      assert.equal(isRfc1918Ipv4('172.32.0.0'), false);
      assert.equal(isRfc1918Ipv4('192.167.255.255'), false);
      assert.equal(isRfc1918Ipv4('192.169.0.0'), false);
      assert.equal(isRfc1918Ipv4('100.64.0.1'), false);
      assert.equal(isRfc1918Ipv4('127.0.0.1'), false);
      assert.equal(isRfc1918Ipv4('198.51.100.5'), false);
      assert.equal(isRfc1918Ipv4('192.168.1.999'), false);
      assert.equal(isRfc1918Ipv4(''), false);
      assert.equal(isRfc1918Ipv4(null), false);
      assert.equal(isRfc1918Ipv4(undefined), false);
    });
  });

  describe('isLoopbackHost', () => {
    it('recognizes loopback hostnames and IP literals', () => {
      assert.equal(isLoopbackHost('localhost'), true);
      assert.equal(isLoopbackHost(' LOCALHOST '), true);
      assert.equal(isLoopbackHost('127.0.0.1'), true);
      assert.equal(isLoopbackHost('[127.0.0.1]'), true);
      assert.equal(isLoopbackHost('::1'), true);
      assert.equal(isLoopbackHost('[::1]'), true);

      assert.equal(isLoopbackHost('127.0.0.2'), false);
      assert.equal(isLoopbackHost('100.64.0.1'), false);
      assert.equal(isLoopbackHost('example.com'), false);
      assert.equal(isLoopbackHost(''), false);
      assert.equal(isLoopbackHost(null), false);
    });
  });

  describe('isTailscaleHost', () => {
    it('accepts Tailscale CGNAT IPs and MagicDNS *.ts.net hostnames', () => {
      assert.equal(isTailscaleHost('100.64.0.1'), true);
      assert.equal(isTailscaleHost('[100.64.0.1]'), true);
      assert.equal(isTailscaleHost('vps-01.example.ts.net'), true);
      assert.equal(isTailscaleHost('  VPS-01.EXAMPLE.TS.NET  '), true);
    });

    it('rejects bare .ts.net, invalid characters, overlong hosts, and non-Tailscale IPs/domains', () => {
      assert.equal(isTailscaleHost('.ts.net'), false);
      assert.equal(isTailscaleHost('ts.net'), false);
      assert.equal(isTailscaleHost('evil.ts.net.attacker.example'), false);
      assert.equal(isTailscaleHost('vps.example.ts.net/path'), false);
      assert.equal(isTailscaleHost('vps.example.ts.net\\share'), false);
      assert.equal(isTailscaleHost('vps 1.example.ts.net'), false);
      assert.equal(isTailscaleHost(`${'a'.repeat(247)}.ts.net`), false);
      assert.equal(isTailscaleHost('10.0.0.5'), false);
      assert.equal(isTailscaleHost('203.0.113.10'), false);
      assert.equal(isTailscaleHost('[::1]'), false);
      assert.equal(isTailscaleHost(''), false);
      assert.equal(isTailscaleHost(null), false);
      assert.equal(isTailscaleHost(undefined), false);
    });
  });

  describe('isPrivateMeshHost', () => {
    it('allows Tailscale and RFC1918 hosts by default and respects allowLoopback', () => {
      assert.equal(isPrivateMeshHost('100.64.0.5'), true);
      assert.equal(isPrivateMeshHost('node.example.ts.net'), true);
      assert.equal(isPrivateMeshHost('10.8.0.2'), true);
      assert.equal(isPrivateMeshHost('172.16.1.10'), true);
      assert.equal(isPrivateMeshHost('192.168.10.20'), true);

      assert.equal(isPrivateMeshHost('localhost'), false);
      assert.equal(isPrivateMeshHost('127.0.0.1'), false);
      assert.equal(isPrivateMeshHost('::1'), false);

      assert.equal(isPrivateMeshHost('localhost', true), true);
      assert.equal(isPrivateMeshHost('127.0.0.1', true), true);
      assert.equal(isPrivateMeshHost('::1', true), true);

      assert.equal(isPrivateMeshHost('203.0.113.10', true), false);
      assert.equal(isPrivateMeshHost('example.com', true), false);
      assert.equal(isPrivateMeshHost('', true), false);
      assert.equal(isPrivateMeshHost(null, true), false);
    });
  });

  describe('validatePrivateBridgeUrl', () => {
    it('accepts valid Tailscale, WireGuard RFC1918, and allowed loopback URLs', () => {
      assert.deepEqual(validatePrivateBridgeUrl('https://100.64.0.5:8443'), { valid: true });
      assert.deepEqual(validatePrivateBridgeUrl('http://100.64.0.5:5000'), { valid: true });
      assert.deepEqual(
        validatePrivateBridgeUrl('https://hnmo-node.example.ts.net/api', {
          allowLoopback: true,
          allowedTailnetSuffix: 'example.ts.net',
        }),
        { valid: true },
      );
      assert.deepEqual(validatePrivateBridgeUrl('https://10.8.0.2:8080'), { valid: true });
      assert.deepEqual(validatePrivateBridgeUrl('http://192.168.10.20:5000'), { valid: true });
      assert.deepEqual(validatePrivateBridgeUrl('http://127.0.0.1:5000'), { valid: true });
      assert.deepEqual(validatePrivateBridgeUrl('http://localhost:5000'), { valid: true });
      assert.deepEqual(validatePrivateBridgeUrl('http://[::1]:5000'), { valid: true });
    });

    it('rejects invalid syntax, unsupported schemes, embedded credentials, public hosts, and disallowed loopback', () => {
      const invalidSyntax = validatePrivateBridgeUrl('not a url');
      assert.equal(invalidSyntax.valid, false);
      assert.equal(invalidSyntax.reason, 'Invalid URL syntax.');

      const badScheme = validatePrivateBridgeUrl('ws://100.64.0.5:8080');
      assert.equal(badScheme.valid, false);
      assert.equal(badScheme.reason, 'Only http:// or https:// is allowed.');

      const withCreds = validatePrivateBridgeUrl('https://user:secret@100.64.0.5:8443');
      assert.equal(withCreds.valid, false);
      assert.equal(withCreds.reason, 'Embedded URL credentials are forbidden.');

      const withUserOnly = validatePrivateBridgeUrl('https://token@hnmo-node.example.ts.net');
      assert.equal(withUserOnly.valid, false);
      assert.equal(withUserOnly.reason, 'Embedded URL credentials are forbidden.');

      const publicIp = validatePrivateBridgeUrl('https://203.0.113.10:8443');
      assert.equal(publicIp.valid, false);
      assert.match(publicIp.reason ?? '', /Tailscale/);

      const publicDomain = validatePrivateBridgeUrl('https://bridge.example.com');
      assert.equal(publicDomain.valid, false);

      const loopbackDisabled = validatePrivateBridgeUrl('http://127.0.0.1:5000', false);
      assert.equal(loopbackDisabled.valid, false);

      // Item 8: arbitrary *.ts.net domains must be rejected when tailnet suffix is unconfigured or foreign.
      const unconfiguredTs = validatePrivateBridgeUrl('https://rogue-node.other-tailnet.ts.net');
      assert.equal(unconfiguredTs.valid, false);

      const foreignTs = validatePrivateBridgeUrl('https://rogue-node.other-tailnet.ts.net', {
        allowLoopback: true,
        allowedTailnetSuffix: 'example.ts.net',
      });
      assert.equal(foreignTs.valid, false);
    });
  });
});

describe('RBAC and confirmation helpers', () => {
  const roles: Role[] = ['Viewer', 'Operator', 'Administrator'];

  it('evaluates role hierarchy in hasRole', () => {
    const expected: Record<Role, Record<Role, boolean>> = {
      Viewer: { Viewer: true, Operator: false, Administrator: false },
      Operator: { Viewer: true, Operator: true, Administrator: false },
      Administrator: { Viewer: true, Operator: true, Administrator: true },
    };

    for (const userRole of roles) {
      for (const requiredRole of roles) {
        assert.equal(
          hasRole(userRole, requiredRole),
          expected[userRole][requiredRole],
          `hasRole(${userRole}, ${requiredRole})`,
        );
      }
    }
  });

  it('enforces minimum roles across all permission actions in canPerform', () => {
    const matrix: Record<PermissionAction, Role> = {
      'fleet:read': 'Viewer',
      'alerts:ack': 'Operator',
      'audit:read': 'Administrator',
      'oci:account_write': 'Administrator',
      'instance:power': 'Operator',
      'instance:snapshot': 'Operator',
      'instance:ssh': 'Operator',
      'instance:rdp': 'Operator',
      'safety_lock:manage': 'Administrator',
      'hnmo:control_safe': 'Operator',
      'hnmo:control_destructive': 'Administrator',
      'users:manage': 'Administrator',
      'devices:manage': 'Administrator',
    };

    const rank: Record<Role, number> = { Viewer: 1, Operator: 2, Administrator: 3 };

    for (const [action, minRole] of Object.entries(matrix) as Array<[PermissionAction, Role]>) {
      for (const role of roles) {
        assert.equal(
          canPerform(role, action),
          rank[role] >= rank[minRole],
          `canPerform(${role}, ${action})`,
        );
      }
    }
  });

  it('identifies step-up 2FA requirements accurately', () => {
    const expectedTrue = new Set<PermissionAction>([
      'oci:account_write',
      'instance:power',
      'instance:snapshot',
      'instance:ssh',
      'instance:rdp',
      'safety_lock:manage',
      'hnmo:control_destructive',
      'users:manage',
      'devices:manage',
    ]);
    const allActions: PermissionAction[] = [
      'fleet:read',
      'alerts:ack',
      'audit:read',
      'oci:account_write',
      'instance:power',
      'instance:snapshot',
      'instance:ssh',
      'instance:rdp',
      'safety_lock:manage',
      'hnmo:control_safe',
      'hnmo:control_destructive',
      'users:manage',
      'devices:manage',
    ];

    for (const action of allActions) {
      assert.equal(requiresStepUp2FA(action), expectedTrue.has(action), `requiresStepUp2FA(${action})`);
    }
  });

  it('identifies typed target confirmation requirements accurately', () => {
    const expectedTrue = new Set<PermissionAction>([
      'instance:power',
      'instance:snapshot',
      'safety_lock:manage',
      'hnmo:control_destructive',
      'oci:account_write',
    ]);
    const allActions: PermissionAction[] = [
      'fleet:read',
      'alerts:ack',
      'audit:read',
      'oci:account_write',
      'instance:power',
      'instance:snapshot',
      'instance:ssh',
      'instance:rdp',
      'safety_lock:manage',
      'hnmo:control_safe',
      'hnmo:control_destructive',
      'users:manage',
      'devices:manage',
    ];

    for (const action of allActions) {
      assert.equal(
        requiresTypedConfirmation(action),
        expectedTrue.has(action),
        `requiresTypedConfirmation(${action})`,
      );
    }
  });

  it('validates target confirmation strings strictly after trimming in normalizeTargetMatch', () => {
    assert.equal(normalizeTargetMatch('web-prod-01', 'web-prod-01'), true);
    assert.equal(normalizeTargetMatch('  web-prod-01  ', 'web-prod-01'), true);
    assert.equal(normalizeTargetMatch('web-prod-01', '  web-prod-01  '), true);

    assert.equal(normalizeTargetMatch('WEB-PROD-01', 'web-prod-01'), false);
    assert.equal(normalizeTargetMatch('web-prod-02', 'web-prod-01'), false);
    assert.equal(normalizeTargetMatch('', 'web-prod-01'), false);
    assert.equal(normalizeTargetMatch('   ', 'web-prod-01'), false);
    assert.equal(normalizeTargetMatch(undefined, 'web-prod-01'), false);
    assert.equal(normalizeTargetMatch('web-prod-01', ''), false);
  });
});
