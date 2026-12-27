import assert from 'node:assert/strict';
import { posix, win32 } from 'node:path';
import test from 'node:test';
import { resolveSystemExecutable, systemExecutableCandidates } from '../server/diagnostics';
import { AppError } from '../server/errors';
import { resolveTailscaleExecutable, TailscaleService } from '../server/tailscale';
import { validateDirectedBroadcast, WolService } from '../server/tools/wol';

const MAC = 'a8:60:b6:1c:4e:21';

function isBroadcastValidationError(error: unknown): boolean {
  assert.ok(error instanceof AppError, `expected AppError, got ${String(error)}`);
  assert.equal(error.status, 400);
  assert.equal(error.code, 'VALIDATION_ERROR');
  assert.match(error.message, /广播地址/);
  return true;
}

test('WoL broadcast validation allows limited broadcast and directed .255 addresses', () => {
  for (const broadcast of ['255.255.255.255', '10.10.10.255', '192.168.0.255', '192.168.1.255', '172.16.0.255', '172.31.255.255', '100.64.1.255', '198.51.100.255']) {
    assert.doesNotThrow(() => validateDirectedBroadcast(broadcast), broadcast);
  }
});

test('WoL broadcast validation rejects multicast, reserved, loopback, unspecified and link-local ranges', () => {
  const rejected = [
    '239.255.255.255', '224.0.0.1', '224.0.0.255', '230.1.2.255', '240.0.0.1', '240.0.0.255', '255.255.255.254', '255.255.255.0', '255.255.0.255',
    '127.0.0.1', '127.0.0.255', '127.255.255.255',
    '0.0.0.1', '0.0.0.0', '0.0.0.255', '0.255.255.255',
    '169.254.1.1', '169.254.0.255', '169.254.169.254', '169.254.255.255',
    '10.10.10.0', '10.10.10.1', '172.16.0.1', '192.168.1.0', '192.168.1.127',
    'example.com', '10.10.10.255.1', '10.10.10.255/24', ' 10.10.10.255', '10.10.10.255 ', '010.010.010.255', '10.10.10.256', 'ff02::1', '',
  ];
  for (const broadcast of rejected) assert.throws(() => validateDirectedBroadcast(broadcast), isBroadcastValidationError, broadcast);
});

test('WoL service applies hardened validation before sending in demo and live modes', async () => {
  for (const mode of ['demo', 'live'] as const) {
    const service = new WolService(mode);
    for (const broadcast of ['239.255.255.255', '224.0.0.1', '240.0.0.255', '127.0.0.255', '0.0.0.255', '169.254.1.1', '169.254.255.255', '192.168.1.1']) {
      await assert.rejects(service.wake({ mac: MAC, broadcast }), isBroadcastValidationError, `${mode}:${broadcast}`);
    }
  }
  const demo = new WolService('demo');
  const fallback = await demo.wake({ mac: MAC });
  assert.equal(fallback.ok, true);
  assert.equal(fallback.simulated, true);
  assert.equal(fallback.broadcast, '255.255.255.255');
  assert.equal(fallback.bytesSent, 0);
  const directed = await demo.wake({ mac: MAC, broadcast: '192.168.1.255' });
  assert.equal(directed.ok, true);
  assert.equal(directed.simulated, true);
  assert.equal(directed.broadcast, '192.168.1.255');
  assert.equal(directed.bytesSent, 0);
});

test('diagnostic executables resolve to fixed absolute Windows paths', () => {
  const seenPing: string[] = [];
  const ping = resolveSystemExecutable('ping', {
    platform: 'win32',
    env: { SystemRoot: 'D:\\WinRoot', windir: 'E:\\Ignored' },
    fileExists: (candidate) => { seenPing.push(candidate); return candidate === 'D:\\WinRoot\\System32\\ping.exe'; },
  });
  assert.equal(ping, 'D:\\WinRoot\\System32\\ping.exe');
  assert.deepEqual(seenPing, ['D:\\WinRoot\\System32\\ping.exe']);
  assert.ok(seenPing.every((candidate) => win32.isAbsolute(candidate)));

  const seenTracert: string[] = [];
  const tracert = resolveSystemExecutable('traceroute', {
    platform: 'win32',
    env: { windir: 'E:\\WindowsNT' },
    fileExists: (candidate) => { seenTracert.push(candidate); return true; },
  });
  assert.equal(tracert, 'E:\\WindowsNT\\System32\\tracert.exe');
  assert.ok(seenTracert.every((candidate) => win32.isAbsolute(candidate)));

  assert.equal(resolveSystemExecutable('ping', { platform: 'win32', env: {}, fileExists: () => true }), 'C:\\Windows\\System32\\ping.exe');
  assert.equal(resolveSystemExecutable('ping', { platform: 'win32', env: { SystemRoot: 'relative', windir: 'also-relative' }, fileExists: () => true }), 'C:\\Windows\\System32\\ping.exe');
  assert.equal(resolveSystemExecutable('traceroute', { platform: 'win32', env: {}, fileExists: () => false }), null);
});

test('diagnostic executables use ordered fixed absolute Unix candidates', () => {
  const pingCandidates = systemExecutableCandidates('ping', 'linux', {});
  const traceCandidates = systemExecutableCandidates('traceroute', 'linux', {});
  assert.deepEqual(pingCandidates, ['/usr/bin/ping', '/bin/ping', '/usr/sbin/ping', '/sbin/ping']);
  assert.deepEqual(traceCandidates, ['/usr/bin/traceroute', '/usr/sbin/traceroute', '/bin/traceroute', '/sbin/traceroute']);
  assert.ok(pingCandidates.every((candidate) => posix.isAbsolute(candidate)));
  assert.ok(traceCandidates.every((candidate) => posix.isAbsolute(candidate)));
  assert.equal(systemExecutableCandidates('ping', 'darwin', {})[0], '/sbin/ping');
  assert.equal(systemExecutableCandidates('traceroute', 'darwin', {})[0], '/usr/sbin/traceroute');

  const seenPing: string[] = [];
  const ping = resolveSystemExecutable('ping', {
    platform: 'linux',
    env: {},
    fileExists: (candidate) => { seenPing.push(candidate); return candidate === '/usr/bin/ping' || candidate === '/bin/ping'; },
  });
  assert.equal(ping, '/usr/bin/ping');
  assert.ok(seenPing.every((candidate) => posix.isAbsolute(candidate)));

  const seenTrace: string[] = [];
  const trace = resolveSystemExecutable('traceroute', {
    platform: 'linux',
    env: {},
    fileExists: (candidate) => { seenTrace.push(candidate); return candidate === '/usr/sbin/traceroute'; },
  });
  assert.equal(trace, '/usr/sbin/traceroute');
  assert.deepEqual(seenTrace, ['/usr/bin/traceroute', '/usr/sbin/traceroute']);
  assert.ok(seenTrace.every((candidate) => posix.isAbsolute(candidate)));
  assert.equal(resolveSystemExecutable('ping', { platform: 'linux', env: {}, fileExists: () => false }), null);
});

test('Tailscale bare names resolve only from fixed absolute system directories', () => {
  const seenLinux: string[] = [];
  const bin = resolveTailscaleExecutable('tailscale', {
    platform: 'linux',
    env: {},
    fileExists: (candidate) => { seenLinux.push(candidate); return candidate === '/bin/tailscale'; },
  });
  assert.equal(bin, '/bin/tailscale');
  assert.deepEqual(seenLinux, ['/usr/bin/tailscale', '/usr/local/bin/tailscale', '/bin/tailscale']);
  assert.ok(seenLinux.every((candidate) => posix.isAbsolute(candidate)));

  let localBin = '';
  const preferred = resolveTailscaleExecutable('tailscale', {
    platform: 'linux',
    env: {},
    fileExists: (candidate) => {
      localBin += candidate;
      return candidate === '/usr/local/bin/tailscale';
    },
  });
  assert.equal(preferred, '/usr/local/bin/tailscale');
  assert.equal(localBin, '/usr/bin/tailscale/usr/local/bin/tailscale');
  assert.equal(resolveTailscaleExecutable('tailscale', { platform: 'linux', env: {}, fileExists: () => false }), null);

  const seenCustom: string[] = [];
  const custom = resolveTailscaleExecutable('tailscale-custom', {
    platform: 'linux',
    env: {},
    fileExists: (candidate) => { seenCustom.push(candidate); return candidate === '/usr/local/bin/tailscale-custom'; },
  });
  assert.equal(custom, '/usr/local/bin/tailscale-custom');
  assert.deepEqual(seenCustom, ['/usr/bin/tailscale-custom', '/usr/local/bin/tailscale-custom']);
  assert.ok(seenCustom.every((candidate) => posix.isAbsolute(candidate)));

  const seenWindows: string[] = [];
  const fromProgramFiles = resolveTailscaleExecutable('tailscale', {
    platform: 'win32',
    env: { SystemRoot: 'D:\\Windows', ProgramFiles: 'D:\\Apps' },
    fileExists: (candidate) => { seenWindows.push(candidate); return candidate === 'D:\\Apps\\Tailscale\\tailscale.exe'; },
  });
  assert.equal(fromProgramFiles, 'D:\\Apps\\Tailscale\\tailscale.exe');
  assert.deepEqual(seenWindows, ['D:\\Windows\\System32\\tailscale.exe', 'D:\\Apps\\Tailscale\\tailscale.exe']);
  assert.ok(seenWindows.every((candidate) => win32.isAbsolute(candidate)));

  const renamed = resolveTailscaleExecutable('my-tailscale', {
    platform: 'win32',
    env: { windir: 'E:\\WinNT' },
    fileExists: (candidate) => candidate === 'E:\\WinNT\\System32\\my-tailscale.exe',
  });
  assert.equal(renamed, 'E:\\WinNT\\System32\\my-tailscale.exe');
});

test('Tailscale resolver preserves explicit absolute overrides and rejects relative paths', () => {
  let probed = 0;
  const fileExists = () => { probed += 1; return false; };
  const overrides: [NodeJS.Platform, string][] = [
    ['linux', '/opt/tailscale/bin/tailscale'],
    ['darwin', '/Applications/Tailscale.app/Contents/MacOS/Tailscale'],
    ['win32', 'C:\\Program Files\\Tailscale\\tailscale.exe'],
    ['win32', '\\\\server\\share\\tailscale.exe'],
  ];
  for (const [platform, expected] of overrides) {
    assert.equal(resolveTailscaleExecutable(expected, { platform, env: {}, fileExists }), expected);
  }
  assert.equal(probed, 0, 'absolute overrides are returned without candidate probing');

  const invalid = ['', '   ', '.', '..', './tailscale', '../bin/tailscale', 'bin/tailscale', 'bin\\tailscale', '.\\tailscale', '..\\tailscale', 'C:tailscale', 'tailscale\0', 'tailscale\n', 'tailscale\r', 'a'.repeat(261), '/usr/bin/tailscale\0'];
  for (const value of invalid) {
    assert.equal(resolveTailscaleExecutable(value, { platform: 'linux', env: {}, fileExists }), null, JSON.stringify(value));
  }
  for (const value of ['./tailscale', '..\\tailscale', 'sub\\tailscale.exe', 'C:tailscale.exe', '.', '..']) {
    assert.equal(resolveTailscaleExecutable(value, { platform: 'win32', env: {}, fileExists }), null, `win32:${JSON.stringify(value)}`);
  }
  assert.equal(probed, 0, 'invalid or relative names must never probe the filesystem');
});

test('Tailscale service reports unresolved CLIs as unavailable without breaking demo mode', async () => {
  const missing = await new TailscaleService({ mode: 'live', bin: 'definitely-not-installed-vantage-tailscale', timeoutMs: 500 }).status();
  assert.equal(missing.available, false);
  assert.equal(missing.backendState, 'Unavailable');
  assert.match(missing.error ?? '', /未找到 tailscale/);
  const invalid = await new TailscaleService({ mode: 'live', bin: './tailscale', timeoutMs: 500 }).status();
  assert.equal(invalid.available, false);
  assert.match(invalid.error ?? '', /TAILSCALE_BIN 配置无效/);
  const demo = await new TailscaleService({ mode: 'demo', bin: 'ignored-in-demo', timeoutMs: 500 }).status();
  assert.equal(demo.available, true);
  assert.equal(demo.simulated, true);
  assert.equal(demo.source, 'demo-simulator');
});
