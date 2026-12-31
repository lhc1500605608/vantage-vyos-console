// Client-side RFC 7748 X25519 keypair generator and WireGuard .conf builder.
// Uses crypto.getRandomValues + BigInt Montgomery ladder so it works in both
// HTTPS and plain-HTTP LAN contexts without sending private keys to the router.

const P = (1n << 255n) - 19n;
const A24 = 121665n;

function mod(a: bigint): bigint {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function modPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = mod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = mod(result * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return result;
}

function bytesToLittleEndian(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i -= 1) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

function littleEndianToBytes(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function clampScalar(raw: Uint8Array): Uint8Array {
  const s = new Uint8Array(raw);
  s[0] &= 248;
  s[31] &= 127;
  s[31] |= 64;
  return s;
}

function x25519ScalarBaseMult(privateKey: Uint8Array): Uint8Array {
  const k = bytesToLittleEndian(clampScalar(privateKey));
  const x1 = 9n;
  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t -= 1) {
    const kt = (k >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap === 1n) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const a = mod(x2 + z2);
    const aa = mod(a * a);
    const b = mod(x2 - z2);
    const bb = mod(b * b);
    const e = mod(aa - bb);
    const c = mod(x3 + z3);
    const d = mod(x3 - z3);
    const da = mod(d * a);
    const cb = mod(c * b);
    x3 = mod((da + cb) * (da + cb));
    z3 = mod(x1 * mod((da - cb) * (da - cb)));
    x2 = mod(aa * bb);
    z2 = mod(e * (aa + mod(A24 * e)));
  }
  if (swap === 1n) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }
  const u = mod(x2 * modPow(z2, P - 2n));
  return littleEndianToBytes(u);
}

function toBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export interface WireGuardKeyPair {
  privateKey: string;
  publicKey: string;
}

export function generateWireGuardKeyPair(): WireGuardKeyPair {
  const priv = new Uint8Array(32);
  window.crypto.getRandomValues(priv);
  const clamped = clampScalar(priv);
  const pub = x25519ScalarBaseMult(clamped);
  return {
    privateKey: toBase64(clamped),
    publicKey: toBase64(pub),
  };
}

/** Suggests the next unused IPv4 /32 address inside the WireGuard interface subnet. */
export function suggestNextTunnelAddress(ifaceAddresses: string[], usedAllowedIps: string[]): string {
  const v4 = ifaceAddresses.find((addr) => /^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(addr));
  if (!v4) return '10.66.66.2/32';
  const [ipStr, prefixStr] = v4.split('/');
  const prefix = Number(prefixStr);
  const parts = ipStr.split('.').map(Number);
  if (parts.length !== 4 || !Number.isInteger(prefix) || prefix < 8 || prefix > 30) {
    return '10.66.66.2/32';
  }
  const used = new Set<string>([ipStr]);
  for (const cidr of usedAllowedIps) {
    const base = cidr.split('/')[0]?.trim();
    if (base) used.add(base);
  }
  const ipNum = (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
  const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
  const network = (ipNum & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  for (let candidate = network + 2; candidate < broadcast && candidate < network + 254; candidate += 1) {
    const ip = `${(candidate >>> 24) & 255}.${(candidate >>> 16) & 255}.${(candidate >>> 8) & 255}.${candidate & 255}`;
    if (!used.has(ip)) return `${ip}/32`;
  }
  return `${parts[0]}.${parts[1]}.${parts[2]}.2/32`;
}

export interface WireGuardClientConfigParams {
  clientPrivateKey: string;
  clientAddress: string;
  dns?: string;
  serverPublicKey: string;
  serverEndpoint: string;
  allowedIps: string;
  persistentKeepalive?: number;
}

export function buildWireGuardClientConfig(params: WireGuardClientConfigParams): string {
  const lines = [
    '[Interface]',
    `PrivateKey = ${params.clientPrivateKey.trim()}`,
    `Address = ${params.clientAddress.trim()}`,
  ];
  if (params.dns && params.dns.trim()) {
    lines.push(`DNS = ${params.dns.trim()}`);
  }
  lines.push(
    '',
    '[Peer]',
    `PublicKey = ${params.serverPublicKey.trim()}`,
    `Endpoint = ${params.serverEndpoint.trim()}`,
    `AllowedIPs = ${params.allowedIps.trim() || '0.0.0.0/0, ::/0'}`,
  );
  if (params.persistentKeepalive && params.persistentKeepalive > 0) {
    lines.push(`PersistentKeepalive = ${params.persistentKeepalive}`);
  }
  return `${lines.join('\n')}\n`;
}
