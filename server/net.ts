import { isIP } from 'node:net';

export function ipv4ToInt(ip: string): number | null {
  if (isIP(ip) !== 4) return null;
  const parts = ip.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

export function intToIpv4(value: number): string {
  const n = value >>> 0;
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export interface ParsedCidr {
  ip: string;
  prefix: number;
  network: number;
  broadcast: number;
  normalized: string;
}

export function parseIpv4Cidr(cidr: string): ParsedCidr | null {
  const [ip, prefixRaw, ...rest] = cidr.trim().split('/');
  if (rest.length > 0 || prefixRaw === undefined || !/^\d{1,2}$/.test(prefixRaw)) return null;
  const ipInt = ipv4ToInt(ip);
  const prefix = Number(prefixRaw);
  if (ipInt === null || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ipInt & mask) >>> 0;
  const broadcast = (network | (~mask >>> 0)) >>> 0;
  return { ip, prefix, network, broadcast, normalized: `${intToIpv4(network)}/${prefix}` };
}

export function normalizeIpv4Cidr(value: string): string | null {
  return parseIpv4Cidr(value)?.normalized ?? null;
}

export function ipv4InCidr(ip: string, cidr: string): boolean {
  const ipInt = ipv4ToInt(ip);
  const parsed = parseIpv4Cidr(cidr);
  if (ipInt === null || !parsed) return false;
  return ((ipInt & ((parsed.prefix === 0 ? 0 : (0xffffffff << (32 - parsed.prefix)) >>> 0))) >>> 0) === parsed.network;
}

export function isValidIpv4(value: string): boolean {
  return ipv4ToInt(value.trim()) !== null;
}

export function isValidHostAddress(value: string): boolean {
  if (!value) return true;
  if (value.includes('/')) return parseIpv4Cidr(value) !== null;
  return isValidIpv4(value);
}

export function isValidNextHop(value: string): boolean {
  const n = ipv4ToInt(value);
  if (n === null) return false;
  if (n === 0 || n === 0xffffffff) return false;
  // Reject multicast (224.0.0.0/4) and reserved 240.0.0.0/4.
  const first = n >>> 24;
  return first < 224;
}

export function normalizeMac(value: string): string | null {
  const compact = value.trim().replace(/[-:.\s]/g, '').toUpperCase();
  if (!/^[0-9A-F]{12}$/.test(compact)) return null;
  const mac = compact.match(/.{2}/g)!.join(':');
  if (mac === '00:00:00:00:00:00' || mac === 'FF:FF:FF:FF:FF:FF') return null;
  // Multicast/broadcast MACs have the least-significant bit of the first octet set.
  if (Number.parseInt(compact.slice(0, 2), 16) & 1) return null;
  return mac;
}

export function isValidLeaseTime(seconds: number): boolean {
  return Number.isInteger(seconds) && seconds >= 600 && seconds <= 31536000;
}
