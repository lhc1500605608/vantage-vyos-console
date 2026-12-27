import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;
const SECRET_BYTES = 20;

function base32Encode(bytes: Uint8Array): string {
  let buffer = 0;
  let bits = 0;
  let output = '';
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += BASE32_ALPHABET[(buffer >>> bits) & 31];
    }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) output += BASE32_ALPHABET[(buffer << (5 - bits)) & 31];
  return output;
}

function base32Decode(secret: string): Buffer | null {
  if (typeof secret !== 'string') return null;
  const normalized = secret.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  if (normalized.length === 0) return null;
  let buffer = 0;
  let bits = 0;
  const bytes: number[] = [];
  for (const char of normalized) {
    const value = BASE32_ALPHABET.indexOf(char);
    if (value < 0) return null;
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
    buffer &= (1 << bits) - 1;
  }
  return Buffer.from(bytes);
}

/** Generates a 160-bit random TOTP secret encoded as uppercase base32 without padding. */
export function generateTotpSecret(): string {
  return base32Encode(randomBytes(SECRET_BYTES));
}

/** Builds an RFC 6238 otpauth URI (SHA1, 6 digits, 30 seconds) for authenticator apps. */
export function totpUri(issuer: string, label: string, secret: string): string {
  const parameters = new URLSearchParams({
    secret,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SECONDS),
  });
  return `otpauth://totp/${encodeURIComponent(label)}?${parameters.toString()}`;
}

function hotp(key: Buffer, counter: number): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', key).update(message).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary = ((digest[offset]! & 0x7f) << 24)
    | (digest[offset + 1]! << 16)
    | (digest[offset + 2]! << 8)
    | digest[offset + 3]!;
  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0');
}

/** Exposed for tests and server-side callers that need the current code; never send this to a browser. */
export function generateTotpCode(secret: string, now: number = Date.now()): string | null {
  const key = base32Decode(secret);
  if (!key || !Number.isFinite(now)) return null;
  return hotp(key, Math.floor(now / 1000 / TOTP_PERIOD_SECONDS));
}

/**
 * Verifies a 6-digit TOTP code with a ±1 step (30s) window using constant-time comparison.
 * A code at or before `lastUsedStep` is rejected to prevent replay within the window.
 */
export function verifyTotp(
  secret: string,
  code: string,
  now: number = Date.now(),
  lastUsedStep?: number | null,
): { valid: boolean; step?: number } {
  const key = base32Decode(secret);
  if (!key || !Number.isFinite(now)) return { valid: false };
  if (typeof code !== 'string') return { valid: false };
  const normalized = code.trim();
  if (!/^\d{6}$/.test(normalized)) return { valid: false };
  const supplied = Buffer.from(normalized, 'utf8');
  const currentStep = Math.floor(now / 1000 / TOTP_PERIOD_SECONDS);
  const minimumUsed = typeof lastUsedStep === 'number' && Number.isFinite(lastUsedStep) ? lastUsedStep : -1;
  let matchedStep: number | undefined;
  // Always evaluate all three windows so the comparison cost does not depend on which offset matched.
  for (const offset of [1, 0, -1] as const) {
    const step = currentStep + offset;
    if (step < 0) continue;
    const expected = Buffer.from(hotp(key, step), 'utf8');
    const equal = expected.length === supplied.length && timingSafeEqual(expected, supplied);
    // Prefer the earliest unconsumed matching step; digit collisions across adjacent steps are harmless.
    if (equal && step > minimumUsed && (matchedStep === undefined || step < matchedStep)) matchedStep = step;
  }
  return matchedStep === undefined ? { valid: false } : { valid: true, step: matchedStep };
}
