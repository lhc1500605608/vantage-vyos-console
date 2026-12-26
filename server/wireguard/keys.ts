import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';

const X25519_PRIVATE_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');
const WIREGUARD_KEY_PATTERN = /^[A-Za-z0-9+/]{43}=$/;

function decodeWireGuardKey(text: unknown): Buffer | null {
  if (typeof text !== 'string' || !WIREGUARD_KEY_PATTERN.test(text)) return null;
  const bytes = Buffer.from(text, 'base64');
  if (bytes.length !== 32) return null;
  if (bytes.every((byte) => byte === 0)) return null;
  return bytes;
}

export function validateWireGuardKey(text: unknown): text is string {
  return decodeWireGuardKey(text) !== null;
}

export function deriveWireGuardPublicKey(privateKey: string): string {
  const raw = decodeWireGuardKey(privateKey);
  if (!raw) throw new Error('无效的 WireGuard 私钥。');
  const key = createPrivateKey({
    key: Buffer.concat([X25519_PRIVATE_PKCS8_PREFIX, raw]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicDer = createPublicKey(key).export({ format: 'der', type: 'spki' }) as Buffer;
  return publicDer.subarray(publicDer.length - 32).toString('base64');
}

export function generateWireGuardKeyPair(): { publicKey: string; privateKey: string } {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const publicDer = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  const privateDer = privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer;
  return {
    publicKey: publicDer.subarray(publicDer.length - 32).toString('base64'),
    privateKey: privateDer.subarray(privateDer.length - 32).toString('base64'),
  };
}
