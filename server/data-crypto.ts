import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from 'node:crypto';

export const ENCRYPTED_SECRET_PREFIX = 'enc:v1:';
export type DataKey = Buffer;

const CIPHER = 'aes-256-gcm';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** Compose YAML keeps its historical AAD so existing enc:v1 payloads remain decryptable. */
export const COMPOSE_CONTEXT = 'vantage.compose.v1';
const KDF_SALT = 'vantage-data-key-v1';
const SCRYPT_OPTIONS = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 } as const;
const HEX_KEY = /^[0-9a-fA-F]{64}$/;

function invalidKeyError(): Error {
  return new Error('VANTAGE_DATA_KEY 无效：需要 64 位十六进制密钥、解码后恰好 32 字节的 Base64 密钥，或至少 16 个字符的强口令。');
}

function decryptError(reason: string): Error {
  return new Error(`无法解密已加密的持久化数据：${reason}。请设置与加密时相同的 VANTAGE_DATA_KEY 后重启服务；不会回退为明文读取。`);
}

function decodeBase64Key(value: string): Buffer | null {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const significant = normalized.replace(/=+$/, '');
  const padding = normalized.slice(significant.length);
  if (!/^[A-Za-z0-9+/]+$/.test(significant)) return null;
  if (padding.length > 0 && (padding !== '=' || (significant.length + padding.length) % 4 !== 0)) return null;
  const remainder = significant.length % 4;
  if (remainder === 1) return null;
  const bytes = Buffer.from(significant + '='.repeat((4 - remainder) % 4), 'base64');
  if (bytes.length !== KEY_BYTES) return null;
  if (bytes.toString('base64').replace(/=+$/, '') !== significant) return null;
  return bytes;
}

/** Parses VANTAGE_DATA_KEY: 32-byte hex/base64, or a passphrase of at least 16 characters derived with scrypt. */
export function parseDataKey(raw: string | null | undefined): DataKey | null {
  if (raw === null || raw === undefined) return null;
  const value = raw.trim();
  if (value.length === 0) throw invalidKeyError();
  if (HEX_KEY.test(value)) return Buffer.from(value, 'hex');
  const decoded = decodeBase64Key(value);
  if (decoded) return decoded;
  if ([...value].length < 16) throw invalidKeyError();
  return scryptSync(value, KDF_SALT, KEY_BYTES, SCRYPT_OPTIONS);
}

function assertKey(key: DataKey | null | undefined): asserts key is Buffer {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new Error('数据加密密钥无效：需要 32 字节的已解析密钥，请使用 parseDataKey(VANTAGE_DATA_KEY) 生成。');
  }
}

export function isEncryptedSecret(value: string): boolean {
  return typeof value === 'string' && value.startsWith(ENCRYPTED_SECRET_PREFIX);
}

function contextAad(context: string): Buffer {
  if (typeof context !== 'string' || context.length === 0 || context.length > 128 || /[\u0000-\u001f\u007f]/.test(context)) {
    throw new Error('数据加密上下文无效：必须是非空的域分隔标识，且不能包含控制字符。');
  }
  return Buffer.from(context, 'utf8');
}

/**
 * AES-256-GCM with a caller-supplied domain-separation context as AAD. Ciphertext from one
 * context (Compose YAML, secrets vault, MFA) cannot be authenticated under another context.
 */
export function encryptSecretWithContext(plaintext: string, key: DataKey, context: string): string {
  assertKey(key);
  const aad = contextAad(context);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv(CIPHER, key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENCRYPTED_SECRET_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${ciphertext.toString('base64url')}`;
}

/** Historical Compose helper: fixed `vantage.compose.v1` AAD and unchanged `enc:v1:` format. */
export function encryptSecret(plaintext: string, key: DataKey): string {
  return encryptSecretWithContext(plaintext, key, COMPOSE_CONTEXT);
}

export function decryptSecretWithContext(encoded: string, key: DataKey | null | undefined, context: string): string {
  const aad = contextAad(context);
  if (!isEncryptedSecret(encoded)) throw decryptError('数据不是受支持的 enc:v1 密文格式');
  if (key === null || key === undefined) throw decryptError('检测到已加密数据，但未配置 VANTAGE_DATA_KEY');
  assertKey(key);
  const parts = encoded.slice(ENCRYPTED_SECRET_PREFIX.length).split(':');
  if (parts.length !== 3) throw decryptError('密文结构无效');
  const [ivText, tagText, ciphertextText] = parts as [string, string, string];
  const base64url = /^[A-Za-z0-9_-]*$/;
  if (!ivText || !tagText || !base64url.test(ivText) || !base64url.test(tagText) || !base64url.test(ciphertextText)) {
    throw decryptError('密文编码无效');
  }
  const iv = Buffer.from(ivText, 'base64url');
  const tag = Buffer.from(tagText, 'base64url');
  const ciphertext = Buffer.from(ciphertextText, 'base64url');
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES || iv.toString('base64url') !== ivText || tag.toString('base64url') !== tagText) {
    throw decryptError('密文参数无效');
  }
  try {
    const decipher = createDecipheriv(CIPHER, key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw decryptError('VANTAGE_DATA_KEY 不匹配或密文已损坏');
  }
}

export function decryptSecret(encoded: string, key: DataKey | null | undefined): string {
  return decryptSecretWithContext(encoded, key, COMPOSE_CONTEXT);
}
