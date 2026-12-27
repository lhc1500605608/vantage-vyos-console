import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';

export type KeyProviderSource = 'env' | 'file' | 'vault-kv';

export interface ResolvedDataKeyMaterial {
  material: string | null;
  source: KeyProviderSource;
}

export interface VaultKeyProviderMetadata {
  /** Canonical Vault base address without trailing slash. Never contains credentials. */
  address: string;
  mount: string;
  secretPath: string;
  field: string;
  namespace: string | null;
  timeoutMs: number;
  caCertFile: string | null;
  allowHttp: boolean;
}

export interface KeyProviderDescription {
  provider: KeyProviderSource;
  envMaterialConfigured?: boolean;
  keyFile?: string;
  vault?: VaultKeyProviderMetadata;
}

const DEFAULT_KV_MOUNT = 'secret';
const DEFAULT_KV_PATH = 'vantage/data-key';
const DEFAULT_KV_FIELD = 'data_key';
const DEFAULT_TIMEOUT_MS = 5000;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 60_000;
const MAX_RESPONSE_BYTES = 256 * 1024;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

function bool(value: string | undefined, fallback = false): boolean {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(value.trim().toLowerCase());
}

function parseProvider(env: Record<string, string | undefined>): KeyProviderSource {
  const raw = (env.VANTAGE_KEY_PROVIDER ?? '').trim().toLowerCase();
  if (raw === '' || raw === 'env') return 'env';
  if (raw === 'file' || raw === 'vault-kv') return raw;
  throw new Error('VANTAGE_KEY_PROVIDER 无效：仅支持 env（默认）、file 或 vault-kv。');
}

function fileErrorCode(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return typeof code === 'string' && /^[A-Z0-9_]+$/.test(code) ? code : '读取失败';
}

function resolveKeyFile(env: Record<string, string | undefined>): string {
  const raw = (env.VANTAGE_KEY_FILE ?? '').trim();
  if (raw === '') throw new Error('VANTAGE_KEY_FILE 未设置：VANTAGE_KEY_PROVIDER=file 需要指定密钥文件路径。');
  if (raw.includes('\0')) throw new Error('VANTAGE_KEY_FILE 路径无效。');
  return path.resolve(raw);
}

/** Reads a key file through one descriptor so the permission check and read see the same file. Symlinks are followed normally. */
function readKeyFile(filePath: string): string {
  let fd: number;
  try {
    fd = fs.openSync(filePath, 'r');
  } catch (error) {
    throw new Error(`无法打开密钥文件 ${filePath}（${fileErrorCode(error)}）。`);
  }
  let bytes: Buffer;
  try {
    let stats: fs.Stats;
    try {
      stats = fs.fstatSync(fd);
    } catch (error) {
      throw new Error(`无法检查密钥文件 ${filePath}（${fileErrorCode(error)}）。`);
    }
    if (!stats.isFile()) throw new Error(`密钥文件路径不是常规文件：${filePath}。`);
    if (process.platform !== 'win32' && (stats.mode & 0o077) !== 0) {
      const mode = (stats.mode & 0o777).toString(8).padStart(4, '0');
      throw new Error(`拒绝读取权限过宽的密钥文件 ${filePath}（当前权限 ${mode}）；请限制为仅属主可访问（例如 chmod 600）。`);
    }
    try {
      bytes = fs.readFileSync(fd);
    } catch (error) {
      throw new Error(`无法读取密钥文件 ${filePath}（${fileErrorCode(error)}）。`);
    }
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // The descriptor is already unusable; the original error is more useful.
    }
  }
  try {
    const material = bytes.toString('utf8').trim();
    if (material === '') throw new Error(`密钥文件为空：${filePath}。`);
    return material;
  } finally {
    bytes.fill(0);
  }
}

interface EncodedSubpath {
  raw: string;
  encoded: string;
}

function normalizeVaultSubpath(raw: string | undefined, fallback: string, envName: string): EncodedSubpath {
  const value = (raw ?? '').trim() || fallback;
  const stripped = value.replace(/^\/+|\/+$/g, '');
  if (stripped === '') throw new Error(`${envName} 不能为空。`);
  const segments = stripped.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    throw new Error(`${envName} 包含空的或无效的路径段。`);
  }
  return { raw: stripped, encoded: segments.map((segment) => encodeURIComponent(segment)).join('/') };
}

function parseTimeoutMs(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === '') return DEFAULT_TIMEOUT_MS;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) return DEFAULT_TIMEOUT_MS;
  return Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, parsed));
}

interface VaultKeyConfig {
  address: string;
  endpoint: string;
  token: string;
  metadata: VaultKeyProviderMetadata;
}

function parseVaultConfig(env: Record<string, string | undefined>): VaultKeyConfig {
  const rawAddr = (env.VAULT_ADDR ?? '').trim();
  if (rawAddr === '') throw new Error('VAULT_ADDR 未设置：VANTAGE_KEY_PROVIDER=vault-kv 需要 HashiCorp Vault 地址。');
  let url: URL;
  try {
    url = new URL(rawAddr);
  } catch {
    throw new Error('VAULT_ADDR 不是有效的 URL。');
  }
  const allowHttp = bool(env.VAULT_ALLOW_HTTP);
  if (url.protocol !== 'https:') {
    if (url.protocol === 'http:' && !allowHttp) {
      throw new Error('拒绝通过明文 HTTP 访问 Vault：请使用 https://，或仅在隔离实验环境显式设置 VAULT_ALLOW_HTTP=true。');
    }
    if (url.protocol !== 'http:') {
      throw new Error('VAULT_ADDR 仅支持 https://（或隔离实验环境显式允许的 http://）。');
    }
  }
  if (url.username !== '' || url.password !== '') throw new Error('VAULT_ADDR 不能包含内嵌凭据；请通过 VAULT_TOKEN 提供访问令牌。');
  if (url.search !== '' || url.hash !== '') throw new Error('VAULT_ADDR 不能包含查询参数或片段。');
  const pathname = url.pathname.replace(/\/+$/g, '');
  const address = `${url.origin}${pathname}`;

  const token = (env.VAULT_TOKEN ?? '').trim();
  if (token === '') throw new Error('VAULT_TOKEN 未设置：Vault KV 密钥提供程序需要有效的访问令牌。');
  if (CONTROL_CHARS.test(token)) throw new Error('VAULT_TOKEN 包含无效的控制字符。');

  const rawNamespace = (env.VAULT_NAMESPACE ?? '').trim();
  if (CONTROL_CHARS.test(rawNamespace)) throw new Error('VAULT_NAMESPACE 包含无效的控制字符。');
  const namespace = rawNamespace === '' ? null : rawNamespace;

  const mount = normalizeVaultSubpath(env.VAULT_KV_MOUNT, DEFAULT_KV_MOUNT, 'VAULT_KV_MOUNT');
  const secretPath = normalizeVaultSubpath(env.VAULT_KV_PATH, DEFAULT_KV_PATH, 'VAULT_KV_PATH');
  const field = (env.VAULT_KV_FIELD ?? '').trim() || DEFAULT_KV_FIELD;
  if (CONTROL_CHARS.test(field)) throw new Error('VAULT_KV_FIELD 包含无效的控制字符。');

  const rawCa = (env.VAULT_CA_CERT_FILE ?? '').trim();
  const caCertFile = rawCa === '' ? null : path.resolve(rawCa);
  const timeoutMs = parseTimeoutMs(env.VAULT_TIMEOUT_MS);

  const endpoint = `${address}/v1/${mount.encoded}/data/${secretPath.encoded}`;
  let finalUrl: URL;
  try {
    finalUrl = new URL(endpoint);
  } catch {
    throw new Error('无法根据 VAULT_ADDR 与 KV 路径构造有效的 Vault 请求地址。');
  }
  if (finalUrl.origin !== url.origin || finalUrl.username !== '' || finalUrl.password !== '') {
    throw new Error('构造出的 Vault 请求地址与 VAULT_ADDR 不一致，拒绝发送访问令牌。');
  }

  return {
    address,
    endpoint,
    token,
    metadata: {
      address,
      mount: mount.raw,
      secretPath: secretPath.raw,
      field,
      namespace,
      timeoutMs,
      caCertFile,
      allowHttp: url.protocol === 'http:',
    },
  };
}

function readCaCertFile(filePath: string): Buffer {
  try {
    return fs.readFileSync(filePath);
  } catch (error) {
    throw new Error(`无法读取 VAULT_CA_CERT_FILE 指定的 CA 证书文件 ${filePath}（${fileErrorCode(error)}）。`);
  }
}

function networkErrorCode(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return typeof code === 'string' && /^[A-Z0-9_]+$/.test(code) ? code : '网络或协议错误';
}

function vaultKeyError(detail: string): Error {
  return new Error(`无法从 HashiCorp Vault 获取数据加密密钥：${detail}`);
}

/** Returns only the trimmed string at `.data.data[field]`. Never includes response content in thrown errors. */
function extractVaultMaterial(payload: unknown, field: string): string {
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('Vault 响应结构无效。');
  const data = (payload as { data?: unknown }).data;
  if (data === null || typeof data !== 'object' || Array.isArray(data)) throw new Error('Vault 响应缺少 KV v2 数据（data.data）。');
  const kv = (data as { data?: unknown }).data;
  if (kv === null || typeof kv !== 'object' || Array.isArray(kv)) throw new Error('Vault 响应缺少 KV v2 数据（data.data）；仅支持 KV v2。');
  if (!Object.prototype.hasOwnProperty.call(kv, field)) throw new Error(`Vault 密钥中缺少字段 ${field}。`);
  const value = (kv as Record<string, unknown>)[field];
  if (typeof value !== 'string' || value.trim() === '') throw new Error(`Vault 字段 ${field} 必须是非空字符串。`);
  return value.trim();
}

function requestVaultKvMaterial(config: VaultKeyConfig): Promise<string> {
  const ca = config.metadata.caCertFile === null ? undefined : readCaCertFile(config.metadata.caCertFile);
  const headers: Record<string, string> = {
    'X-Vault-Token': config.token,
    Accept: 'application/json',
  };
  if (config.metadata.namespace !== null) headers['X-Vault-Namespace'] = config.metadata.namespace;
  const endpoint = new URL(config.endpoint);
  const timeoutMs = config.metadata.timeoutMs;

  return new Promise<string>((resolve, reject) => {
    let settled = false;
    let req: http.ClientRequest | null = null;
    let timer: NodeJS.Timeout | null = null;
    const settle = (outcome: { value: string } | { error: Error }): void => {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      req?.destroy();
      if ('error' in outcome) reject(outcome.error);
      else resolve(outcome.value);
    };
    const fail = (detail: string): void => settle({ error: vaultKeyError(detail) });

    const onResponse = (res: http.IncomingMessage): void => {
      const status = res.statusCode ?? 0;
      if (status !== 200) {
        // Redirects (3xx) are never followed and non-200 bodies are never read into the error path.
        res.resume();
        fail(`Vault 返回 HTTP ${status}；仅接受 200，且不会跟随重定向。`);
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      const clearChunks = (): void => {
        for (const chunk of chunks) chunk.fill(0);
        chunks.length = 0;
      };
      res.on('data', (chunk: Buffer | string) => {
        if (settled) return;
        const buffer = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
        total += buffer.length;
        if (total > MAX_RESPONSE_BYTES) {
          buffer.fill(0);
          clearChunks();
          fail(`Vault 响应超过 ${MAX_RESPONSE_BYTES} 字节上限。`);
          return;
        }
        chunks.push(buffer);
      });
      res.on('error', () => {
        clearChunks();
        fail('读取 Vault 响应失败。');
      });
      res.on('close', () => {
        if (!res.complete) {
          clearChunks();
          fail('读取 Vault 响应被中断。');
        }
      });
      res.on('end', () => {
        if (settled) return;
        const body = Buffer.concat(chunks, total);
        clearChunks();
        try {
          let payload: unknown;
          try {
            payload = JSON.parse(body.toString('utf8')) as unknown;
          } catch {
            fail('Vault 响应不是有效的 JSON。');
            return;
          }
          let material: string;
          try {
            material = extractVaultMaterial(payload, config.metadata.field);
          } catch (error) {
            fail(error instanceof Error ? error.message : 'Vault 响应结构无效。');
            return;
          }
          settle({ value: material });
        } finally {
          body.fill(0);
        }
      });
    };

    timer = setTimeout(() => fail(`请求超时（${timeoutMs}ms）。`), timeoutMs);
    try {
      req = endpoint.protocol === 'https:'
        ? https.request(endpoint, { method: 'GET', headers, agent: false, rejectUnauthorized: true, ...(ca === undefined ? {} : { ca }) }, onResponse)
        : http.request(endpoint, { method: 'GET', headers, agent: false }, onResponse);
    } catch (error) {
      fail(`无法发起请求（${networkErrorCode(error)}）。`);
      return;
    }
    req.on('error', (error: unknown) => fail(`请求失败（${networkErrorCode(error)}）。`));
    req.end();
  });
}

/**
 * Resolves the active data key material from the configured provider. The returned string is the
 * raw material and is validated later by parseDataKey; nothing here logs or embeds it in errors.
 */
export async function resolveDataKeyMaterialDetailed(
  env: Record<string, string | undefined> = process.env,
): Promise<ResolvedDataKeyMaterial> {
  const provider = parseProvider(env);
  if (provider === 'env') {
    const material = (env.VANTAGE_DATA_KEY ?? '').trim() || null;
    return { material, source: 'env' };
  }
  if (provider === 'file') {
    return { material: readKeyFile(resolveKeyFile(env)), source: 'file' };
  }
  const config = parseVaultConfig(env);
  return { material: await requestVaultKvMaterial(config), source: 'vault-kv' };
}

export async function resolveDataKeyMaterial(env: Record<string, string | undefined> = process.env): Promise<string | null> {
  return (await resolveDataKeyMaterialDetailed(env)).material;
}

/** Safe provider metadata for diagnostics and startup logs. Never contains keys, tokens, CA contents or Vault response data. */
export function describeKeyProvider(env: Record<string, string | undefined> = process.env): KeyProviderDescription {
  const provider = parseProvider(env);
  if (provider === 'env') {
    return { provider, envMaterialConfigured: ((env.VANTAGE_DATA_KEY ?? '').trim()) !== '' };
  }
  if (provider === 'file') {
    return { provider, keyFile: resolveKeyFile(env) };
  }
  const config = parseVaultConfig(env);
  return { provider, vault: { ...config.metadata } };
}
