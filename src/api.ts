export class ApiRequestError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiRequestError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  body?: unknown;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  for (const [name, value] of Object.entries(options.headers ?? {})) {
    if (name.toLowerCase() !== 'x-vantage-client') headers[name] = value;
  }
  headers['X-Vantage-Client'] = 'web';
  const hasHeader = (target: string) => Object.keys(headers).some((name) => name.toLowerCase() === target);
  let body: string | undefined;
  if (options.body !== undefined) {
    if (!hasHeader('content-type')) headers['Content-Type'] = 'application/json';
    body = JSON.stringify(options.body);
  } else if (method !== 'GET') {
    if (!hasHeader('content-type')) headers['Content-Type'] = 'application/json';
    body = '{}';
  }
  let response: Response;
  try {
    response = await fetch(`/api${path}`, { method, headers, body, credentials: 'same-origin', signal: options.signal });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiRequestError(0, 'NETWORK_ERROR', '无法连接控制台服务。');
  }
  const contentType = response.headers.get('content-type') ?? '';
  const payload = contentType.includes('application/json') ? await response.json().catch(() => null) : null;
  if (!response.ok) {
    const message = payload?.error?.message ?? `请求失败（HTTP ${response.status}）`;
    if (response.status === 401 && !path.startsWith('/auth/')) {
      window.dispatchEvent(new Event('vantage:unauthorized'));
    }
    throw new ApiRequestError(response.status, payload?.error?.code ?? 'REQUEST_FAILED', message, payload?.error?.details);
  }
  return payload as T;
}

export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  return '发生未知错误';
}

export function buildQuery(params: Record<string, string | number | boolean | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : '';
}

/** Strict `<prefix>-YYYYMMDDTHHMMSSZ-<12 hex>.tar.gz` (current) or `.vngbak` (legacy) shape enforced by guardd. */
const MANAGED_BACKUP_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,47}-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.(?:vngbak|tar\.gz)$/;
/** Ciphertext header magic of the legacy encrypted backup envelope ("VNGBKUP1"). */
const BACKUP_FILE_MAGIC = 'VNGBKUP1';

/**
 * Downloads one managed backup (consolidated .tar.gz archive or legacy .vngbak ciphertext) with the session cookie.
 * The response is validated before a temporary object URL is clicked:
 * attachment filename, archive/octet-stream content type, byte length, expected size and container magic.
 * Nothing is sent anywhere else and no passphrase is involved.
 */
export async function downloadBackupCiphertext(name: string, expectedSize?: number): Promise<{ name: string; size: number }> {
  if (typeof name !== 'string' || !MANAGED_BACKUP_NAME.test(name)) {
    throw new ApiRequestError(400, 'BACKUP_INVALID_NAME', '备份文件名无效。');
  }
  const isArchive = name.endsWith('.tar.gz');
  let response: Response;
  try {
    response = await fetch(`/api/backups/download/${encodeURIComponent(name)}`, {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/gzip, application/octet-stream, application/json', 'X-Vantage-Client': 'web' },
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiRequestError(0, 'NETWORK_ERROR', '无法连接控制台服务。');
  }
  if (!response.ok) {
    const contentType = response.headers.get('content-type') ?? '';
    const payload = contentType.includes('application/json') ? await response.json().catch(() => null) : null;
    if (response.status === 401) window.dispatchEvent(new Event('vantage:unauthorized'));
    throw new ApiRequestError(
      response.status,
      payload?.error?.code ?? 'BACKUP_DOWNLOAD_FAILED',
      payload?.error?.message ?? `下载失败（HTTP ${response.status}）。`,
      payload?.error?.details,
    );
  }
  const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
  const expectedType = isArchive ? 'application/gzip' : 'application/octet-stream';
  if (!contentType.startsWith(expectedType)) {
    throw new ApiRequestError(502, 'BACKUP_DOWNLOAD_INTEGRITY', '下载内容不是有效的加密备份，已取消保存。');
  }
  const disposition = (response.headers.get('content-disposition') ?? '').trim();
  const dispositionMatch = /^attachment\s*;\s*filename="?([^";]+)"?/i.exec(disposition);
  const filename = dispositionMatch?.[1];
  if (!filename || filename !== name || !MANAGED_BACKUP_NAME.test(filename)) {
    throw new ApiRequestError(502, 'BACKUP_DOWNLOAD_INTEGRITY', '下载的备份与所选文件不一致，已取消保存。');
  }
  const blob = await response.blob();
  const declaredLength = response.headers.get('content-length');
  if (
    blob.size <= 0
    || (declaredLength !== null && Number.isFinite(Number(declaredLength)) && blob.size !== Number(declaredLength))
    || (expectedSize !== undefined && blob.size !== expectedSize)
  ) {
    throw new ApiRequestError(502, 'BACKUP_DOWNLOAD_INTEGRITY', '备份大小校验失败，已取消保存。');
  }
  const head = new Uint8Array(await blob.slice(0, isArchive ? 2 : BACKUP_FILE_MAGIC.length).arrayBuffer());
  const magicValid = isArchive
    ? head.length === 2 && head[0] === 0x1f && head[1] === 0x8b
    : head.length === BACKUP_FILE_MAGIC.length
      && Array.from(head).every((byte, index) => byte === BACKUP_FILE_MAGIC.charCodeAt(index));
  if (!magicValid) {
    throw new ApiRequestError(502, 'BACKUP_DOWNLOAD_INTEGRITY', '备份文件格式无效，已取消保存。');
  }
  const url = URL.createObjectURL(blob);
  try {
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    anchor.rel = 'noopener';
    anchor.style.display = 'none';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1500);
  }
  return { name: filename, size: blob.size };
}

export async function downloadFromApi(path: string): Promise<{ count: number; truncated: boolean }> {
  const response = await fetch(`/api${path}`, { credentials: 'same-origin', headers: { Accept: 'text/csv, application/json', 'X-Vantage-Client': 'web' } });
  if (!response.ok) {
    const payload = await response.json().catch(() => null);
    throw new ApiRequestError(response.status, payload?.error?.code ?? 'DOWNLOAD_FAILED', payload?.error?.message ?? '导出失败。');
  }
  const blob = await response.blob();
  const disposition = response.headers.get('content-disposition') ?? '';
  const match = /filename="?([^";]+)"?/i.exec(disposition);
  const filename = match?.[1] ?? 'vantage-audit.csv';
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
  return {
    count: Number(response.headers.get('x-export-count') ?? 0),
    truncated: response.headers.get('x-export-truncated') === 'true',
  };
}
