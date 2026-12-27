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
    throw new ApiRequestError(0, 'NETWORK_ERROR', '无法连接控制台服务，请检查服务是否正在运行。');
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
