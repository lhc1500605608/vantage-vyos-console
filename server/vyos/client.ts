import http from 'node:http';
import https from 'node:https';
import type { VyosOp } from '../changes/types';

export interface TransportResponse {
  status: number;
  body: string;
}

export interface VyosTransport {
  post(endpoint: string, form: Record<string, string>): Promise<TransportResponse>;
  get(endpoint: string): Promise<TransportResponse>;
}

export class RouterApiError extends Error {
  readonly status: number | null;
  readonly code: string;

  constructor(code: string, message: string, status: number | null = null) {
    super(message);
    this.name = 'RouterApiError';
    this.code = code;
    this.status = status;
  }
}

const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

export class NodeHttpTransport implements VyosTransport {
  private readonly base: URL;
  private readonly timeoutMs: number;
  private readonly allowHttp: boolean;
  private readonly httpsAgent: https.Agent;
  private readonly httpAgent: http.Agent;

  constructor(baseUrl: string, options: { timeoutMs: number; tlsInsecure: boolean; allowHttp: boolean }) {
    this.base = new URL(baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);
    if (this.base.protocol !== 'https:' && this.base.protocol !== 'http:') {
      throw new Error('VyOS API 地址只支持 HTTPS。');
    }
    if (this.base.protocol === 'http:' && !options.allowHttp) {
      throw new Error('已拒绝明文 HTTP 连接 VyOS API。');
    }
    this.timeoutMs = options.timeoutMs;
    this.allowHttp = options.allowHttp;
    this.httpsAgent = new https.Agent({ rejectUnauthorized: !options.tlsInsecure, keepAlive: true });
    this.httpAgent = new http.Agent({ keepAlive: true });
  }

  private request(method: 'GET' | 'POST', endpoint: string, payload?: string): Promise<TransportResponse> {
    return new Promise((resolve, reject) => {
      let url: URL;
      try {
        url = new URL(endpoint.replace(/^\//, ''), this.base);
      } catch {
        reject(new RouterApiError('BAD_ENDPOINT', '无效的 VyOS API 路径。'));
        return;
      }
      if (url.origin !== this.base.origin) {
        reject(new RouterApiError('BAD_ENDPOINT', '拒绝访问 VyOS API 以外的地址。'));
        return;
      }
      const isHttps = url.protocol === 'https:';
      if (!isHttps && !(url.protocol === 'http:' && this.allowHttp)) {
        reject(new RouterApiError('INSECURE_TRANSPORT', '已拒绝非 HTTPS 的 VyOS API 请求。'));
        return;
      }
      const headers: Record<string, string> = { Accept: 'application/json' };
      if (payload !== undefined) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        headers['Content-Length'] = String(Buffer.byteLength(payload));
      }
      const request = (isHttps ? https : http).request(
        url,
        {
          method,
          headers,
          agent: isHttps ? this.httpsAgent : this.httpAgent,
          timeout: this.timeoutMs,
        },
        (response) => {
          const chunks: Buffer[] = [];
          let size = 0;
          response.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              response.destroy(new Error('VyOS API 响应体超过安全上限。'));
              return;
            }
            chunks.push(chunk);
          });
          response.on('end', () => {
            resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') });
          });
          response.on('error', (error) => {
            reject(new RouterApiError('NETWORK_ERROR', `读取 VyOS API 响应失败：${error.message}`));
          });
        },
      );
      request.on('timeout', () => {
        request.destroy(new Error('请求超时'));
      });
      request.on('error', (error) => {
        reject(new RouterApiError('NETWORK_ERROR', `无法连接 VyOS API：${error.message}`));
      });
      if (payload !== undefined) request.write(payload);
      request.end();
    });
  }

  post(endpoint: string, form: Record<string, string>): Promise<TransportResponse> {
    return this.request('POST', endpoint, new URLSearchParams(form).toString());
  }

  get(endpoint: string): Promise<TransportResponse> {
    return this.request('GET', endpoint);
  }
}

function errorText(value: unknown, fallback: string): string {
  if (typeof value === 'string' && value.trim()) return value.trim().slice(0, 600);
  if (value && typeof value === 'object') {
    try {
      return JSON.stringify(value).slice(0, 600);
    } catch {
      return fallback;
    }
  }
  return fallback;
}

export class VyosClient {
  private readonly transport: VyosTransport;
  private readonly apiKey: string;

  constructor(options: { baseUrl: string; apiKey: string; timeoutMs: number; tlsInsecure: boolean; allowHttp: boolean; transport?: VyosTransport }) {
    this.apiKey = options.apiKey;
    this.transport = options.transport ?? new NodeHttpTransport(options.baseUrl, options);
  }

  private async call(endpoint: string, data: unknown): Promise<unknown> {
    let response: TransportResponse;
    try {
      response = await this.transport.post(endpoint, { key: this.apiKey, data: JSON.stringify(data) });
    } catch (error) {
      if (error instanceof RouterApiError) throw error;
      throw new RouterApiError('NETWORK_ERROR', `无法连接 VyOS API：${error instanceof Error ? error.message : '未知错误'}`);
    }
    interface ApiEnvelope {
      success?: boolean;
      data?: unknown;
      error?: unknown;
    }
    let parsed: ApiEnvelope;
    try {
      parsed = JSON.parse(response.body) as ApiEnvelope;
    } catch {
      throw new RouterApiError('INVALID_RESPONSE', `VyOS API 返回了非 JSON 响应（HTTP ${response.status}）。`, response.status);
    }
    if (response.status < 200 || response.status >= 300) {
      const message = errorText(parsed?.error, `VyOS API 返回 HTTP ${response.status}`);
      if (response.status === 401 || response.status === 403) {
        throw new RouterApiError('AUTH_FAILED', `VyOS API 拒绝了认证（HTTP ${response.status}），请检查 API Key 与 HTTPS 配置。`, response.status);
      }
      throw new RouterApiError('HTTP_ERROR', message, response.status);
    }
    if (!parsed || parsed.success !== true) {
      throw new RouterApiError('API_ERROR', errorText(parsed?.error, 'VyOS API 返回失败。'), response.status);
    }
    return parsed.data;
  }

  async info(): Promise<{ version?: string; hostname?: string; banner?: string }> {
    try {
      const response = await this.transport.get('info');
      const parsed = JSON.parse(response.body) as { success?: boolean; data?: { version?: string; hostname?: string; banner?: string } };
      if (response.status >= 200 && response.status < 300 && parsed.success) return parsed.data ?? {};
    } catch {
      // /info is optional metadata; never let it block configuration reads.
    }
    return {};
  }

  async configure(operations: VyosOp[], confirmTime?: number): Promise<unknown> {
    const commands = operations.map((operation) =>
      operation.value === undefined
        ? { op: operation.op, path: operation.path }
        : { op: operation.op, path: operation.path, value: operation.value },
    );
    if (confirmTime !== undefined && confirmTime > 0) {
      return this.call('configure', { commands, confirm_time: confirmTime });
    }
    return this.call('configure', commands);
  }

  async confirmConfigure(): Promise<unknown> {
    try {
      // VyOS 2026.x accepts confirm on the config-file endpoint; /configure reserves `op`
      // for set/delete/comment and rejects a confirm-only object with "missing path".
      return await this.call('config-file', { op: 'confirm' });
    } catch (error) {
      if (error instanceof RouterApiError && error.status === 400 && /not a valid operation|confirm|op\b/i.test(error.message)) {
        // Compatibility with older API builds that handled confirm on /configure.
        return this.call('configure', { op: 'confirm' });
      }
      throw error;
    }
  }

  async saveConfig(): Promise<unknown> {
    return this.call('config-file', { op: 'save' });
  }

  async showConfig(path: string[] = []): Promise<Record<string, unknown>> {
    try {
      const data = await this.call('retrieve', { op: 'showConfig', path });
      return data && typeof data === 'object' ? (data as Record<string, unknown>) : {};
    } catch (error) {
      if (error instanceof RouterApiError && /empty|not found|does not exist/i.test(error.message)) return {};
      throw error;
    }
  }

  async show(path: string[]): Promise<unknown> {
    return this.call('show', { op: 'show', path });
  }
}
