import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { createApplication, type Application } from '../server/app';
import { loadConfig, type AppConfig } from '../server/config';
import type { AuthInfo, ChangeRecord, ChangesState, Role } from '../shared/types';

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  body?: unknown;
  headers?: Record<string, string>;
  origin?: string;
  rawBody?: string;
}

export interface ApiResponse<T = any> {
  status: number;
  body: T;
  text: string;
  headers: Headers;
}

export class TestClient {
  cookie = '';
  constructor(readonly base: string) {}

  async request<T = any>(path: string, options: RequestOptions = {}): Promise<ApiResponse<T>> {
    const method = options.method ?? 'GET';
    // Mirror the browser client: every API request carries the custom client header. Tests can
    // override it (for example with an empty value) to exercise CSRF rejection.
    const headers: Record<string, string> = { 'X-Vantage-Client': 'web', ...(options.headers ?? {}) };
    let body: string | undefined;
    if (options.rawBody !== undefined) {
      body = options.rawBody;
      headers['Content-Type'] ??= 'application/json';
    } else if (options.body !== undefined) {
      body = JSON.stringify(options.body);
      headers['Content-Type'] = 'application/json';
    }
    if (this.cookie) headers.Cookie = this.cookie;
    if (options.origin) headers.Origin = options.origin;
    const response = await fetch(`${this.base}/api${path}`, { method, headers, body });
    if (method === 'POST' && path === '/auth/login') {
      const setCookies = response.headers.getSetCookie?.() ?? [];
      for (const raw of setCookies) {
        if (raw.startsWith('vantage_session=')) {
          const pair = raw.split(';')[0];
          this.cookie = pair === 'vantage_session=' ? '' : pair;
        }
      }
    }
    if (method === 'POST' && path === '/auth/logout' && response.status === 200) this.cookie = '';
    const text = await response.text();
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
    return { status: response.status, body: parsed as T, text, headers: response.headers };
  }

  get<T = any>(path: string): Promise<ApiResponse<T>> {
    return this.request<T>(path, { method: 'GET' });
  }

  post<T = any>(path: string, body: unknown = {}): Promise<ApiResponse<T>> {
    return this.request<T>(path, { method: 'POST', body });
  }

  put<T = any>(path: string, body: unknown): Promise<ApiResponse<T>> {
    return this.request<T>(path, { method: 'PUT', body });
  }
}

export interface TestApp {
  base: string;
  application: Application;
  config: AppConfig;
  client(): TestClient;
  login(username?: string, password?: string): Promise<TestClient>;
  close(): Promise<void>;
}

const PASSWORDS: Record<string, string> = { admin: 'admin', operator: 'ops-demo', viewer: 'view-demo' };

export async function startTestApp(overrides: Record<string, string> = {}): Promise<TestApp> {
  const config = loadConfig({
    NODE_ENV: 'test',
    MODE: 'demo',
    DB_PATH: ':memory:',
    DEMO_SIMULATION: 'false',
    DEMO_SEED_FLOWS: 'false',
    CONFIRM_SECONDS: '90',
    ...overrides,
  });
  const application = await createApplication(config);
  const server = application.app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address() as AddressInfo;
  const base = `http://127.0.0.1:${address.port}`;
  return {
    base,
    application,
    config,
    client: () => new TestClient(base),
    login: async (username = 'admin', password = PASSWORDS[username] ?? 'admin') => {
      const client = new TestClient(base);
      const response = await client.post<AuthInfo>('/auth/login', { username, password });
      if (response.status !== 200) throw new Error(`login failed for ${username}: ${response.status} ${response.text}`);
      return client;
    },
    close: async () => {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await application.close();
    },
  };
}

export async function stageChange(client: TestClient, type: string, payload: unknown): Promise<ChangeRecord> {
  const response = await client.post<{ change: ChangeRecord }>('/changes', { type, payload });
  if (response.status !== 201) throw new Error(`stage ${type} failed: ${response.status} ${response.text}`);
  return response.body.change;
}

export async function applyAndConfirm(client: TestClient, changeId: string): Promise<{ change: ChangeRecord; warnings: string[] }> {
  const applied = await client.post<{ change: ChangeRecord }>(`/changes/${changeId}/apply`, {});
  if (applied.status !== 200) throw new Error(`apply failed: ${applied.status} ${applied.text}`);
  const confirmed = await client.post<{ change: ChangeRecord; warnings: string[] }>(`/changes/${changeId}/confirm`, {});
  if (confirmed.status !== 200) throw new Error(`confirm failed: ${confirmed.status} ${confirmed.text}`);
  return confirmed.body;
}

export async function changesOf(client: TestClient): Promise<ChangesState> {
  const response = await client.get<ChangesState>('/changes');
  if (response.status !== 200) throw new Error(response.text);
  return response.body;
}

export async function waitFor(predicate: () => Promise<boolean> | boolean, timeoutMs = 4000, intervalMs = 80): Promise<boolean> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (await predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  return false;
}

export type { Role };
