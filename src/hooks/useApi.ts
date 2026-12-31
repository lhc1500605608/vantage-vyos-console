import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiRequestError, api, errorMessage } from '../api';

interface UseApiOptions {
  refreshMs?: number;
  enabled?: boolean;
}

export interface UseApiResult<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
  refetch: () => void;
  setData: React.Dispatch<React.SetStateAction<T | null>>;
}

const CACHE_MAX_ENTRIES = 48;
const CACHE_TTL_MS = 60_000;
const responseCache = new Map<string, { data: unknown; ts: number }>();

function readCache<T>(path: string | null): T | null {
  if (!path) return null;
  const entry = responseCache.get(path);
  if (!entry) return null;
  if (Date.now() - entry.ts > CACHE_TTL_MS) {
    responseCache.delete(path);
    return null;
  }
  return entry.data as T;
}

function writeCache(path: string, data: unknown) {
  if (responseCache.size >= CACHE_MAX_ENTRIES && !responseCache.has(path)) {
    const oldest = responseCache.keys().next().value;
    if (oldest !== undefined) responseCache.delete(oldest);
  }
  responseCache.set(path, { data, ts: Date.now() });
}

export function clearApiCache() {
  responseCache.clear();
}

export function useApi<T>(path: string | null, options: UseApiOptions = {}): UseApiResult<T> {
  const { refreshMs, enabled = true } = options;
  const initialCached = enabled ? readCache<T>(path) : null;
  const [data, setData] = useState<T | null>(initialCached);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(Boolean(path) && enabled && initialCached === null);
  const [refreshing, setRefreshing] = useState(false);
  const [tick, setTick] = useState(0);
  const hasData = useRef(initialCached !== null);
  const lastPath = useRef<string | null>(path);
  hasData.current = data !== null;

  const refetch = useCallback(() => {
    setRefreshing(true);
    setTick((value) => value + 1);
  }, []);

  useEffect(() => {
    const onRefresh = () => setTick((value) => value + 1);
    window.addEventListener('vantage:refresh-data', onRefresh);
    return () => window.removeEventListener('vantage:refresh-data', onRefresh);
  }, []);

  useEffect(() => {
    if (lastPath.current !== path) {
      lastPath.current = path;
      const cached = enabled ? readCache<T>(path) : null;
      hasData.current = cached !== null;
      setData(cached);
      setError(null);
    }
    if (!path || !enabled) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    let inFlight = false;
    if (!hasData.current) setLoading(true);

    const load = async (silent = false) => {
      if (inFlight) return;
      inFlight = true;
      if (silent && hasData.current) setRefreshing(true);
      try {
        const result = await api<T>(path, { signal: controller.signal });
        if (cancelled) return;
        writeCache(path, result);
        setData(result);
        setError(null);
      } catch (err) {
        if (cancelled || (err instanceof DOMException && err.name === 'AbortError')) return;
        if (err instanceof ApiRequestError && err.status === 401) clearApiCache();
        setError(errorMessage(err));
      } finally {
        inFlight = false;
        if (!cancelled) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    };

    void load();
    let timer: number | undefined;
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible' && refreshMs && refreshMs > 0) {
        void load(true);
      }
    };
    if (refreshMs && refreshMs > 0) {
      timer = window.setInterval(() => {
        if (document.visibilityState === 'hidden') return;
        void load(true);
      }, refreshMs);
      document.addEventListener('visibilitychange', onVisibilityChange);
    }
    return () => {
      cancelled = true;
      controller.abort();
      if (timer) window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [path, refreshMs, enabled, tick]);

  return { data, error, loading, refreshing, refetch, setData };
}
