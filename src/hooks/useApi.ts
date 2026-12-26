import { useCallback, useEffect, useRef, useState } from 'react';
import { api, errorMessage } from '../api';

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

export function useApi<T>(path: string | null, options: UseApiOptions = {}): UseApiResult<T> {
  const { refreshMs, enabled = true } = options;
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(Boolean(path) && enabled);
  const [refreshing, setRefreshing] = useState(false);
  const [tick, setTick] = useState(0);
  const hasData = useRef(false);
  const lastPath = useRef<string | null>(null);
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
      hasData.current = false;
      setData(null);
      setError(null);
    }
    if (!path || !enabled) {
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    let cancelled = false;
    if (!hasData.current) setLoading(true);

    const load = async () => {
      try {
        const result = await api<T>(path, { signal: controller.signal });
        if (cancelled) return;
        setData(result);
        setError(null);
      } catch (err) {
        if (cancelled || (err instanceof DOMException && err.name === 'AbortError')) return;
        setError(errorMessage(err));
      } finally {
        if (!cancelled) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    };

    void load();
    let timer: number | undefined;
    if (refreshMs && refreshMs > 0) {
      timer = window.setInterval(() => {
        setRefreshing(true);
        void load();
      }, refreshMs);
    }
    return () => {
      cancelled = true;
      controller.abort();
      if (timer) window.clearInterval(timer);
    };
  }, [path, refreshMs, enabled, tick]);

  return { data, error, loading, refreshing, refetch, setData };
}
