import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, errorMessage } from '../api';
import type { ChangeInput, ChangeRecord, ChangesState } from '../../shared/types';

export interface ApplyProof {
  totpCode?: string;
  passkeyToken?: string;
}

interface ChangesContextValue {
  state: ChangesState | null;
  loading: boolean;
  error: string | null;
  busyId: string | null;
  drawerOpen: boolean;
  setDrawerOpen: (open: boolean) => void;
  applyTarget: ChangeRecord | null;
  requestApply: (change: ChangeRecord) => void;
  cancelApply: () => void;
  refresh: (notifyPages?: boolean) => Promise<void>;
  stage: (input: ChangeInput) => Promise<ChangeRecord>;
  discard: (id: string) => Promise<ChangeRecord>;
  apply: (id: string, proof?: ApplyProof) => Promise<ChangeRecord>;
  confirm: (id: string) => Promise<{ change: ChangeRecord; warnings: string[] }>;
}

const ChangesContext = createContext<ChangesContextValue | null>(null);

export function ChangesProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<ChangesState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [applyTarget, setApplyTarget] = useState<ChangeRecord | null>(null);

  const refresh = useCallback(async (notifyPages = false) => {
    try {
      const next = await api<ChangesState>('/changes');
      setState(next);
      setError(null);
      if (notifyPages) window.dispatchEvent(new Event('vantage:refresh-data'));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const poll = () => {
      if (document.visibilityState === 'hidden') return;
      void api<ChangesState>('/changes')
        .then((next) => setState(next))
        .catch(() => undefined);
    };
    const timer = window.setInterval(poll, 15000);
    const onVisibility = () => {
      if (document.visibilityState === 'visible') poll();
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [refresh]);

  const stage = useCallback(
    async (input: ChangeInput) => {
      const result = await api<{ change: ChangeRecord }>('/changes', { method: 'POST', body: input });
      await refresh();
      return result.change;
    },
    [refresh],
  );

  const discard = useCallback(
    async (id: string) => {
      setBusyId(id);
      try {
        const result = await api<{ change: ChangeRecord }>(`/changes/${encodeURIComponent(id)}/discard`, { method: 'POST' });
        await refresh();
        return result.change;
      } finally {
        setBusyId(null);
      }
    },
    [refresh],
  );

  const apply = useCallback(
    async (id: string, proof?: ApplyProof) => {
      setBusyId(id);
      try {
        const code = proof?.totpCode?.trim();
        const passkeyToken = proof?.passkeyToken?.trim();
        const body = passkeyToken ? { passkeyToken } : code ? { totpCode: code } : {};
        const result = await api<{ change: ChangeRecord }>(`/changes/${encodeURIComponent(id)}/apply`, {
          method: 'POST',
          body,
        });
        await refresh(true);
        return result.change;
      } finally {
        setBusyId(null);
      }
    },
    [refresh],
  );

  const confirm = useCallback(
    async (id: string) => {
      setBusyId(id);
      try {
        const result = await api<{ change: ChangeRecord; warnings: string[] }>(`/changes/${encodeURIComponent(id)}/confirm`, { method: 'POST' });
        await refresh(true);
        return result;
      } finally {
        setBusyId(null);
      }
    },
    [refresh],
  );

  const requestApply = useCallback((change: ChangeRecord) => setApplyTarget(change), []);
  const cancelApply = useCallback(() => setApplyTarget(null), []);

  const value = useMemo<ChangesContextValue>(
    () => ({
      state,
      loading,
      error,
      busyId,
      drawerOpen,
      setDrawerOpen,
      applyTarget,
      requestApply,
      cancelApply,
      refresh,
      stage,
      discard,
      apply,
      confirm,
    }),
    [state, loading, error, busyId, drawerOpen, applyTarget, requestApply, cancelApply, refresh, stage, discard, apply, confirm],
  );
  return <ChangesContext.Provider value={value}>{children}</ChangesContext.Provider>;
}

export function useChanges(): ChangesContextValue {
  const context = useContext(ChangesContext);
  if (!context) throw new Error('useChanges must be used inside ChangesProvider');
  return context;
}
