import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { api, errorMessage } from '../api';
import type { AuthInfo, Meta, SessionUser } from '../../shared/types';

interface AuthContextValue {
  user: SessionUser | null;
  mode: Meta['mode'] | null;
  meta: Meta | null;
  loading: boolean;
  loadError: string | null;
  login: (username: string, password: string) => Promise<SessionUser>;
  logout: () => Promise<void>;
  reload: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [metaData, authData] = await Promise.all([api<Meta>('/meta'), api<AuthInfo>('/auth/me')]);
      setMeta(metaData);
      setUser(authData.user);
    } catch (error) {
      setLoadError(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => {
    const handleUnauthorized = () => setUser(null);
    window.addEventListener('vantage:unauthorized', handleUnauthorized);
    return () => window.removeEventListener('vantage:unauthorized', handleUnauthorized);
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    const info = await api<AuthInfo>('/auth/login', { method: 'POST', body: { username, password } });
    if (!info.user) throw new Error('登录响应无效。');
    setUser(info.user);
    return info.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await api('/auth/logout', { method: 'POST' });
    } catch {
      // Clear the local session view even if the server session already expired.
    }
    setUser(null);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ user, mode: meta?.mode ?? null, meta, loading, loadError, login, logout, reload }),
    [user, meta, loading, loadError, login, logout, reload],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used inside AuthProvider');
  return context;
}

export function canWrite(role: SessionUser['role'] | undefined): boolean {
  return role === 'admin' || role === 'operator';
}

export function isAdmin(role: SessionUser['role'] | undefined): boolean {
  return role === 'admin';
}
