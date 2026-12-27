import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, errorMessage } from '../api';
import type { AuthInfo, LoginChallenge, LoginResponse, Meta, SessionUser } from '../../shared/types';

export type LoginResult =
  | { status: 'authenticated'; user: SessionUser }
  | { status: 'mfa_required'; challengeToken: string; expiresAt: number };

interface AuthContextValue {
  user: SessionUser | null;
  mode: Meta['mode'] | null;
  meta: Meta | null;
  loading: boolean;
  loadError: string | null;
  login: (username: string, password: string) => Promise<LoginResult>;
  completeMfaLogin: (challengeToken: string, code: string) => Promise<SessionUser>;
  refreshUser: () => Promise<SessionUser | null>;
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

  const userRef = useRef<SessionUser | null>(user);
  userRef.current = user;

  // Grants, role changes and session revocations take effect server-side immediately; keep the
  // permission-aware UI in sync without forcing the user to sign out and back in.
  useEffect(() => {
    let cancelled = false;
    const syncUser = async () => {
      if (document.visibilityState === 'hidden') return;
      const previous = userRef.current;
      try {
        const info = await api<AuthInfo>('/auth/me');
        if (cancelled || userRef.current !== previous) return;
        if (
          info.user?.id !== previous?.id ||
          info.user?.role !== previous?.role ||
          info.user?.enabled !== previous?.enabled ||
          Boolean(info.user?.mfaEnabled) !== Boolean(previous?.mfaEnabled)
        ) {
          setUser(info.user);
          return;
        }
        if (info.user && previous && info.user.permissions.join('|') !== previous.permissions.join('|')) {
          setUser(info.user);
        }
      } catch {
        // Keep the last known session view; a real 401 is handled by the unauthorized event.
      }
    };
    const onFocus = () => { void syncUser(); };
    const onVisibility = () => { if (document.visibilityState === 'visible') void syncUser(); };
    window.addEventListener('focus', onFocus);
    document.addEventListener('visibilitychange', onVisibility);
    const timer = window.setInterval(() => { void syncUser(); }, 20000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener('focus', onFocus);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);

  const login = useCallback(async (username: string, password: string): Promise<LoginResult> => {
    const info = await api<LoginResponse>('/auth/login', { method: 'POST', body: { username, password } });
    if (info.mfaRequired) {
      const challenge = info as LoginChallenge;
      if (!challenge.challengeToken) throw new Error('双因素认证响应无效，请重试。');
      // Password accepted, but no session exists until the TOTP step succeeds.
      return { status: 'mfa_required', challengeToken: challenge.challengeToken, expiresAt: challenge.expiresAt };
    }
    const auth = info as AuthInfo;
    if (!auth.user) throw new Error('登录响应无效。');
    setUser(auth.user);
    return { status: 'authenticated', user: auth.user };
  }, []);

  const completeMfaLogin = useCallback(async (challengeToken: string, code: string) => {
    const info = await api<AuthInfo>('/auth/login/totp', { method: 'POST', body: { challengeToken, code } });
    if (!info.user) throw new Error('登录响应无效。');
    setUser(info.user);
    return info.user;
  }, []);

  const refreshUser = useCallback(async () => {
    const info = await api<AuthInfo>('/auth/me');
    setUser(info.user ?? null);
    return info.user ?? null;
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
    () => ({ user, mode: meta?.mode ?? null, meta, loading, loadError, login, completeMfaLogin, refreshUser, logout, reload }),
    [user, meta, loading, loadError, login, completeMfaLogin, refreshUser, logout, reload],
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
