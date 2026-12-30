import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, errorMessage } from '../api';
import type { AuthInfo, LoginChallenge, LoginResponse, Meta, SessionUser } from '../../shared/types';
import {
  getPasskeyAssertion,
  normalizeMfaMethods,
  type IdentitySessionUser,
  type MfaMethod,
  type PasskeyLoginOptionsResult,
} from '../lib/passkeys';

export type LoginResult =
  | { status: 'authenticated'; user: IdentitySessionUser }
  | { status: 'mfa_required'; challengeToken: string; expiresAt: number; methods: MfaMethod[] };

interface AuthContextValue {
  user: SessionUser | null;
  mode: Meta['mode'] | null;
  meta: Meta | null;
  loading: boolean;
  loadError: string | null;
  login: (username: string, password: string) => Promise<LoginResult>;
  completeMfaLogin: (challengeToken: string, code: string) => Promise<SessionUser>;
  completeRecoveryLogin: (challengeToken: string, recoveryCode: string) => Promise<SessionUser>;
  completePasskeyLogin: (challengeToken: string) => Promise<SessionUser>;
  loginWithPasskey: () => Promise<SessionUser>;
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

  // Grants, role changes, MFA policy changes and session revocations take effect server-side
  // immediately; keep the permission-aware UI in sync without forcing the user to sign in again.
  useEffect(() => {
    let cancelled = false;
    const syncUser = async () => {
      if (document.visibilityState === 'hidden') return;
      const previous = userRef.current;
      try {
        const info = await api<AuthInfo>('/auth/me');
        if (cancelled || userRef.current !== previous) return;
        const next = info.user as IdentitySessionUser | null;
        const current = previous as IdentitySessionUser | null;
        if (
          next?.id !== previous?.id ||
          next?.role !== previous?.role ||
          next?.enabled !== previous?.enabled ||
          next?.displayName !== previous?.displayName ||
          next?.email !== previous?.email ||
          next?.avatarUrl !== previous?.avatarUrl ||
          Boolean(next?.mfaEnabled) !== Boolean(previous?.mfaEnabled) ||
          Boolean(next?.mfaEnrollmentRequired) !== Boolean(current?.mfaEnrollmentRequired)
        ) {
          setUser(next);
          return;
        }
        if (next && previous && next.permissions.join('|') !== previous.permissions.join('|')) {
          setUser(next);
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

  const acceptAuthInfo = useCallback((info: AuthInfo): IdentitySessionUser => {
    const next = info?.user as IdentitySessionUser | null | undefined;
    if (!next) throw new Error('登录响应无效。');
    setUser(next);
    return next;
  }, []);

  const login = useCallback(async (username: string, password: string): Promise<LoginResult> => {
    const info = await api<LoginResponse>('/auth/login', { method: 'POST', body: { username, password } });
    if (info.mfaRequired) {
      const raw = info as Partial<LoginChallenge> & { methods?: unknown };
      if (!raw.challengeToken || typeof raw.expiresAt !== 'number') throw new Error('双因素认证响应无效，请重试。');
      // The password was accepted, but no session exists until a second factor succeeds.
      return {
        status: 'mfa_required',
        challengeToken: raw.challengeToken,
        expiresAt: raw.expiresAt,
        methods: normalizeMfaMethods(raw.methods),
      };
    }
    return { status: 'authenticated', user: acceptAuthInfo(info as AuthInfo) };
  }, [acceptAuthInfo]);

  const completeMfaLogin = useCallback(async (challengeToken: string, code: string) => {
    const info = await api<AuthInfo>('/auth/login/totp', { method: 'POST', body: { challengeToken, code } });
    return acceptAuthInfo(info);
  }, [acceptAuthInfo]);

  const completeRecoveryLogin = useCallback(async (challengeToken: string, recoveryCode: string) => {
    const info = await api<AuthInfo>('/auth/login/recovery', { method: 'POST', body: { challengeToken, recoveryCode } });
    return acceptAuthInfo(info);
  }, [acceptAuthInfo]);

  const finishPasskeyLogin = useCallback(async (optionsResult: PasskeyLoginOptionsResult) => {
    if (!optionsResult?.challengeId || !optionsResult.options) throw new Error('通行密钥登录响应无效，请重试。');
    const response = await getPasskeyAssertion(optionsResult.options);
    const info = await api<AuthInfo>('/auth/webauthn/authenticate/verify', {
      method: 'POST',
      body: { challengeId: optionsResult.challengeId, response },
    });
    return acceptAuthInfo(info);
  }, [acceptAuthInfo]);

  const completePasskeyLogin = useCallback(async (challengeToken: string) => {
    const optionsResult = await api<PasskeyLoginOptionsResult>('/auth/webauthn/authenticate/options', {
      method: 'POST',
      body: { challengeToken },
    });
    return finishPasskeyLogin(optionsResult);
  }, [finishPasskeyLogin]);

  const loginWithPasskey = useCallback(async () => {
    const optionsResult = await api<PasskeyLoginOptionsResult>('/auth/webauthn/authenticate/options', {
      method: 'POST',
      body: {},
    });
    return finishPasskeyLogin(optionsResult);
  }, [finishPasskeyLogin]);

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
    () => ({
      user,
      mode: meta?.mode ?? null,
      meta,
      loading,
      loadError,
      login,
      completeMfaLogin,
      completeRecoveryLogin,
      completePasskeyLogin,
      loginWithPasskey,
      refreshUser,
      logout,
      reload,
    }),
    [user, meta, loading, loadError, login, completeMfaLogin, completeRecoveryLogin, completePasskeyLogin, loginWithPasskey, refreshUser, logout, reload],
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
