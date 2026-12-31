import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, errorMessage } from '../api';
import type { AuthInfo, LoginChallenge, LoginResponse, Meta, SessionPolicy, SessionUser } from '../../shared/types';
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
  sessionPolicy: SessionPolicy | null;
  loading: boolean;
  loadError: string | null;
  login: (username: string, password: string) => Promise<LoginResult>;
  completeMfaLogin: (challengeToken: string, code: string) => Promise<SessionUser>;
  completeRecoveryLogin: (challengeToken: string, recoveryCode: string) => Promise<SessionUser>;
  completePasskeyLogin: (challengeToken: string) => Promise<SessionUser>;
  loginWithPasskey: () => Promise<SessionUser>;
  updateSessionPolicy: (idleMinutes: number) => Promise<SessionPolicy>;
  refreshUser: () => Promise<SessionUser | null>;
  logout: () => Promise<void>;
  reload: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const SESSION_EXPIRED_STORAGE_KEY = 'vantage-session-expired';
const ACTIVITY_HEARTBEAT_MS = 50_000;
const IDLE_CHECK_INTERVAL_MS = 5_000;

function markSessionExpired(): void {
  try {
    sessionStorage.setItem(SESSION_EXPIRED_STORAGE_KEY, '1');
  } catch {
    // Ignore storage failures.
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [sessionPolicy, setSessionPolicy] = useState<SessionPolicy | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const lastActivityRef = useRef<number>(Date.now());
  const lastHeartbeatRef = useRef<number>(Date.now());
  const expiringRef = useRef(false);

  const resetActivityClock = useCallback(() => {
    const now = Date.now();
    lastActivityRef.current = now;
    lastHeartbeatRef.current = now;
    expiringRef.current = false;
  }, []);

  const reload = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [metaData, authData] = await Promise.all([api<Meta>('/meta'), api<AuthInfo>('/auth/me')]);
      setMeta(metaData);
      setUser(authData.user);
      setSessionPolicy(authData.session ?? null);
      if (authData.user) resetActivityClock();
    } catch (error) {
      setLoadError(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }, [resetActivityClock]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const userRef = useRef<SessionUser | null>(user);
  userRef.current = user;

  useEffect(() => {
    const handleUnauthorized = () => {
      if (userRef.current) markSessionExpired();
      setUser(null);
    };
    window.addEventListener('vantage:unauthorized', handleUnauthorized);
    return () => window.removeEventListener('vantage:unauthorized', handleUnauthorized);
  }, []);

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
        if (info.session) {
          setSessionPolicy((prev) =>
            prev?.idleMinutes === info.session?.idleMinutes && prev?.ttlHours === info.session?.ttlHours
              ? prev
              : info.session ?? null,
          );
        }
        const next = info.user as IdentitySessionUser | null;
        const current = previous as IdentitySessionUser | null;
        if (previous && !next) {
          markSessionExpired();
          setUser(null);
          return;
        }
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
      window.removeEventListener('visibilitychange', onVisibility);
    };
  }, []);

  // Track real human input (mouse, keyboard, wheel, touch), send throttled server heartbeats,
  // and proactively sign out when the configured inactivity window elapses.
  useEffect(() => {
    if (!user) return;
    const idleMinutes = sessionPolicy?.idleMinutes ?? 0;

    const sendHeartbeatIfDue = (now: number) => {
      if (now - lastHeartbeatRef.current < ACTIVITY_HEARTBEAT_MS) return;
      lastHeartbeatRef.current = now;
      void api<{ ok: boolean; session?: SessionPolicy }>('/auth/activity', { method: 'POST' })
        .then((res) => {
          if (res?.session) setSessionPolicy(res.session);
        })
        .catch(() => {
          // Legacy demo backend may not expose /auth/activity; ignore safely.
        });
    };

    let lastMoveRecord = 0;
    const recordActivity = (isMove = false) => {
      const now = Date.now();
      if (isMove && now - lastMoveRecord < 4_000) return;
      if (isMove) lastMoveRecord = now;
      // If the deadline already elapsed while the tab was backgrounded, expire instead of reviving.
      if (idleMinutes > 0 && now - lastActivityRef.current >= idleMinutes * 60_000) {
        return;
      }
      lastActivityRef.current = now;
      if (idleMinutes > 0) sendHeartbeatIfDue(now);
    };

    const checkIdleExpiry = () => {
      if (idleMinutes <= 0 || expiringRef.current) return;
      if (Date.now() - lastActivityRef.current >= idleMinutes * 60_000) {
        expiringRef.current = true;
        markSessionExpired();
        void api('/auth/logout', { method: 'POST' }).catch(() => undefined);
        setUser(null);
      }
    };

    const onPointer = () => recordActivity(false);
    const onMove = () => recordActivity(true);
    const onWake = () => checkIdleExpiry();

    window.addEventListener('pointerdown', onPointer, { passive: true });
    window.addEventListener('keydown', onPointer, { passive: true });
    window.addEventListener('wheel', onPointer, { passive: true });
    window.addEventListener('touchstart', onPointer, { passive: true });
    window.addEventListener('mousemove', onMove, { passive: true });
    window.addEventListener('focus', onWake);
    document.addEventListener('visibilitychange', onWake);
    const timer = window.setInterval(checkIdleExpiry, IDLE_CHECK_INTERVAL_MS);

    return () => {
      window.clearInterval(timer);
      window.removeEventListener('pointerdown', onPointer);
      window.removeEventListener('keydown', onPointer);
      window.removeEventListener('wheel', onPointer);
      window.removeEventListener('touchstart', onPointer);
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('focus', onWake);
      document.removeEventListener('visibilitychange', onWake);
    };
  }, [user, sessionPolicy?.idleMinutes]);

  const acceptAuthInfo = useCallback((info: AuthInfo): IdentitySessionUser => {
    const next = info?.user as IdentitySessionUser | null | undefined;
    if (!next) throw new Error('登录响应无效。');
    try {
      sessionStorage.removeItem(SESSION_EXPIRED_STORAGE_KEY);
    } catch {
      // Ignore storage failures.
    }
    resetActivityClock();
    setUser(next);
    if (info.session) setSessionPolicy(info.session);
    return next;
  }, [resetActivityClock]);

  const login = useCallback(async (username: string, password: string): Promise<LoginResult> => {
    const info = await api<LoginResponse>('/auth/login', { method: 'POST', body: { username, password } });
    if (info.mfaRequired) {
      const raw = info as Partial<LoginChallenge> & { methods?: unknown };
      if (!raw.challengeToken || typeof raw.expiresAt !== 'number') throw new Error('双因素认证响应无效，请重试。');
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

  const updateSessionPolicy = useCallback(async (idleMinutes: number) => {
    const res = await api<{ ok: boolean; session: SessionPolicy }>('/auth/session-policy', {
      method: 'PUT',
      body: { idleMinutes },
    });
    if (res?.session) {
      setSessionPolicy(res.session);
      resetActivityClock();
      return res.session;
    }
    const fallback: SessionPolicy = { idleMinutes, ttlHours: sessionPolicy?.ttlHours ?? 12 };
    setSessionPolicy(fallback);
    return fallback;
  }, [resetActivityClock, sessionPolicy?.ttlHours]);

  const refreshUser = useCallback(async () => {
    const info = await api<AuthInfo>('/auth/me');
    setUser(info.user ?? null);
    if (info.session) setSessionPolicy(info.session);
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
      sessionPolicy,
      loading,
      loadError,
      login,
      completeMfaLogin,
      completeRecoveryLogin,
      completePasskeyLogin,
      loginWithPasskey,
      updateSessionPolicy,
      refreshUser,
      logout,
      reload,
    }),
    [
      user,
      meta,
      sessionPolicy,
      loading,
      loadError,
      login,
      completeMfaLogin,
      completeRecoveryLogin,
      completePasskeyLogin,
      loginWithPasskey,
      updateSessionPolicy,
      refreshUser,
      logout,
      reload,
    ],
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
