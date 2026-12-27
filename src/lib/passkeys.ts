import {
  browserSupportsWebAuthn,
  startAuthentication,
  startRegistration,
  type AuthenticationResponseJSON,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/browser';
import { ApiRequestError } from '../api';
import type { SessionUser } from '../../shared/types';

export type MfaMethod = 'totp' | 'passkey' | 'recovery';

/** Wire shape of the session user with the Phase 3 MFA policy flags. */
export interface IdentitySessionUser extends SessionUser {
  mfaEnabled?: boolean;
  mfaEnrollmentRequired?: boolean;
}

export interface IdentityMfaStatus {
  available: boolean;
  enabled: boolean;
  totpEnabled: boolean;
  passkeyCount: number;
  recoveryCodesRemaining: number;
  mfaMethods: MfaMethod[];
  policy?: 'optional' | 'admins' | 'privileged' | 'all';
  enrollmentRequired?: boolean;
}

export interface WebauthnStatus {
  enabled: boolean;
}

export interface OidcStatus {
  enabled: boolean;
  label?: string | null;
}

export interface PasskeyCredential {
  id: string;
  name: string;
  createdAt: number;
  lastUsedAt?: number | null;
  deviceType?: string | null;
  backedUp?: boolean;
  transports?: string[] | null;
}

export interface PasskeyListResult {
  available: boolean;
  credentials: PasskeyCredential[];
}

export interface PasskeyRegisterVerifyResult {
  verified: true;
  credential: PasskeyCredential;
  recoveryCodes?: string[];
}

export interface PasskeyLoginOptionsResult {
  challengeId: string;
  options: PublicKeyCredentialRequestOptionsJSON;
}

export interface PasskeyDeleteResult {
  ok: true;
  id: string;
  mfaEnabled: boolean;
}

export interface RecoveryCodesResult {
  recoveryCodes: string[];
  remaining: number;
}

export function normalizeMfaMethods(value: unknown): MfaMethod[] {
  if (!Array.isArray(value)) return ['totp'];
  const methods = value.filter((item): item is MfaMethod => item === 'totp' || item === 'passkey' || item === 'recovery');
  const unique = Array.from(new Set(methods));
  return unique.length > 0 ? unique : ['totp'];
}

export function passkeySupported(): boolean {
  try {
    return browserSupportsWebAuthn();
  } catch {
    return false;
  }
}

export async function createPasskey(optionsJSON: PublicKeyCredentialCreationOptionsJSON): Promise<RegistrationResponseJSON> {
  return startRegistration({ optionsJSON });
}

export async function getPasskeyAssertion(optionsJSON: PublicKeyCredentialRequestOptionsJSON): Promise<AuthenticationResponseJSON> {
  return startAuthentication({ optionsJSON });
}

export function normalizeRecoveryCodeInput(raw: string): string {
  const compact = raw.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12);
  return compact.match(/.{1,4}/g)?.join('-') ?? compact;
}

export function isCompleteRecoveryCode(value: string): boolean {
  return /^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(value);
}

export function formatDeviceType(deviceType: string | null | undefined): string {
  if (deviceType === 'multiDevice') return '多设备（可同步）';
  if (deviceType === 'singleDevice') return '单设备';
  return '设备类型未知';
}

export function passkeyErrorMessage(error: unknown, fallback = '通行密钥操作未完成，请重试或使用其他验证方式。'): string {
  if (error instanceof ApiRequestError) {
    if (error.code === 'WEBAUTHN_UNAVAILABLE') return '通行密钥服务当前不可用，请稍后重试或使用其他验证方式。';
    if (error.code === 'WEBAUTHN_LOGIN_FAILED') return '通行密钥验证未通过，请重试或使用其他登录方式。';
    if (error.code === 'WEBAUTHN_VERIFICATION_FAILED') return '通行密钥验证未通过，请重新尝试。';
    if (error.code === 'NETWORK_ERROR') return '无法连接控制台服务，请检查服务是否正在运行。';
    return error.message || fallback;
  }
  if (error && typeof error === 'object') {
    const candidate = error as { name?: unknown; code?: unknown; message?: unknown };
    const name = typeof candidate.name === 'string' ? candidate.name : '';
    const code = typeof candidate.code === 'string' ? candidate.code : '';
    if (name === 'NotAllowedError') return '操作已取消或等待超时，未完成通行密钥验证。请重试。';
    if (name === 'AbortError' || code === 'ERROR_CEREMONY_ABORTED') return '通行密钥操作已取消。';
    if (name === 'InvalidStateError' || code === 'ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED') {
      return '该通行密钥已在此设备注册，请使用其他设备，或移除已有通行密钥后重试。';
    }
    if (name === 'SecurityError' || code === 'ERROR_INVALID_RP_ID' || code === 'ERROR_INVALID_DOMAIN') {
      return '当前访问地址不支持通行密钥，请使用 HTTPS 或 localhost 访问。';
    }
    if (name === 'NotSupportedError' || code === 'ERROR_AUTHENTICATOR_NO_SUPPORTED_PUBKEYCREDPARAMS_ALG') {
      return '当前浏览器或设备不支持此通行密钥，请使用其他验证方式。';
    }
    if (name === 'ConstraintError' || code === 'ERROR_AUTHENTICATOR_MISSING_USER_VERIFICATION_SUPPORT' || code === 'ERROR_AUTO_REGISTER_USER_VERIFICATION_FAILURE') {
      return '设备未能完成用户验证，请检查锁屏或生物识别设置后重试。';
    }
    if (typeof candidate.message === 'string' && candidate.message.includes('WebAuthn is not supported')) {
      return '当前浏览器不支持通行密钥，请使用其他验证方式。';
    }
    if (name === 'TypeError') return '当前页面无法发起通行密钥验证，请检查访问地址后重试。';
  }
  return fallback;
}
