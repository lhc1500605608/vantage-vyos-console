import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  KeyRound,
  LifeBuoy,
  LoaderCircle,
  ShieldCheck,
} from 'lucide-react';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import type { IdentityMfaStatus, RecoveryCodesResult } from '../lib/passkeys';

interface RecoveryCodesPanelProps {
  status: IdentityMfaStatus;
  recoveryCodes: string[] | null;
  onIssued: (codes: string[], remaining: number) => void;
  onAcknowledged: () => void;
}

export function RecoveryCodesPanel({ status, recoveryCodes, onIssued, onAcknowledged }: RecoveryCodesPanelProps) {
  const toast = useToast();
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const busyRef = useRef(false);
  const passwordRef = useRef<HTMLInputElement>(null);
  const hasFreshCodes = Boolean(recoveryCodes && recoveryCodes.length > 0);
  const remaining = status.recoveryCodesRemaining ?? 0;
  const enabled = status.enabled;

  useEffect(() => {
    setCopied(false);
  }, [recoveryCodes]);

  const handleRegenerate = async (event: FormEvent) => {
    event.preventDefault();
    if (busyRef.current || !enabled) return;
    if (!password) {
      setError('请输入当前账号密码。');
      passwordRef.current?.focus();
      return;
    }
    busyRef.current = true;
    setBusy(true);
    setError(null);
    try {
      const result = await api<RecoveryCodesResult>('/auth/mfa/recovery-codes/regenerate', {
        method: 'POST',
        body: { password },
      });
      if (!result?.recoveryCodes?.length) throw new Error('恢复码响应无效，请重试。');
      setPassword('');
      onIssued(result.recoveryCodes, result.remaining);
      toast.success('新的恢复码已生成，旧恢复码已全部失效。请立即保存。', '恢复码已更新');
    } catch (err) {
      setPassword('');
      setError(errorMessage(err));
      window.setTimeout(() => passwordRef.current?.focus(), 50);
    } finally {
      busyRef.current = false;
      setBusy(false);
    }
  };

  const copyAll = async () => {
    if (!recoveryCodes?.length) return;
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(recoveryCodes.join('\n'));
      setCopied(true);
      toast.info('恢复码已复制，请粘贴到离线安全位置并清除剪贴板。');
    } catch {
      toast.error('无法访问剪贴板，请手动选择恢复码并复制。', '复制失败');
    }
  };

  const downloadAll = () => {
    if (!recoveryCodes?.length) return;
    try {
      const lines = [
        'Vantage 恢复码',
        '每枚恢复码仅可使用一次；生成新的恢复码后，以下全部恢复码立即失效。',
        '请离线妥善保存，不要通过聊天工具或邮件发送。',
        '',
        ...recoveryCodes,
        '',
      ];
      const blob = new Blob([lines.join('\r\n')], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = 'vantage-recovery-codes.txt';
      anchor.style.display = 'none';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast.info('恢复码文件已下载，请存放在离线安全位置。');
    } catch {
      toast.error('无法下载恢复码文件，请使用“复制全部恢复码”并手动保存。', '下载失败');
    }
  };

  const acknowledge = () => {
    onAcknowledged();
    setCopied(false);
    toast.success('已确认保存恢复码。');
  };

  const actionLabel = remaining > 0 ? '重新生成恢复码' : '生成恢复码';

  return (
    <section className="identity-panel identity-section identity-recovery-panel" aria-labelledby="recovery-panel-title">
      <header className="identity-section-head">
        <div className="identity-section-title">
          <span className="identity-section-icon" aria-hidden="true"><LifeBuoy size={18} /></span>
          <div>
            <h2 id="recovery-panel-title">恢复码</h2>
            <p>当身份验证器或通行密钥暂时不可用时，可使用一次性恢复码完成登录。</p>
          </div>
        </div>
        <span className={`identity-tag ${remaining === 0 ? 'is-warning' : ''}`}>
          <span className="identity-status-dot" aria-hidden="true" />
          剩余 {remaining} 个
        </span>
      </header>

      {hasFreshCodes && recoveryCodes && (
        <div className="recovery-onetime" role="status" aria-live="polite" aria-label="新生成的一次性恢复码">
          <div className="recovery-onetime-head">
            <AlertTriangle size={18} aria-hidden="true" />
            <div>
              <strong>请立即保存这些恢复码</strong>
              <p>下列恢复码只在本次显示，关闭、确认已保存或刷新页面后将无法再次查看。每枚恢复码仅可使用一次，请离线保存在安全位置。</p>
            </div>
          </div>
          <div className="recovery-code-grid" aria-label="一次性恢复码列表">
            {recoveryCodes.map((code, index) => (
              <code className="recovery-code-value" key={`${code}-${index}`}>{code}</code>
            ))}
          </div>
          <div className="recovery-onetime-actions">
            <button type="button" className="id-btn secondary id-btn-sm" onClick={() => void copyAll()}>
              {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              {copied ? '已复制' : '复制全部恢复码'}
            </button>
            <button type="button" className="id-btn secondary id-btn-sm" onClick={downloadAll}>
              <Download size={14} aria-hidden="true" /> 下载 .txt
            </button>
            <button type="button" className="id-btn primary id-btn-sm recovery-ack-button" onClick={acknowledge}>
              <ShieldCheck size={14} aria-hidden="true" /> 我已保存恢复码
            </button>
          </div>
          <p className="recovery-onetime-note">请勿通过聊天工具、邮件或截图分享恢复码。保存完成后点击“我已保存恢复码”，列表将立即从页面清除。</p>
        </div>
      )}

      <div className="identity-recovery-manage">
        {!enabled ? (
          <div className="identity-inline-alert is-info" role="note">
            <AlertTriangle size={15} aria-hidden="true" />
            <div>当前未启用多因素认证，无法生成恢复码。请先启用身份验证器（TOTP）或添加通行密钥作为认证方式；首次启用时系统会自动生成恢复码。</div>
          </div>
        ) : remaining === 0 && !hasFreshCodes ? (
          <div className="identity-inline-alert is-warning" role="status">
            <AlertTriangle size={15} aria-hidden="true" />
            <div><strong>当前没有可用的恢复码。</strong> 如果身份验证器或通行密钥暂时不可用，将无法通过恢复码登录。请立即生成新的恢复码并妥善保存。</div>
          </div>
        ) : null}

        <form className="identity-recovery-form" onSubmit={(event) => void handleRegenerate(event)} noValidate>
          <div className="identity-recovery-form-copy">
            <strong className="identity-subtitle"><KeyRound size={14} aria-hidden="true" /> {actionLabel}</strong>
            <p>
              {remaining > 0 ? '生成新的恢复码后，此前生成的所有恢复码立即失效。' : '生成一组新的一次性恢复码，用于在缺少其他验证方式时登录。'}
              新恢复码仅在生成后显示一次，请提前准备离线保存位置。{hasFreshCodes ? ' 上方尚未确认保存的恢复码也会立即失效。' : ''}
            </p>
          </div>
          <div className="identity-recovery-fields">
            <label className="id-field" htmlFor="recovery-regenerate-password">
              <span className="id-field-label">当前账号密码 <em>*</em></span>
              <input
                ref={passwordRef}
                id="recovery-regenerate-password"
                className="id-input"
                type="password"
                name="current-password"
                value={password}
                onChange={(event) => {
                  setPassword(event.target.value);
                  if (error) setError(null);
                }}
                placeholder="输入当前登录密码以确认身份"
                maxLength={256}
                autoComplete="current-password"
                spellCheck={false}
                disabled={busy || !enabled}
                aria-invalid={Boolean(error)}
              />
            </label>
            <button type="submit" className="id-btn primary identity-recovery-submit" disabled={busy || !enabled}>
              {busy ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <KeyRound size={15} aria-hidden="true" />}
              {busy ? '正在生成恢复码…' : actionLabel}
            </button>
          </div>
          {error && (
            <div className="identity-inline-alert is-danger" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <div>{error}</div>
            </div>
          )}
        </form>
      </div>
    </section>
  );
}
