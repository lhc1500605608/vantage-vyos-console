import { useEffect, useState, type FormEvent } from 'react';
import { Cloud, ShieldCheck, Trash2 } from 'lucide-react';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { cx } from '../lib/format';
import { Modal, Notice, Spinner, Switch } from './ui';
import type { BackupWebDAVCertificate, BackupWebDAVConfigInput, BackupWebDAVConfigView } from '../../shared/types';

interface BackupWebDAVDialogProps {
  open: boolean;
  onClose: () => void;
  initialConfig: BackupWebDAVConfigView | null;
  onChanged: (view: BackupWebDAVConfigView) => void;
}

function formatCertificateTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

export function BackupWebDAVDialog({ open, onClose, initialConfig, onChanged }: BackupWebDAVDialogProps) {
  const toast = useToast();
  const [view, setView] = useState<BackupWebDAVConfigView | null>(initialConfig);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [enabled, setEnabled] = useState(false);
  const [url, setUrl] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [clearCredentials, setClearCredentials] = useState(false);
  const [tlsPin, setTlsPin] = useState('');
  const [clearPin, setClearPin] = useState(false);
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<BackupWebDAVCertificate | null>(null);
  const [probeError, setProbeError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [confirmRemove, setConfirmRemove] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return undefined;
    let cancelled = false;
    setView(initialConfig);
    setEnabled(initialConfig?.enabled ?? false);
    setUrl('');
    setUsername('');
    setPassword('');
    setClearCredentials(false);
    setTlsPin(initialConfig?.tlsPin ?? '');
    setClearPin(false);
    setProbing(false);
    setProbeResult(null);
    setProbeError(null);
    setError(null);
    setLoadError(null);
    setConfirmRemove(false);
    setLoading(true);
    void api<BackupWebDAVConfigView>('/backups/webdav')
      .then((next) => {
        if (cancelled) return;
        setView(next);
        setEnabled(next.enabled);
        setTlsPin(next.tlsPin ?? '');
        onChanged(next);
      })
      .catch((loadFailure) => {
        if (cancelled) return;
        setLoadError(errorMessage(loadFailure));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // Refresh only when the modal opens; initialConfig/onChanged identity must not refetch mid-edit.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const configured = Boolean(view?.configured);
  const encryptionAvailable = Boolean(view?.encryptionAvailable);
  const available = Boolean(view?.available);
  const tlsPinConfigured = Boolean(view?.tlsPinConfigured);
  const busy = saving || removing;
  const formDisabled = loading || busy || probing || Boolean(loadError) || !encryptionAvailable;
  const canRemove = configured && !loading && !busy && !loadError;
  const canProbe = !loading && !busy && !probing && !loadError;

  const resetFeedback = () => {
    setError(null);
    setConfirmRemove(false);
  };

  const handleProbe = async () => {
    if (!canProbe) return;
    const probeUrl = url.trim();
    if (probeUrl === '' && !configured) {
      setProbeError('请填写 WebDAV 目录地址。');
      return;
    }
    setProbing(true);
    setProbeError(null);
    setError(null);
    setConfirmRemove(false);
    try {
      const cert = await api<BackupWebDAVCertificate>('/backups/webdav/probe-cert', {
        method: 'POST',
        body: { url: probeUrl },
      });
      setProbeResult(cert);
      setTlsPin(cert.sha256);
      setClearPin(false);
    } catch (probeFailure) {
      setProbeResult(null);
      setProbeError(errorMessage(probeFailure));
    } finally {
      setProbing(false);
    }
  };

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || loading || !encryptionAvailable) return;
    const trimmedUrl = url.trim();
    const trimmedUsername = clearCredentials ? '' : username.trim();
    const nextPassword = clearCredentials ? '' : password;
    if (trimmedUrl === '' && !configured) {
      setError('请填写 WebDAV 目录地址。');
      return;
    }
    if (nextPassword !== '' && trimmedUsername === '' && !(configured && view?.usernameConfigured)) {
      setError('填写密码时请同时填写用户名。');
      return;
    }
    const payload: BackupWebDAVConfigInput = {
      enabled,
      url: trimmedUrl,
      username: trimmedUsername,
      password: nextPassword,
      tlsPin: clearPin ? '' : tlsPin.trim(),
      clearUsername: clearCredentials,
      clearPassword: clearCredentials,
      clearPin,
    };
    setSaving(true);
    setError(null);
    try {
      const saved = await api<BackupWebDAVConfigView>('/backups/webdav', { method: 'PUT', body: payload });
      setView(saved);
      onChanged(saved);
      toast.success('WebDAV 配置已保存。');
      onClose();
    } catch (saveFailure) {
      setError(errorMessage(saveFailure));
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async () => {
    if (!confirmRemove) {
      setConfirmRemove(true);
      setError(null);
      return;
    }
    if (!canRemove) return;
    setRemoving(true);
    setError(null);
    try {
      const removed = await api<BackupWebDAVConfigView>('/backups/webdav', { method: 'DELETE' });
      setView(removed);
      onChanged(removed);
      toast.success('WebDAV 配置已移除。');
      onClose();
    } catch (removeFailure) {
      setError(errorMessage(removeFailure));
      setConfirmRemove(false);
    } finally {
      setRemoving(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      closeDisabled={busy}
      title="配置 WebDAV"
      subtitle="保存后下次立即备份使用此目的地。"
      icon={<Cloud size={20} aria-hidden="true" />}
      size="md"
      footer={
        <div className="backup-dialog-footer">
          {configured && (
            <button
              type="button"
              className={cx('btn btn-sm', confirmRemove ? 'btn-danger' : 'btn-secondary')}
              onClick={() => void handleRemove()}
              disabled={!canRemove}
            >
              {removing ? <Spinner size={14} /> : <Trash2 size={14} aria-hidden="true" />}
              {removing ? '正在移除…' : confirmRemove ? '确认移除' : '移除配置'}
            </button>
          )}
          <div className="backup-dialog-footer-right">
            <button type="button" className="btn btn-secondary btn-sm" onClick={onClose} disabled={busy}>取消</button>
            <button type="submit" form="backup-webdav-form" className="btn btn-primary btn-sm" disabled={formDisabled}>
              {saving ? <Spinner size={14} /> : <Cloud size={14} aria-hidden="true" />}
              {saving ? '正在保存…' : '保存'}
            </button>
          </div>
        </div>
      }
    >
      <div className="backup-dialog">
        {loading && !view && (
          <div className="backup-dialog-loading" role="status"><Spinner size={15} />正在读取配置…</div>
        )}
        {view && (
          <div className="backup-dialog-current">
            <span>当前配置</span>
            <strong className="mono">{configured ? view.target || '已保存（主机已脱敏）' : '未配置'}</strong>
            {configured && (
              <em>
                {view.usernameConfigured ? '用户名已配置' : '无用户名'}
                {' · '}
                {view.passwordConfigured ? '密码已配置' : '无密码'}
                {' · '}
                {view.tlsPinConfigured ? '证书指纹已固定' : '未固定证书指纹'}
              </em>
            )}
          </div>
        )}
        {loadError && (
          <Notice tone="warning" compact title="读取 WebDAV 配置失败">{loadError}</Notice>
        )}
        {view && !encryptionAvailable && (
          <Notice tone="warning" compact>未配置 VANTAGE_DATA_KEY，无法保存或读取 WebDAV 凭据。</Notice>
        )}
        {view && encryptionAvailable && !available && (
          <Notice tone="warning" compact>无法读取已保存的 WebDAV 凭据，请检查 VANTAGE_DATA_KEY，或重新填写完整配置覆盖保存。</Notice>
        )}
        <form id="backup-webdav-form" className="form-stack backup-dialog-form" onSubmit={(event) => void handleSave(event)} noValidate>
          <div className="switch-row backup-dialog-switch">
            <strong>启用 WebDAV 上传</strong>
            <Switch
              checked={enabled}
              onChange={(next) => {
                setEnabled(next);
                resetFeedback();
              }}
              disabled={formDisabled}
              label="启用 WebDAV 上传"
            />
          </div>
          <label className="field">
            <span className="field-label">WebDAV 目录地址{configured ? '' : <em> *</em>}</span>
            <input
              className="input mono"
              type="url"
              inputMode="url"
              value={url}
              onChange={(event) => {
                setUrl(event.target.value);
                resetFeedback();
              }}
              placeholder={configured ? '留空保留现有地址，填写新地址可替换' : 'https://dav.example.com/remote.php/dav/files/user/'}
              maxLength={2048}
              disabled={formDisabled}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="none"
            />
            <span className="field-hint">HTTPS；仅回环地址允许 HTTP。</span>
          </label>
          <div className="backup-dialog-credentials">
            <label className="field">
              <span className="field-label">用户名</span>
              <input
                className="input"
                value={username}
                onChange={(event) => {
                  setUsername(event.target.value);
                  resetFeedback();
                }}
                placeholder={configured && view?.usernameConfigured ? '已保存，留空保留' : '可选'}
                maxLength={255}
                disabled={formDisabled || clearCredentials}
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="none"
              />
            </label>
            <label className="field">
              <span className="field-label">密码</span>
              <input
                className="input"
                type="password"
                value={password}
                onChange={(event) => {
                  setPassword(event.target.value);
                  resetFeedback();
                }}
                placeholder={configured && view?.passwordConfigured ? '已保存，留空保留' : '可选'}
                maxLength={1024}
                disabled={formDisabled || clearCredentials}
                autoComplete="new-password"
              />
            </label>
          </div>
          {configured && (view?.usernameConfigured || view?.passwordConfigured) && (
            <label className="backup-dialog-check">
              <input
                type="checkbox"
                checked={clearCredentials}
                onChange={(event) => {
                  setClearCredentials(event.target.checked);
                  if (event.target.checked) {
                    setUsername('');
                    setPassword('');
                  }
                  resetFeedback();
                }}
                disabled={formDisabled}
              />
              <span>清除已保存的用户名和密码</span>
            </label>
          )}
          <div className="field">
            <span className="field-label">
              证书指纹（SHA-256）
              {tlsPinConfigured && <em className="backup-dialog-pin-state">已配置</em>}
            </span>
            <div className="backup-dialog-pin-row">
              <input
                className="input mono"
                value={clearPin ? '' : tlsPin}
                onChange={(event) => {
                  setTlsPin(event.target.value);
                  setProbeResult(null);
                  setProbeError(null);
                  resetFeedback();
                }}
                placeholder={tlsPinConfigured ? '已保存，留空保留' : '可选；点击读取证书自动填入'}
                maxLength={64}
                disabled={formDisabled || clearPin}
                spellCheck={false}
                autoComplete="off"
                autoCapitalize="none"
              />
              <button
                type="button"
                className="btn btn-secondary btn-sm backup-dialog-probe-button"
                onClick={() => void handleProbe()}
                disabled={!canProbe}
                title="读取服务器当前叶子证书（不发送凭据）"
              >
                {probing ? <Spinner size={14} /> : <ShieldCheck size={14} aria-hidden="true" />}
                {probing ? '读取中…' : '读取证书'}
              </button>
            </div>
            <span className="field-hint">留空使用系统 CA 校验；固定指纹仅信任该叶子证书。</span>
            {tlsPinConfigured && (
              <label className="backup-dialog-check">
                <input
                  type="checkbox"
                  checked={clearPin}
                  onChange={(event) => {
                    setClearPin(event.target.checked);
                    resetFeedback();
                  }}
                  disabled={formDisabled}
                />
                <span>清除已保存的证书指纹</span>
              </label>
            )}
            {probeError && <Notice tone="warning" compact>{probeError}</Notice>}
            {probeResult && (
              <div className="backup-dialog-cert" data-backup-cert-pin={probeResult.sha256}>
                <div><span>主体</span><strong>{probeResult.subject || '—'}</strong></div>
                <div><span>颁发者</span><strong>{probeResult.issuer || '—'}</strong></div>
                <div><span>SHA-256</span><code className="mono">{probeResult.sha256}</code></div>
                <div><span>有效期至</span><strong>{formatCertificateTime(probeResult.notAfter)}</strong></div>
                {probeResult.sans.length > 0 && (
                  <div><span>SAN</span><strong className="mono">{probeResult.sans.join(', ')}</strong></div>
                )}
              </div>
            )}
          </div>
          {error && <Notice tone="danger" compact>{error}</Notice>}
        </form>
      </div>
    </Modal>
  );
}
