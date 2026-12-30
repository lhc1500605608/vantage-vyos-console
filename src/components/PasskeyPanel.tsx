import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  Check,
  Fingerprint,
  KeyRound,
  LoaderCircle,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react';
import type { PublicKeyCredentialCreationOptionsJSON } from '@simplewebauthn/browser';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { formatDateTime } from '../lib/format';
import {
  createPasskey,
  formatDeviceType,
  passkeyErrorMessage,
  passkeySupported,
  type PasskeyCredential,
  type PasskeyDeleteResult,
  type PasskeyListResult,
  type PasskeyRegisterVerifyResult,
  type WebauthnStatus,
} from '../lib/passkeys';

const DEFAULT_PASSKEY_NAME = '我的通行密钥';
const PASSKEY_NAME_MAX = 40;

type NameCheck = { ok: true; value: string } | { ok: false; error: string };

function validatePasskeyName(raw: string, emptyMessage: string): NameCheck {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: false, error: emptyMessage };
  if (trimmed.length > PASSKEY_NAME_MAX) return { ok: false, error: `通行密钥名称不能超过 ${PASSKEY_NAME_MAX} 个字符。` };
  return { ok: true, value: trimmed };
}

const TRANSPORT_LABELS: Record<string, string> = {
  internal: '内置',
  hybrid: '混合',
  usb: 'USB',
  nfc: 'NFC',
  ble: '蓝牙',
};

interface PasskeyPanelProps {
  totpEnabled: boolean;
  passkeyCount: number;
  onRecoveryCodesIssued: (codes: string[], remaining: number) => void;
  onIdentityChanged: (options?: { mfaDisabled?: boolean }) => void;
}

export function PasskeyPanel({ totpEnabled, passkeyCount, onRecoveryCodesIssued, onIdentityChanged }: PasskeyPanelProps) {
  const toast = useToast();
  const supported = useMemo(() => passkeySupported(), []);
  const { data: service, error: serviceError, loading: serviceLoading, refetch: refetchService } = useApi<WebauthnStatus>('/auth/webauthn/status');
  const { data: list, error: listError, loading: listLoading, refreshing: listRefreshing, refetch: refetchList, setData: setList } = useApi<PasskeyListResult>('/auth/webauthn/credentials');

  const [name, setName] = useState(DEFAULT_PASSKEY_NAME);
  const [addBusy, setAddBusy] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);

  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState('');
  const [renameBusy, setRenameBusy] = useState(false);
  const [renameError, setRenameError] = useState<string | null>(null);

  const [removingId, setRemovingId] = useState<string | null>(null);
  const [deletePassword, setDeletePassword] = useState('');
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);

  const addBusyRef = useRef(false);
  const renameBusyRef = useRef(false);
  const deleteBusyRef = useRef(false);
  const nameInputRef = useRef<HTMLInputElement>(null);
  const renameInputRef = useRef<HTMLInputElement>(null);
  const deleteInputRef = useRef<HTMLInputElement>(null);

  const credentials = useMemo(() => list?.credentials ?? [], [list]);
  const anyBusy = addBusy || renameBusy || deleteBusy;
  const serviceEnabled = service?.enabled === true;
  const listAvailable = list?.available === true;
  const canAdd = supported && serviceEnabled && listAvailable;

  useEffect(() => {
    if (!renamingId) return;
    const timer = window.setTimeout(() => {
      renameInputRef.current?.focus();
      renameInputRef.current?.select();
    }, 40);
    return () => window.clearTimeout(timer);
  }, [renamingId]);

  useEffect(() => {
    if (!removingId) return;
    const timer = window.setTimeout(() => deleteInputRef.current?.focus(), 50);
    return () => window.clearTimeout(timer);
  }, [removingId]);

  const handleAdd = async (event: FormEvent) => {
    event.preventDefault();
    if (addBusyRef.current || renameBusy || deleteBusy || !canAdd) return;
    const checked = validatePasskeyName(name, '请输入通行密钥名称。');
    if (!checked.ok) {
      setAddError(checked.error);
      nameInputRef.current?.focus();
      return;
    }
    const credentialName = checked.value;
    addBusyRef.current = true;
    setAddBusy(true);
    setAddError(null);
    try {
      const options = await api<PublicKeyCredentialCreationOptionsJSON>('/auth/webauthn/register/options', {
        method: 'POST',
        body: { name: credentialName },
      });
      if (!options || typeof options.challenge !== 'string') {
        setAddError('通行密钥服务响应无效，请稍后重试。');
        return;
      }
      const response = await createPasskey(options);
      const result = await api<PasskeyRegisterVerifyResult>('/auth/webauthn/register/verify', {
        method: 'POST',
        body: { response, name: credentialName },
      });
      if (!result?.verified || !result.credential) {
        setAddError('通行密钥验证未通过，请重新尝试。');
        return;
      }
      setList((previous) => previous ? {
        ...previous,
        credentials: [...previous.credentials.filter((item) => item.id !== result.credential.id), result.credential],
      } : previous);
      setName(DEFAULT_PASSKEY_NAME);
      setAddError(null);
      if (result.recoveryCodes?.length) {
        onRecoveryCodesIssued(result.recoveryCodes, result.recoveryCodes.length);
        toast.success(`通行密钥“${credentialName}”已添加，并已生成一次性恢复码。`, '通行密钥已添加');
      } else {
        toast.success(`通行密钥“${credentialName}”已添加。`, '通行密钥已添加');
      }
      onIdentityChanged();
      refetchList();
    } catch (err) {
      setAddError(passkeyErrorMessage(err));
    } finally {
      addBusyRef.current = false;
      setAddBusy(false);
    }
  };

  const openRename = (credential: PasskeyCredential) => {
    if (anyBusy) return;
    setRemovingId(null);
    setDeletePassword('');
    setDeleteError(null);
    setRenameValue(credential.name);
    setRenameError(null);
    setRenamingId(credential.id);
  };

  const cancelRename = () => {
    if (renameBusyRef.current) return;
    setRenamingId(null);
    setRenameValue('');
    setRenameError(null);
  };

  const handleRename = async (event: FormEvent, credential: PasskeyCredential) => {
    event.preventDefault();
    if (renameBusyRef.current || addBusy || deleteBusy) return;
    const checked = validatePasskeyName(renameValue, '请输入新的通行密钥名称。');
    if (!checked.ok) {
      setRenameError(checked.error);
      renameInputRef.current?.focus();
      return;
    }
    const nextName = checked.value;
    if (nextName === credential.name) {
      cancelRename();
      return;
    }
    renameBusyRef.current = true;
    setRenameBusy(true);
    setRenameError(null);
    try {
      const updated = await api<PasskeyCredential>(`/auth/webauthn/credentials/${encodeURIComponent(credential.id)}/rename`, {
        method: 'POST',
        body: { name: nextName },
      });
      setList((previous) => previous ? {
        ...previous,
        credentials: previous.credentials.map((item) => item.id === credential.id
          ? { ...item, ...updated, id: credential.id }
          : item),
      } : previous);
      setRenamingId(null);
      setRenameValue('');
      toast.success(`通行密钥已重命名为“${updated?.name ?? nextName}”。`, '名称已保存');
      refetchList();
    } catch (err) {
      setRenameError(errorMessage(err));
    } finally {
      renameBusyRef.current = false;
      setRenameBusy(false);
    }
  };

  const openRemove = (credential: PasskeyCredential) => {
    if (anyBusy) return;
    setRenamingId(null);
    setRenameError(null);
    setDeletePassword('');
    setDeleteError(null);
    setRemovingId(credential.id);
  };

  const cancelRemove = () => {
    if (deleteBusyRef.current) return;
    setRemovingId(null);
    setDeletePassword('');
    setDeleteError(null);
  };

  const handleRemove = async (event: FormEvent, credential: PasskeyCredential) => {
    event.preventDefault();
    if (deleteBusyRef.current || addBusy || renameBusy) return;
    if (!deletePassword) {
      setDeleteError('请输入当前账号密码以确认移除。');
      deleteInputRef.current?.focus();
      return;
    }
    deleteBusyRef.current = true;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      const result = await api<PasskeyDeleteResult>(`/auth/webauthn/credentials/${encodeURIComponent(credential.id)}/delete`, {
        method: 'POST',
        body: { password: deletePassword },
      });
      setList((previous) => previous ? {
        ...previous,
        credentials: previous.credentials.filter((item) => item.id !== credential.id),
      } : previous);
      setDeletePassword('');
      setRemovingId(null);
      const disabled = result?.mfaEnabled === false;
      onIdentityChanged({ mfaDisabled: disabled });
      toast.success(disabled ? `已移除通行密钥“${credential.name}”，双因素认证已停用。` : `已移除通行密钥“${credential.name}”。`, '通行密钥已移除');
      refetchList();
    } catch (err) {
      setDeletePassword('');
      setDeleteError(errorMessage(err));
      window.setTimeout(() => deleteInputRef.current?.focus(), 50);
    } finally {
      deleteBusyRef.current = false;
      setDeleteBusy(false);
    }
  };

  const retryAll = () => {
    if (serviceError || !service) refetchService();
    if (listError || !list) refetchList();
  };

  const knownCount = Math.max(passkeyCount, credentials.length);
  const isLastFactor = !totpEnabled && knownCount <= 1;

  return (
    <section className="identity-panel identity-section passkey-panel" aria-labelledby="passkey-panel-title">
      <header className="identity-section-head">
        <div className="identity-section-title">
          <span className="identity-section-icon" aria-hidden="true"><Fingerprint size={18} /></span>
          <div>
            <h2 id="passkey-panel-title">通行密钥</h2>
            <p>使用设备生物识别、系统 PIN 或硬件安全密钥登录，无需输入密码，也不受钓鱼页面欺骗。</p>
          </div>
        </div>
        <span className={`identity-tag ${listAvailable ? '' : 'is-muted'}`}>
          <span className="identity-status-dot" aria-hidden="true" />
          {listAvailable ? `${credentials.length} 个` : serviceEnabled ? '不可用' : '未启用'}
        </span>
      </header>

      {serviceLoading && !service ? (
        <div className="identity-loading-row" role="status">
          <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> 正在读取通行密钥服务状态…
        </div>
      ) : serviceError && !service ? (
        <div className="identity-inline-alert is-danger" role="alert">
          <AlertTriangle size={15} aria-hidden="true" />
          <div className="identity-alert-content">
            <span>无法读取通行密钥服务状态：{serviceError}</span>
            <button type="button" className="id-btn secondary id-btn-sm" onClick={retryAll}>
              <RefreshCw size={14} aria-hidden="true" /> 重试
            </button>
          </div>
        </div>
      ) : !serviceEnabled ? (
        <div className="identity-inline-alert is-info" role="note">
          <AlertTriangle size={15} aria-hidden="true" />
          <div>通行密钥当前未启用。管理员在服务端启用 WebAuthn 并配置依赖方信息后，刷新本页即可注册通行密钥。</div>
        </div>
      ) : (
        <>
          {!supported && (
            <div className="identity-inline-alert is-warning" role="note">
              <AlertTriangle size={15} aria-hidden="true" />
              <div>{typeof window !== 'undefined' && !window.isSecureContext ? '当前通过 HTTP/IP 明文访问；Chrome 的 WebAuthn/Passkey 只在 HTTPS 或 localhost 安全上下文可用。请改用 HTTPS（受信域名证书）或 localhost 访问，HTTP 局域网环境请使用密码+TOTP/恢复码。' : '当前浏览器或访问环境不支持通行密钥，无法在本机添加或使用通行密钥。你仍可管理已注册的设备。'}</div>
            </div>
          )}

          {serviceError && (
            <div className="identity-inline-alert is-warning" role="status">
              <AlertTriangle size={15} aria-hidden="true" />
              <div>刷新通行密钥服务状态失败：{serviceError} 当前显示的是上次读取的数据。</div>
            </div>
          )}

          {listLoading && !list ? (
            <div className="identity-loading-row" role="status">
              <LoaderCircle size={16} className="identity-spin" aria-hidden="true" /> 正在读取已注册的通行密钥…
            </div>
          ) : listError && !list ? (
            <div className="identity-inline-alert is-danger" role="alert">
              <AlertTriangle size={15} aria-hidden="true" />
              <div className="identity-alert-content">
                <span>无法读取通行密钥列表：{listError}</span>
                <button type="button" className="id-btn secondary id-btn-sm" onClick={retryAll}>
                  <RefreshCw size={14} aria-hidden="true" /> 重试
                </button>
              </div>
            </div>
          ) : list && !listAvailable ? (
            <div className="identity-inline-alert is-warning" role="note">
              <AlertTriangle size={15} aria-hidden="true" />
              <div>通行密钥服务当前不可用，暂时无法添加或使用通行密钥。请稍后刷新重试，或使用 TOTP 身份验证器登录。</div>
            </div>
          ) : list ? (
            <>
              <form className="passkey-add-form" onSubmit={(event) => void handleAdd(event)} noValidate>
                <label className="id-field passkey-add-field" htmlFor="passkey-name">
                  <span className="id-field-label">新通行密钥名称</span>
                  <input
                    ref={nameInputRef}
                    id="passkey-name"
                    className="id-input"
                    type="text"
                    name="passkeyName"
                    value={name}
                    onChange={(event) => {
                      setName(event.target.value);
                      if (addError) setAddError(null);
                    }}
                    placeholder="例如：办公电脑、安全密钥"
                    maxLength={PASSKEY_NAME_MAX}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={addBusy || !canAdd}
                    aria-invalid={Boolean(addError)}
                    aria-describedby="passkey-name-hint"
                  />
                </label>
                <button type="submit" className="id-btn primary passkey-add-submit" disabled={!canAdd || anyBusy}>
                  {addBusy ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <Plus size={15} aria-hidden="true" />}
                  {addBusy ? '正在等待通行密钥…' : '添加通行密钥'}
                </button>
              </form>
              <p className="id-field-hint passkey-add-hint" id="passkey-name-hint">点击后浏览器会提示创建通行密钥；私钥仅保存在你的设备或密码管理器中，不会上传到服务器。</p>
              {addError && (
                <div className="identity-inline-alert is-danger" role="alert">
                  <AlertTriangle size={15} aria-hidden="true" />
                  <div>{addError}</div>
                </div>
              )}

              {listError && (
                <div className="identity-inline-alert is-warning" role="status">
                  <AlertTriangle size={15} aria-hidden="true" />
                  <div>刷新通行密钥列表失败：{listError} 当前显示的是上次读取的数据。</div>
                </div>
              )}

              {credentials.length === 0 ? (
                <div className="passkey-empty">
                  <span className="passkey-empty-icon" aria-hidden="true"><Fingerprint size={20} /></span>
                  <div>
                    <strong>尚未添加通行密钥</strong>
                    <p>在上方输入名称并添加。添加成功后，可在登录页直接使用通行密钥登录；首个通行密钥还会同时生成恢复码。</p>
                  </div>
                </div>
              ) : (
                <ul className="passkey-list" aria-label="已注册的通行密钥">
                  {credentials.map((credential) => {
                    const isRenaming = renamingId === credential.id;
                    const isRemoving = removingId === credential.id;
                    const transports = (credential.transports ?? [])
                      .map((item) => TRANSPORT_LABELS[item] ?? item)
                      .filter(Boolean);
                    return (
                      <li key={credential.id} className="passkey-row" data-passkey-id={credential.id}>
                        <div className="passkey-main">
                          <span className="passkey-icon" aria-hidden="true"><KeyRound size={17} /></span>
                          <div className="passkey-info">
                            {isRenaming ? (
                              <form className="passkey-rename-form" onSubmit={(event) => void handleRename(event, credential)} noValidate>
                                <label className="id-field" htmlFor="passkey-rename-input">
                                  <span className="id-field-label">新的通行密钥名称</span>
                                  <input
                                    ref={renameInputRef}
                                    id="passkey-rename-input"
                                    className="id-input"
                                    type="text"
                                    name="passkeyName"
                                    value={renameValue}
                                    onChange={(event) => {
                                      setRenameValue(event.target.value);
                                      if (renameError) setRenameError(null);
                                    }}
                                    onKeyDown={(event) => {
                                      if (event.key === 'Escape' && !renameBusy) {
                                        event.preventDefault();
                                        cancelRename();
                                      }
                                    }}
                                    placeholder="输入新的通行密钥名称"
                                    maxLength={PASSKEY_NAME_MAX}
                                    autoComplete="off"
                                    spellCheck={false}
                                    disabled={renameBusy}
                                    aria-invalid={Boolean(renameError)}
                                  />
                                </label>
                                {renameError && (
                                  <div className="identity-inline-alert is-danger" role="alert">
                                    <AlertTriangle size={15} aria-hidden="true" />
                                    <div>{renameError}</div>
                                  </div>
                                )}
                                <div className="identity-actions">
                                  <button type="submit" className="id-btn primary id-btn-sm" disabled={renameBusy || addBusy || deleteBusy}>
                                    {renameBusy ? <LoaderCircle size={14} className="identity-spin" aria-hidden="true" /> : <Check size={14} aria-hidden="true" />}
                                    {renameBusy ? '正在保存…' : '保存名称'}
                                  </button>
                                  <button type="button" className="id-btn secondary id-btn-sm" onClick={cancelRename} disabled={renameBusy}>
                                    取消
                                  </button>
                                </div>
                              </form>
                            ) : (
                              <>
                                <div className="passkey-title-line">
                                  <strong className="passkey-name">{credential.name}</strong>
                                  <span className="identity-tag is-muted">{formatDeviceType(credential.deviceType)}</span>
                                  <span className={`identity-tag ${credential.backedUp ? '' : 'is-muted'}`}>{credential.backedUp ? '已备份' : '未备份'}</span>
                                </div>
                                <dl className="passkey-meta">
                                  <div>
                                    <dt>添加时间</dt>
                                    <dd>{formatDateTime(credential.createdAt, true)}</dd>
                                  </div>
                                  <div>
                                    <dt>最近使用</dt>
                                    <dd>{credential.lastUsedAt ? formatDateTime(credential.lastUsedAt, true) : '尚未使用'}</dd>
                                  </div>
                                  {transports.length > 0 && (
                                    <div>
                                      <dt>传输方式</dt>
                                      <dd>{transports.join(' / ')}</dd>
                                    </div>
                                  )}
                                </dl>
                                <div className="identity-actions passkey-row-actions">
                                  <button
                                    type="button"
                                    className="id-btn secondary id-btn-sm"
                                    aria-label={`重命名通行密钥 ${credential.name}`}
                                    onClick={() => openRename(credential)}
                                    disabled={anyBusy}
                                  >
                                    <Pencil size={14} aria-hidden="true" /> 重命名
                                  </button>
                                  <button
                                    type="button"
                                    className="id-btn secondary id-btn-sm passkey-remove-toggle"
                                    aria-label={`移除通行密钥 ${credential.name}`}
                                    onClick={() => openRemove(credential)}
                                    disabled={anyBusy}
                                  >
                                    <Trash2 size={14} aria-hidden="true" /> 移除
                                  </button>
                                </div>
                              </>
                            )}
                          </div>
                        </div>

                        {isRemoving && !isRenaming && (
                          <form className="passkey-remove-form" onSubmit={(event) => void handleRemove(event, credential)} noValidate>
                            <div className={`identity-inline-alert ${isLastFactor ? 'is-warning' : 'is-info'}`} role="note">
                              <AlertTriangle size={15} aria-hidden="true" />
                              <div>
                                <strong>移除通行密钥“{credential.name}”</strong>
                                <p>
                                  {isLastFactor
                                    ? '这是当前账号最后一个可用的认证因素。移除后双因素认证将被停用，全部恢复码同时失效，下次登录仅需密码。'
                                    : '移除后该设备将无法再用于登录；其他已注册的认证方式保持可用。'}
                                </p>
                              </div>
                            </div>
                            <div className="passkey-remove-fields">
                              <label className="id-field" htmlFor="passkey-delete-password">
                                <span className="id-field-label">当前账号密码 <em>*</em></span>
                                <input
                                  ref={deleteInputRef}
                                  id="passkey-delete-password"
                                  className="id-input"
                                  type="password"
                                  name="current-password"
                                  value={deletePassword}
                                  onChange={(event) => {
                                    setDeletePassword(event.target.value);
                                    if (deleteError) setDeleteError(null);
                                  }}
                                  onKeyDown={(event) => {
                                    if (event.key === 'Escape' && !deleteBusy) {
                                      event.preventDefault();
                                      cancelRemove();
                                    }
                                  }}
                                  placeholder="输入当前登录密码以确认移除"
                                  maxLength={256}
                                  autoComplete="current-password"
                                  spellCheck={false}
                                  disabled={deleteBusy}
                                  aria-invalid={Boolean(deleteError)}
                                />
                              </label>
                              <div className="identity-actions">
                                <button type="submit" className="id-btn danger" disabled={deleteBusy || addBusy || renameBusy}>
                                  {deleteBusy ? <LoaderCircle size={15} className="identity-spin" aria-hidden="true" /> : <Trash2 size={15} aria-hidden="true" />}
                                  {deleteBusy ? '正在移除…' : '确认移除通行密钥'}
                                </button>
                                <button type="button" className="id-btn secondary" onClick={cancelRemove} disabled={deleteBusy}>
                                  取消
                                </button>
                              </div>
                            </div>
                            {deleteError && (
                              <div className="identity-inline-alert is-danger" role="alert">
                                <AlertTriangle size={15} aria-hidden="true" />
                                <div>{deleteError}</div>
                              </div>
                            )}
                          </form>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
              {listRefreshing && (
                <p className="identity-refreshing" role="status">
                  <LoaderCircle size={13} className="identity-spin" aria-hidden="true" /> 正在同步通行密钥列表…
                </p>
              )}
            </>
          ) : null}
        </>
      )}
    </section>
  );
}
