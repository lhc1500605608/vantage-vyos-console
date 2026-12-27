import { useMemo, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import {
  KeyRound,
  LockKeyhole,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import {
  Badge,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingState,
  Notice,
  PageHeader,
  Spinner,
} from '../components/ui';
import { api, ApiRequestError, errorMessage } from '../api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useApi } from '../hooks/useApi';
import { useDocumentTitle } from '../components/AppShell';
import { formatDateTime } from '../lib/format';
import type {
  ComposeStackData,
  SecretDeleteResult,
  SecretListResult,
  SecretMetadata,
  SecretUpsertResult,
} from '../../shared/types';

const SECRET_NAME_PATTERN = /^[a-z][a-z0-9_]{1,63}$/;
const SECRET_VALUE_MAX = 16_384;
const INVALID_VALUE_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;
const SECRET_REF_PATTERN = /\$\{SECRET:([a-z][a-z0-9_]{1,63})\}/g;

function SecretExample() {
  return (
    <>
      <pre className="secrets-example" aria-label="Compose 密钥引用示例">
        <code>{'services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: ${SECRET:db_password}'}</code>
      </pre>
    </>
  );
}

export function SecretsPage() {
  useDocumentTitle('密钥库');
  const { user } = useAuth();
  const toast = useToast();
  const admin = user?.role === 'admin';
  const {
    data,
    error,
    loading,
    refreshing,
    refetch: refetchSecrets,
    setData,
  } = useApi<SecretListResult>('/admin/secrets', { enabled: admin });
  const {
    data: stacksData,
    refetch: refetchStacks,
  } = useApi<ComposeStackData>('/stacks', { enabled: admin });

  const [name, setName] = useState('');
  const [value, setValue] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const savingRef = useRef(false);
  const nameRef = useRef<HTMLInputElement>(null);
  const valueRef = useRef<HTMLTextAreaElement>(null);
  const formCardRef = useRef<HTMLElement>(null);

  const [deleteTarget, setDeleteTarget] = useState<SecretMetadata | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleteStacks, setDeleteStacks] = useState<string[]>([]);
  const deleteBusyRef = useRef(false);

  const secrets = useMemo(() => data?.secrets ?? [], [data]);
  const existingNames = useMemo(() => new Set(secrets.map((item) => item.name)), [secrets]);
  const stacksReady = stacksData !== null;

  const usageByName = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const stack of stacksData?.stacks ?? []) {
      if (!stack.composeYaml) continue;
      const refs = new Set<string>();
      for (const match of stack.composeYaml.matchAll(SECRET_REF_PATTERN)) {
        if (match[1]) refs.add(match[1]);
      }
      for (const ref of refs) {
        const list = map.get(ref) ?? [];
        list.push(stack.name);
        map.set(ref, list);
      }
    }
    return map;
  }, [stacksData]);

  const trimmedName = name.trim();
  const nameValid = SECRET_NAME_PATTERN.test(trimmedName);
  const rotating = nameValid && existingNames.has(trimmedName);
  const available = Boolean(data?.available);

  const refreshAll = () => {
    refetchSecrets();
    refetchStacks();
  };

  const startRotate = (secretName: string) => {
    setName(secretName);
    setValue('');
    setFormError(null);
    window.setTimeout(() => {
      formCardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      valueRef.current?.focus({ preventScroll: true });
    }, 40);
  };

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    if (savingRef.current) return;
    const secretName = name.trim();
    if (!SECRET_NAME_PATTERN.test(secretName)) {
      setFormError('密钥名称无效：必须以小写字母开头，仅包含小写字母、数字、下划线，长度 2–64（例如 db_password）。');
      nameRef.current?.focus();
      return;
    }
    if (value.length < 1 || value.length > SECRET_VALUE_MAX) {
      setFormError(`请输入密钥值，长度需在 1–${SECRET_VALUE_MAX} 个字符之间。`);
      valueRef.current?.focus();
      return;
    }
    if (INVALID_VALUE_CHARS.test(value)) {
      setFormError('密钥值不能包含 NUL 或其他控制字符。');
      valueRef.current?.focus();
      return;
    }
    if (!available) {
      setFormError('密钥库当前不可用，无法保存密钥。请先配置有效的 VANTAGE_DATA_KEY 并重启服务。');
      return;
    }
    savingRef.current = true;
    setSaving(true);
    setFormError(null);
    try {
      const result = await api<SecretUpsertResult>(`/admin/secrets/${encodeURIComponent(secretName)}`, {
        method: 'PUT',
        body: { value },
      });
      setName('');
      setData((previous) => {
        const rest = (previous?.secrets ?? []).filter((item) => item.name !== result.secret.name);
        return {
          available: previous?.available ?? true,
          secrets: [...rest, result.secret].sort((a, b) => a.name.localeCompare(b.name)),
        };
      });
      toast.success(
        result.created
          ? `已创建密钥“${secretName}”，密钥值不会再次显示。`
          : `已轮换密钥“${secretName}”。请重新部署引用它的 Compose 栈，使新值在部署时注入生效。`,
        result.created ? '密钥已创建' : '密钥已轮换',
      );
      refetchSecrets();
    } catch (err) {
      setFormError(errorMessage(err));
      refetchSecrets();
    } finally {
      // The secret value never stays in component state after a submit attempt, successful or not.
      setValue('');
      savingRef.current = false;
      setSaving(false);
    }
  };

  const openDelete = (target: SecretMetadata) => {
    setDeleteTarget(target);
    setDeleteError(null);
    setDeleteStacks([]);
  };

  const closeDelete = () => {
    if (deleteBusyRef.current) return;
    setDeleteTarget(null);
    setDeleteError(null);
    setDeleteStacks([]);
  };

  const confirmDelete = async () => {
    const target = deleteTarget;
    if (!target || deleteBusyRef.current) return;
    deleteBusyRef.current = true;
    setDeleteBusy(true);
    setDeleteError(null);
    setDeleteStacks([]);
    try {
      await api<SecretDeleteResult>(`/admin/secrets/${encodeURIComponent(target.name)}`, { method: 'DELETE' });
      setDeleteTarget(null);
      setDeleteError(null);
      setDeleteStacks([]);
      setData((previous) => (
        previous ? { ...previous, secrets: previous.secrets.filter((item) => item.name !== target.name) } : previous
      ));
      if (name.trim() === target.name) {
        setName('');
        setValue('');
        setFormError(null);
      }
      toast.success(`已删除密钥“${target.name}”。引用它的 Compose 栈在重新创建同名密钥前将无法部署。`, '密钥已删除');
      refetchSecrets();
      refetchStacks();
    } catch (err) {
      if (err instanceof ApiRequestError && err.code === 'SECRET_IN_USE') {
        const details = err.details as { stacks?: unknown } | undefined;
        const stacks = Array.isArray(details?.stacks)
          ? details.stacks.filter((item): item is string => typeof item === 'string')
          : [];
        setDeleteStacks(stacks);
        refetchStacks();
      }
      setDeleteError(errorMessage(err));
      toast.error(errorMessage(err), '删除密钥失败');
    } finally {
      deleteBusyRef.current = false;
      setDeleteBusy(false);
    }
  };

  if (!admin) {
    return (
      <div className="page secrets-page">
        <PageHeader
          eyebrow={<><ShieldAlert size={13} /> ACCESS DENIED · ADMIN ONLY</>}
          title="密钥库"
          description="管理 Compose 栈引用的加密密钥。"
        />
        <div className="card secrets-denied">
          <EmptyState
            icon={ShieldAlert}
            title="403 · 需要管理员权限"
            description="密钥库仅对管理员开放。当前账号无权查看密钥名称或元数据，也无法创建、轮换或删除密钥。如需管理 Compose 密钥，请联系管理员。"
            action={<Link to="/" className="btn btn-secondary"><LockKeyhole size={15} /> 返回网络概览</Link>}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="page secrets-page">
      <PageHeader
        eyebrow={<><LockKeyhole size={13} /> SECRETS VAULT · ENCRYPTED AT REST</>}
        title="密钥库"
        description="集中管理 Compose 栈引用的敏感值（数据库密码、API 令牌等）。密钥值使用 VANTAGE_DATA_KEY 加密后独立存储，创建后只写不读——界面与后续 API 都不会返回明文。"
        actions={
          <button type="button" className="btn btn-secondary" onClick={refreshAll} disabled={refreshing || (loading && !data)}>
            <RefreshCw size={15} className={refreshing ? 'spin' : undefined} /> 刷新
          </button>
        }
      />

      {loading && !data && <LoadingState label="正在读取密钥库…" rows={3} />}
      {error && !data && <ErrorState message={error} onRetry={refetchSecrets} />}

      {data && (
        <>
          {error && (
            <Notice tone="warning" compact title="刷新密钥库失败">
              {error} 当前显示的是上次读取的数据，可稍后点击“刷新”重试。
            </Notice>
          )}

          {!data.available && (
            <Notice tone="warning" title="密钥库尚未启用">
              未检测到有效的 <code>VANTAGE_DATA_KEY</code>。请在服务端环境变量中配置高强度的数据加密密钥并重启 Vantage 服务；完成配置前无法创建、轮换或解析 Compose 密钥，已有密文也不会在错误密钥下被解密。
            </Notice>
          )}

          <div className="secrets-guide">
            <Notice tone="info" compact title="引用语法与生效方式">
              <p>
                仅支持在 Compose 的 <code>environment</code> 值中使用 <code>{'${SECRET:name}'}</code> 引用密钥，例如 <code>{'POSTGRES_PASSWORD: ${SECRET:db_password}'}</code>。名称需以小写字母开头，仅含小写字母、数字、下划线，长度 2–64。
              </p>
              <p>
                Vantage 在部署或重新部署栈时于内存中解析引用并注入环境变量；栈的 YAML 与数据库中只保存 <code>{'${SECRET:name}'}</code> 引用，不保存密钥明文。轮换（更新）密钥值后，必须重新部署引用它的 Compose 栈，新值才会生效；正在运行的容器不会自动更新。
              </p>
              <SecretExample />
            </Notice>
          </div>

          <div className="secrets-layout">
            <section className="card secrets-form-card" ref={formCardRef} aria-labelledby="secret-form-title">
              <header className="secrets-card-head">
                <span className="secrets-card-icon" aria-hidden="true"><KeyRound size={18} /></span>
                <div>
                  <h2 id="secret-form-title">创建或轮换密钥</h2>
                  <p>同名密钥再次保存即轮换其值；旧值会被覆盖且无法恢复。</p>
                </div>
              </header>

              <form id="secret-form" className="form-stack secrets-form" onSubmit={(event) => void handleSave(event)} noValidate>
                <label className="field" htmlFor="secret-name">
                  <span className="field-label">
                    <span>密钥名称 <em>*</em></span>
                    <code className="user-field-key mono">name</code>
                  </span>
                  <input
                    ref={nameRef}
                    id="secret-name"
                    className="input mono"
                    type="text"
                    name="name"
                    value={name}
                    onChange={(event) => {
                      setName(event.target.value);
                      if (formError) setFormError(null);
                    }}
                    placeholder="例如 db_password"
                    maxLength={64}
                    autoComplete="off"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    disabled={saving || !available}
                    aria-describedby="secret-name-hint"
                  />
                  <span className="field-hint" id="secret-name-hint">
                    以小写字母开头，仅含小写字母、数字、下划线，长度 2–64。在 Compose 中写为 <code className="mono">{'${SECRET:' + (nameValid ? trimmedName : 'db_password') + '}'}</code>。
                  </span>
                </label>

                {rotating && (
                  <Notice tone="warning" compact>
                    名称“{trimmedName}”已存在，保存将轮换（覆盖）该密钥的现有值。轮换后需重新部署引用它的 Compose 栈才会生效，旧值无法找回。
                  </Notice>
                )}

                <label className="field" htmlFor="secret-value">
                  <span className="field-label">
                    <span>{rotating ? '新的密钥值' : '密钥值'} <em>*</em></span>
                    <code className="user-field-key mono">value · 只写</code>
                  </span>
                  <textarea
                    ref={valueRef}
                    id="secret-value"
                    className="input mono secrets-value-input"
                    name="secret-value"
                    value={value}
                    onChange={(event) => {
                      setValue(event.target.value);
                      if (formError) setFormError(null);
                    }}
                    placeholder={'输入密钥值，或粘贴多行 PEM 证书/私钥；保存后不再显示'}
                    rows={5}
                    wrap="off"
                    maxLength={SECRET_VALUE_MAX}
                    autoComplete="off"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    disabled={saving || !available}
                    aria-describedby="secret-value-hint"
                  />
                  <span className="field-hint" id="secret-value-hint">
                    长度 1–{SECRET_VALUE_MAX} 个字符，支持空格、制表符与多行 PEM 换行，保留首尾空白/末尾换行；不支持 NUL 等控制字符。输入时仅在当前表单可见；提交完成后立即清除，界面、日志与后续 API 均不会回显。
                  </span>
                </label>

                {formError && <Notice tone="danger" compact title="保存密钥失败">{formError}</Notice>}

                <div className="secrets-form-actions">
                  <button type="submit" className="btn btn-primary" disabled={saving || !available}>
                    {saving ? <Spinner size={15} /> : rotating ? <RotateCcw size={15} /> : <KeyRound size={15} />}
                    {saving ? '正在保存…' : '保存密钥'}
                  </button>
                  {(name || value) && !saving && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => {
                        setName('');
                        setValue('');
                        setFormError(null);
                      }}
                    >
                      清空表单
                    </button>
                  )}
                </div>
              </form>
            </section>

            <section className="card secrets-list-card" aria-labelledby="secret-list-title">
              <header className="secrets-list-head">
                <div className="secrets-list-title">
                  <span className="secrets-card-icon" aria-hidden="true"><LockKeyhole size={18} /></span>
                  <div>
                    <h2 id="secret-list-title">已保存的密钥</h2>
                    <p>仅显示名称与元数据；密钥值从不离开服务端加密存储。</p>
                  </div>
                </div>
                <span className="table-count">{secrets.length} 个密钥</span>
              </header>

              {secrets.length === 0 ? (
                <div className="secrets-empty">
                  <EmptyState
                    icon={LockKeyhole}
                    title="密钥库为空"
                    description="保存第一个密钥后，即可在 Compose YAML 的 environment 值中通过 ${SECRET:名称} 引用它。"
                  />
                </div>
              ) : (
                <div className="secrets-list">
                  {secrets.map((item) => {
                    const usedBy = usageByName.get(item.name) ?? [];
                    return (
                      <article key={item.name} className="secret-row" data-secret={item.name}>
                        <div className="secret-row-main">
                          <div className="secret-row-top">
                            <code className="mono secret-name">{item.name}</code>
                            {data.available && stacksReady && (
                              usedBy.length > 0
                                ? <Badge tone="info">{usedBy.length} 个栈引用</Badge>
                                : <Badge tone="neutral">未被引用</Badge>
                            )}
                          </div>
                          <dl className="secret-meta">
                            <div>
                              <dt>创建</dt>
                              <dd>
                                <time dateTime={new Date(item.createdAt).toISOString()} title={formatDateTime(item.createdAt, true)}>{formatDateTime(item.createdAt)}</time>
                                <span className="secret-actor">操作人 {item.createdBy !== null ? `#${item.createdBy}` : '—'}</span>
                              </dd>
                            </div>
                            <div>
                              <dt>最近更新</dt>
                              <dd>
                                <time dateTime={new Date(item.updatedAt).toISOString()} title={formatDateTime(item.updatedAt, true)}>{formatDateTime(item.updatedAt)}</time>
                                <span className="secret-actor">操作人 {item.updatedBy !== null ? `#${item.updatedBy}` : '—'}</span>
                              </dd>
                            </div>
                          </dl>
                          {stacksReady && usedBy.length > 0 && (
                            <div className="secret-used-by">
                              <span>引用栈</span>
                              <div className="ctr-chips">
                                {usedBy.map((stackName) => (
                                  <code key={stackName} className="ctr-chip mono">{stackName}</code>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                        <div className="secret-actions">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => startRotate(item.name)}
                            disabled={!data.available}
                            aria-label={`轮换密钥 ${item.name}`}
                          >
                            <RotateCcw size={14} /> 轮换
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm secret-delete-btn"
                            onClick={() => openDelete(item)}
                            aria-label={`删除密钥 ${item.name}`}
                          >
                            <Trash2 size={14} /> 删除
                          </button>
                        </div>
                      </article>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        </>
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={closeDelete}
        title={deleteTarget ? `删除密钥 ${deleteTarget.name}？` : '删除密钥？'}
        description="删除后密钥密文与元数据会被立即移除且无法恢复；引用它的 Compose 栈在重新创建同名密钥前将无法部署。"
        confirmLabel="确认删除"
        cancelLabel="取消"
        tone="danger"
        busy={deleteBusy}
        onConfirm={() => void confirmDelete()}
      >
        {deleteTarget && (
          <div className="secret-delete-summary">
            <div className="secret-delete-target">
              <span>密钥名称</span>
              <code className="mono">{deleteTarget.name}</code>
            </div>
            <p>如果只是需要更换密钥值，请取消后使用“轮换”，无需删除。</p>
            {deleteStacks.length > 0 && (
              <div className="secret-delete-stacks">
                <span>仍在使用该密钥的 Compose 栈</span>
                <div className="ctr-chips">
                  {deleteStacks.map((stackName) => (
                    <code key={stackName} className="ctr-chip mono">{stackName}</code>
                  ))}
                </div>
              </div>
            )}
            {deleteError && <Notice tone="danger" compact title="无法删除密钥">{deleteError}</Notice>}
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}
