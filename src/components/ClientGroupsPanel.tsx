import { useEffect, useId, useState, type FormEvent } from 'react';
import { Eraser, Save, Tag } from 'lucide-react';
import { Badge, Notice, Spinner } from './ui';
import { api, errorMessage } from '../api';
import { useToast } from '../context/ToastContext';
import { cx } from '../lib/format';
import type { ClientMetadata, ClientMetadataSaveResponse } from '../../shared/types';

const GROUP_MAX = 32;
const NOTE_MAX = 200;

function runeLength(value: string): number {
  return Array.from(value).length;
}

// Note/group are single-line labels in storage; pasted line breaks become spaces before saving.
function cleanText(value: string): string {
  return value.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();
}

export function ClientGroupsPanel({
  clientId,
  metadata,
  groups,
  editable,
  onSaved,
}: {
  clientId: string;
  metadata: ClientMetadata | undefined;
  groups: string[];
  editable: boolean;
  onSaved: (clientId: string, item: ClientMetadata | null) => void;
}) {
  const toast = useToast();
  const groupListId = useId();
  const savedGroup = metadata?.group ?? '';
  const savedNote = metadata?.note ?? '';
  const [group, setGroup] = useState(savedGroup);
  const [note, setNote] = useState(savedNote);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState<'save' | 'clear' | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!dirty) {
      setGroup(savedGroup);
      setNote(savedNote);
    }
  }, [savedGroup, savedNote, dirty]);

  const hasSaved = savedGroup !== '' || savedNote !== '';
  const changed = group !== savedGroup || note !== savedNote;
  const groupCount = runeLength(group);
  const noteCount = runeLength(note);

  if (!editable) {
    return (
      <section className="detail-section client-groups-section">
        <div className="detail-section-head">
          <h4>分组与备注</h4>
          <span>只读</span>
        </div>
        <dl className="detail-list">
          <div>
            <dt>分组</dt>
            <dd>
              {savedGroup ? (
                <Badge tone="violet" className="client-group-badge">
                  <Tag size={11} aria-hidden="true" />
                  <span>{savedGroup}</span>
                </Badge>
              ) : (
                '未分组'
              )}
            </dd>
          </div>
          <div>
            <dt>备注</dt>
            <dd>{savedNote || '暂无备注'}</dd>
          </div>
        </dl>
      </section>
    );
  }

  const updateGroup = (value: string) => {
    setGroup(value);
    setDirty(true);
    if (error) setError(null);
  };

  const updateNote = (value: string) => {
    setNote(value);
    setDirty(true);
    if (error) setError(null);
  };

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || !changed) return;
    const nextGroup = cleanText(group);
    const nextNote = cleanText(note);
    if (runeLength(nextGroup) > GROUP_MAX) {
      setError(`分组名称不能超过 ${GROUP_MAX} 个字符。`);
      return;
    }
    if (runeLength(nextNote) > NOTE_MAX) {
      setError(`备注不能超过 ${NOTE_MAX} 个字符。`);
      return;
    }
    setBusy('save');
    setError(null);
    try {
      const result = await api<ClientMetadataSaveResponse>(`/clients/metadata/${encodeURIComponent(clientId)}`, {
        method: 'PUT',
        body: { group: nextGroup, note: nextNote },
      });
      if (result.item) {
        onSaved(clientId, result.item);
        setGroup(result.item.group);
        setNote(result.item.note);
        toast.success('分组与备注已保存。');
      } else {
        onSaved(clientId, null);
        setGroup('');
        setNote('');
        toast.success('分组与备注已清除。');
      }
      setDirty(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const handleClear = async () => {
    if (busy) return;
    if (!hasSaved) {
      setGroup('');
      setNote('');
      setDirty(false);
      setError(null);
      return;
    }
    setBusy('clear');
    setError(null);
    try {
      await api<ClientMetadataSaveResponse>(`/clients/metadata/${encodeURIComponent(clientId)}`, { method: 'DELETE' });
      onSaved(clientId, null);
      setGroup('');
      setNote('');
      setDirty(false);
      toast.success('分组与备注已清除。');
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <section className="detail-section client-groups-section">
      <div className="detail-section-head">
        <h4>分组与备注</h4>
        {metadata && metadata.updatedAt > 0 && <span>已保存</span>}
      </div>
      <form className="client-metadata-form" onSubmit={(event) => void handleSave(event)}>
        <label className="field">
          <span className="field-label client-metadata-label">
            <span>分组</span>
            <span className={cx('client-metadata-count', groupCount > GROUP_MAX && 'is-over')}>{groupCount}/{GROUP_MAX}</span>
          </span>
          <input
            className="input"
            value={group}
            onChange={(event) => updateGroup(event.target.value)}
            placeholder="例如 办公设备"
            list={groupListId}
            disabled={Boolean(busy)}
            spellCheck={false}
            autoComplete="off"
          />
          <datalist id={groupListId}>
            {groups.map((value) => <option key={value} value={value} />)}
          </datalist>
        </label>
        <label className="field">
          <span className="field-label client-metadata-label">
            <span>备注</span>
            <span className={cx('client-metadata-count', noteCount > NOTE_MAX && 'is-over')}>{noteCount}/{NOTE_MAX}</span>
          </span>
          <textarea
            className="textarea client-metadata-note"
            value={note}
            onChange={(event) => updateNote(event.target.value)}
            placeholder="仅保存在本机"
            rows={3}
            disabled={Boolean(busy)}
          />
        </label>
        {error && <Notice tone="danger" compact>{error}</Notice>}
        <div className="client-metadata-actions">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void handleClear()}
            disabled={Boolean(busy) || (!hasSaved && !changed)}
          >
            {busy === 'clear' ? <Spinner size={14} /> : <Eraser size={14} aria-hidden="true" />}
            清除
          </button>
          <button type="submit" className="btn btn-primary btn-sm" disabled={Boolean(busy) || !changed}>
            {busy === 'save' ? <Spinner size={14} /> : <Save size={14} aria-hidden="true" />}
            保存
          </button>
        </div>
      </form>
    </section>
  );
}
