import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import { AlertCircle, CheckCircle2, LockKeyhole, Upload } from 'lucide-react';
import { api, errorMessage } from '../api';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { Modal, Notice, Spinner } from './ui';
import '../styles/dhcp-import.css';

interface DhcpImportPool {
  id: string;
  networkName: string;
  subnet: string;
  rangeStart: string;
  rangeEnd: string;
}

interface ImportPreviewRow {
  row: number;
  hostname: string;
  ip: string;
  mac: string;
  ok: boolean;
  error?: string;
}

interface ImportPreviewResponse {
  rows: ImportPreviewRow[];
  validCount: number;
  errorCount: number;
}

export interface DhcpImportDialogProps {
  pools: DhcpImportPool[];
  initialPoolId?: string;
  onClose: () => void;
  onStaged: (change: any) => void;
}

const MAX_CSV_BYTES = 256 * 1024;

export function DhcpImportDialog({ pools, initialPoolId, onClose, onStaged }: DhcpImportDialogProps) {
  const changes = useChanges();
  const toast = useToast();
  const [poolId, setPoolId] = useState(() => {
    const preferred = pools.find((pool) => pool.id === initialPoolId);
    return preferred?.id ?? pools[0]?.id ?? '';
  });
  const [csv, setCsv] = useState('');
  const [fileName, setFileName] = useState('');
  const [validating, setValidating] = useState(false);
  const [staging, setStaging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<ImportPreviewResponse | null>(null);
  const [validatedKey, setValidatedKey] = useState<string | null>(null);
  const seqRef = useRef(0);
  const fileRef = useRef<HTMLInputElement>(null);
  const stagingRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      seqRef.current += 1;
    };
  }, []);

  const busy = validating || staging;
  const selectedPool = pools.find((pool) => pool.id === poolId) ?? pools[0];
  const currentKey = selectedPool ? `${selectedPool.id}\u0000${csv}` : '';
  const freshPreview = preview !== null && validatedKey === currentKey && !validating ? preview : null;
  const errorRows = freshPreview ? freshPreview.rows.filter((row) => !row.ok) : [];
  const canStage = Boolean(
    selectedPool
      && freshPreview
      && freshPreview.validCount > 0
      && freshPreview.errorCount === 0
      && !validating
      && !staging,
  );

  const resetValidation = () => {
    seqRef.current += 1;
    setValidating(false);
    setPreview(null);
    setValidatedKey(null);
    setError(null);
  };

  const handlePoolChange = (event: ChangeEvent<HTMLSelectElement>) => {
    setPoolId(event.target.value);
    resetValidation();
  };

  const handleCsvChange = (event: ChangeEvent<HTMLTextAreaElement>) => {
    setCsv(event.target.value);
    setFileName('');
    resetValidation();
  };

  const handleFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    resetValidation();
    if (file.size > MAX_CSV_BYTES) {
      setFileName('');
      setError('CSV 文件不能超过 256 KiB。');
      return;
    }
    const seq = seqRef.current;
    try {
      const text = await file.text();
      if (seq !== seqRef.current) return;
      setCsv(text);
      setFileName(file.name);
    } catch {
      if (seq !== seqRef.current) return;
      setError('读取文件失败，请重试或直接粘贴 CSV 内容。');
    }
  };

  const handleValidate = async () => {
    if (!selectedPool || validating || staging) return;
    if (csv.trim() === '') {
      resetValidation();
      setError('请提供 CSV 内容');
      return;
    }
    const pool = selectedPool;
    const key = `${pool.id}\u0000${csv}`;
    const seq = seqRef.current + 1;
    seqRef.current = seq;
    setValidating(true);
    setPreview(null);
    setValidatedKey(null);
    setError(null);
    try {
      const result = await api<ImportPreviewResponse>('/dhcp/reservations/import/validate', {
        method: 'POST',
        body: { networkName: pool.networkName, subnet: pool.subnet, csv },
      });
      if (seq !== seqRef.current) return;
      setPreview(result);
      setValidatedKey(key);
    } catch (err) {
      if (seq !== seqRef.current) return;
      setPreview(null);
      setValidatedKey(null);
      setError(errorMessage(err));
    } finally {
      if (seq === seqRef.current) setValidating(false);
    }
  };

  const handleStage = async (event?: FormEvent) => {
    event?.preventDefault();
    if (!selectedPool || !canStage || !freshPreview || stagingRef.current) return;
    if (freshPreview.validCount <= 0 || freshPreview.errorCount > 0) return;
    stagingRef.current = true;
    setStaging(true);
    setError(null);
    try {
      const input = {
        type: 'dhcp.reservation.import',
        payload: { networkName: selectedPool.networkName, subnet: selectedPool.subnet, csv },
      };
      // The shared ChangeInput union is updated when the page wires this dialog.
      const change = await changes.stage(input as unknown as Parameters<typeof changes.stage>[0]);
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      onStaged(change);
      onClose();
    } catch (err) {
      if (mountedRef.current) setError(errorMessage(err));
    } finally {
      stagingRef.current = false;
      if (mountedRef.current) setStaging(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      closeDisabled={staging}
      title="批量导入静态地址分配"
      subtitle="粘贴或上传 CSV，校验通过后加入变更队列。"
      icon={<LockKeyhole size={20} aria-hidden="true" />}
      size="md"
      footer={
        <div className="dhcp-import-footer">
          <button type="button" className="btn btn-secondary" onClick={onClose} disabled={busy}>取消</button>
          <div className="dhcp-import-footer-right">
            <button type="button" className="btn btn-secondary" onClick={() => void handleValidate()} disabled={busy || !selectedPool}>
              {validating ? <Spinner size={15} /> : <CheckCircle2 size={15} aria-hidden="true" />}
              {validating ? '校验中…' : '校验'}
            </button>
            <button type="submit" form="dhcp-import-form" className="btn btn-primary" disabled={!canStage}>
              {staging ? <Spinner size={15} /> : <Upload size={15} aria-hidden="true" />}
              {staging ? '正在暂存…' : '加入变更队列'}
            </button>
          </div>
        </div>
      }
    >
      <form id="dhcp-import-form" className="form-stack dhcp-import-form" onSubmit={(event) => void handleStage(event)} noValidate>
        <label className="field">
          <span className="field-label">目标地址池 <em>*</em></span>
          <select className="select" value={selectedPool?.id ?? ''} onChange={handlePoolChange} disabled={busy || pools.length === 0}>
            {pools.length === 0 && <option value="">没有可用的 DHCP 地址池</option>}
            {pools.map((pool) => (
              <option key={pool.id} value={pool.id}>
                {pool.networkName} · {pool.subnet} · {pool.rangeStart}–{pool.rangeEnd}
              </option>
            ))}
          </select>
        </label>

        <div className="field">
          <div className="dhcp-import-label-row">
            <label className="field-label" htmlFor="dhcp-import-csv">CSV 内容 <em>*</em></label>
            <div className="dhcp-import-file-row">
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => fileRef.current?.click()}
                disabled={busy}
              >
                <Upload size={13} aria-hidden="true" />
                选择文件
              </button>
              <span className="dhcp-import-file-name" title={fileName || undefined}>
                {fileName || '支持 .csv / .txt'}
              </span>
              <input
                ref={fileRef}
                className="sr-only"
                type="file"
                accept=".csv,.txt,text/csv,text/plain"
                tabIndex={-1}
                aria-hidden="true"
                disabled={busy}
                onChange={(event) => void handleFile(event)}
              />
            </div>
          </div>
          <textarea
            id="dhcp-import-csv"
            className="textarea mono dhcp-import-textarea"
            value={csv}
            onChange={handleCsvChange}
            placeholder={'hostname,ip,mac\nnas-a,10.10.10.51,A8:60:B6:1C:4E:51'}
            rows={8}
            spellCheck={false}
            autoCapitalize="none"
            autoComplete="off"
            disabled={busy}
            data-autofocus
          />
          <span className="field-hint">逗号或制表符分隔，可选表头；# 开头的行忽略；最多 500 行、256 KiB。</span>
        </div>

        {error && <Notice tone="danger" compact>{error}</Notice>}

        {freshPreview && (
          <div className="dhcp-import-result" aria-live="polite">
            <div className={`dhcp-import-summary ${freshPreview.errorCount > 0 ? 'is-error' : 'is-ok'}`}>
              {freshPreview.errorCount > 0
                ? <AlertCircle size={15} aria-hidden="true" />
                : <CheckCircle2 size={15} aria-hidden="true" />}
              <span>
                {freshPreview.errorCount > 0
                  ? `校验未通过：${freshPreview.errorCount} 行有错误${freshPreview.validCount > 0 ? `，${freshPreview.validCount} 行可导入` : ''}。`
                  : `校验通过：${freshPreview.validCount} 条可导入。`}
              </span>
            </div>
            {errorRows.length > 0 && (
              <ul className="dhcp-import-error-list">
                {errorRows.map((row) => (
                  <li key={row.row}>
                    <span className="dhcp-import-row-no">第 {row.row} 行</span>
                    <div className="dhcp-import-error-copy">
                      <span className="mono dhcp-import-error-values">
                        {[row.hostname, row.ip, row.mac].map((value) => value || '—').join(' · ')}
                      </span>
                      <strong>{row.error || '校验失败'}</strong>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </form>
    </Modal>
  );
}
