import { useRef, useState, type ChangeEvent } from 'react';
import { ImagePlus, Trash2 } from 'lucide-react';
import { cx, initials } from '../lib/format';
import '../styles/avatar.css';

export const AVATAR_MAX_BYTES = 2 * 1024 * 1024;
export const AVATAR_ACCEPT = 'image/png,image/jpeg,image/webp';

export type AvatarChange = { kind: 'set'; dataUrl: string } | { kind: 'remove' } | null;

export function avatarPreviewUrl(currentUrl: string | undefined, change: AvatarChange): string | undefined {
  if (change?.kind === 'set') return change.dataUrl;
  if (change?.kind === 'remove') return undefined;
  return currentUrl || undefined;
}

function mimeFromName(name: string): string {
  const ext = name.toLowerCase().split('.').pop() ?? '';
  if (ext === 'png') return 'image/png';
  if (ext === 'jpg' || ext === 'jpeg') return 'image/jpeg';
  if (ext === 'webp') return 'image/webp';
  return '';
}

/** Reads a local image as a strict data URL. The server re-validates magic bytes, size and dimensions. */
export async function readAvatarFile(file: File): Promise<string> {
  const mime = file.type.toLowerCase();
  const normalized = mime === 'image/png' || mime === 'image/jpeg' || mime === 'image/webp' ? mime : mimeFromName(file.name);
  if (!normalized) throw new Error('头像仅支持 PNG、JPEG 或 WebP 图片。');
  if (file.size <= 0) throw new Error('头像图片为空，请重新选择。');
  if (file.size > AVATAR_MAX_BYTES) throw new Error('头像图片不能超过 2 MB。');
  const raw = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') resolve(reader.result);
      else reject(new Error('读取图片失败，请重试。'));
    };
    reader.onerror = () => reject(new Error('读取图片失败，请重试。'));
    reader.readAsDataURL(file);
  });
  const comma = raw.indexOf(',');
  const base64 = comma >= 0 ? raw.slice(comma + 1) : raw;
  return `data:${normalized};base64,${base64}`;
}

/** Renders an uploaded avatar with automatic fallback to initials (never a broken image icon). */
export function AvatarBadge({ name, url, className }: { name: string; url?: string; className?: string }) {
  const [failedUrl, setFailedUrl] = useState<string | null>(null);
  const showImage = Boolean(url) && failedUrl !== url;
  return (
    <span className={cx(className, showImage && 'has-image')} aria-hidden="true">
      {showImage ? <img src={url} alt="" onError={() => setFailedUrl(url ?? null)} /> : initials(name || '?')}
    </span>
  );
}

interface AvatarPickerProps {
  name: string;
  currentUrl?: string;
  change: AvatarChange;
  onChange: (next: AvatarChange) => void;
  disabled?: boolean;
  small?: boolean;
}

export function AvatarPicker({ name, currentUrl, change, onChange, disabled = false, small = false }: AvatarPickerProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [failedUrl, setFailedUrl] = useState<string | null>(null);
  const preview = avatarPreviewUrl(currentUrl, change);
  const showImage = Boolean(preview) && failedUrl !== preview;
  const hasAnyAvatar = Boolean(preview) || change?.kind !== 'remove' && Boolean(currentUrl);

  const handleFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setError(null);
    try {
      const dataUrl = await readAvatarFile(file);
      setFailedUrl(null);
      onChange({ kind: 'set', dataUrl });
    } catch (err) {
      setError(err instanceof Error ? err.message : '读取图片失败，请重试。');
    }
  };

  const removeAvatar = () => {
    setError(null);
    setFailedUrl(null);
    onChange(currentUrl ? { kind: 'remove' } : null);
  };

  return (
    <div className="avatar-picker">
      <span className={cx('avatar-picker-preview', small && 'is-small', showImage && 'has-image')} aria-hidden="true">
        {showImage ? <img src={preview} alt="" onError={() => setFailedUrl(preview ?? null)} /> : initials(name || '?')}
      </span>
      <div className="avatar-picker-controls">
        <input
          ref={inputRef}
          className="avatar-picker-input"
          type="file"
          accept={AVATAR_ACCEPT}
          tabIndex={-1}
          aria-hidden="true"
          disabled={disabled}
          onChange={(event) => void handleFile(event)}
        />
        <div className="avatar-picker-buttons">
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => inputRef.current?.click()} disabled={disabled}>
            <ImagePlus size={14} aria-hidden="true" /> {showImage ? '更换头像' : '上传头像'}
          </button>
          {hasAnyAvatar && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={removeAvatar} disabled={disabled}>
              <Trash2 size={14} aria-hidden="true" /> 移除头像
            </button>
          )}
        </div>
        <span className="avatar-picker-hint">PNG / JPEG / WebP，不超过 2 MB，最大 4096×4096 像素。</span>
        {error && <span className="avatar-picker-error" role="alert">{error}</span>}
      </div>
    </div>
  );
}
