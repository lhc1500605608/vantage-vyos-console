import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Moon, Palette, RefreshCw, RotateCcw, Sun, Upload, X } from 'lucide-react';
import { useAppearance } from '../context/AppearanceContext';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { errorMessage } from '../api';
import { cx } from '../lib/format';
import {
  APPEARANCE_BLUR_MAX,
  APPEARANCE_OVERLAY_MAX,
  APPEARANCE_PANEL_BLUR_MAX,
  APPEARANCE_PANEL_OPACITY_MAX,
  APPEARANCE_PANEL_OPACITY_MIN,
  APPEARANCE_PRESETS,
  APPEARANCE_THEMES,
  DEFAULT_APPEARANCE,
  MAX_APPEARANCE_IMAGE_BYTES,
  appearanceUpdate,
  isAppearanceAssetURL,
  isAppearanceImageURL,
  isHttpImageURL,
  normalizeHexColor,
  sanitizeAppearance,
} from '../lib/appearance';
import type { AppearanceUpdate } from '../../shared/types';
import { Segmented, Spinner, Switch } from './ui';

type Theme = 'light' | 'dark';

interface AppearanceDialogProps {
  theme: Theme;
  onThemeChange: (theme: Theme) => void;
  onClose: () => void;
}

const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/webp'];

function ImageSlotControl({
  idPrefix,
  label,
  value,
  onChange,
  disabled,
  onUpload,
}: {
  idPrefix: string;
  label: string;
  value: string | null;
  onChange: (next: string | null) => void;
  disabled: boolean;
  onUpload: (file: File) => Promise<string>;
}) {
  const [urlText, setUrlText] = useState(() => (value && isHttpImageURL(value) ? value : ''));
  const [error, setError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [previewFailed, setPreviewFailed] = useState(false);
  const [previewTick, setPreviewTick] = useState(0);
  const fileRef = useRef<HTMLInputElement>(null);
  const inputId = `${idPrefix}-url`;
  const rawPreview = value && isAppearanceImageURL(value) ? value : null;
  const isExternalUrl = Boolean(rawPreview && isHttpImageURL(rawPreview));
  const preview = (() => {
    if (!rawPreview) return null;
    if (!isExternalUrl || previewTick === 0) return rawPreview;
    try {
      const parsed = new URL(rawPreview);
      parsed.searchParams.set('_v', `${Date.now().toString(36)}-${previewTick}`);
      return parsed.toString();
    } catch {
      return rawPreview;
    }
  })();
  const isAsset = Boolean(value && isAppearanceAssetURL(value));
  const urlError = urlText.trim() !== '' && !isHttpImageURL(urlText.trim()) ? '仅支持 http/https 图片地址。' : null;
  const visibleError = urlError ?? error;
  const blocked = disabled || uploading;

  useEffect(() => {
    setUrlText(value && !isAppearanceAssetURL(value) ? value : '');
    setPreviewFailed(false);
    setError(null);
  }, [value]);

  const handleUrlChange = (next: string) => {
    setUrlText(next);
    setError(null);
    const trimmed = next.trim();
    onChange(trimmed === '' ? null : trimmed);
  };

  const handleFile = async (file: File | undefined) => {
    if (!file || blocked) return;
    setError(null);
    if (file.size === 0) {
      setError('图片内容为空，请重新选择。');
      return;
    }
    if (file.size > MAX_APPEARANCE_IMAGE_BYTES) {
      setError('图片不能超过 5 MB。');
      return;
    }
    if (file.type && !IMAGE_TYPES.includes(file.type)) {
      setError('仅支持 PNG、JPEG 或 WebP 图片。');
      return;
    }
    setUploading(true);
    try {
      const url = await onUpload(file);
      if (!isAppearanceAssetURL(url)) throw new Error('上传响应无效。');
      setUrlText('');
      setError(null);
      onChange(url);
    } catch (uploadError) {
      setError(errorMessage(uploadError));
    } finally {
      setUploading(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  return (
    <div className="appearance-field">
      <label className="appearance-label" htmlFor={inputId}>{label}</label>
      {preview && (
        <div className="appearance-preview">
          {previewFailed ? (
            <span className="appearance-preview-failed">图片无法加载，请检查地址。</span>
          ) : (
            <img src={preview} alt={`${label}预览`} onError={() => setPreviewFailed(true)} />
          )}
          {isAsset && !previewFailed && <span className="appearance-preview-tag">本地图片</span>}
        </div>
      )}
      <div className="appearance-url-row">
        <input
          id={inputId}
          className="input appearance-url-input"
          type="url"
          inputMode="url"
          value={urlText}
          onChange={(event) => handleUrlChange(event.target.value)}
          placeholder={isAsset ? '输入图片链接可替换本地图片' : 'https://example.com/background.jpg'}
          disabled={blocked}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={Boolean(visibleError)}
        />
        <button
          type="button"
          className="btn btn-secondary btn-sm appearance-upload-button"
          onClick={() => fileRef.current?.click()}
          disabled={blocked}
        >
          {uploading ? <Spinner size={14} /> : <Upload size={14} aria-hidden="true" />}
          {uploading ? '正在上传…' : '上传本地图片'}
        </button>
        {isExternalUrl && (
          <button
            type="button"
            className="btn btn-secondary btn-sm appearance-refresh-button"
            onClick={() => {
              setPreviewFailed(false);
              setPreviewTick((tick) => tick + 1);
              window.dispatchEvent(new CustomEvent('vantage:backdrop-refresh'));
            }}
            disabled={uploading}
            title="重新拉取随机背景图"
          >
            <RefreshCw size={13} aria-hidden="true" />
            换一张
          </button>
        )}
        {value && (
          <button
            type="button"
            className="btn btn-ghost btn-sm appearance-clear-button"
            onClick={() => {
              setUrlText('');
              setError(null);
              onChange(null);
            }}
            disabled={blocked}
          >
            清除
          </button>
        )}
        <input
          ref={fileRef}
          className="sr-only"
          type="file"
          accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp"
          tabIndex={-1}
          aria-hidden="true"
          disabled={blocked}
          onChange={(event) => void handleFile(event.target.files?.[0])}
        />
      </div>
      {visibleError && <p className="appearance-error" role="alert">{visibleError}</p>}
    </div>
  );
}

/**
 * Admin-only appearance editor rendered in a portal. It previews the draft live
 * through the appearance context and clears the preview on close without saving.
 */
export function AppearanceDialog({ theme, onThemeChange, onClose }: AppearanceDialogProps) {
  const { config, serverAvailable, save, uploadImage, setPreview } = useAppearance();
  const { user } = useAuth();
  const toast = useToast();
  const uid = useId().replace(/:/g, '');
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const savingRef = useRef(false);

  const [draft, setDraft] = useState<AppearanceUpdate>(() => appearanceUpdate(config));
  const [hexText, setHexText] = useState(() => config.primaryColor ?? '');
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  savingRef.current = saving;

  const canEdit = user?.role === 'admin' && serverAvailable;
  const hexValid = hexText.trim() === '' || normalizeHexColor(hexText) !== null;
  const imagesValid =
    (draft.loginWallpaper === null || isAppearanceImageURL(draft.loginWallpaper)) &&
    (draft.pageBackground === null || isAppearanceImageURL(draft.pageBackground));
  const draftValid = hexValid && imagesValid;

  const close = useCallback(() => {
    if (savingRef.current) return;
    setPreview(null);
    onClose();
  }, [onClose, setPreview]);
  const closeRef = useRef(close);
  closeRef.current = close;

  const updateDraft = useCallback((patch: Partial<AppearanceUpdate>) => {
    setDraft((previous) => ({ ...previous, ...patch }));
    setSaveError(null);
  }, []);

  useEffect(() => {
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const timer = window.setTimeout(() => closeButtonRef.current?.focus({ preventScroll: true }), 30);
    return () => {
      window.clearTimeout(timer);
      document.body.style.overflow = previousOverflow;
      setPreview(null);
    };
  }, [setPreview]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        closeRef.current();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    setPreview(sanitizeAppearance(draft));
  }, [draft, setPreview]);

  const handleHexText = (next: string) => {
    setHexText(next);
    setSaveError(null);
    if (next.trim() === '') {
      updateDraft({ primaryColor: null });
      return;
    }
    const normalized = normalizeHexColor(next);
    if (normalized) updateDraft({ primaryColor: normalized });
  };

  const pickColor = (color: string) => {
    const normalized = normalizeHexColor(color);
    if (!normalized) return;
    setHexText(normalized);
    setSaveError(null);
    updateDraft({ primaryColor: normalized });
  };

  const resetDraft = () => {
    setDraft({ ...DEFAULT_APPEARANCE });
    setHexText('');
    setSaveError(null);
  };

  const handleSave = async () => {
    if (!canEdit || savingRef.current || !draftValid) return;
    const color = hexText.trim() === '' ? null : normalizeHexColor(hexText);
    if (hexText.trim() !== '' && !color) return;
    setSaving(true);
    setSaveError(null);
    try {
      await save({ ...appearanceUpdate(draft), primaryColor: color });
      toast.success('外观设置已保存。');
      onClose();
    } catch (error) {
      setSaveError(errorMessage(error));
    } finally {
      setSaving(false);
    }
  };

  return createPortal(
    <div
      className="appearance-modal-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) closeRef.current();
      }}
    >
      <div className="appearance-dialog" role="dialog" aria-modal="true" aria-labelledby={`${uid}-title`}>
        <div className="appearance-dialog-head">
          <span className="appearance-dialog-icon" aria-hidden="true"><Palette size={18} /></span>
          <h2 id={`${uid}-title`}>外观设置</h2>
          <button
            ref={closeButtonRef}
            type="button"
            className="modal-close appearance-dialog-close"
            onClick={() => closeRef.current()}
            aria-label="关闭外观设置"
            disabled={saving}
          >
            <X size={18} />
          </button>
        </div>

        <div className="appearance-dialog-body">
          {!canEdit && (
            <p className="appearance-readonly-note" role="status">
              {serverAvailable ? '仅管理员可修改外观设置。' : '当前服务不支持保存外观设置。'}
            </p>
          )}

          <section className="appearance-section" aria-labelledby={`${uid}-mode`}>
            <div className="appearance-section-title" id={`${uid}-mode`}>显示模式</div>
            <Segmented
              ariaLabel="显示模式"
              value={theme}
              onChange={onThemeChange}
              options={[
                { value: 'light', label: '浅色', icon: Sun },
                { value: 'dark', label: '深色', icon: Moon },
              ]}
            />
          </section>

          <section className="appearance-section" aria-labelledby={`${uid}-theme-style`}>
            <div className="appearance-section-title" id={`${uid}-theme-style`}>主题风格</div>
            <p className="appearance-hint">切换整套界面造型（图标线条与徽章、面板框线、顶栏/侧栏风格与推荐质感），可继续微调下方质感与自定义主题色。</p>
            <div className="appearance-theme-grid" role="radiogroup" aria-label="主题风格">
              {APPEARANCE_THEMES.map((item) => {
                const active = draft.themeStyle === item.id;
                const preview = theme === 'dark' ? item.dark : item.light;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    className={cx('appearance-theme-card', `is-style-${item.id}`, active && 'is-active')}
                    onClick={() =>
                      updateDraft({
                        themeStyle: item.id,
                        surfaceStyle: item.surfaceStyle,
                        radiusStyle: item.radiusStyle,
                      })
                    }
                    disabled={!canEdit}
                  >
                    <span className="appearance-theme-preview" style={{ background: preview.bg, borderColor: preview.line }}>
                      <i className="atp-side" style={{ background: preview.sidebar, borderRightColor: preview.line }} />
                      <span className="atp-main">
                        <span className="atp-top">
                          <i className="atp-badge" style={{ background: preview.accent }} />
                          <i className="atp-bar" style={{ background: preview.accent }} />
                        </span>
                        <i className="atp-card" style={{ background: preview.surface, borderColor: preview.line }} />
                      </span>
                    </span>
                    <span className="appearance-theme-meta">
                      <strong>{item.name}</strong>
                      <em>{item.tagline}</em>
                    </span>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="appearance-section" aria-labelledby={`${uid}-color`}>
            <div className="appearance-section-title" id={`${uid}-color`}>主题色</div>
            <div className="appearance-color-row">
              <div className="appearance-swatches" role="group" aria-label="预设主题色">
                {APPEARANCE_PRESETS.map((preset) => {
                  const active = normalizeHexColor(hexText) === preset.color;
                  return (
                    <button
                      key={preset.color}
                      type="button"
                      className={cx('appearance-swatch', active && 'is-active')}
                      style={{ backgroundColor: preset.color }}
                      onClick={() => pickColor(preset.color)}
                      disabled={!canEdit}
                      aria-label={preset.name}
                      aria-pressed={active}
                      title={preset.name}
                    />
                  );
                })}
              </div>
              <input
                className="appearance-color-picker"
                type="color"
                value={normalizeHexColor(hexText) ?? config.primaryColor ?? '#3f6b5b'}
                onChange={(event) => pickColor(event.target.value)}
                disabled={!canEdit}
                aria-label="自定义主题色"
              />
              <input
                className="input appearance-hex-input"
                type="text"
                value={hexText}
                onChange={(event) => handleHexText(event.target.value)}
                placeholder="默认"
                maxLength={7}
                spellCheck={false}
                autoComplete="off"
                disabled={!canEdit}
                aria-label="主题色十六进制值"
                aria-invalid={!hexValid}
              />
              <button
                type="button"
                className="btn btn-ghost btn-xs appearance-color-reset"
                onClick={() => {
                  setHexText('');
                  setSaveError(null);
                  updateDraft({ primaryColor: null });
                }}
                disabled={!canEdit || (hexText.trim() === '' && draft.primaryColor === null)}
              >
                恢复默认色
              </button>
            </div>
            {!hexValid && <p className="appearance-error" role="alert">请输入 #RRGGBB 格式的颜色，例如 #3f6b5b。</p>}
          </section>

          <section className="appearance-section" aria-labelledby={`${uid}-panel`}>
            <div className="appearance-section-title" id={`${uid}-panel`}>面板与质感</div>
            <p className="appearance-hint">调节卡片、侧边栏、顶栏与弹窗的透明度、磨砂模糊、圆角与排版密度；拖动滑块可实时预览。</p>
            <div className="appearance-range-row">
              <label className="appearance-label" htmlFor={`${uid}-panel-opacity`}>面板不透明度</label>
              <input
                id={`${uid}-panel-opacity`}
                className="appearance-range"
                type="range"
                min={APPEARANCE_PANEL_OPACITY_MIN}
                max={APPEARANCE_PANEL_OPACITY_MAX}
                step={1}
                value={draft.panelOpacity}
                onChange={(event) => updateDraft({ panelOpacity: Number(event.target.value) })}
                disabled={!canEdit}
              />
              <output className="appearance-range-value" htmlFor={`${uid}-panel-opacity`}>{draft.panelOpacity}%</output>
            </div>
            <div className="appearance-range-row">
              <label className="appearance-label" htmlFor={`${uid}-panel-blur`}>面板磨砂模糊</label>
              <input
                id={`${uid}-panel-blur`}
                className="appearance-range"
                type="range"
                min={0}
                max={APPEARANCE_PANEL_BLUR_MAX}
                step={1}
                value={draft.panelBlurPx}
                onChange={(event) => updateDraft({ panelBlurPx: Number(event.target.value) })}
                disabled={!canEdit || draft.panelOpacity >= 100}
              />
              <output className="appearance-range-value" htmlFor={`${uid}-panel-blur`}>{draft.panelBlurPx} px</output>
            </div>
            <div className="appearance-option-grid">
              <div className="appearance-option-item">
                <span className="appearance-label">圆角风格</span>
                <Segmented
                  ariaLabel="圆角风格"
                  value={draft.radiusStyle}
                  onChange={(value) => { if (canEdit) updateDraft({ radiusStyle: value }); }}
                  options={[
                    { value: 'sharp', label: '锐利' },
                    { value: 'default', label: '标准' },
                    { value: 'soft', label: '柔和' },
                  ]}
                  className="segmented-sm"
                />
              </div>
              <div className="appearance-option-item">
                <span className="appearance-label">信息密度</span>
                <Segmented
                  ariaLabel="信息密度"
                  value={draft.density}
                  onChange={(value) => { if (canEdit) updateDraft({ density: value }); }}
                  options={[
                    { value: 'compact', label: '紧凑' },
                    { value: 'comfortable', label: '标准' },
                  ]}
                  className="segmented-sm"
                />
              </div>
              <div className="appearance-option-item appearance-option-span">
                <span className="appearance-label">面板质感</span>
                <Segmented
                  ariaLabel="面板质感"
                  value={draft.surfaceStyle}
                  onChange={(value) => { if (canEdit) updateDraft({ surfaceStyle: value }); }}
                  options={[
                    { value: 'flat', label: '极简扁平' },
                    { value: 'crisp', label: '精致仪表' },
                    { value: 'elevated', label: '通透浮雕' },
                  ]}
                  className="segmented-sm"
                />
              </div>
            </div>
          </section>

          <section className="appearance-section" aria-labelledby={`${uid}-images`}>
            <div className="appearance-section-title" id={`${uid}-images`}>背景图片</div>
            <p className="appearance-hint">图片链接需为 http/https；本地图片支持 PNG、JPEG、WebP，最大 5 MB。</p>
            <ImageSlotControl
              idPrefix={`${uid}-login`}
              label="登录页壁纸"
              value={draft.loginWallpaper}
              onChange={(value) => updateDraft({ loginWallpaper: value })}
              disabled={!canEdit || saving}
              onUpload={uploadImage}
            />
            <ImageSlotControl
              idPrefix={`${uid}-page`}
              label="应用背景"
              value={draft.pageBackground}
              onChange={(value) => updateDraft({ pageBackground: value })}
              disabled={!canEdit || saving}
              onUpload={uploadImage}
            />
          </section>

          <section className="appearance-section" aria-labelledby={`${uid}-effects`}>
            <div className="appearance-section-title" id={`${uid}-effects`}>背景效果</div>
            <div className="appearance-range-row">
              <label className="appearance-label" htmlFor={`${uid}-blur`}>模糊强度</label>
              <input
                id={`${uid}-blur`}
                className="appearance-range"
                type="range"
                min={0}
                max={APPEARANCE_BLUR_MAX}
                step={1}
                value={draft.blurPx}
                onChange={(event) => updateDraft({ blurPx: Number(event.target.value) })}
                disabled={!canEdit}
              />
              <output className="appearance-range-value" htmlFor={`${uid}-blur`}>{draft.blurPx} px</output>
            </div>
            <div className="appearance-range-row">
              <label className="appearance-label" htmlFor={`${uid}-overlay`}>背景遮罩</label>
              <input
                id={`${uid}-overlay`}
                className="appearance-range"
                type="range"
                min={0}
                max={APPEARANCE_OVERLAY_MAX}
                step={1}
                value={draft.overlay}
                onChange={(event) => updateDraft({ overlay: Number(event.target.value) })}
                disabled={!canEdit}
              />
              <output className="appearance-range-value" htmlFor={`${uid}-overlay`}>{draft.overlay}%</output>
            </div>
            <div className="appearance-toggle-row">
              <div className="appearance-toggle-copy">
                <span className="appearance-label">鼠标视差</span>
                <p className="appearance-hint">背景随鼠标轻微移动；触屏与“减少动态效果”下自动关闭。</p>
              </div>
              <Switch
                checked={draft.mouseFollow}
                onChange={(next) => updateDraft({ mouseFollow: next })}
                disabled={!canEdit}
                label="鼠标视差"
              />
            </div>
          </section>
        </div>

        <div className="appearance-dialog-foot">
          {canEdit && (
            <button type="button" className="btn btn-ghost btn-sm appearance-reset-all" onClick={resetDraft} disabled={saving}>
              <RotateCcw size={14} aria-hidden="true" /> 恢复默认
            </button>
          )}
          <div className="appearance-foot-actions">
            {saveError && <span className="appearance-save-error" role="alert">{saveError}</span>}
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => closeRef.current()} disabled={saving}>
              取消
            </button>
            {canEdit && (
              <button type="button" className="btn btn-primary btn-sm" onClick={() => void handleSave()} disabled={saving || !draftValid}>
                {saving && <Spinner size={14} />}
                {saving ? '正在保存…' : '保存'}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>,
    document.body,
  );
}
