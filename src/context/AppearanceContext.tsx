import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { ApiRequestError, api } from '../api';
import type { AppearanceAsset, AppearanceConfig, AppearanceUpdate } from '../../shared/types';
import {
  DEFAULT_APPEARANCE,
  applyAppearanceToDocument,
  appearanceUpdate,
  isAppearanceAssetURL,
  readCachedAppearance,
  sanitizeAppearance,
  toAppearanceConfig,
  writeCachedAppearance,
} from '../lib/appearance';

interface AppearanceContextValue {
  /** Effective appearance: the saved config merged with an unsaved admin preview. */
  config: AppearanceUpdate;
  updatedAt: number | null;
  loading: boolean;
  /** False when the connected API predates appearance support (e.g. legacy demo server). */
  serverAvailable: boolean;
  save: (next: AppearanceUpdate) => Promise<void>;
  uploadImage: (file: File) => Promise<string>;
  setPreview: (next: AppearanceUpdate | null) => void;
}

const AppearanceContext = createContext<AppearanceContextValue | null>(null);

function initialConfig(): AppearanceConfig {
  const cached = readCachedAppearance();
  return { ...(cached ?? DEFAULT_APPEARANCE), updatedAt: null };
}

export function AppearanceProvider({ children }: { children: ReactNode }) {
  const [saved, setSaved] = useState<AppearanceConfig>(initialConfig);
  const [preview, setPreviewState] = useState<AppearanceUpdate | null>(null);
  const [loading, setLoading] = useState(true);
  const [serverAvailable, setServerAvailable] = useState(true);

  const savedUpdate = useMemo(() => appearanceUpdate(saved), [saved]);
  const effective = useMemo(() => preview ?? savedUpdate, [preview, savedUpdate]);
  const effectiveRef = useRef(effective);
  effectiveRef.current = effective;

  useLayoutEffect(() => {
    applyAppearanceToDocument(effective);
  }, [effective]);

  // Theme (light/dark) is owned by the shell/login toggle; re-derive the palette when it changes.
  useEffect(() => {
    applyAppearanceToDocument(effectiveRef.current);
    const observer = new MutationObserver(() => applyAppearanceToDocument(effectiveRef.current));
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    let cancelled = false;
    // Raw fetch instead of api(): a legacy server answers this unknown public
    // route with 401, which must not be mistaken for an expired session.
    const load = async () => {
      try {
        const response = await fetch('/api/appearance', {
          credentials: 'same-origin',
          headers: { Accept: 'application/json' },
        });
        if (cancelled) return;
        const contentType = response.headers.get('content-type') ?? '';
        const raw = response.ok && contentType.includes('application/json')
          ? await response.json().catch(() => null)
          : null;
        if (!raw || typeof raw !== 'object') {
          setServerAvailable(false);
          return;
        }
        const next = toAppearanceConfig(raw);
        setSaved(next);
        writeCachedAppearance(appearanceUpdate(next));
        setServerAvailable(true);
      } catch {
        if (!cancelled) setServerAvailable(false);
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, []);

  const parallaxActive = effective.mouseFollow && Boolean(effective.loginWallpaper || effective.pageBackground);
  useEffect(() => {
    const root = document.documentElement;
    const reset = () => {
      root.style.setProperty('--appearance-pan-x', '0');
      root.style.setProperty('--appearance-pan-y', '0');
    };
    reset();
    if (!parallaxActive || typeof window.matchMedia !== 'function') return undefined;

    const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const finePointer = window.matchMedia('(any-pointer: fine)');
    let frame = 0;
    let targetX = 0;
    let targetY = 0;
    let attached = false;

    const paint = () => {
      frame = 0;
      root.style.setProperty('--appearance-pan-x', (targetX * 2).toFixed(3));
      root.style.setProperty('--appearance-pan-y', (targetY * 2).toFixed(3));
    };
    const onMove = (event: PointerEvent) => {
      if (event.pointerType && event.pointerType !== 'mouse') return;
      targetX = event.clientX / Math.max(1, window.innerWidth) - 0.5;
      targetY = event.clientY / Math.max(1, window.innerHeight) - 0.5;
      if (!frame) frame = window.requestAnimationFrame(paint);
    };
    const onLeave = () => {
      targetX = 0;
      targetY = 0;
      if (frame) {
        window.cancelAnimationFrame(frame);
        frame = 0;
      }
      reset();
    };
    const detach = () => {
      if (!attached) return;
      attached = false;
      window.removeEventListener('pointermove', onMove);
      document.removeEventListener('pointerleave', onLeave, true);
      window.removeEventListener('blur', onLeave);
      onLeave();
    };
    const attach = () => {
      if (attached) return;
      attached = true;
      window.addEventListener('pointermove', onMove, { passive: true });
      document.addEventListener('pointerleave', onLeave, true);
      window.addEventListener('blur', onLeave);
    };
    const sync = () => {
      if (!reduceMotion.matches && finePointer.matches) attach();
      else detach();
    };
    sync();
    reduceMotion.addEventListener('change', sync);
    finePointer.addEventListener('change', sync);
    return () => {
      reduceMotion.removeEventListener('change', sync);
      finePointer.removeEventListener('change', sync);
      detach();
      reset();
    };
  }, [parallaxActive]);

  const setPreview = useCallback((next: AppearanceUpdate | null) => {
    setPreviewState(next ? sanitizeAppearance(next) : null);
  }, []);

  const save = useCallback(async (next: AppearanceUpdate) => {
    const raw = await api<AppearanceConfig>('/appearance', { method: 'PUT', body: appearanceUpdate(next) });
    if (!raw || typeof raw !== 'object') throw new Error('外观配置响应无效。');
    const stored = toAppearanceConfig(raw);
    setSaved(stored);
    writeCachedAppearance(appearanceUpdate(stored));
    setPreviewState(null);
    setServerAvailable(true);
  }, []);

  const uploadImage = useCallback(async (file: File): Promise<string> => {
    const form = new FormData();
    form.append('file', file, file.name || 'appearance-image');
    let response: Response;
    try {
      response = await fetch('/api/appearance/assets', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { Accept: 'application/json', 'X-Vantage-Client': 'web' },
        body: form,
      });
    } catch {
      throw new ApiRequestError(0, 'NETWORK_ERROR', '无法连接控制台服务。');
    }
    const contentType = response.headers.get('content-type') ?? '';
    const payload = contentType.includes('application/json') ? await response.json().catch(() => null) : null;
    if (!response.ok) {
      if (response.status === 401) window.dispatchEvent(new Event('vantage:unauthorized'));
      if (response.status === 404) setServerAvailable(false);
      throw new ApiRequestError(
        response.status,
        payload?.error?.code ?? 'UPLOAD_FAILED',
        payload?.error?.message ?? '图片上传失败。',
        payload?.error?.details,
      );
    }
    const asset = payload as Partial<AppearanceAsset> | null;
    if (!asset || typeof asset.url !== 'string' || !isAppearanceAssetURL(asset.url)) {
      throw new ApiRequestError(502, 'UPLOAD_INVALID', '上传响应无效。');
    }
    return asset.url;
  }, []);

  const value = useMemo<AppearanceContextValue>(
    () => ({
      config: effective,
      updatedAt: saved.updatedAt,
      loading,
      serverAvailable,
      save,
      uploadImage,
      setPreview,
    }),
    [effective, saved.updatedAt, loading, serverAvailable, save, uploadImage, setPreview],
  );

  return <AppearanceContext.Provider value={value}>{children}</AppearanceContext.Provider>;
}

export function useAppearance(): AppearanceContextValue {
  const context = useContext(AppearanceContext);
  if (!context) throw new Error('useAppearance must be used inside AppearanceProvider');
  return context;
}
