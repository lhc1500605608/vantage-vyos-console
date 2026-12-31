import { useEffect, useRef, useState } from 'react';
import { isAppearanceImageURL, isHttpImageURL } from '../lib/appearance';

type Orientation = 'landscape' | 'portrait';

function currentOrientation(): Orientation {
  if (typeof window === 'undefined') return 'landscape';
  return window.innerWidth >= window.innerHeight ? 'landscape' : 'portrait';
}

function buildDynamicImageUrl(raw: string, nonce: string): string {
  try {
    const parsed = new URL(raw);
    parsed.searchParams.set('_v', nonce);
    return parsed.toString();
  } catch {
    return raw;
  }
}

function isOrientationMismatch(naturalWidth: number, naturalHeight: number, target: Orientation): boolean {
  if (naturalWidth <= 0 || naturalHeight <= 0) return false;
  if (target === 'landscape') return naturalHeight > naturalWidth * 1.15;
  return naturalWidth > naturalHeight * 1.15;
}

/**
 * Fixed cover layer behind the login card or the application shell. Images are
 * rendered through <img> (never CSS url()) so a URL cannot inject CSS, and a
 * failed load simply removes the layer instead of breaking the page.
 * External HTTP(S) URLs automatically bypass browser cache on reload, viewport
 * orientation flips (landscape <-> portrait), and manual refresh events so
 * random-wallpaper endpoints update cleanly with a smooth preload cross-fade.
 */
export function AppearanceBackdrop({ image, layer }: { image: string | null; layer: 'login' | 'app' }) {
  const [orientation, setOrientation] = useState<Orientation>(currentOrientation);
  const [refreshTick, setRefreshTick] = useState(0);
  const [activeSrc, setActiveSrc] = useState<string | null>(null);
  const [visible, setVisible] = useState(false);
  const seqRef = useRef(0);

  useEffect(() => {
    let timer: number | undefined;
    const syncOrientation = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        const next = currentOrientation();
        setOrientation((prev) => (prev === next ? prev : next));
      }, 260);
    };
    const onRefresh = () => setRefreshTick((tick) => tick + 1);
    window.addEventListener('resize', syncOrientation, { passive: true });
    window.addEventListener('orientationchange', syncOrientation, { passive: true });
    window.addEventListener('vantage:backdrop-refresh', onRefresh);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener('resize', syncOrientation);
      window.removeEventListener('orientationchange', syncOrientation);
      window.removeEventListener('vantage:backdrop-refresh', onRefresh);
    };
  }, []);

  useEffect(() => {
    if (!image || !isAppearanceImageURL(image)) {
      setActiveSrc(null);
      setVisible(false);
      return;
    }

    if (!isHttpImageURL(image)) {
      setActiveSrc(image);
      setVisible(true);
      return;
    }

    let cancelled = false;
    const maxOrientationRetries = 2;

    const loadCandidate = (useRawFallback: boolean, attempt: number) => {
      seqRef.current += 1;
      const nonce = `${Date.now().toString(36)}-${seqRef.current}-${orientation[0]}`;
      const candidate = useRawFallback ? image : buildDynamicImageUrl(image, nonce);
      const probe = new Image();
      probe.decoding = 'async';
      probe.referrerPolicy = 'no-referrer';
      probe.onload = () => {
        if (cancelled) return;
        if (!useRawFallback && attempt < maxOrientationRetries && isOrientationMismatch(probe.naturalWidth, probe.naturalHeight, orientation)) {
          loadCandidate(false, attempt + 1);
          return;
        }
        setActiveSrc(candidate);
        setVisible(true);
      };
      probe.onerror = () => {
        if (cancelled) return;
        if (!useRawFallback) {
          loadCandidate(true, attempt);
          return;
        }
        setActiveSrc(null);
        setVisible(false);
      };
      probe.src = candidate;
    };

    loadCandidate(false, 0);
    return () => {
      cancelled = true;
    };
  }, [image, orientation, refreshTick]);

  if (!image || !activeSrc || !isAppearanceImageURL(image)) return null;
  return (
    <div className={`appearance-backdrop is-${layer}`} aria-hidden="true">
      <img
        className={`appearance-backdrop-image${visible ? ' is-ready' : ''}`}
        src={activeSrc}
        alt=""
        draggable={false}
        decoding="async"
        referrerPolicy="no-referrer"
        onError={() => {
          setActiveSrc(null);
          setVisible(false);
        }}
      />
    </div>
  );
}
