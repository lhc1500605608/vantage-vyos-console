import { useEffect, useState } from 'react';
import { isAppearanceImageURL } from '../lib/appearance';

/**
 * Fixed cover layer behind the login card or the application shell. Images are
 * rendered through <img> (never CSS url()) so a URL cannot inject CSS, and a
 * failed load simply removes the layer instead of breaking the page.
 */
export function AppearanceBackdrop({ image, layer }: { image: string | null; layer: 'login' | 'app' }) {
  const [failedImage, setFailedImage] = useState<string | null>(null);

  useEffect(() => {
    setFailedImage(null);
  }, [image]);

  if (!image || failedImage === image || !isAppearanceImageURL(image)) return null;
  return (
    <div className={`appearance-backdrop is-${layer}`} aria-hidden="true">
      <img
        className="appearance-backdrop-image"
        src={image}
        alt=""
        draggable={false}
        decoding="async"
        referrerPolicy="no-referrer"
        onError={() => setFailedImage(image)}
      />
    </div>
  );
}
