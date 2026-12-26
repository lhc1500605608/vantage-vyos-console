/** Accepts only a same-origin pathname/search/hash for post-login navigation. */
export function safeInternalPath(value: unknown): string {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') || value.includes('\\')) return '/';
  if (/[\u0000-\u001f\u007f]/.test(value)) return '/';
  try {
    const base = 'http://vantage.invalid';
    const url = new URL(value, base);
    if (url.origin !== base) return '/';
    if (!url.pathname.startsWith('/') || url.pathname.startsWith('//')) return '/';
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return '/';
  }
}
