const LOOPBACK_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const LOCAL_ONLY_TARGETS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::', '[::]', '::1', '[::1]']);

export function isLoopbackHost(hostname: string | null | undefined): boolean {
  if (!hostname) return false;
  return LOOPBACK_HOSTNAMES.has(hostname.trim().toLowerCase());
}

type HostAssignment = { hostname: string; port: string };

function parseConfiguredHost(publicHost: string): HostAssignment | null {
  const trimmed = publicHost.trim();
  if (!trimmed || /\s/.test(trimmed)) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  try {
    const candidate = new URL(withScheme);
    if (candidate.username || candidate.password || candidate.search || candidate.hash) return null;
    if (candidate.pathname !== '/' && candidate.pathname !== '') return null;
    if (!candidate.hostname) return null;
    return { hostname: candidate.hostname, port: candidate.port };
  } catch {
    return null;
  }
}

function parseRawUrl(rawUrl: string | null | undefined): URL | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (!parsed.hostname) return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Builds a browser-facing URL for a container web UI.
 * - A server-configured publicHost always wins (it is operator-controlled, never a container label).
 * - Without publicHost, the only rewrite allowed is a single-machine loopback -> loopback fallback.
 * - A loopback application URL is never exposed through a non-loopback console host without publicHost.
 */
export function toBrowserUrl(
  rawUrl: string | null | undefined,
  publicHost?: string | null,
  currentHostname?: string | null,
): string | null {
  const parsed = parseRawUrl(rawUrl);
  if (!parsed) return null;

  const configured = publicHost?.trim();
  if (configured) {
    const target = parseConfiguredHost(configured);
    if (!target) return null;
    try {
      parsed.hostname = target.hostname;
      if (target.port) parsed.port = target.port;
      return parsed.toString();
    } catch {
      return null;
    }
  }

  const targetHost = parsed.hostname.toLowerCase();
  if (!LOCAL_ONLY_TARGETS.has(targetHost) && !isLoopbackHost(targetHost)) {
    return parsed.toString();
  }

  const here = currentHostname === undefined ? window.location.hostname : currentHostname;
  if (!here || !isLoopbackHost(here)) return null;
  try {
    parsed.hostname = here.trim();
    return parsed.toString();
  } catch {
    return null;
  }
}
