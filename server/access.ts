import { hasPermission } from '../shared/permissions';
import type { ComposeStackData, DockerContainer, DockerData, SessionUser, TailscaleStatus } from '../shared/types';

export type AccessUser = Pick<SessionUser, 'role' | 'permissions'>;
export type ContainerCapability = 'logs' | 'operate' | 'delete';

export const REDACTED_VALUE = '••••••••';

const SENSITIVE_NAME =
  /password|passwd|passphrase|requirepass|(?:^|[_-])pass(?:$|[_-])|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|authkey|credential|(?:^|[_-])key$/i;

function normalizeName(value: string): string {
  return value.toLowerCase().replace(/_/g, '-');
}

function sensitiveName(name: string): boolean {
  return SENSITIVE_NAME.test(normalizeName(name));
}

function sensitiveFlag(flag: string): boolean {
  return sensitiveName(flag.replace(/^-+/, ''));
}

interface CommandToken {
  ws: string;
  text: string;
}

/** Splits a display command string on whitespace while keeping quoted arguments in one token. */
function splitCommandTokens(command: string): CommandToken[] {
  const tokens: CommandToken[] = [];
  let index = 0;
  while (index < command.length) {
    const wsStart = index;
    while (index < command.length && /\s/.test(command[index]!)) index += 1;
    const ws = command.slice(wsStart, index);
    if (index >= command.length) {
      if (ws.length > 0) tokens.push({ ws, text: '' });
      break;
    }
    const start = index;
    let quote: string | null = null;
    while (index < command.length) {
      const ch = command[index]!;
      if (quote) {
        if (ch === '\\' && index + 1 < command.length) {
          index += 2;
          continue;
        }
        if (ch === quote) quote = null;
        index += 1;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        index += 1;
        continue;
      }
      if (/\s/.test(ch)) break;
      index += 1;
    }
    tokens.push({ ws, text: command.slice(start, index) });
  }
  return tokens;
}

const URI_CREDENTIALS = /([a-z][a-z0-9+.-]*:\/\/[^/\s:@'"]+:)([^/\s@'"]+)(@)/gi;

function redactUriCredentials(text: string): string {
  return text.replace(URI_CREDENTIALS, (_match, prefix: string, _secret: string, suffix: string) => `${prefix}${REDACTED_VALUE}${suffix}`);
}

function redactEnvAssignment(token: string): string {
  let quote = '';
  let body = token;
  const first = token[0];
  if ((first === '"' || first === "'") && token.length >= 2 && token[token.length - 1] === first) {
    quote = first;
    body = token.slice(1, -1);
  }
  const match = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(body);
  if (!match || !sensitiveName(match[1]!)) return token;
  return `${quote}${match[1]}=${REDACTED_VALUE}${quote}`;
}

/**
 * Masks credential values in a container's CLI command display string. Flag names and benign
 * arguments stay readable: `--password secret` becomes `--password ••••••••`.
 */
export function redactCommand(command: string): string {
  if (!command) return command;
  let output = '';
  let expectSecretValue = false;
  for (const token of splitCommandTokens(command)) {
    const text = token.text;
    if (text === '') {
      output += token.ws;
      continue;
    }
    if (expectSecretValue) {
      // Tolerate `--password = value` style spacing without leaking the value token.
      if (text === '=') {
        output += token.ws + text;
        continue;
      }
      output += token.ws + REDACTED_VALUE;
      expectSecretValue = false;
      continue;
    }
    if (/^--?[A-Za-z]/.test(text)) {
      const eq = text.indexOf('=');
      if (eq > 0) {
        const flag = text.slice(0, eq);
        let value = text.slice(eq + 1);
        if (sensitiveFlag(flag)) {
          output += `${token.ws}${flag}=${REDACTED_VALUE}`;
          continue;
        }
        const normalizedFlag = flag.replace(/^-+/, '').toLowerCase();
        if (normalizedFlag === 'env' || normalizedFlag === 'e') value = redactEnvAssignment(value);
        output += `${token.ws}${flag}=${redactUriCredentials(value)}`;
        continue;
      }
      if (sensitiveFlag(text)) expectSecretValue = true;
      output += token.ws + text;
      continue;
    }
    output += token.ws + redactUriCredentials(redactEnvAssignment(text));
  }
  return output;
}

export function isManagedContainer(container: Pick<DockerContainer, 'labels'>): boolean {
  const labels = container.labels ?? {};
  return labels['vantage.managed'] === 'true' || labels['vantage.compose'] === 'true';
}

export function findContainer(containers: readonly DockerContainer[], reference: string): DockerContainer | undefined {
  return containers.find((container) => container.id === reference) ?? containers.find((container) => container.name === reference);
}

/**
 * Central container authorization matrix. Managed containers require containers.managed.operate
 * for logs and lifecycle actions; unmanaged ones require the matching unmanaged grant. Only admins
 * may delete managed containers through the raw container endpoint. Unknown targets pass when the
 * user holds any applicable permission so the service can return its normal 404.
 */
export function canUseContainer(
  user: AccessUser,
  container: DockerContainer | undefined,
  capability: ContainerCapability,
): boolean {
  if (user.role === 'admin') return true;
  if (capability === 'delete') {
    if (!hasPermission(user, 'containers.unmanaged.admin')) return false;
    return !container || !isManagedContainer(container);
  }
  if (!container) {
    return capability === 'logs'
      ? hasPermission(user, 'containers.managed.operate') || hasPermission(user, 'containers.unmanaged.logs')
      : hasPermission(user, 'containers.managed.operate') || hasPermission(user, 'containers.unmanaged.operate');
  }
  if (isManagedContainer(container)) return hasPermission(user, 'containers.managed.operate');
  return hasPermission(user, capability === 'logs' ? 'containers.unmanaged.logs' : 'containers.unmanaged.operate');
}

/**
 * Produces the container-engine view for a non-admin: unmanaged containers are only listed with
 * containers.unmanaged.read, commands are credential-redacted, and host paths (volume mountpoints,
 * engine endpoint) are always hidden. Admins receive the untouched engine snapshot.
 */
export function dockerDataForUser(data: DockerData, user: AccessUser): DockerData {
  if (user.role === 'admin') return data;
  const includeUnmanaged = hasPermission(user, 'containers.unmanaged.read');
  const containers = data.containers
    .filter((container) => includeUnmanaged || isManagedContainer(container))
    .map((container) => ({ ...container, command: redactCommand(container.command) }));
  const visibleRefs = new Set<string>();
  for (const container of containers) {
    visibleRefs.add(container.id);
    visibleRefs.add(container.name);
  }
  const networks = data.networks.map((network) =>
    includeUnmanaged
      ? network
      : { ...network, containers: network.containers.filter((reference) => visibleRefs.has(reference)) },
  );
  const volumes = data.volumes.map((volume) => ({ ...volume, mountpoint: null }));
  const engine = { ...data.engine, endpoint: '' };
  return { ...data, engine, containers, networks, volumes };
}

export function containerForUser(container: DockerContainer, user: AccessUser): DockerContainer {
  if (user.role === 'admin') return container;
  return { ...container, command: redactCommand(container.command) };
}

/** Hides Tailscale account identity and public peer endpoints from every non-admin caller. */
export function tailscaleForUser(status: TailscaleStatus, user: AccessUser): TailscaleStatus {
  if (user.role === 'admin') return status;
  return {
    ...status,
    account: null,
    self: status.self ? { ...status.self, currentAddress: null } : null,
    peers: status.peers.map((peer) => ({ ...peer, currentAddress: null })),
  };
}

export function canReadComposeYaml(user: AccessUser): boolean {
  return user.role === 'admin' || hasPermission(user, 'compose.yaml.read');
}

export function sanitizeStackForUser<T extends { composeYaml: string | null }>(stack: T, user: AccessUser): T {
  if (canReadComposeYaml(user)) return stack;
  return Object.assign({}, stack, { composeYaml: null });
}

export function sanitizeStackDataForUser(data: ComposeStackData, user: AccessUser): ComposeStackData {
  if (user.role === 'admin') return data;
  const stacks = canReadComposeYaml(user) ? data.stacks : data.stacks.map((stack) => sanitizeStackForUser(stack, user));
  // The stack listing embeds engine info; the raw engine endpoint is admin-only like /api/containers.
  return { ...data, stacks, engine: { ...data.engine, endpoint: '' } };
}
