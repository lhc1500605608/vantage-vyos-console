const SECRET_LEAVES = new Set([
  'password',
  'passwd',
  'encrypted-password',
  'plaintext-password',
  'private-key',
  'pre-shared-key',
  'preshared-key',
  'pre-shared-secret',
  'preshared-secret',
  'shared-secret',
  'secret',
  'passphrase',
  'community',
  'token',
  'auth-key',
  'authentication-key',
  'key-string',
]);

/**
 * Removes credential values from `show configuration commands` text before it is shown or exported.
 * VyOS returns secrets such as API keys and PPPoE passwords in clear text on that endpoint.
 */
export function redactConfigText(text: string): string {
  return text
    .split('\n')
    .map((rawLine) => {
      const hasCr = rawLine.endsWith('\r');
      const line = hasCr ? rawLine.slice(0, -1) : rawLine;
      if (!/^\s*set\s+/.test(line)) return rawLine;
      const match = line.match(/^(.*\S)\s+(?:'[^']*'|"[^"]*"|\S+)\s*$/);
      if (!match) return rawLine;
      const prefix = match[1];
      const tokens = prefix.trim().split(/\s+/);
      const leaf = (tokens[tokens.length - 1] ?? '').toLowerCase();
      const isSecretLeaf = SECRET_LEAVES.has(leaf);
      const isApiKey = leaf === 'key' && /\bservice\s+https\s+api\s+keys\s+id\b/.test(prefix) && !/\bpublic-keys\b/.test(prefix);
      const isContainerEnv = leaf === 'value' && /\bcontainer\s+name\s+.+\s+environment\s+\S+\s+value$/.test(prefix);
      if (!isSecretLeaf && !isApiKey && !isContainerEnv) return rawLine;
      return `${prefix} '<redacted>'${hasCr ? '\r' : ''}`;
    })
    .join('\n');
}
