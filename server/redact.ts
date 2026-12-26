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
  'wpa-key',
  'tls-auth-key',
  'tls-crypt-key',
  'tls-crypt-v2-key',
  'api-key',
  'access-key',
  'signing-key',
  'encryption-key',
]);

const SECRET_SUFFIX = /(?:^|-)(?:password|passwd|passphrase|secret|token|community|private-key|key-string)$/;

/** Splits VyOS `show configuration commands` output into shell-like words, keeping quoted spaces intact. */
function shellWords(line: string): string[] | null {
  const words: string[] = [];
  let i = 0;
  while (i < line.length) {
    while (i < line.length && /\s/.test(line[i])) i += 1;
    if (i >= line.length) break;
    let word = '';
    while (i < line.length && !/\s/.test(line[i])) {
      const ch = line[i];
      if (ch === "'") {
        const end = line.indexOf("'", i + 1);
        if (end < 0) return null;
        word += line.slice(i + 1, end);
        i = end + 1;
      } else if (ch === '"') {
        i += 1;
        let closed = false;
        while (i < line.length) {
          const inner = line[i];
          if (inner === '"') {
            i += 1;
            closed = true;
            break;
          }
          if (inner === '\\' && i + 1 < line.length && ['"', '\\', '$', '`'].includes(line[i + 1])) {
            word += line[i + 1];
            i += 2;
          } else {
            word += inner;
            i += 1;
          }
        }
        if (!closed) return null;
      } else if (ch === '\\') {
        if (i + 1 >= line.length) return null;
        word += line[i + 1];
        i += 2;
      } else {
        word += ch;
        i += 1;
      }
    }
    words.push(word);
  }
  return words;
}

function isSensitivePath(path: string[]): boolean {
  const tokens = path.map((token) => token.toLowerCase());
  const leaf = tokens[tokens.length - 1] ?? '';
  if (SECRET_LEAVES.has(leaf) || SECRET_SUFFIX.test(leaf)) return true;
  const isPublicKey = leaf === 'public-key' || tokens.includes('public-keys');
  if (leaf === 'key' && !isPublicKey) return true;
  if (leaf === 'value' && tokens[0] === 'container' && tokens[1] === 'name' && tokens[3] === 'environment') return true;
  return false;
}

/**
 * Removes credential values from `show configuration commands` text before it is shown or exported.
 * VyOS returns secrets such as API keys, PPPoE passwords and RADIUS keys in clear text on that endpoint.
 * Quoted values are tokenized as a whole, and malformed `set` lines fail closed rather than leaking.
 */
export function redactConfigText(text: string): string {
  return text
    .split('\n')
    .map((rawLine) => {
      const hasCr = rawLine.endsWith('\r');
      const line = hasCr ? rawLine.slice(0, -1) : rawLine;
      const ending = hasCr ? '\r' : '';
      if (!/^\s*set\s+/.test(line)) return rawLine;
      const words = shellWords(line);
      if (!words || words[0] !== 'set' || words.length < 3) {
        return `set <redacted-unparseable>${ending}`;
      }
      // A three-word command is a valueless presence node such as `set service ssh`.
      if (words.length === 3) return rawLine;
      // `set <path…> <leaf> <value…>`: a quoted value is one word, so leaf and value stay separate.
      const path = words.slice(1, -1);
      const sensitiveLeaf = isSensitivePath(path);
      // If any shorter prefix already looks like a sensitive leaf, the trailing words make the
      // line ambiguous/malformed. Re-check through the shared rules so generic `key` and
      // container `value` are covered too, while public-key paths keep their exception.
      const earlierSensitive = path.slice(0, -1).some((_, index) => isSensitivePath(path.slice(0, index + 1)));
      // A sensitive leaf before extra trailing words means the line is malformed; fail closed
      // instead of echoing the earlier value as part of the normalized path.
      if (earlierSensitive) return `set <redacted-unparseable>${ending}`;
      if (!sensitiveLeaf) return rawLine;
      return `${['set', ...path].join(' ')} '<redacted>'${ending}`;
    })
    .join('\n');
}
