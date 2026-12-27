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
  'psk',
]);

const SECRET_SUFFIX = /(?:^|-)(?:password|passwd|passphrase|secret|token|community|private-key|key-string|psk|hash)$/;

type Quote = "'" | '"';

interface ShellScan {
  words: string[];
  unclosedQuote: Quote | null;
  danglingEscape: boolean;
}

/** Splits VyOS `show configuration commands` output into shell-like words, keeping quoted spaces intact. */
function scanShellWords(line: string): ShellScan {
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
        if (end < 0) return { words, unclosedQuote: "'", danglingEscape: false };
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
        if (!closed) return { words, unclosedQuote: '"', danglingEscape: false };
      } else if (ch === '\\') {
        if (i + 1 >= line.length) return { words, unclosedQuote: null, danglingEscape: true };
        word += line[i + 1];
        i += 2;
      } else {
        word += ch;
        i += 1;
      }
    }
    words.push(word);
  }
  return { words, unclosedQuote: null, danglingEscape: false };
}

function isKnownSshPublicKeyPath(tokens: string[]): boolean {
  return (
    tokens.length === 8 &&
    tokens[0] === 'system' &&
    tokens[1] === 'login' &&
    tokens[2] === 'user' &&
    tokens[3].length > 0 &&
    tokens[4] === 'authentication' &&
    tokens[5] === 'public-keys' &&
    tokens[6].length > 0 &&
    tokens[7] === 'key'
  );
}

function isSensitivePath(path: string[]): boolean {
  const tokens = path.map((token) => token.toLowerCase());
  if (tokens.includes('private')) return true;
  const leaf = tokens[tokens.length - 1] ?? '';
  if (SECRET_LEAVES.has(leaf) || SECRET_SUFFIX.test(leaf)) return true;
  if (leaf === 'key') return !isKnownSshPublicKeyPath(tokens);
  if (leaf === 'value' && tokens[0] === 'container' && tokens[1] === 'name' && tokens[3] === 'environment') return true;
  return false;
}

const URI_CREDENTIALS = /([a-z][a-z0-9+.-]*:\/\/[^/\s:@'"]+:)(?:[^/\s@'"]+)(@)/gi;

function redactUriCredentials(line: string): string {
  return line.replace(URI_CREDENTIALS, (_match, prefix: string, at: string) => `${prefix}<redacted>${at}`);
}

/** Advances multiline quote state through a redacted continuation line. */
function advanceContinuationQuote(line: string, openQuote: Quote): { quote: Quote | null; danglingEscape: boolean } {
  let quote: Quote | null = openQuote;
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      i += 1;
      continue;
    }
    if (quote === '"') {
      if (ch === '\\' && i + 1 < line.length && ['"', '\\', '$', '`'].includes(line[i + 1])) {
        i += 2;
        continue;
      }
      if (ch === '"') quote = null;
      i += 1;
      continue;
    }
    if (ch === '\\') {
      if (i + 1 >= line.length) return { quote: null, danglingEscape: true };
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') quote = ch;
    i += 1;
  }
  return { quote, danglingEscape: false };
}

function startsSetCommand(line: string): boolean {
  if (!/^\s*set\s+/.test(line)) return false;
  const parsed = scanShellWords(line);
  return parsed.words[0] === 'set' && parsed.words.length >= 3;
}

/**
 * Removes credential values from `show configuration commands` text before it is shown or exported.
 * VyOS returns secrets such as API keys, PPPoE passwords and RADIUS keys in clear text on that endpoint.
 * Quoted values are tokenized as a whole, multiline quoted values are tracked across lines,
 * embedded URI credentials are masked, and malformed `set` lines fail closed rather than leaking.
 */
export function redactConfigText(text: string): string {
  const output: string[] = [];
  let multilineQuote: Quote | null = null;
  let danglingEscape = false;

  for (const rawLine of text.split('\n')) {
    const hasCr = rawLine.endsWith('\r');
    const line = hasCr ? rawLine.slice(0, -1) : rawLine;
    const ending = hasCr ? '\r' : '';

    if ((multilineQuote !== null || danglingEscape) && !startsSetCommand(line)) {
      output.push(`<redacted-continuation>${ending}`);
      if (multilineQuote !== null) {
        const next = advanceContinuationQuote(line, multilineQuote);
        multilineQuote = next.quote;
        danglingEscape = next.danglingEscape;
      }
      continue;
    }
    multilineQuote = null;
    danglingEscape = false;

    let result: string;
    if (!/^\s*set\s+/.test(line)) {
      result = line;
    } else {
      const parsed = scanShellWords(line);
      if (parsed.unclosedQuote !== null) {
        multilineQuote = parsed.unclosedQuote;
        result = 'set <redacted-unparseable>';
      } else if (parsed.danglingEscape) {
        danglingEscape = true;
        result = 'set <redacted-unparseable>';
      } else if (parsed.words[0] !== 'set' || parsed.words.length < 3) {
        result = 'set <redacted-unparseable>';
      } else if (parsed.words.length === 3) {
        result = line;
      } else {
        const path = parsed.words.slice(1, -1);
        const sensitiveLeaf = isSensitivePath(path);
        // `private key` is a two-word sensitive leaf; the `private` node alone is structural.
        const earlierSensitive = path.slice(0, -1).some((token, index) => {
          if (token.toLowerCase() === 'private' && path[index + 1]?.toLowerCase() === 'key') return false;
          return isSensitivePath(path.slice(0, index + 1));
        });
        if (earlierSensitive) result = 'set <redacted-unparseable>';
        else if (!sensitiveLeaf) result = line;
        else result = `${['set', ...path].join(' ')} '<redacted>'`;
      }
    }
    output.push(`${redactUriCredentials(result)}${ending}`);
  }
  return output.join('\n');
}
