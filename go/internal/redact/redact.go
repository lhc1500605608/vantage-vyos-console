// Package redact removes credential values from VyOS `show configuration commands`
// output before it is shown or exported.
package redact

import (
	"regexp"
	"strings"
)

var secretLeaves = map[string]bool{
	"password":           true,
	"passwd":             true,
	"encrypted-password": true,
	"plaintext-password": true,
	"private-key":        true,
	"pre-shared-key":     true,
	"preshared-key":      true,
	"pre-shared-secret":  true,
	"preshared-secret":   true,
	"shared-secret":      true,
	"secret":             true,
	"passphrase":         true,
	"community":          true,
	"token":              true,
	"auth-key":           true,
	"authentication-key": true,
	"key-string":         true,
	"wpa-key":            true,
	"tls-auth-key":       true,
	"tls-crypt-key":      true,
	"tls-crypt-v2-key":   true,
	"api-key":            true,
	"access-key":         true,
	"signing-key":        true,
	"encryption-key":     true,
	"psk":                true,
}

var (
	secretSuffix    = regexp.MustCompile(`(?:^|-)(?:password|passwd|passphrase|secret|token|community|private-key|key-string|psk|hash)$`)
	uriCredentials  = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^/\s:@'"]+:)(?:[^/\s@'"]+)(@)`)
	setLinePrefix   = regexp.MustCompile(`^\s*set\s+`)
	quotedEscapable = "\"\\$`"
)

type shellScan struct {
	words          []string
	unclosedQuote  byte
	danglingEscape bool
}

// scanShellWords splits a configuration line into shell-like words, keeping
// quoted spaces intact. It mirrors server/redact.ts scanShellWords.
func scanShellWords(line string) shellScan {
	words := []string{}
	i := 0
	n := len(line)
	for i < n {
		for i < n && isSpaceByte(line[i]) {
			i++
		}
		if i >= n {
			break
		}
		var word strings.Builder
		for i < n && !isSpaceByte(line[i]) {
			ch := line[i]
			switch ch {
			case '\'':
				end := strings.IndexByte(line[i+1:], '\'')
				if end < 0 {
					return shellScan{words: words, unclosedQuote: '\''}
				}
				word.WriteString(line[i+1 : i+1+end])
				i = i + 1 + end + 1
			case '"':
				i++
				closed := false
				for i < n {
					inner := line[i]
					if inner == '"' {
						i++
						closed = true
						break
					}
					if inner == '\\' && i+1 < n && strings.IndexByte(quotedEscapable, line[i+1]) >= 0 {
						word.WriteByte(line[i+1])
						i += 2
					} else {
						word.WriteByte(inner)
						i++
					}
				}
				if !closed {
					return shellScan{words: words, unclosedQuote: '"'}
				}
			case '\\':
				if i+1 >= n {
					return shellScan{words: words, danglingEscape: true}
				}
				word.WriteByte(line[i+1])
				i += 2
			default:
				word.WriteByte(ch)
				i++
			}
		}
		words = append(words, word.String())
	}
	return shellScan{words: words}
}

// isSpaceByte matches JavaScript's \s for the ASCII range; multi-byte Unicode
// whitespace is rare in VyOS command output and is treated as part of a word,
// which fails closed for quoting purposes.
func isSpaceByte(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	}
	return false
}

func isKnownSSHPublicKeyPath(tokens []string) bool {
	return len(tokens) == 8 &&
		tokens[0] == "system" &&
		tokens[1] == "login" &&
		tokens[2] == "user" &&
		tokens[3] != "" &&
		tokens[4] == "authentication" &&
		tokens[5] == "public-keys" &&
		tokens[6] != "" &&
		tokens[7] == "key"
}

func isSensitivePath(path []string) bool {
	tokens := make([]string, len(path))
	for i, token := range path {
		tokens[i] = strings.ToLower(token)
		if tokens[i] == "private" {
			return true
		}
	}
	if len(tokens) == 0 {
		return false
	}
	leaf := tokens[len(tokens)-1]
	if secretLeaves[leaf] || secretSuffix.MatchString(leaf) {
		return true
	}
	if leaf == "key" {
		return !isKnownSSHPublicKeyPath(tokens)
	}
	if leaf == "value" && len(tokens) >= 4 && tokens[0] == "container" && tokens[1] == "name" && tokens[3] == "environment" {
		return true
	}
	return false
}

func redactURICredentials(line string) string {
	return uriCredentials.ReplaceAllString(line, "${1}<redacted>${2}")
}

// advanceContinuationQuote advances multiline quote state through a redacted
// continuation line.
func advanceContinuationQuote(line string, openQuote byte) (quote byte, danglingEscape bool) {
	quote = openQuote
	i := 0
	n := len(line)
	for i < n {
		ch := line[i]
		if quote == '\'' {
			if ch == '\'' {
				quote = 0
			}
			i++
			continue
		}
		if quote == '"' {
			if ch == '\\' && i+1 < n && strings.IndexByte(quotedEscapable, line[i+1]) >= 0 {
				i += 2
				continue
			}
			if ch == '"' {
				quote = 0
			}
			i++
			continue
		}
		if ch == '\\' {
			if i+1 >= n {
				return 0, true
			}
			i += 2
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
		}
		i++
	}
	return quote, false
}

func startsSetCommand(line string) bool {
	if !setLinePrefix.MatchString(line) {
		return false
	}
	parsed := scanShellWords(line)
	return len(parsed.words) > 0 && parsed.words[0] == "set" && len(parsed.words) >= 3
}

// RedactConfigText removes credential values from `show configuration commands`
// text. Quoted values are tokenized as a whole, multiline quoted values are
// tracked across lines, embedded URI credentials are masked, and malformed
// `set` lines fail closed rather than leaking.
func RedactConfigText(text string) string {
	rawLines := strings.Split(text, "\n")
	output := make([]string, 0, len(rawLines))
	var multilineQuote byte
	danglingEscape := false

	for _, rawLine := range rawLines {
		hasCr := strings.HasSuffix(rawLine, "\r")
		line := rawLine
		ending := ""
		if hasCr {
			line = strings.TrimSuffix(rawLine, "\r")
			ending = "\r"
		}

		if (multilineQuote != 0 || danglingEscape) && !startsSetCommand(line) {
			output = append(output, "<redacted-continuation>"+ending)
			if multilineQuote != 0 {
				multilineQuote, danglingEscape = advanceContinuationQuote(line, multilineQuote)
			}
			continue
		}
		multilineQuote = 0
		danglingEscape = false

		var result string
		if !setLinePrefix.MatchString(line) {
			result = line
		} else {
			parsed := scanShellWords(line)
			switch {
			case parsed.unclosedQuote != 0:
				multilineQuote = parsed.unclosedQuote
				result = "set <redacted-unparseable>"
			case parsed.danglingEscape:
				danglingEscape = true
				result = "set <redacted-unparseable>"
			case len(parsed.words) == 0 || parsed.words[0] != "set" || len(parsed.words) < 3:
				result = "set <redacted-unparseable>"
			case len(parsed.words) == 3:
				result = line
			default:
				path := parsed.words[1 : len(parsed.words)-1]
				sensitiveLeaf := isSensitivePath(path)
				// `private key` is a two-word sensitive leaf; the `private` node alone is structural.
				earlierSensitive := false
				for index := 0; index < len(path)-1; index++ {
					token := strings.ToLower(path[index])
					if token == "private" && strings.ToLower(path[index+1]) == "key" {
						continue
					}
					if isSensitivePath(path[:index+1]) {
						earlierSensitive = true
						break
					}
				}
				switch {
				case earlierSensitive:
					result = "set <redacted-unparseable>"
				case !sensitiveLeaf:
					result = line
				default:
					result = "set " + strings.Join(path, " ") + " '<redacted>'"
				}
			}
		}
		output = append(output, redactURICredentials(result)+ending)
	}
	return strings.Join(output, "\n")
}
