package apps

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"vantage/internal/model"
)

// KVStore is the small key/value persistence surface used for stack definitions
// (kv key container.stacks.v1). Core's store.Store can be adapted to it.
type KVStore interface {
	Get(key string) (string, bool, error)
	Set(key, value string) error
}

// MemoryKV is an in-memory KVStore useful for tests and transient runs.
type MemoryKV struct {
	data map[string]string
}

func NewMemoryKV() *MemoryKV { return &MemoryKV{data: map[string]string{}} }

func (m *MemoryKV) Get(key string) (string, bool, error) {
	value, ok := m.data[key]
	return value, ok, nil
}

func (m *MemoryKV) Set(key, value string) error {
	m.data[key] = value
	return nil
}

// Cipher encrypts/decrypts Compose YAML at rest. Implementations must return a
// value prefixed with "enc:v1:" from Encrypt and never fall back to plaintext.
type Cipher interface {
	Encrypt(plaintext string) (string, error)
	Decrypt(encoded string) (string, error)
}

const composeContext = "vantage.compose.v1"

// IsEncryptedValue reports whether the string carries the enc:v1 envelope.
func IsEncryptedValue(value string) bool {
	return strings.HasPrefix(value, "enc:v1:")
}

// ComposeCipher is the AES-256-GCM cipher for Compose YAML (AAD vantage.compose.v1,
// 12-byte IV, 16-byte tag, base64url components), byte-compatible with the Node backend.
type ComposeCipher struct {
	aead cipher.AEAD
}

// NewComposeCipher builds a cipher from a parsed 32-byte data key.
func NewComposeCipher(key []byte) (*ComposeCipher, error) {
	if len(key) != 32 {
		return nil, errors.New("数据加密密钥无效：需要 32 字节的已解析密钥。")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &ComposeCipher{aead: aead}, nil
}

func (c *ComposeCipher) Encrypt(plaintext string) (string, error) {
	iv := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	sealed := c.aead.Seal(nil, iv, []byte(plaintext), []byte(composeContext))
	tagStart := len(sealed) - c.aead.Overhead()
	tag := sealed[tagStart:]
	ciphertext := sealed[:tagStart]
	enc := base64.RawURLEncoding
	return "enc:v1:" + enc.EncodeToString(iv) + ":" + enc.EncodeToString(tag) + ":" + enc.EncodeToString(ciphertext), nil
}

func decryptFailure(reason string) error {
	return fmt.Errorf("无法解密已加密的持久化数据：%s。请设置与加密时相同的 VANTAGE_DATA_KEY 后重启服务；不会回退为明文读取。", reason)
}

func (c *ComposeCipher) Decrypt(encoded string) (string, error) {
	if !IsEncryptedValue(encoded) {
		return "", decryptFailure("数据不是受支持的 enc:v1 密文格式")
	}
	if c == nil {
		return "", decryptFailure("检测到已加密数据，但未配置 VANTAGE_DATA_KEY")
	}
	parts := strings.Split(strings.TrimPrefix(encoded, "enc:v1:"), ":")
	if len(parts) != 3 {
		return "", decryptFailure("密文结构无效")
	}
	enc := base64.RawURLEncoding
	iv, errIV := enc.DecodeString(parts[0])
	tag, errTag := enc.DecodeString(parts[1])
	ciphertext, errCT := enc.DecodeString(parts[2])
	if errIV != nil || errTag != nil || errCT != nil || len(iv) != c.aead.NonceSize() || len(tag) != c.aead.Overhead() {
		return "", decryptFailure("密文参数无效")
	}
	sealed := make([]byte, 0, len(ciphertext)+len(tag))
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, tag...)
	plaintext, err := c.aead.Open(nil, iv, sealed, []byte(composeContext))
	if err != nil {
		return "", decryptFailure("VANTAGE_DATA_KEY 不匹配或密文已损坏")
	}
	return string(plaintext), nil
}

// SecretResolver resolves ${SECRET:name} references from the core Secrets Vault.
// *auth.Vault (through a tiny adapter in the wiring layer) satisfies it.
type SecretResolver interface {
	Available() bool
	Has(name string) (bool, error)
	ExtractReferences(template string) ([]string, error)
	ResolveReferences(template string) (string, error)
}

const (
	secretRefPrefix        = "${SECRET:"
	secretRefClose         = "}"
	secretVaultUnavailable = "密钥库不可用：未配置有效的 VANTAGE_DATA_KEY，无法加密或解析密钥。请配置数据加密密钥后重启服务。"
)

// secretNameRe is the accepted vault secret name shape.
var secretNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)

func invalidSecretName(name string) error {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, name)
	if len([]rune(cleaned)) > 80 {
		cleaned = string([]rune(cleaned)[:80]) + "…"
	}
	return model.NewAppError(400, "SECRET_INVALID_NAME", fmt.Sprintf("密钥引用格式无效：引用的密钥名称 %s 不合法。占位符必须为 ${SECRET:name}，name 仅允许小写字母、数字、下划线，以字母开头，长度 2–64。", cleaned))
}

func invalidSecretSyntax() error {
	return model.NewAppError(400, "SECRET_INVALID_REFERENCE", "密钥引用格式无效：占位符缺少闭合的 }；正确语法为 ${SECRET:name}。")
}

// resolveSecretTemplate walks only the original template; replacement values are
// never rescanned, so references do not recurse.
func resolveSecretTemplate(template string, lookup func(string) string) (string, error) {
	var output strings.Builder
	cursor := 0
	searchFrom := 0
	for {
		startRel := strings.Index(template[searchFrom:], secretRefPrefix)
		if startRel < 0 {
			break
		}
		start := searchFrom + startRel
		endRel := strings.Index(template[start+len(secretRefPrefix):], secretRefClose)
		if endRel < 0 {
			return "", invalidSecretSyntax()
		}
		end := start + len(secretRefPrefix) + endRel
		name := template[start+len(secretRefPrefix) : end]
		if !secretNameRe.MatchString(name) {
			return "", invalidSecretName(name)
		}
		output.WriteString(template[cursor:start])
		output.WriteString(lookup(name))
		cursor = end + 1
		searchFrom = cursor
	}
	output.WriteString(template[cursor:])
	return output.String(), nil
}

// ExtractSecretReferences returns sorted unique valid vault names referenced by template.
func ExtractSecretReferences(template string) ([]string, error) {
	seen := map[string]bool{}
	_, err := resolveSecretTemplate(template, func(name string) string {
		seen[name] = true
		return ""
	})
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sortStringsAsc(names)
	return names, nil
}

func sortStringsAsc(items []string) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j] < items[j-1]; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}
