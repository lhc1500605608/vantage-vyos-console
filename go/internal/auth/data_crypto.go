package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

const (
	EncryptedSecretPrefix = "enc:v1:"
	ComposeContext        = "vantage.compose.v1"
	VaultContext          = "vantage.vault.v1"
	MFAContext            = "vantage.mfa.v1"

	keyBytes       = 32
	ivBytes        = 12
	tagBytes       = 16
	dataKeyKDFSalt = "vantage-data-key-v1"
)

var (
	hexKeyRe         = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	significantB64Re = regexp.MustCompile(`^[A-Za-z0-9+/]+$`)
	base64urlRe      = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

var errInvalidDataKey = errors.New("VANTAGE_DATA_KEY 无效：需要 64 位十六进制密钥、解码后恰好 32 字节的 Base64 密钥，或至少 16 个字符的强口令。")

func invalidDataKeyError() error { return errInvalidDataKey }

func decodeBase64Key(value string) []byte {
	normalized := strings.ReplaceAll(strings.ReplaceAll(value, "-", "+"), "_", "/")
	significant := strings.TrimRight(normalized, "=")
	padding := normalized[len(significant):]
	if !significantB64Re.MatchString(significant) {
		return nil
	}
	if len(padding) > 0 && (padding != "=" || (len(significant)+len(padding))%4 != 0) {
		return nil
	}
	remainder := len(significant) % 4
	if remainder == 1 {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(significant + strings.Repeat("=", (4-remainder)%4))
	if err != nil || len(decoded) != keyBytes {
		return nil
	}
	if base64.RawStdEncoding.EncodeToString(decoded) != significant {
		return nil
	}
	return decoded
}

// ParseDataKey parses VANTAGE_DATA_KEY: 32-byte hex/base64 or a >=16-character passphrase derived with scrypt.
// An empty value means "not configured" and returns (nil, nil), matching the absent env var in Node.
func ParseDataKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, nil
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, invalidDataKeyError()
	}
	if hexKeyRe.MatchString(value) {
		key, err := hex.DecodeString(value)
		if err != nil {
			return nil, invalidDataKeyError()
		}
		return key, nil
	}
	if decoded := decodeBase64Key(value); decoded != nil {
		return decoded, nil
	}
	if utf8.RuneCountInString(value) < 16 {
		return nil, invalidDataKeyError()
	}
	key, err := scrypt.Key([]byte(value), []byte(dataKeyKDFSalt), 32768, 8, 1, keyBytes)
	if err != nil {
		return nil, invalidDataKeyError()
	}
	return key, nil
}

func IsEncryptedSecret(value string) bool { return strings.HasPrefix(value, EncryptedSecretPrefix) }

func contextAAD(context string) ([]byte, error) {
	if context == "" || len(context) > 128 || strings.ContainsAny(context, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f") {
		return nil, errors.New("数据加密上下文无效：必须是非空的域分隔标识，且不能包含控制字符。")
	}
	return []byte(context), nil
}

// EncryptSecretWithContext performs AES-256-GCM with a domain-separation AAD and Node's enc:v1 format.
func EncryptSecretWithContext(plaintext string, key []byte, context string) (string, error) {
	if len(key) != keyBytes {
		return "", errors.New("数据加密密钥无效：需要 32 字节的已解析密钥，请使用 parseDataKey(VANTAGE_DATA_KEY) 生成。")
	}
	aad, err := contextAAD(context)
	if err != nil {
		return "", err
	}
	iv := make([]byte, ivBytes)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCMWithTagSize(block, tagBytes)
	if err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, []byte(plaintext), aad)
	ciphertext := sealed[:len(sealed)-tagBytes]
	tag := sealed[len(sealed)-tagBytes:]
	enc := base64.RawURLEncoding
	return EncryptedSecretPrefix + enc.EncodeToString(iv) + ":" + enc.EncodeToString(tag) + ":" + enc.EncodeToString(ciphertext), nil
}

func decryptError(reason string) error {
	return errors.New("无法解密已加密的持久化数据：" + reason + "。请设置与加密时相同的 VANTAGE_DATA_KEY 后重启服务；不会回退为明文读取。")
}

// DecryptSecretWithContext verifies and decrypts Node's enc:v1 AES-256-GCM format under context AAD.
func DecryptSecretWithContext(encoded string, key []byte, context string) (string, error) {
	aad, err := contextAAD(context)
	if err != nil {
		return "", err
	}
	if !IsEncryptedSecret(encoded) {
		return "", decryptError("数据不是受支持的 enc:v1 密文格式")
	}
	if len(key) != keyBytes {
		return "", decryptError("检测到已加密数据，但未配置 VANTAGE_DATA_KEY 或密钥长度无效")
	}
	parts := strings.Split(encoded[len(EncryptedSecretPrefix):], ":")
	if len(parts) != 3 {
		return "", decryptError("密文结构无效")
	}
	ivText, tagText, ciphertextText := parts[0], parts[1], parts[2]
	if ivText == "" || tagText == "" || !base64urlRe.MatchString(ivText) || !base64urlRe.MatchString(tagText) || !base64urlRe.MatchString(ciphertextText) {
		return "", decryptError("密文编码无效")
	}
	enc := base64.RawURLEncoding
	iv, err := enc.DecodeString(ivText)
	if err != nil {
		return "", decryptError("密文编码无效")
	}
	tag, err := enc.DecodeString(tagText)
	if err != nil {
		return "", decryptError("密文编码无效")
	}
	ciphertext, err := enc.DecodeString(ciphertextText)
	if err != nil {
		return "", decryptError("密文编码无效")
	}
	if len(iv) != ivBytes || len(tag) != tagBytes || enc.EncodeToString(iv) != ivText || enc.EncodeToString(tag) != tagText {
		return "", decryptError("密文参数无效")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", decryptError("VANTAGE_DATA_KEY 不匹配或密文已损坏")
	}
	gcm, err := cipher.NewGCMWithTagSize(block, tagBytes)
	if err != nil {
		return "", decryptError("VANTAGE_DATA_KEY 不匹配或密文已损坏")
	}
	sealed := append(append([]byte{}, ciphertext...), tag...)
	plain, err := gcm.Open(nil, iv, sealed, aad)
	if err != nil {
		return "", decryptError("VANTAGE_DATA_KEY 不匹配或密文已损坏")
	}
	return string(plain), nil
}

// EncryptSecret / DecryptSecret are the historical Compose helpers using vantage.compose.v1.
func EncryptSecret(plaintext string, key []byte) (string, error) {
	return EncryptSecretWithContext(plaintext, key, ComposeContext)
}
func DecryptSecret(encoded string, key []byte) (string, error) {
	return DecryptSecretWithContext(encoded, key, ComposeContext)
}
