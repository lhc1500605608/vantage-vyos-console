package auth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"net/url"
	"strings"

	"vantage/internal/model"
)

const (
	base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	totpPeriodSecs = 30
	totpDigits     = 6
	totpSecretSize = 20
)

func base32Encode(data []byte) string {
	var out strings.Builder
	var buffer uint32
	bits := 0
	for _, b := range data {
		buffer = (buffer << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(base32Alphabet[(buffer>>uint(bits))&31])
		}
		buffer &= (1 << uint(bits)) - 1
	}
	if bits > 0 {
		out.WriteByte(base32Alphabet[(buffer<<uint(5-bits))&31])
	}
	return out.String()
}

func base32Decode(secret string) ([]byte, bool) {
	var normalized strings.Builder
	for _, r := range strings.ToUpper(secret) {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '-' {
			continue
		}
		normalized.WriteRune(r)
	}
	s := strings.TrimRight(normalized.String(), "=")
	if s == "" {
		return nil, false
	}
	var buffer uint32
	bits := 0
	bytesOut := make([]byte, 0, len(s)*5/8)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(base32Alphabet, s[i])
		if idx < 0 {
			return nil, false
		}
		buffer = (buffer << 5) | uint32(idx)
		bits += 5
		if bits >= 8 {
			bits -= 8
			bytesOut = append(bytesOut, byte((buffer>>uint(bits))&0xff))
		}
		buffer &= (1 << uint(bits)) - 1
	}
	return bytesOut, true
}

// GenerateTotpSecret creates a 160-bit random secret encoded as uppercase base32 without padding.
func GenerateTotpSecret() (string, error) {
	raw, err := randomBytes(totpSecretSize)
	if err != nil {
		return "", err
	}
	return base32Encode(raw), nil
}

// TOTPURI builds the RFC 6238 otpauth URI with Node's parameter order and encoding.
func TOTPURI(issuer, label, secret string) string {
	// encodeURIComponent equivalent for a path/query label: QueryEscape without '+'.
	encode := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	return "otpauth://totp/" + encode(label) +
		"?secret=" + encode(secret) +
		"&issuer=" + encode(issuer) +
		"&algorithm=SHA1&digits=" + itoa(totpDigits) +
		"&period=" + itoa(totpPeriodSecs)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	buf := [20]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func hotp(key []byte, counter uint64) string {
	mac := hmac.New(sha1.New, key)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac.Write(msg[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	binaryCode := (uint32(digest[offset]&0x7f) << 24) |
		(uint32(digest[offset+1]) << 16) |
		(uint32(digest[offset+2]) << 8) |
		uint32(digest[offset+3])
	code := binaryCode % 1000000
	digits := [6]byte{}
	for i := 5; i >= 0; i-- {
		digits[i] = byte('0' + code%10)
		code /= 10
	}
	return string(digits[:])
}

// GenerateTotpCode returns the current code (exposed for tests/server-side callers only).
func GenerateTotpCode(secret string, nowMs int64) string {
	key, ok := base32Decode(secret)
	if !ok || nowMs < 0 {
		return ""
	}
	return hotp(key, uint64(nowMs/1000/totpPeriodSecs))
}

// VerifyTotp checks a 6-digit code in a +-1 step window; codes at or before lastUsedStep are rejected.
func VerifyTotp(secret, code string, nowMs int64, lastUsedStep *int64) (bool, int64) {
	key, ok := base32Decode(secret)
	if !ok || nowMs < 0 {
		return false, 0
	}
	normalized := strings.TrimSpace(code)
	if len(normalized) != 6 {
		return false, 0
	}
	for i := 0; i < 6; i++ {
		if normalized[i] < '0' || normalized[i] > '9' {
			return false, 0
		}
	}
	currentStep := nowMs / 1000 / totpPeriodSecs
	minimumUsed := int64(-1)
	if lastUsedStep != nil {
		minimumUsed = *lastUsedStep
	}
	matched := int64(-1)
	for _, offset := range []int64{1, 0, -1} {
		step := currentStep + offset
		if step < 0 {
			continue
		}
		expected := hotp(key, uint64(step))
		equal := len(expected) == len(normalized) && subtle.ConstantTimeCompare([]byte(expected), []byte(normalized)) == 1
		if equal && step > minimumUsed && (matched < 0 || step < matched) {
			matched = step
		}
	}
	if matched < 0 {
		return false, 0
	}
	return true, matched
}

// MfaStatusFor is a tiny helper used by handlers/tests to build the full MFA status.
func methodsFromFacts(facts UserMfaFacts, webauthnEnabled bool) []model.MfaMethod {
	methods := []model.MfaMethod{}
	if facts.TotpEnabled {
		methods = append(methods, model.MfaMethodTOTP)
	}
	if facts.PasskeyCount > 0 && webauthnEnabled {
		methods = append(methods, model.MfaMethodPasskey)
	}
	if facts.RecoveryCodesRemaining > 0 {
		methods = append(methods, model.MfaMethodRecovery)
	}
	return methods
}
