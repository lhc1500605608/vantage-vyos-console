package containers

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"vantage/internal/model"
)

func newErr(status int, code, message string) *model.AppError {
	return model.NewAppError(status, code, message)
}

func validationErr(message string) *model.AppError {
	return model.NewAppError(400, "VALIDATION_ERROR", message)
}

// Ptr returns a pointer to v (handy for nullable DTO fields in tests and callers).
func Ptr[T any](v T) *T { return &v }

var imageReferenceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(?::\d+)?(?:/[a-z0-9][a-z0-9._-]*)*(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$`)

// NormalizeImageReference validates a public image reference and appends
// ":latest" when neither a tag nor a digest is present.
func NormalizeImageReference(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !imageReferenceRe.MatchString(value) {
		return "", validationErr("镜像引用格式无效：请输入小写仓库路径，可选 :tag 或 @sha256:digest，例如 nginx:1.27 或 ghcr.io/owner/app:latest。")
	}
	if strings.Contains(value, "@") {
		return value, nil
	}
	lastSlash := strings.LastIndex(value, "/")
	lastColon := strings.LastIndex(value, ":")
	if lastColon > lastSlash {
		return value, nil
	}
	return value + ":latest", nil
}

// TruncateRunes returns s cut to at most n characters.
func TruncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// ClipRunes appends an ellipsis when s is longer than max characters.
func ClipRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string([]rune(s)[:max-1]) + "…"
}

// EncodeURIComponent matches JavaScript's encodeURIComponent for label storage.
func EncodeURIComponent(value string) string {
	var b strings.Builder
	b.Grow(len(value))
	const hex = "0123456789ABCDEF"
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

// SafeDecodeURIComponent mirrors decodeURIComponent with a fallback to the raw text.
func SafeDecodeURIComponent(value string) string {
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return value
	}
	return decoded
}

// hashText ports the Node FNV-1a helper (UTF-16 code units, Math.imul).
func hashText(text string) uint32 {
	const prime = 0x01000193
	hash := uint32(0x811c9dc5)
	for _, unit := range utf16.Encode([]rune(text)) {
		hash ^= uint32(unit)
		hash *= prime
	}
	return hash
}

// idFor derives a deterministic 64-hex-character id from a seed.
func idFor(seed string) string {
	return strings.Repeat(fmt.Sprintf("%08x", hashText(seed)), 8)
}

func clampInt64(v, lo, hi int64) int64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
