package auth

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	MaxAvatarBytes     = 2 << 20
	MaxAvatarDimension = 4096
	MaxAvatarPixels    = MaxAvatarDimension * MaxAvatarDimension
	MaxEmailLength     = 254
)

// UpdateProfileInput is PUT /api/auth/profile. Nil fields are left unchanged;
// an empty avatarDataUrl removes the stored avatar.
type UpdateProfileInput struct {
	DisplayName   *string `json:"displayName"`
	Email         *string `json:"email"`
	AvatarDataURL *string `json:"avatarDataUrl"`
}

type AvatarImage struct {
	Mime string
	Data []byte
}

type UserAvatar struct {
	Mime      string
	Data      []byte
	UpdatedAt int64
}

var emailRe = regexp.MustCompile("^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")

func validateEmail(v string) (string, error) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > MaxEmailLength || utf8.RuneCountInString(trimmed) > MaxEmailLength {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "邮箱地址不能超过 254 个字符。")
	}
	if hasControlChars(trimmed) || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "邮箱地址格式无效。")
	}
	at := strings.LastIndexByte(trimmed, '@')
	if at <= 0 || at >= len(trimmed)-1 {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "邮箱地址格式无效。")
	}
	local := trimmed[:at]
	if utf8.RuneCountInString(local) > 64 || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "邮箱地址格式无效。")
	}
	if !emailRe.MatchString(trimmed) {
		return "", model.NewAppError(400, "VALIDATION_ERROR", "邮箱地址格式无效。")
	}
	// Preserve the local-part case and normalize the domain for stable display.
	return local + "@" + strings.ToLower(trimmed[at+1:]), nil
}

func detectImageMime(data []byte) string {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "image/png"
	case len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF:
		return "image/jpeg"
	case len(data) >= 12 && bytes.Equal(data[:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "image/webp"
	}
	return ""
}

func webpDimensions(data []byte) (int, int, error) {
	if len(data) < 30 {
		return 0, 0, errors.New("webp too short")
	}
	payload := data[20:]
	switch string(data[12:16]) {
	case "VP8 ":
		if payload[3] != 0x9d || payload[4] != 0x01 || payload[5] != 0x2a {
			return 0, 0, errors.New("bad vp8 keyframe")
		}
		width := int(binary.LittleEndian.Uint16(payload[6:8]) & 0x3fff)
		height := int(binary.LittleEndian.Uint16(payload[8:10]) & 0x3fff)
		return width, height, nil
	case "VP8L":
		if payload[0] != 0x2f {
			return 0, 0, errors.New("bad vp8l signature")
		}
		bits := binary.LittleEndian.Uint32(payload[1:5])
		width := int(bits&0x3fff) + 1
		height := int((bits>>14)&0x3fff) + 1
		return width, height, nil
	case "VP8X":
		width := 1 + (int(payload[4]) | int(payload[5])<<8 | int(payload[6])<<16)
		height := 1 + (int(payload[7]) | int(payload[8])<<8 | int(payload[9])<<16)
		return width, height, nil
	}
	return 0, 0, errors.New("unknown webp chunk")
}

func inspectAvatar(data []byte) (string, int, int, error) {
	mime := detectImageMime(data)
	switch mime {
	case "image/png", "image/jpeg":
		cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil || format != strings.TrimPrefix(mime, "image/") {
			return "", 0, 0, model.NewAppError(400, "AVATAR_INVALID_IMAGE", "头像图片内容无效。")
		}
		return mime, cfg.Width, cfg.Height, nil
	case "image/webp":
		width, height, err := webpDimensions(data)
		if err != nil {
			return "", 0, 0, model.NewAppError(400, "AVATAR_INVALID_IMAGE", "头像图片内容无效。")
		}
		return mime, width, height, nil
	}
	return "", 0, 0, model.NewAppError(400, "AVATAR_INVALID_IMAGE", "头像图片内容无效。")
}

// ParseAvatarDataURL strictly validates a base64 image data URL: declared MIME,
// magic bytes, decoded size and dimensions must all agree.
func ParseAvatarDataURL(raw string) (*AvatarImage, error) {
	dataURL := strings.TrimSpace(raw)
	comma := strings.IndexByte(dataURL, ',')
	if comma < 0 {
		return nil, model.NewAppError(400, "AVATAR_INVALID_TYPE", "头像仅支持 PNG、JPEG 或 WebP 图片。")
	}
	header := strings.ToLower(dataURL[:comma])
	if !strings.HasPrefix(header, "data:") || !strings.HasSuffix(header, ";base64") {
		return nil, model.NewAppError(400, "AVATAR_INVALID_TYPE", "头像仅支持 PNG、JPEG 或 WebP 图片。")
	}
	declared := strings.TrimSuffix(strings.TrimPrefix(header, "data:"), ";base64")
	if declared != "image/png" && declared != "image/jpeg" && declared != "image/webp" {
		return nil, model.NewAppError(400, "AVATAR_INVALID_TYPE", "头像仅支持 PNG、JPEG 或 WebP 图片。")
	}
	encoded := dataURL[comma+1:]
	if len(encoded) > base64.StdEncoding.EncodedLen(MaxAvatarBytes) {
		return nil, model.NewAppError(400, "AVATAR_TOO_LARGE", "头像图片不能超过 2 MB。")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(data) == 0 {
		return nil, model.NewAppError(400, "AVATAR_INVALID_IMAGE", "头像图片内容无效。")
	}
	if len(data) > MaxAvatarBytes {
		return nil, model.NewAppError(400, "AVATAR_TOO_LARGE", "头像图片不能超过 2 MB。")
	}
	detected, width, height, err := inspectAvatar(data)
	if err != nil {
		return nil, err
	}
	if detected != declared {
		return nil, model.NewAppError(400, "AVATAR_INVALID_TYPE", "头像文件内容与声明的图片格式不一致。")
	}
	if width < 1 || height < 1 || width > MaxAvatarDimension || height > MaxAvatarDimension || width*height > MaxAvatarPixels {
		return nil, model.NewAppError(400, "AVATAR_INVALID_IMAGE", "头像尺寸需在 1–4096 像素之间。")
	}
	return &AvatarImage{Mime: detected, Data: data}, nil
}

func writeAvatar(q store.TxCapable, userID int64, avatar *AvatarImage, now int64) error {
	if avatar == nil {
		_, err := q.Exec("DELETE FROM user_avatars WHERE user_id = ?", userID)
		return err
	}
	_, err := q.Exec(
		`INSERT INTO user_avatars(user_id, mime, data, updated_at) VALUES(?, ?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET mime = excluded.mime, data = excluded.data, updated_at = excluded.updated_at`,
		userID, avatar.Mime, avatar.Data, now,
	)
	return err
}

// LoadUserAvatar returns nil (without error) when the user has no avatar.
func LoadUserAvatar(q store.TxCapable, userID int64) (*UserAvatar, error) {
	var av UserAvatar
	err := q.QueryRow("SELECT mime, data, updated_at FROM user_avatars WHERE user_id = ?", userID).Scan(&av.Mime, &av.Data, &av.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &av, nil
}

func avatarURLFor(userID int64, updatedAt sql.NullInt64) string {
	if !updatedAt.Valid {
		return ""
	}
	return "/api/users/" + strconv.FormatInt(userID, 10) + "/avatar?v=" + strconv.FormatInt(updatedAt.Int64, 10)
}

func validateProfileFields(displayName, email *string, avatarDataURL *string) (*string, *string, *AvatarImage, bool, error) {
	var cleanName *string
	if displayName != nil {
		v, err := validateDisplayName(*displayName)
		if err != nil {
			return nil, nil, nil, false, err
		}
		cleanName = &v
	}
	var cleanEmail *string
	if email != nil {
		v, err := validateEmail(*email)
		if err != nil {
			return nil, nil, nil, false, err
		}
		cleanEmail = &v
	}
	avatarSet := avatarDataURL != nil
	var avatar *AvatarImage
	if avatarSet && *avatarDataURL != "" {
		parsed, err := ParseAvatarDataURL(*avatarDataURL)
		if err != nil {
			return nil, nil, nil, false, err
		}
		avatar = parsed
	}
	return cleanName, cleanEmail, avatar, avatarSet, nil
}

// UpdateProfile applies a self-service profile change for the authenticated user.
// It never touches role, permissions, password or MFA state.
func (s *UserService) UpdateProfile(userID int64, input UpdateProfileInput) error {
	if input.DisplayName == nil && input.Email == nil && input.AvatarDataURL == nil {
		return model.NewAppError(400, "VALIDATION_ERROR", "请至少修改一项资料。")
	}
	cleanName, cleanEmail, avatar, avatarSet, err := validateProfileFields(input.DisplayName, input.Email, input.AvatarDataURL)
	if err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	return store.Tx(s.DB, func(tx *sql.Tx) error {
		row, err := requireUserRow(tx, userID)
		if err != nil {
			return err
		}
		displayName := row.DisplayName
		if cleanName != nil {
			displayName = *cleanName
		}
		email := row.Email
		if cleanEmail != nil {
			email = *cleanEmail
		}
		if _, err := tx.Exec("UPDATE users SET display_name = ?, email = ?, updated_at = ? WHERE id = ?", displayName, email, now, row.ID); err != nil {
			return err
		}
		if avatarSet {
			return writeAvatar(tx, row.ID, avatar, now)
		}
		return nil
	})
}
