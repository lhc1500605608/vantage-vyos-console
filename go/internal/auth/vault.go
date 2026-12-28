package auth

import (
	"database/sql"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

var SecretNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,63}$`)

const (
	secretValueMax  = 16384
	referencePrefix = "${SECRET:"
)

func vaultUnavailable() error {
	return model.NewAppError(503, "SECRET_VAULT_UNAVAILABLE", "密钥库不可用：未配置有效的 VANTAGE_DATA_KEY，无法加密或解析密钥。请配置数据加密密钥后重启服务。")
}

func sanitizeForMessage(text string) string {
	var b strings.Builder
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	cleaned := b.String()
	if utf8.RuneCountInString(cleaned) > 80 {
		runes := []rune(cleaned)
		return string(runes[:80]) + "…"
	}
	return cleaned
}

func invalidReferenceName(name string) error {
	return model.NewAppError(400, "SECRET_INVALID_NAME", "密钥引用格式无效：引用的密钥名称 "+sanitizeForMessage(name)+" 不合法。占位符必须为 ${SECRET:name}，name 仅允许小写字母、数字、下划线，以字母开头，长度 2–64。")
}

func invalidReferenceSyntax() error {
	return model.NewAppError(400, "SECRET_INVALID_REFERENCE", "密钥引用格式无效：占位符缺少闭合的 }；正确语法为 ${SECRET:name}。")
}

// Vault is the encrypted Compose Secrets Vault. Plaintext is only held in memory during upsert/resolve.
type Vault struct {
	Store *store.Store
	DB    *sql.DB
	key   []byte
}

func NewVault(st *store.Store, cfg *config.Config) (*Vault, error) {
	key, err := ParseDataKey(cfg.VantageDataKey)
	if err != nil {
		return nil, err
	}
	return &Vault{Store: st, DB: st.DB(), key: key}, nil
}

func (v *Vault) Available() bool { return v.key != nil }

func (v *Vault) ValidateName(name string) (string, error) {
	if !SecretNamePattern.MatchString(name) {
		return "", model.NewAppError(400, "SECRET_INVALID_NAME", "密钥名称无效：必须以小写字母开头，仅包含小写字母、数字、下划线，长度 2–64。")
	}
	return name, nil
}

func validateSecretValue(value string) error {
	if utf8.RuneCountInString(value) < 1 || utf8.RuneCountInString(value) > secretValueMax {
		return model.NewAppError(400, "SECRET_INVALID_VALUE", "密钥值长度必须在 1–"+itoa(secretValueMax)+" 个字符之间。")
	}
	for _, r := range value {
		if (r >= 0 && r <= 8) || r == 0x0b || r == 0x0c || (r >= 0x0e && r <= 0x1f) || (r >= 0x7f && r <= 0x9f) {
			return model.NewAppError(400, "SECRET_INVALID_VALUE", "密钥值不能包含 NUL、其他控制字符或无效的 UTF-16 代理项。")
		}
	}
	if !utf8.ValidString(value) {
		return model.NewAppError(400, "SECRET_INVALID_VALUE", "密钥值不能包含 NUL、其他控制字符或无效的 UTF-16 代理项。")
	}
	return nil
}

func metadataFromRow(name string, createdAt, updatedAt int64, createdBy, updatedBy sql.NullInt64) model.SecretMetadata {
	m := model.SecretMetadata{Name: name, CreatedAt: createdAt, UpdatedAt: updatedAt}
	if createdBy.Valid {
		v := createdBy.Int64
		m.CreatedBy = &v
	}
	if updatedBy.Valid {
		v := updatedBy.Int64
		m.UpdatedBy = &v
	}
	return m
}

func (v *Vault) List() ([]model.SecretMetadata, error) {
	rows, err := v.DB.Query("SELECT name, created_at, updated_at, created_by, updated_by FROM vault_secrets ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SecretMetadata{}
	for rows.Next() {
		var name string
		var createdAt, updatedAt int64
		var createdBy, updatedBy sql.NullInt64
		if err := rows.Scan(&name, &createdAt, &updatedAt, &createdBy, &updatedBy); err != nil {
			return nil, err
		}
		out = append(out, metadataFromRow(name, createdAt, updatedAt, createdBy, updatedBy))
	}
	return out, rows.Err()
}

func (v *Vault) Has(name string) (bool, error) {
	var present int
	err := v.DB.QueryRow("SELECT 1 AS present FROM vault_secrets WHERE name = ?", name).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (v *Vault) Upsert(name, value string, actorID int64) (model.SecretUpsertResult, error) {
	var out model.SecretUpsertResult
	validName, err := v.ValidateName(name)
	if err != nil {
		return out, err
	}
	if err := validateSecretValue(value); err != nil {
		return out, err
	}
	if v.key == nil {
		return out, vaultUnavailable()
	}
	if actorID <= 0 {
		return out, model.NewAppError(400, "VALIDATION_ERROR", "密钥操作缺少有效的操作人。")
	}
	ciphertext, err := EncryptSecretWithContext(value, v.key, VaultContext)
	if err != nil {
		return out, err
	}
	now := time.Now().UnixMilli()
	err = store.Tx(v.DB, func(tx *sql.Tx) error {
		var createdAt, existingUpdated int64
		var createdBy sql.NullInt64
		err := tx.QueryRow("SELECT created_at, created_by, updated_at FROM vault_secrets WHERE name = ?", validName).Scan(&createdAt, &createdBy, &existingUpdated)
		existing := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		updatedAt := now
		if existing && existingUpdated+1 > updatedAt {
			updatedAt = existingUpdated + 1
		}
		if existing {
			if _, err := tx.Exec("UPDATE vault_secrets SET ciphertext = ?, updated_at = ?, updated_by = ? WHERE name = ?", ciphertext, updatedAt, actorID, validName); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec("INSERT INTO vault_secrets(name, ciphertext, created_at, updated_at, created_by, updated_by) VALUES(?, ?, ?, ?, ?, ?)", validName, ciphertext, now, updatedAt, actorID, actorID); err != nil {
				return err
			}
		}
		var finalCreatedAt, finalUpdatedAt int64
		var finalCreatedBy, finalUpdatedBy sql.NullInt64
		if err := tx.QueryRow("SELECT created_at, updated_at, created_by, updated_by FROM vault_secrets WHERE name = ?", validName).Scan(&finalCreatedAt, &finalUpdatedAt, &finalCreatedBy, &finalUpdatedBy); err != nil {
			return err
		}
		out = model.SecretUpsertResult{Created: !existing, Secret: metadataFromRow(validName, finalCreatedAt, finalUpdatedAt, finalCreatedBy, finalUpdatedBy)}
		return nil
	})
	return out, err
}

func (v *Vault) Remove(name string) (bool, error) {
	validName, err := v.ValidateName(name)
	if err != nil {
		return false, err
	}
	res, err := v.DB.Exec("DELETE FROM vault_secrets WHERE name = ?", validName)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// resolveTemplate walks only the original template; replacement values are never rescanned.
func resolveTemplate(template string, lookup func(name string) (string, error)) (string, error) {
	var output strings.Builder
	cursor := 0
	searchFrom := 0
	for {
		rel := strings.Index(template[searchFrom:], referencePrefix)
		if rel < 0 {
			break
		}
		start := searchFrom + rel
		endRel := strings.Index(template[start+len(referencePrefix):], "}")
		if endRel < 0 {
			return "", invalidReferenceSyntax()
		}
		end := start + len(referencePrefix) + endRel
		name := template[start+len(referencePrefix) : end]
		if !SecretNamePattern.MatchString(name) {
			return "", invalidReferenceName(name)
		}
		value, err := lookup(name)
		if err != nil {
			return "", err
		}
		output.WriteString(template[cursor:start])
		output.WriteString(value)
		cursor = end + 1
		searchFrom = cursor
	}
	output.WriteString(template[cursor:])
	return output.String(), nil
}

func (v *Vault) ExtractReferences(template string) ([]string, error) {
	seen := map[string]struct{}{}
	if _, err := resolveTemplate(template, func(name string) (string, error) {
		seen[name] = struct{}{}
		return "", nil
	}); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func (v *Vault) valueFor(name string) (string, error) {
	if v.key == nil {
		return "", vaultUnavailable()
	}
	var ciphertext string
	err := v.DB.QueryRow("SELECT ciphertext FROM vault_secrets WHERE name = ?", name).Scan(&ciphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return "", model.NewAppError(400, "SECRET_NOT_FOUND", "密钥库中不存在引用的密钥 "+name+"。")
	}
	if err != nil {
		return "", err
	}
	value, err := DecryptSecretWithContext(ciphertext, v.key, VaultContext)
	if err != nil {
		return "", model.NewAppError(503, "SECRET_VAULT_UNAVAILABLE", "密钥库条目 "+name+" 无法使用当前 VANTAGE_DATA_KEY 解密，请检查数据密钥或重新保存该密钥。")
	}
	return value, nil
}

// ResolveReferences expands every ${SECRET:name} in one pass, failing closed without a key.
func (v *Vault) ResolveReferences(template string) (string, error) {
	if v.key == nil {
		return "", vaultUnavailable()
	}
	names, err := v.ExtractReferences(template)
	if err != nil {
		return "", err
	}
	if len(names) == 0 {
		return template, nil
	}
	values := map[string]string{}
	return resolveTemplate(template, func(name string) (string, error) {
		if value, ok := values[name]; ok {
			return value, nil
		}
		value, err := v.valueFor(name)
		if err != nil {
			return "", err
		}
		values[name] = value
		return value, nil
	})
}
