package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"math/big"
	"strings"
	"unicode"

	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	RecoveryCodeCount    = 10
	RecoveryCodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
	RecoveryCodeLength   = 12
)

func generateNormalizedRecoveryCode() (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(RecoveryCodeAlphabet)))
	for i := 0; i < RecoveryCodeLength; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(RecoveryCodeAlphabet[n.Int64()])
	}
	return b.String(), nil
}

func FormatRecoveryCode(normalized string) string {
	var b strings.Builder
	for i, r := range normalized {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// NormalizeRecoveryCode accepts lowercase, spaces or missing dashes and returns the uppercase 12-char form.
func NormalizeRecoveryCode(input string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(input) {
		if r == '-' || unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	normalized := b.String()
	if len(normalized) != RecoveryCodeLength {
		return "", false
	}
	for i := 0; i < len(normalized); i++ {
		if strings.IndexByte(RecoveryCodeAlphabet, normalized[i]) < 0 {
			return "", false
		}
	}
	return normalized, true
}

func HashRecoveryCode(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return hex.EncodeToString(sum[:])
}

func GenerateRecoveryCodes() ([]string, error) {
	codes := make([]string, 0, RecoveryCodeCount)
	for i := 0; i < RecoveryCodeCount; i++ {
		normalized, err := generateNormalizedRecoveryCode()
		if err != nil {
			return nil, err
		}
		codes = append(codes, FormatRecoveryCode(normalized))
	}
	return codes, nil
}

type RecoveryService struct {
	db store.TxCapable
}

func NewRecoveryService(db store.TxCapable) *RecoveryService {
	return &RecoveryService{db: db}
}

func (r *RecoveryService) CountRemaining(userID int64) (int64, error) {
	var n int64
	err := r.db.QueryRow("SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL", userID).Scan(&n)
	return n, err
}

func (r *RecoveryService) Clear(userID int64) error {
	_, err := r.db.Exec("DELETE FROM mfa_recovery_codes WHERE user_id = ?", userID)
	return err
}

// ReplaceCodes deletes every existing code and inserts a fresh set. Caller must hold a transaction.
func (r *RecoveryService) ReplaceCodes(userID int64, now int64) ([]string, error) {
	codes, err := GenerateRecoveryCodes()
	if err != nil {
		return nil, err
	}
	if _, err := r.db.Exec("DELETE FROM mfa_recovery_codes WHERE user_id = ?", userID); err != nil {
		return nil, err
	}
	for _, code := range codes {
		normalized, ok := NormalizeRecoveryCode(code)
		if !ok {
			return nil, errInvalidToken
		}
		if _, err := r.db.Exec("INSERT INTO mfa_recovery_codes(user_id, code_hash, used_at, created_at) VALUES(?, ?, NULL, ?)", userID, HashRecoveryCode(normalized), now); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

// GenerateRecoveryCodes atomically replaces all recovery codes in one transaction.
func (r *RecoveryService) GenerateRecoveryCodes(userID int64, now int64) ([]string, error) {
	if db, ok := r.db.(*sql.DB); ok {
		var codes []string
		err := store.Tx(db, func(tx *sql.Tx) error {
			var id int64
			err := tx.QueryRow("SELECT id FROM users WHERE id = ?", userID).Scan(&id)
			if err == sql.ErrNoRows {
				return model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
			}
			if err != nil {
				return err
			}
			codes, err = NewRecoveryService(tx).ReplaceCodes(userID, now)
			return err
		})
		return codes, err
	}
	// Already inside a transaction.
	var id int64
	if err := r.db.QueryRow("SELECT id FROM users WHERE id = ?", userID).Scan(&id); err == sql.ErrNoRows {
		return nil, model.NewAppError(404, "USER_NOT_FOUND", "用户不存在。")
	} else if err != nil {
		return nil, err
	}
	return r.ReplaceCodes(userID, now)
}

// Consume atomically burns one unused matching code.
func (r *RecoveryService) Consume(userID int64, code string, now int64) (bool, error) {
	normalized, ok := NormalizeRecoveryCode(code)
	if !ok {
		return false, nil
	}
	res, err := r.db.Exec("UPDATE mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL", now, userID, HashRecoveryCode(normalized))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}
