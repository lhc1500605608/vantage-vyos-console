package model

// APIKeyStatus is the effective lifecycle state derived when a key is listed or authenticated.
type APIKeyStatus string

const (
	APIKeyStatusActive  APIKeyStatus = "active"
	APIKeyStatusRevoked APIKeyStatus = "revoked"
	APIKeyStatusExpired APIKeyStatus = "expired"
)

// APIKeyMetadata is the redacted management representation of an API key. It never
// contains the plaintext token or its stored hash.
type APIKeyMetadata struct {
	ID          int64        `json:"id"`
	Name        string       `json:"name"`
	Prefix      string       `json:"prefix"`
	Role        Role         `json:"role"`
	Permissions []Permission `json:"permissions"`
	CreatedBy   *int64       `json:"createdBy"`
	CreatedAt   int64        `json:"createdAt"`
	LastUsedAt  *int64       `json:"lastUsedAt"`
	ExpiresAt   *int64       `json:"expiresAt"`
	RevokedAt   *int64       `json:"revokedAt"`
	Status      APIKeyStatus `json:"status"`
}

type APIKeyListResult struct {
	APIKeys   []APIKeyMetadata `json:"apiKeys"`
	MaxActive int              `json:"maxActive"`
}

// APIKeyCreateResult is returned once by POST /api/auth/api-keys. Token is the only
// time the plaintext key leaves the server.
type APIKeyCreateResult struct {
	APIKey APIKeyMetadata `json:"apiKey"`
	Token  string         `json:"token"`
}
