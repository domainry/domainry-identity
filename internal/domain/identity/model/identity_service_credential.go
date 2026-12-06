package identitymodel

type IdentityServiceCredentialStatus string

const (
	IdentityServiceCredentialActive  IdentityServiceCredentialStatus = "active"
	IdentityServiceCredentialRevoked IdentityServiceCredentialStatus = "revoked"
)

type IdentityServiceGrant struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
}

// IdentityServiceCredential is the non-secret management projection for one
// service or automation account credential. TokenDigest never crosses the
// application boundary; RawToken is returned only by create and rotate.
type IdentityServiceCredential struct {
	CredentialID   string                          `json:"credential_id"`
	TenantID       string                          `json:"-"`
	UserID         string                          `json:"user_id"`
	ApplicationKey string                          `json:"application_key"`
	Label          string                          `json:"label"`
	Audiences      []string                        `json:"audiences"`
	Grants         []IdentityServiceGrant          `json:"grants"`
	ExpiresAt      string                          `json:"expires_at"`
	Status         IdentityServiceCredentialStatus `json:"status"`
	LastUsedAt     string                          `json:"last_used_at,omitempty"`
	CreatedAt      string                          `json:"created_at"`
	UpdatedAt      string                          `json:"updated_at"`
}

type IdentityServiceCredentialSecret struct {
	IdentityServiceCredential
	Token string `json:"token"`
}
