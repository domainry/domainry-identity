package authmodel

type AuthSession struct {
	SessionID string `json:"session_id"`

	TenantID              string     `json:"tenant_id"`
	AccessToken           string     `json:"access_token"`
	RefreshToken          string     `json:"refresh_token,omitempty"`
	TokenType             string     `json:"token_type"`
	ExpiresAt             string     `json:"expires_at"`
	User                  AuthUser   `json:"user"`
	Roles                 []AuthRole `json:"roles"`
	DefaultRole           string     `json:"default_role"`
	ActiveRole            string     `json:"active_role"`
	Permissions           []string   `json:"permissions"`
	MustChangePassword    bool       `json:"must_change_password"`
	AuthenticationTime    int64      `json:"auth_time,omitempty"`
	AuthenticationMethods []string   `json:"amr,omitempty"`
	AssuranceLevel        string     `json:"acr,omitempty"`
}

type AuthenticationContext struct {
	AuthenticationTime    int64
	Methods               []string
	AssuranceLevel        string
	AuthenticatedProvider string
	ProviderSubject       string
}

type AuthenticationOutcome struct {
	Status          string                 `json:"status"`
	Session         *AuthSession           `json:"session,omitempty"`
	Challenge       *AuthProviderChallenge `json:"challenge,omitempty"`
	TenantSelection *TenantSelection       `json:"tenant_selection,omitempty"`
}

const (
	AuthenticationStatusAuthenticated           = "authenticated"
	AuthenticationStatusChallengeRequired       = "challenge_required"
	AuthenticationStatusTenantSelectionRequired = "tenant_selection_required"
)

type TenantMembership struct {
	TenantID    string   `json:"tenant_id"`
	UserID      string   `json:"user_id"`
	Label       string   `json:"label"`
	DefaultRole string   `json:"default_role,omitempty"`
	RoleKeys    []string `json:"role_keys,omitempty"`
}

type TenantSelection struct {
	Credential  string             `json:"credential,omitempty"`
	Memberships []TenantMembership `json:"memberships"`
	ExpiresAt   string             `json:"expires_at"`
}

type AuthTenantSelectionCredential struct {
	TokenHash             string   `json:"-"`
	SubjectID             string   `json:"subject_id"`
	ApplicationKey        string   `json:"application_key"`
	AuthenticationTime    int64    `json:"auth_time"`
	AuthenticationMethods []string `json:"amr"`
	AssuranceLevel        string   `json:"acr"`
	ExpiresAt             string   `json:"expires_at"`
	ConsumedAt            string   `json:"consumed_at,omitempty"`
	CreatedAt             string   `json:"created_at"`
}
