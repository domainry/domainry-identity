package authmodel

type AuthTenantLoginPolicy struct {
	TenantID               string `json:"-"`
	LocalPasswordEnabled   bool   `json:"local_password_enabled"`
	RequireMFAWhenEnrolled bool   `json:"require_mfa_when_enrolled"`
	Revision               int64  `json:"revision"`
	UpdatedBy              string `json:"updated_by,omitempty"`
	CreatedAt              string `json:"created_at,omitempty"`
	UpdatedAt              string `json:"updated_at,omitempty"`
}

type AuthTenantLoginPolicyUpdate struct {
	LocalPasswordEnabled   bool  `json:"local_password_enabled"`
	RequireMFAWhenEnrolled bool  `json:"require_mfa_when_enrolled"`
	ExpectedRevision       int64 `json:"expected_revision"`
}

func DefaultAuthTenantLoginPolicy(tenantID string) AuthTenantLoginPolicy {
	return AuthTenantLoginPolicy{TenantID: tenantID, LocalPasswordEnabled: true}
}
