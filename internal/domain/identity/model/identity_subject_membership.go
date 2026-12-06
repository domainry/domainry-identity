package identitymodel

type IdentitySubject struct {
	ID           int64          `json:"id"`
	SubjectID    string         `json:"subject_id"`
	LoginName    string         `json:"login_name"`
	LoginNameKey string         `json:"-"`
	Status       IdentityStatus `json:"status"`
	Version      int64          `json:"version"`
	CreatedAt    string         `json:"created_at"`
	UpdatedAt    string         `json:"updated_at"`
}

type IdentityTenantMembership struct {
	ID        int64          `json:"id"`
	SubjectID string         `json:"subject_id"`
	TenantID  string         `json:"tenant_id"`
	UserID    string         `json:"user_id"`
	Status    IdentityStatus `json:"status"`
	CreatedAt string         `json:"created_at"`
	UpdatedAt string         `json:"updated_at"`
}
