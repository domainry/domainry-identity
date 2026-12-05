package identitymodel

// IdentityTenantUsageGroup is one database-produced aggregate bucket. It
// intentionally has no user-level fields.
type IdentityTenantUsageGroup struct {
	TenantID    string
	AccountType IdentityAccountType
	Status      IdentityStatus
	Count       int64
}

// IdentityTenantActiveHumanRoleCount is a database-produced scalar per
// Tenant. Persistence de-duplicates users before counting and never returns
// a user identifier to the application layer.
type IdentityTenantActiveHumanRoleCount struct {
	TenantID string
	Count    int64
}

type IdentityTenantAccountCounts struct {
	ActiveHumanAccounts               int64
	ActiveHumanAccountsWithActiveRole int64
	DisabledHumanAccounts             int64
	ServiceAccounts                   int64
	AutomationAccounts                int64
}

type IdentityTenantUsage struct {
	TenantID string
	Accounts IdentityTenantAccountCounts
}

type IdentityTenantUsagePage struct {
	Items      []IdentityTenantUsage
	NextCursor string
}

type IdentityTenantUsageGrant struct {
	InstallationID        string
	ApplicationKey        string
	SubjectID             string
	AuditTenantID         string
	PermissionKey         string
	AuthorizationRevision string
	AuthorizationAuditID  string
}

type IdentityTenantUsageCatalogEntry struct {
	TenantID   string
	Status     string
	Known      bool
	Authorized bool
}

type IdentityTenantUsageCatalogPage struct {
	CatalogRevision string
	Tenants         []IdentityTenantUsageCatalogEntry
}
