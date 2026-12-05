package identity

import (
	"github.com/domainry/domainry-foundation/entityid"
)

func tenantRoleID(tenantID, roleKey string) string {
	value, err := entityid.Derive("role", "identity.tenant-role", tenantID, roleKey)
	if err != nil {
		return ""
	}
	return value
}

// TenantRoleID exposes the stable Identity-owned materialized role ID to
// the embedded module adapter without leaking the hashing convention.
func TenantRoleID(tenantID, roleKey string) string {
	return tenantRoleID(tenantID, roleKey)
}

// GlobalRoleID is stable for one source-owned global role catalog. It never
// includes a Tenant because the row is shared by every tenant.
func GlobalRoleID(sourceOwner, roleKey string) string {
	value, err := entityid.Derive("role", "identity.global-role", sourceOwner, roleKey)
	if err != nil {
		return ""
	}
	return value
}
