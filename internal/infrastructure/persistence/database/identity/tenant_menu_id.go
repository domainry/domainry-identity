package identity

import (
	"github.com/domainry/domainry-foundation/entityid"
)

// TenantMenuID materializes one stable tenant-owned menu identity from the
// source-owned menu key. The Tenant participates in the digest because the
// current Identity schema uses a globally unique technical id.
func TenantMenuID(tenantID, menuKey string) string {
	value, err := entityid.Derive("menu", "identity.tenant-menu", tenantID, menuKey)
	if err != nil {
		return ""
	}
	return value
}
