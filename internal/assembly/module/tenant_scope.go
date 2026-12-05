package moduleassembly

import (
	"context"
	identitysdk "github.com/domainry/domainry-identity-sdk"
)

func (binding *moduleBinding) acceptsTenant(ctx context.Context, tenantID string) bool {
	if binding.runtime.TenantResolver == nil {
		return tenantID == string(binding.application.TenantID)
	}
	resolved, err := binding.runtime.TenantResolver.ResolveTenant(ctx, identitysdk.TenantID(tenantID))
	return err == nil && string(resolved) == tenantID
}
