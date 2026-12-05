package identity

import (
	"context"

	accountpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/account"
)

func (s *SQLIdentityStore) DisableIdentityAccount(ctx context.Context, tenantID, userID string) (int, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return 0, err
	}
	return accountpersistence.New(s, nowString).Disable(ctx, tenantID, userID)
}
