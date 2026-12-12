package identity

import (
	"context"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	organizationunitpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/projection/organizationunit"
)

func (s *SQLIdentityStore) SearchIdentityOrganizationUnitsWithinDataScope(ctx context.Context, tenantID string, queryValue identitymodel.IdentityListQuery, scope identitymodel.IdentityDataScopeFilter) (identitymodel.IdentityOrganizationUnitPage, error) {
	return organizationunitpersistence.New(s, nowString).SearchWithinDataScope(ctx, tenantID, queryValue, scope)
}
