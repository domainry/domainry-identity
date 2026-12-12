package repository

import (
	"context"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

// IdentityProjectRoleCatalogRepository is separate from IdentityRepository so
// domain repositories and test doubles that do not publish application role
// catalogs do not become a second implementation of this installation state.
type IdentityProjectRoleCatalogRepository interface {
	ListIdentityProjectRoleCatalogs(context.Context) ([]identitymodel.IdentityProjectRoleCatalog, error)
	UpsertIdentityProjectRoleCatalog(context.Context, identitymodel.IdentityProjectRoleCatalog) error
}
