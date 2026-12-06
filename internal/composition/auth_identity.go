package composition

import (
	"context"

	"github.com/domainry/domainry-foundation/requestcontext"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	authcontract "github.com/domainry/domainry-identity/internal/domain/auth/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

// tenantAuthIdentity adapts the tenant-neutral Auth domain port to the
// explicitly tenant-scoped Identity application service.
type tenantAuthIdentity struct {
	identity *identityapplication.IdentityApplicationService
}

func (a tenantAuthIdentity) scoped(ctx context.Context) (*identityapplication.IdentityApplicationService, error) {
	tenantID := requestcontext.TenantID(ctx)
	return a.identity.ForTenant(tenantID)
}

func (a tenantAuthIdentity) AssignUserRole(ctx context.Context, assignment identitymodel.IdentityUserRoleAssignment) error {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return err
	}
	return scoped.AssignUserRole(ctx, assignment)
}

func (a tenantAuthIdentity) ListRoles(ctx context.Context) ([]identitymodel.IdentityRole, error) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return nil, err
	}
	return scoped.ListRoles(ctx)
}

func (a tenantAuthIdentity) UpsertUser(ctx context.Context, user identitymodel.IdentityUser) error {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return err
	}
	return scoped.UpsertUser(ctx, user)
}

func (a tenantAuthIdentity) UserByID(ctx context.Context, userID string) (identitymodel.IdentityUser, bool, error) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	return scoped.UserByID(ctx, userID)
}

func (a tenantAuthIdentity) UserByLogin(ctx context.Context, login string) (identitymodel.IdentityUser, bool, error) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	return scoped.UserByLogin(ctx, login)
}

func (a tenantAuthIdentity) ActiveRolesForUser(ctx context.Context, userID string) ([]identitymodel.IdentityRole, error) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return nil, err
	}
	return scoped.ActiveRolesForUser(ctx, userID)
}

func (a tenantAuthIdentity) PublishedRoleDefinition(ctx context.Context, key string) (identitymodel.RoleSchema, bool) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return identitymodel.RoleSchema{}, false
	}
	return scoped.PublishedRoleDefinition(ctx, key)
}

func (a tenantAuthIdentity) ResolveEffectivePermissions(ctx context.Context, userID string) ([]string, error) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return nil, err
	}
	return scoped.ResolveEffectivePermissions(ctx, userID)
}

func (a tenantAuthIdentity) ResolvePrincipal(ctx context.Context, userID string) (identitymodel.Principal, error) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return identitymodel.Principal{}, err
	}
	return scoped.ResolvePrincipal(ctx, userID)
}

func (a tenantAuthIdentity) ResolvePrincipalForRole(ctx context.Context, userID, roleKey string) (identitymodel.Principal, error) {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return identitymodel.Principal{}, err
	}
	return scoped.ResolvePrincipalForRole(ctx, userID, roleKey)
}

func (a tenantAuthIdentity) ReconcileSystemManagedBusinessRoles(ctx context.Context, userID string) error {
	scoped, err := a.scoped(ctx)
	if err != nil {
		return err
	}
	return scoped.ReconcileSystemManagedBusinessRoles(ctx, userID)
}

func (a tenantAuthIdentity) UpdateUserLocale(ctx context.Context, tenantID, userID, locale string, expectedVersion int64) (identitymodel.IdentityUser, error) {
	scoped, err := a.identity.ForTenant(tenantID)
	if err != nil {
		return identitymodel.IdentityUser{}, err
	}
	return scoped.UpdateUserLocale(ctx, tenantID, userID, locale, expectedVersion)
}

var _ authcontract.AuthSystemManagedRoleReconciler = tenantAuthIdentity{}
var _ authcontract.AuthRoleAuthorization = tenantAuthIdentity{}
