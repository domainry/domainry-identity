package identity

import (
	"context"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	menupersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/authorization/menu"
)

func (s *SQLIdentityStore) menuStore() *menupersistence.Store {
	return menupersistence.New(s, nowString)
}

func (s *SQLIdentityStore) RemoveIdentityMenusAtomically(ctx context.Context, tenantID string, menus []identitymodel.IdentityMenu) error {
	return s.menuStore().RemoveIdentityMenusAtomically(ctx, tenantID, menus)
}

func (s *SQLIdentityStore) ListIdentityMenus(ctx context.Context, tenantID string) ([]identitymodel.IdentityMenu, error) {
	return s.menuStore().ListIdentityMenus(ctx, tenantID)
}

func (s *SQLIdentityStore) UpsertIdentityMenu(ctx context.Context, tenantID string, menu identitymodel.IdentityMenu) error {
	return s.menuStore().UpsertIdentityMenu(ctx, tenantID, menu)
}

func (s *SQLIdentityStore) RemoveIdentityMenu(ctx context.Context, tenantID, menuID string) error {
	return s.menuStore().RemoveIdentityMenu(ctx, tenantID, menuID)
}

func (s *SQLIdentityStore) SetIdentityRoleMenus(ctx context.Context, tenantID, roleID string, menuIDs []string) error {
	return s.menuStore().SetIdentityRoleMenus(ctx, tenantID, roleID, menuIDs)
}

func (s *SQLIdentityStore) ListIdentityRoleMenuAssignments(ctx context.Context, tenantID, roleID string) ([]identitymodel.IdentityRoleMenuAssignment, error) {
	return s.menuStore().ListIdentityRoleMenuAssignments(ctx, tenantID, roleID)
}

func (s *SQLIdentityStore) loadMenus(ctx context.Context, tenantID string) ([]identitymodel.IdentityMenu, error) {
	return s.menuStore().LoadMenus(ctx, tenantID)
}

func (s *SQLIdentityStore) loadRoleMenuAssignments(ctx context.Context, tenantID, roleID string) ([]identitymodel.IdentityRoleMenuAssignment, error) {
	return s.menuStore().LoadRoleMenuAssignments(ctx, tenantID, roleID)
}
