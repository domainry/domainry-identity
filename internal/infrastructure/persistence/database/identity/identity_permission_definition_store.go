package identity

import (
	"context"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	permissionpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/authorization/permission"
)

func (store *SQLIdentityStore) permissionDefinitionStore() *permissionpersistence.Store {
	return permissionpersistence.New(store, nowString)
}

func (store *SQLIdentityStore) ListIdentityPermissionDefinitions(ctx context.Context, tenantID string) ([]identitymodel.IdentityPermissionDefinitionRecord, error) {
	return store.permissionDefinitionStore().List(ctx, tenantID)
}

func (store *SQLIdentityStore) ListIdentityRoleAuthoringPermissionDefinitions(ctx context.Context, tenantID string) ([]identitymodel.IdentityPermissionDefinitionRecord, error) {
	return store.permissionDefinitionStore().ListRoleAuthoring(ctx, tenantID)
}

func (store *SQLIdentityStore) GetIdentityPermissionDefinition(ctx context.Context, tenantID, permissionKey string) (identitymodel.IdentityPermissionDefinitionRecord, bool, error) {
	return store.permissionDefinitionStore().Get(ctx, tenantID, permissionKey)
}

func (store *SQLIdentityStore) SetIdentityPermissionDefinitionEnabled(ctx context.Context, tenantID, permissionKey string, enabled bool) (bool, error) {
	return store.permissionDefinitionStore().SetEnabled(ctx, tenantID, permissionKey, enabled)
}

func (store *SQLIdentityStore) ReconcileIdentityPermissionDefinitions(ctx context.Context, request identitymodel.IdentityPermissionReconcileRequest) (identitymodel.IdentityPermissionReconcileReceipt, error) {
	return store.permissionDefinitionStore().Reconcile(ctx, request)
}
