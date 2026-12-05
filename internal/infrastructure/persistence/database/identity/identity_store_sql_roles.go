package identity

import (
	"context"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	rolepersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/authorization/role"
	rolerequestpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/authorization/rolerequest"
	roleassignmentpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/roleassignment"
)

func (s *SQLIdentityStore) roleStore() *rolepersistence.Store {
	return rolepersistence.New(s, nowString)
}

func (s *SQLIdentityStore) roleRequestStore() *rolerequestpersistence.Store {
	return rolerequestpersistence.New(s, nowString, func(ctx context.Context, execer rolerequestpersistence.Execer, tenantID string, assignment identitymodel.IdentityUserRoleAssignment) error {
		return s.writeIdentityUserRoleAssignment(ctx, execer, tenantID, assignment)
	}, func(ctx context.Context, execer rolerequestpersistence.Execer, tenantID string, assignment identitymodel.IdentityUserRoleAssignment, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
		return roleassignmentpersistence.New(s, nowString).UpsertWithExecutorWithinDataScope(ctx, execer, tenantID, assignment, scope)
	})
}

func (s *SQLIdentityStore) ListIdentityRoles(ctx context.Context, tenantID string) ([]identitymodel.IdentityRole, error) {
	return s.loadRoles(ctx, tenantID)
}

func (s *SQLIdentityStore) UpsertIdentityRole(ctx context.Context, tenantID string, role identitymodel.IdentityRole) error {
	return s.roleStore().Upsert(ctx, tenantID, role)
}

func (s *SQLIdentityStore) UpsertIdentityRoleWithExecutor(ctx context.Context, execer identityUserExecer, tenantID string, role identitymodel.IdentityRole) error {
	return s.roleStore().UpsertWithExecutor(ctx, execer, tenantID, role)
}

func (s *SQLIdentityStore) UpsertIdentityRolesWithExecutor(ctx context.Context, execer identityUserExecer, tenantID string, roles []identitymodel.IdentityRole) error {
	return s.roleStore().UpsertBatchWithExecutor(ctx, execer, tenantID, roles)
}

func (s *SQLIdentityStore) RemoveIdentityRole(ctx context.Context, tenantID, roleID string) error {
	return s.roleStore().Remove(ctx, tenantID, roleID)
}

func (s *SQLIdentityStore) AssignIdentityUserRole(ctx context.Context, tenantID string, assignment identitymodel.IdentityUserRoleAssignment) error {
	return s.writeIdentityUserRoleAssignment(ctx, s.db, tenantID, assignment)
}

func (s *SQLIdentityStore) AssignIdentityUserRoleWithinDataScope(ctx context.Context, tenantID string, assignment identitymodel.IdentityUserRoleAssignment, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	return roleassignmentpersistence.New(s, nowString).UpsertWithinDataScope(ctx, tenantID, assignment, scope)
}

func (s *SQLIdentityStore) writeIdentityUserRoleAssignment(ctx context.Context, execer identityUserExecer, tenantID string, assignment identitymodel.IdentityUserRoleAssignment) error {
	return roleassignmentpersistence.New(s, nowString).Upsert(ctx, execer, tenantID, assignment)
}

func (s *SQLIdentityStore) RemoveIdentityUserRole(ctx context.Context, tenantID, userID, roleID string) error {
	return s.roleStore().RemoveUserAssignment(ctx, tenantID, userID, roleID)
}

func (s *SQLIdentityStore) RemoveIdentityUserRoleWithinDataScope(ctx context.Context, tenantID, userID, roleID string, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	return s.roleStore().RemoveUserAssignmentWithinDataScope(ctx, tenantID, userID, roleID, scope)
}

func (s *SQLIdentityStore) ListIdentityUserRoleAssignments(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityUserRoleAssignment, error) {
	return s.loadUserRoleAssignments(ctx, tenantID, userID)
}

func (s *SQLIdentityStore) ListIdentityUserRoleAssignmentsWithinDataScope(ctx context.Context, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) ([]identitymodel.IdentityUserRoleAssignment, error) {
	return s.roleStore().ListUserAssignmentsWithinDataScope(ctx, tenantID, userID, scope)
}

func (s *SQLIdentityStore) CreateIdentityRoleRequest(ctx context.Context, tenantID string, request identitymodel.IdentityRoleRequest) (identitymodel.IdentityRoleRequest, error) {
	return s.roleRequestStore().Create(ctx, tenantID, request)
}

func (s *SQLIdentityStore) ListIdentityRoleRequests(ctx context.Context, tenantID, status, userID string) ([]identitymodel.IdentityRoleRequest, error) {
	return s.loadRoleRequests(ctx, tenantID, status, userID)
}

func (s *SQLIdentityStore) ListIdentityRoleRequestsWithinDataScope(ctx context.Context, tenantID, status, userID string, scope identitymodel.IdentityDataScopeFilter) ([]identitymodel.IdentityRoleRequest, error) {
	return s.roleRequestStore().ListWithinDataScope(ctx, tenantID, status, userID, scope)
}

func (s *SQLIdentityStore) UpdateIdentityRoleRequest(ctx context.Context, tenantID string, request identitymodel.IdentityRoleRequest) error {
	return s.roleRequestStore().Update(ctx, tenantID, request)
}

func (s *SQLIdentityStore) ApplyIdentityRoleRequestDecision(ctx context.Context, tenantID string, request identitymodel.IdentityRoleRequest, assignments []identitymodel.IdentityUserRoleAssignment, expectedStatus string) error {
	return s.roleRequestStore().ApplyDecision(ctx, tenantID, request, assignments, expectedStatus)
}

func (s *SQLIdentityStore) ApplyIdentityRoleRequestDecisionWithinDataScope(ctx context.Context, tenantID string, request identitymodel.IdentityRoleRequest, assignments []identitymodel.IdentityUserRoleAssignment, expectedStatus string, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	return s.roleRequestStore().ApplyDecisionWithinDataScope(ctx, tenantID, request, assignments, expectedStatus, scope)
}

func (s *SQLIdentityStore) loadRoles(ctx context.Context, tenantID string) ([]identitymodel.IdentityRole, error) {
	return s.roleStore().List(ctx, tenantID)
}

func (s *SQLIdentityStore) loadUserRoleAssignments(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityUserRoleAssignment, error) {
	return s.roleStore().ListUserAssignments(ctx, tenantID, userID)
}

func (s *SQLIdentityStore) loadRoleRequests(ctx context.Context, tenantID, status, userID string) ([]identitymodel.IdentityRoleRequest, error) {
	return s.roleRequestStore().List(ctx, tenantID, status, userID)
}

func (s *SQLIdentityStore) memoryRole(ctx context.Context, tenantID, roleID string) (identitymodel.IdentityRole, bool, error) {
	roles, err := s.ListIdentityRoles(ctx, tenantID)
	if err != nil {
		return identitymodel.IdentityRole{}, false, err
	}
	for _, role := range roles {
		if role.RoleID == roleID {
			return role, true, nil
		}
	}
	return identitymodel.IdentityRole{}, false, nil
}
