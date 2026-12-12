package identity

import (
	"context"
	"database/sql"
	"fmt"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitydatascope "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/datascope"
	organizationunitpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/projection/organizationunit"
	userpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/projection/user"
	roleassignmentpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/roleassignment"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	"github.com/domainry/domainry-orm/query"
)

func (s *SQLIdentityStore) organizationUnitStore() *organizationunitpersistence.Store {
	return organizationunitpersistence.New(s, nowString)
}

func (s *SQLIdentityStore) userStore() *userpersistence.Store {
	return userpersistence.New(s, nowString)
}

func (s *SQLIdentityStore) ListIdentityOrganizationUnits(ctx context.Context, tenantID string) ([]identitymodel.IdentityOrganizationUnit, error) {
	return s.loadOrganizationUnits(ctx, tenantID)
}

func (s *SQLIdentityStore) ListIdentityOrganizationUnitsWithinDataScope(ctx context.Context, tenantID string, scope identitymodel.IdentityDataScopeFilter) ([]identitymodel.IdentityOrganizationUnit, error) {
	return s.organizationUnitStore().ListWithinDataScope(ctx, tenantID, scope)
}

func (s *SQLIdentityStore) GetIdentityOrganizationUnitWithinDataScope(ctx context.Context, tenantID, organizationUnitID string, scope identitymodel.IdentityDataScopeFilter) (identitymodel.IdentityOrganizationUnit, bool, error) {
	return s.organizationUnitStore().GetWithinDataScope(ctx, tenantID, organizationUnitID, scope)
}

func (s *SQLIdentityStore) UpsertIdentityOrganizationUnit(ctx context.Context, tenantID string, organizationUnit identitymodel.IdentityOrganizationUnit) error {
	return s.writeIdentityOrganizationUnit(ctx, s.db, tenantID, organizationUnit)
}

func (s *SQLIdentityStore) UpsertIdentityOrganizationUnitsAtomically(ctx context.Context, tenantID string, organizationUnits []identitymodel.IdentityOrganizationUnit) error {
	if _, err := identityTenantID(tenantID); err != nil {
		return err
	}
	if executor := transaction.ExecutorFromContext(ctx); executor != nil {
		for _, organizationUnit := range organizationUnits {
			if err := s.writeIdentityOrganizationUnit(ctx, executor, tenantID, organizationUnit); err != nil {
				return err
			}
		}
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, organizationUnit := range organizationUnits {
		if err := s.writeIdentityOrganizationUnit(ctx, tx, tenantID, organizationUnit); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLIdentityStore) UpsertIdentityOrganizationUnitsWithinDataScopeAtomically(ctx context.Context, tenantID string, organizationUnits []identitymodel.IdentityOrganizationUnit, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	return s.organizationUnitStore().UpsertManyWithinDataScope(ctx, tenantID, organizationUnits, scope)
}

func (s *SQLIdentityStore) writeIdentityOrganizationUnit(ctx context.Context, execer identityUserExecer, tenantID string, organizationUnit identitymodel.IdentityOrganizationUnit) error {
	return s.organizationUnitStore().Upsert(ctx, execer, tenantID, organizationUnit)
}

func (s *SQLIdentityStore) ListIdentityUsers(ctx context.Context, tenantID string) ([]identitymodel.IdentityUser, error) {
	return s.loadUsers(ctx, tenantID)
}

func (s *SQLIdentityStore) ListIdentityUsersWithinDataScope(ctx context.Context, tenantID string, scope identitymodel.IdentityDataScopeFilter) ([]identitymodel.IdentityUser, error) {
	return s.userStore().ListWithinDataScope(ctx, tenantID, scope)
}

func (s *SQLIdentityStore) ArchiveIdentityAccountWithinDataScope(ctx context.Context, tenantID, userID string, expectedVersion int64, scope identitymodel.IdentityDataScopeFilter) (int, bool, error) {
	return s.userStore().ArchiveWithinDataScope(ctx, tenantID, userID, expectedVersion, scope)
}

func (s *SQLIdentityStore) ListIdentityProfileBindingsByUser(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityProfileBinding, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	return NewIdentityProfileBindingStore(s).ListIdentityProfileBindingsByUser(ctx, tenantID, userID)
}

func (s *SQLIdentityStore) GetIdentityUser(ctx context.Context, tenantID, userID string) (identitymodel.IdentityUser, bool, error) {
	return s.userStore().Get(ctx, tenantID, userID)
}

func (s *SQLIdentityStore) GetIdentityUserWithinDataScope(ctx context.Context, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) (identitymodel.IdentityUser, bool, error) {
	return s.userStore().GetWithinDataScope(ctx, tenantID, userID, scope)
}

func (s *SQLIdentityStore) UpsertIdentityUser(ctx context.Context, tenantID string, user identitymodel.IdentityUser) error {
	if transactionExecutor := transaction.ExecutorFromContext(ctx); transactionExecutor != nil {
		return s.writeIdentityUser(ctx, transactionExecutor, tenantID, user)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.writeIdentityUser(ctx, tx, tenantID, user); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLIdentityStore) CreateIdentityUser(ctx context.Context, tenantID string, user identitymodel.IdentityUser) error {
	if transactionExecutor := transaction.ExecutorFromContext(ctx); transactionExecutor != nil {
		if err := s.userStore().CreateWithExecutor(ctx, transactionExecutor, tenantID, user); err != nil {
			return err
		}
		return s.ensureIdentitySubjectMembershipForUser(ctx, transactionExecutor, tenantID, user)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.userStore().CreateWithExecutor(ctx, tx, tenantID, user); err != nil {
		return err
	}
	if err := s.ensureIdentitySubjectMembershipForUser(ctx, tx, tenantID, user); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLIdentityStore) UpdateIdentityUserLocale(ctx context.Context, tenantID, userID, locale string, expectedVersion int64) (identitymodel.IdentityUser, bool, error) {
	return s.userStore().UpdateLocale(ctx, tenantID, userID, locale, expectedVersion)
}

func (s *SQLIdentityStore) UpsertIdentityUsersAtomically(ctx context.Context, tenantID string, users []identitymodel.IdentityUser) error {
	if _, err := identityTenantID(tenantID); err != nil {
		return err
	}
	if transactionExecutor := transaction.ExecutorFromContext(ctx); transactionExecutor != nil {
		for _, user := range users {
			if err := s.writeIdentityUser(ctx, transactionExecutor, tenantID, user); err != nil {
				return err
			}
		}
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, user := range users {
		if err := s.writeIdentityUser(ctx, tx, tenantID, user); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLIdentityStore) UpdateIdentityUsersWithinDataScopeAtomically(ctx context.Context, tenantID string, users []identitymodel.IdentityUser, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	return s.userStore().UpdateManyWithinDataScope(ctx, tenantID, users, scope)
}

type identityUserExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *SQLIdentityStore) writeIdentityUser(ctx context.Context, execer identityUserExecer, tenantID string, user identitymodel.IdentityUser) error {
	if err := s.userStore().Upsert(ctx, execer, tenantID, user); err != nil {
		return err
	}
	return s.ensureIdentitySubjectMembershipForUser(ctx, execer, tenantID, user)
}

func (s *SQLIdentityStore) UpsertIdentityUserWithRoleAssignmentsAtomically(
	ctx context.Context,
	tenantID string,
	user identitymodel.IdentityUser,
	assignments []identitymodel.IdentityUserRoleAssignment,
) error {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.writeIdentityUser(ctx, tx, tenantID, user); err != nil {
		return err
	}
	statement, arguments, err := query.NewTenantDeleteBuilder(s.sqlRenderer(), "_identity_user_role_assignments", tenantID).Where(query.Equal("user_id", user.UserID)).Build()
	if err != nil {
		return fmt.Errorf("build identity user role reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return err
	}
	for _, assignment := range assignments {
		if err := s.writeIdentityUserRoleAssignment(ctx, tx, tenantID, assignment); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLIdentityStore) UpsertIdentityUserWithRoleAssignmentsWithinDataScopeAtomically(
	ctx context.Context,
	tenantID string,
	user identitymodel.IdentityUser,
	assignments []identitymodel.IdentityUserRoleAssignment,
	scope identitymodel.IdentityDataScopeFilter,
) (bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	predicates := []query.Predicate{query.Equal("user_id", user.ID)}
	if !scope.Unrestricted {
		predicates = append(predicates, identitydatascope.UserExists(tenantID, query.TableColumn("_identity_user_role_assignments", "user_id"), scope))
	}
	statement, arguments, err := query.NewTenantDeleteBuilder(s.sqlRenderer(), "_identity_user_role_assignments", tenantID).
		Where(query.And(predicates...)).Build()
	if err != nil {
		return false, fmt.Errorf("build scoped identity user role reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return false, err
	}
	assignmentStore := roleassignmentpersistence.New(s, nowString)
	for _, assignment := range assignments {
		allowed, writeErr := assignmentStore.UpsertWithExecutorWithinDataScope(ctx, tx, tenantID, assignment, scope)
		if writeErr != nil || !allowed {
			return false, writeErr
		}
	}
	allowed, err := s.userStore().UpdateManyWithExecutorWithinDataScope(ctx, tx, tenantID, []identitymodel.IdentityUser{user}, scope)
	if err != nil || !allowed {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *SQLIdentityStore) RemoveIdentityUser(ctx context.Context, tenantID, userID string) error {
	return s.userStore().Remove(ctx, tenantID, userID)
}

func (s *SQLIdentityStore) RemoveIdentityUserWithinDataScope(ctx context.Context, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	return s.userStore().RemoveWithinDataScope(ctx, tenantID, userID, scope)
}

func (s *SQLIdentityStore) SetIdentityUserStatus(ctx context.Context, tenantID, userID string, status identitymodel.IdentityStatus) error {
	return s.userStore().SetStatus(ctx, tenantID, userID, status)
}

func (s *SQLIdentityStore) SetIdentityUserStatusWithinDataScope(ctx context.Context, tenantID, userID string, status identitymodel.IdentityStatus, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	return s.userStore().SetStatusWithinDataScope(ctx, tenantID, userID, status, scope)
}

func (s *SQLIdentityStore) DisableIdentityAccountWithinDataScope(ctx context.Context, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) (int, bool, error) {
	return s.userStore().DisableWithinDataScope(ctx, tenantID, userID, scope)
}

func (s *SQLIdentityStore) loadOrganizationUnits(ctx context.Context, tenantID string) ([]identitymodel.IdentityOrganizationUnit, error) {
	return s.organizationUnitStore().List(ctx, tenantID)
}

func (s *SQLIdentityStore) loadUsers(ctx context.Context, tenantID string) ([]identitymodel.IdentityUser, error) {
	return s.userStore().List(ctx, tenantID)
}

func (s *SQLIdentityStore) GlobalLoginNameAvailable(ctx context.Context, tenantID, userID, login string) (bool, error) {
	return s.userStore().GlobalLoginNameAvailable(ctx, tenantID, userID, login)
}

func (s *SQLIdentityStore) GlobalLoginTenant(ctx context.Context, login string) (string, bool, error) {
	return s.userStore().GlobalLoginTenant(ctx, login)
}
