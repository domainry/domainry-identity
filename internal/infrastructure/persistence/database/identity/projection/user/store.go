package user

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/domainry/domainry-foundation/apperror"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/timevalue"
	identitytransaction "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
)

type Backend interface {
	DB() *sql.DB
	SQLRenderer() ormdialect.Renderer
	ApplyUpsert(*query.InsertBuilder, []string, ...string) *query.InsertBuilder
	QueryIdentityContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryIdentityRowContext(context.Context, string, ...any) *sql.Row
}

type Execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type mutationExecer interface {
	Execer
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type Store struct {
	backend Backend
	now     func() string
}

func New(backend Backend, now func() string) *Store { return &Store{backend: backend, now: now} }

func (s *Store) List(ctx context.Context, tenantID string) ([]identitymodel.IdentityUser, error) {
	return s.list(ctx, tenantID, identitymodel.IdentityDataScopeFilter{Unrestricted: true}, true)
}

func (s *Store) ListWithinDataScope(ctx context.Context, tenantID string, scope identitymodel.IdentityDataScopeFilter) ([]identitymodel.IdentityUser, error) {
	return s.list(ctx, tenantID, scope, false)
}

func (s *Store) list(ctx context.Context, tenantID string, scope identitymodel.IdentityDataScopeFilter, includeDeleted bool) ([]identitymodel.IdentityUser, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return nil, err
	}
	builder := selectUsers(s.backend.SQLRenderer(), tenantID).OrderBy(query.Ascending("id"))
	if !includeDeleted {
		builder.Where(query.NotEqual("status", string(identitymodel.IdentityStatusDeleted)))
	}
	applyUserDataScope(builder, scope)
	statement, arguments, err := builder.Build()
	if err != nil {
		return nil, fmt.Errorf("build identity users query: %w", err)
	}
	rows, err := s.backend.QueryIdentityContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []identitymodel.IdentityUser{}
	for rows.Next() {
		item, scanErr := scan(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) Get(ctx context.Context, tenantID, userID string) (identitymodel.IdentityUser, bool, error) {
	return s.GetWithinDataScope(ctx, tenantID, userID, identitymodel.IdentityDataScopeFilter{Unrestricted: true})
}

func (s *Store) GetWithinDataScope(ctx context.Context, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) (identitymodel.IdentityUser, bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	predicates := []query.Predicate{query.Equal("user_id", strings.TrimSpace(userID))}
	if !scope.Unrestricted {
		predicates = append(predicates, userDataScopePredicate(scope))
	}
	statement, arguments, err := selectUsers(s.backend.SQLRenderer(), tenantID).Where(query.And(predicates...)).Build()
	if err != nil {
		return identitymodel.IdentityUser{}, false, fmt.Errorf("build identity user query: %w", err)
	}
	item, err := scan(s.backend.QueryIdentityRowContext(ctx, statement, arguments...))
	if errors.Is(err, sql.ErrNoRows) {
		return identitymodel.IdentityUser{}, false, nil
	}
	return item, err == nil, err
}

func applyUserDataScope(builder *query.SelectBuilder, scope identitymodel.IdentityDataScopeFilter) {
	if !scope.Unrestricted {
		builder.Where(userDataScopePredicate(scope))
	}
}

func userDataScopePredicate(scope identitymodel.IdentityDataScopeFilter) query.Predicate {
	scope = scope.Normalized()
	if scope.Unrestricted {
		return query.AlwaysTrue()
	}
	predicates := make([]query.Predicate, 0, 2)
	if len(scope.OwnerUserIDs) > 0 {
		values := make([]any, len(scope.OwnerUserIDs))
		for index := range scope.OwnerUserIDs {
			values[index] = scope.OwnerUserIDs[index]
		}
		predicates = append(predicates, query.In("user_id", values...))
	}
	if len(scope.OwnerOrgIDs) > 0 {
		values := make([]any, len(scope.OwnerOrgIDs))
		for index := range scope.OwnerOrgIDs {
			values[index] = scope.OwnerOrgIDs[index]
		}
		predicates = append(predicates, query.In("org_id", values...))
	}
	if len(predicates) == 0 {
		return query.AlwaysFalse()
	}
	return query.Or(predicates...)
}

func (s *Store) Upsert(ctx context.Context, execer Execer, tenantID string, item identitymodel.IdentityUser) error {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return err
	}
	if item.UserID == "" {
		return fmt.Errorf("user id is required")
	}
	if item.Status == "" {
		item.Status = identitymodel.IdentityStatusActive
	}
	if item.AccountType == "" {
		item.AccountType = identitymodel.IdentityAccountHuman
	}
	now := s.now()
	var version int64
	var createdAt int64
	statement, arguments, err := query.NewTenantSelectBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).Columns("version", "created_at").Where(query.Equal("user_id", item.UserID)).Build()
	if err != nil {
		return fmt.Errorf("build identity user version query: %w", err)
	}
	switch existingErr := execer.QueryRowContext(ctx, statement, arguments...).Scan(&version, &createdAt); existingErr {
	case nil:
		item.Version, item.CreatedAt = version+1, timevalue.String(createdAt)
	case sql.ErrNoRows:
		item.Version, item.CreatedAt = 1, now
	default:
		return existingErr
	}
	item.UpdatedAt = now
	insert := query.NewTenantInsertBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).
		Columns("user_id", "name", "given_name", "middle_name", "family_name", "name_prefix", "name_suffix", "native_name", "name_locale", "email", "login_name_key", "phone", "account_type", "locale", "timezone", "org_id", "support_org_id", "manager_user_id", "reporting_path", "worker_no", "worker_type", "work_status", "start_date", "end_date", "status", "version", "created_at", "updated_at").
		Values(item.UserID, item.Name, item.GivenName, item.MiddleName, item.FamilyName, item.NamePrefix, item.NameSuffix, item.NativeName, item.NameLocale, item.Email, identitymodel.IdentityLoginNameKey(item.Email), item.Phone, string(item.AccountType), item.Locale, item.Timezone, nullable(item.OrgID), nullable(item.SupportOrgID), nullable(item.ManagerUserID), item.ReportingPath, item.WorkerNo, string(item.WorkerType), string(item.WorkStatus), nullable(item.StartDate), nullable(item.EndDate), string(item.Status), item.Version, timevalue.Millis(item.CreatedAt), timevalue.Millis(item.UpdatedAt))

	statement, arguments, err = insert.Build()
	if err != nil {
		return fmt.Errorf("build identity user upsert: %w", err)
	}
	if item.Version > 1 {
		update := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID)
		columns := []string{"user_id", "name", "given_name", "middle_name", "family_name", "name_prefix", "name_suffix", "native_name", "name_locale", "email", "login_name_key", "phone", "account_type", "locale", "timezone", "org_id", "support_org_id", "manager_user_id", "reporting_path", "worker_no", "worker_type", "work_status", "start_date", "end_date", "status", "version", "created_at", "updated_at"}
		values := []any{item.UserID, item.Name, item.GivenName, item.MiddleName, item.FamilyName, item.NamePrefix, item.NameSuffix, item.NativeName, item.NameLocale, item.Email, identitymodel.IdentityLoginNameKey(item.Email), item.Phone, string(item.AccountType), item.Locale, item.Timezone, nullable(item.OrgID), nullable(item.SupportOrgID), nullable(item.ManagerUserID), item.ReportingPath, item.WorkerNo, string(item.WorkerType), string(item.WorkStatus), nullable(item.StartDate), nullable(item.EndDate), string(item.Status), item.Version, timevalue.Millis(item.CreatedAt), timevalue.Millis(item.UpdatedAt)}
		for index, column := range columns {
			if column != "user_id" && column != "created_at" {
				update.Set(column, values[index])
			}
		}
		statement, arguments, err = update.Where(query.And(query.Equal("user_id", item.UserID), query.Equal("version", item.Version-1), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted"))).Build()
		if err != nil {
			return err
		}
	}

	result, err := execer.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return loginNameWriteError(err)
	}
	if item.Version > 1 {
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("identity user changed or was erased")
		}
	}
	return nil
}

func (s *Store) Create(ctx context.Context, tenantID string, item identitymodel.IdentityUser) error {
	return s.CreateWithExecutor(ctx, s.backend.DB(), tenantID, item)
}

func (s *Store) CreateWithExecutor(ctx context.Context, execer Execer, tenantID string, item identitymodel.IdentityUser) error {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return err
	}
	if strings.TrimSpace(item.UserID) == "" {
		return fmt.Errorf("user id is required")
	}
	if item.Status == "" {
		item.Status = identitymodel.IdentityStatusActive
	}
	if item.AccountType == "" {
		item.AccountType = identitymodel.IdentityAccountHuman
	}
	now := s.now()
	item.Version, item.CreatedAt, item.UpdatedAt = 1, now, now
	insert := query.NewTenantInsertBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).
		Columns("user_id", "name", "given_name", "middle_name", "family_name", "name_prefix", "name_suffix", "native_name", "name_locale", "email", "login_name_key", "phone", "account_type", "locale", "timezone", "org_id", "support_org_id", "manager_user_id", "reporting_path", "worker_no", "worker_type", "work_status", "start_date", "end_date", "status", "version", "created_at", "updated_at").
		Values(item.UserID, item.Name, item.GivenName, item.MiddleName, item.FamilyName, item.NamePrefix, item.NameSuffix, item.NativeName, item.NameLocale, item.Email, identitymodel.IdentityLoginNameKey(item.Email), item.Phone, string(item.AccountType), item.Locale, item.Timezone, nullable(item.OrgID), nullable(item.SupportOrgID), nullable(item.ManagerUserID), item.ReportingPath, item.WorkerNo, string(item.WorkerType), string(item.WorkStatus), nullable(item.StartDate), nullable(item.EndDate), string(item.Status), item.Version, timevalue.Millis(item.CreatedAt), timevalue.Millis(item.UpdatedAt))
	statement, arguments, err := insert.Build()
	if err != nil {
		return fmt.Errorf("build identity user create: %w", err)
	}
	_, err = execer.ExecContext(ctx, statement, arguments...)
	return loginNameWriteError(err)
}

// UpdateManyWithExecutorCAS updates complete user projections only when every
// row is still at the version validated by the application service and still
// matches the trusted data scope. Any mismatch is reported as false so the
// enclosing transaction can roll back all earlier effects.
func (s *Store) UpdateManyWithExecutorCAS(ctx context.Context, execer Execer, tenantID string, items []identitymodel.IdentityUser, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return false, err
	}
	for _, item := range items {
		if strings.TrimSpace(item.UserID) == "" || item.Version < 1 {
			return false, fmt.Errorf("user id and current version are required")
		}
		if item.Status == "" {
			item.Status = identitymodel.IdentityStatusActive
		}
		if item.AccountType == "" {
			item.AccountType = identitymodel.IdentityAccountHuman
		}
		predicates := []query.Predicate{query.Equal("user_id", item.UserID), query.Equal("version", item.Version), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted")}
		if !scope.Unrestricted {
			predicates = append(predicates, userDataScopePredicate(scope))
		}
		statement, arguments, buildErr := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).
			Set("name", item.Name).Set("given_name", item.GivenName).Set("middle_name", item.MiddleName).
			Set("family_name", item.FamilyName).Set("name_prefix", item.NamePrefix).Set("name_suffix", item.NameSuffix).
			Set("native_name", item.NativeName).Set("name_locale", item.NameLocale).Set("email", item.Email).Set("login_name_key", identitymodel.IdentityLoginNameKey(item.Email)).
			Set("phone", item.Phone).Set("account_type", string(item.AccountType)).Set("locale", item.Locale).
			Set("timezone", item.Timezone).Set("org_id", nullable(item.OrgID)).Set("support_org_id", nullable(item.SupportOrgID)).
			Set("manager_user_id", nullable(item.ManagerUserID)).Set("reporting_path", item.ReportingPath).Set("worker_no", item.WorkerNo).
			Set("worker_type", string(item.WorkerType)).Set("work_status", string(item.WorkStatus)).Set("start_date", nullable(item.StartDate)).
			Set("end_date", nullable(item.EndDate)).Set("status", string(item.Status)).
			SetExpression("version", query.Add(query.Column("version"), query.Value(1))).Set("updated_at", timevalue.Millis(s.now())).
			Where(query.And(predicates...)).Build()
		if buildErr != nil {
			return false, fmt.Errorf("build CAS identity user update: %w", buildErr)
		}
		result, executeErr := execer.ExecContext(ctx, statement, arguments...)
		if executeErr != nil {
			return false, loginNameWriteError(executeErr)
		}
		changed, countErr := result.RowsAffected()
		if countErr != nil {
			return false, countErr
		}
		if changed != 1 {
			return false, nil
		}
	}
	return true, nil
}

func (s *Store) UpdateLocale(ctx context.Context, tenantID, userID, locale string, expectedVersion int64) (identitymodel.IdentityUser, bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	statement, arguments, err := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).Set("locale", locale).SetExpression("version", query.Add(query.Column("version"), query.Value(1))).Set("updated_at", timevalue.Millis(s.now())).Where(query.And(query.Equal("user_id", userID), query.Equal("version", expectedVersion), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted"))).Build()
	if err != nil {
		return identitymodel.IdentityUser{}, false, fmt.Errorf("build identity user locale update: %w", err)
	}
	result, err := s.backend.DB().ExecContext(ctx, statement, arguments...)
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	if count != 1 {
		return identitymodel.IdentityUser{}, false, nil
	}
	return s.Get(ctx, tenantID, userID)
}

func (s *Store) UpsertMany(ctx context.Context, tenantID string, items []identitymodel.IdentityUser) error {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return err
	}
	if executor := identitytransaction.ExecutorFromContext(ctx); executor != nil {
		for _, item := range items {
			if err := s.Upsert(ctx, executor, tenantID, item); err != nil {
				return err
			}
		}
		return nil
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, item := range items {
		if err := s.Upsert(ctx, tx, tenantID, item); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateManyWithinDataScope(ctx context.Context, tenantID string, items []identitymodel.IdentityUser, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return false, err
	}
	for _, item := range items {
		if strings.TrimSpace(item.UserID) == "" {
			return false, fmt.Errorf("user id is required")
		}
	}
	if executor := identitytransaction.ExecutorFromContext(ctx); executor != nil {
		return s.UpdateManyWithExecutorWithinDataScope(ctx, executor, tenantID, items, scope)
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	allowed, err := s.UpdateManyWithExecutorWithinDataScope(ctx, tx, tenantID, items, scope)
	if err != nil || !allowed {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) UpdateManyWithExecutorWithinDataScope(ctx context.Context, tx mutationExecer, tenantID string, items []identitymodel.IdentityUser, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return false, err
	}
	for _, item := range items {
		if strings.TrimSpace(item.UserID) == "" {
			return false, fmt.Errorf("user id is required")
		}
	}
	ids := make([]string, len(items))
	for index := range items {
		ids[index] = items[index].UserID
	}
	allowed, err := scopedUserMutationCandidatesExist(ctx, tx, s.backend.SQLRenderer(), tenantID, ids, scope)
	if err != nil {
		return false, err
	}
	if !allowed {
		return false, nil
	}
	for _, item := range items {
		if item.Status == "" {
			item.Status = identitymodel.IdentityStatusActive
		}
		if item.AccountType == "" {
			item.AccountType = identitymodel.IdentityAccountHuman
		}
		predicates := []query.Predicate{query.Equal("user_id", item.UserID), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted")}
		if !scope.Unrestricted {
			predicates = append(predicates, userDataScopePredicate(scope))
		}
		builder := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).
			Set("name", item.Name).
			Set("given_name", item.GivenName).
			Set("middle_name", item.MiddleName).
			Set("family_name", item.FamilyName).
			Set("name_prefix", item.NamePrefix).
			Set("name_suffix", item.NameSuffix).
			Set("native_name", item.NativeName).
			Set("name_locale", item.NameLocale).
			Set("email", item.Email).Set("login_name_key", identitymodel.IdentityLoginNameKey(item.Email)).
			Set("phone", item.Phone).
			Set("account_type", string(item.AccountType)).
			Set("locale", item.Locale).
			Set("timezone", item.Timezone).
			Set("org_id", nullable(item.OrgID)).
			Set("support_org_id", nullable(item.SupportOrgID)).
			Set("manager_user_id", nullable(item.ManagerUserID)).
			Set("reporting_path", item.ReportingPath).
			Set("worker_no", item.WorkerNo).
			Set("worker_type", string(item.WorkerType)).
			Set("work_status", string(item.WorkStatus)).
			Set("start_date", nullable(item.StartDate)).
			Set("end_date", nullable(item.EndDate)).
			Set("status", string(item.Status)).
			SetExpression("version", query.Add(query.Column("version"), query.Value(1))).
			Set("updated_at", timevalue.Millis(s.now())).
			Where(query.And(predicates...))
		statement, arguments, buildErr := builder.Build()
		if buildErr != nil {
			return false, fmt.Errorf("build scoped identity user update: %w", buildErr)
		}
		result, executeErr := tx.ExecContext(ctx, statement, arguments...)
		if executeErr != nil {
			return false, loginNameWriteError(executeErr)
		}
		count, countErr := result.RowsAffected()
		if countErr != nil {
			return false, countErr
		}
		if count != 1 {
			return false, nil
		}
	}
	return true, nil
}

func (s *Store) Remove(ctx context.Context, tenantID, userID string) error {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return err
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range []string{"_identity_user_role_assignments", "_identity_external_accounts", "_identity_mfa_factors", "_identity_auth_refresh_tokens", "_identity_tenant_memberships"} {
		statement, arguments, buildErr := query.NewTenantDeleteBuilder(s.backend.SQLRenderer(), table, tenantID).Where(query.Equal("user_id", userID)).Build()
		if buildErr != nil {
			return fmt.Errorf("build identity user relation delete: %w", buildErr)
		}
		if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
			return err
		}
	}
	if err := s.removeInstallationSubjectIfOrphaned(ctx, tx, userID); err != nil {
		return err
	}
	statement, arguments, err := query.NewTenantDeleteBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).Where(query.And(query.Equal("user_id", userID), query.NotEqual("status", "erased"))).Build()
	if err != nil {
		return fmt.Errorf("build identity user delete: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveWithinDataScope(ctx context.Context, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return false, err
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	predicates := []query.Predicate{query.Equal("user_id", userID), query.NotEqual("status", "erased")}
	if !scope.Unrestricted {
		predicates = append(predicates, userDataScopePredicate(scope))
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).Columns("user_id").Where(query.And(predicates...)).Build()
	if err != nil {
		return false, fmt.Errorf("build scoped identity user delete candidate query: %w", err)
	}
	var persistedID string
	if err := tx.QueryRowContext(ctx, statement, arguments...).Scan(&persistedID); errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	for _, table := range []string{"_identity_user_role_assignments", "_identity_external_accounts", "_identity_mfa_factors", "_identity_auth_refresh_tokens", "_identity_tenant_memberships"} {
		statement, arguments, buildErr := query.NewTenantDeleteBuilder(s.backend.SQLRenderer(), table, tenantID).Where(query.Equal("user_id", userID)).Build()
		if buildErr != nil {
			return false, fmt.Errorf("build identity user relation delete: %w", buildErr)
		}
		if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
			return false, err
		}
	}
	if err := s.removeInstallationSubjectIfOrphaned(ctx, tx, userID); err != nil {
		return false, err
	}
	statement, arguments, err = query.NewTenantDeleteBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).Where(query.And(predicates...)).Build()
	if err != nil {
		return false, fmt.Errorf("build identity user delete: %w", err)
	}
	result, err := tx.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if count != 1 {
		return false, nil
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) removeInstallationSubjectIfOrphaned(ctx context.Context, tx *sql.Tx, subjectID string) error {
	statement, arguments, err := query.NewSelectBuilder(s.backend.SQLRenderer(), "_identity_tenant_memberships").
		Projections(query.Project(query.CountAll())).Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return fmt.Errorf("build installation subject membership count: %w", err)
	}
	var memberships int64
	if err := tx.QueryRowContext(ctx, statement, arguments...).Scan(&memberships); err != nil {
		return err
	}
	if memberships != 0 {
		return nil
	}
	for _, table := range []string{"_identity_credentials", "_identity_subjects"} {
		statement, arguments, err = query.NewDeleteBuilder(s.backend.SQLRenderer(), table).
			Where(query.Equal("subject_id", subjectID)).Build()
		if err != nil {
			return fmt.Errorf("build orphaned installation subject delete: %w", err)
		}
		if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SetStatus(ctx context.Context, tenantID, userID string, status identitymodel.IdentityStatus) error {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return err
	}
	if executor := identitytransaction.ExecutorFromContext(ctx); executor != nil {
		return s.setStatusWithExecutor(ctx, executor, tenantID, userID, status)
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.setStatusWithExecutor(ctx, tx, tenantID, userID, status); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) setStatusWithExecutor(ctx context.Context, execer Execer, tenantID, userID string, status identitymodel.IdentityStatus) error {
	now := timevalue.Millis(s.now())
	statement, arguments, err := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).Set("status", string(status)).SetExpression("version", query.Add(query.Column("version"), query.Value(1))).Set("updated_at", now).Where(query.And(query.Equal("user_id", userID), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted"))).Build()
	if err != nil {
		return fmt.Errorf("build identity user status update: %w", err)
	}
	result, err := execer.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count != 1 {
		return apperror.New(apperror.KindConflict, "backend.identity.user_deleted_or_changed", nil, nil)
	}
	if err != nil {
		return err
	}
	statement, arguments, err = query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_tenant_memberships", tenantID).
		Set("status", string(status)).Set("updated_at", now).Where(query.Equal("user_id", userID)).Build()
	if err != nil {
		return err
	}
	if _, err := execer.ExecContext(ctx, statement, arguments...); err != nil {
		return err
	}
	return nil
}

func (s *Store) SetStatusWithinDataScope(ctx context.Context, tenantID, userID string, status identitymodel.IdentityStatus, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return false, err
	}
	if executor := identitytransaction.ExecutorFromContext(ctx); executor != nil {
		return s.setStatusWithinDataScopeWithExecutor(ctx, executor, tenantID, userID, status, scope)
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	allowed, err := s.setStatusWithinDataScopeWithExecutor(ctx, tx, tenantID, userID, status, scope)
	if err != nil || !allowed {
		return allowed, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) setStatusWithinDataScopeWithExecutor(ctx context.Context, execer mutationExecer, tenantID, userID string, status identitymodel.IdentityStatus, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	allowed, err := scopedUserMutationCandidatesExist(ctx, execer, s.backend.SQLRenderer(), tenantID, []string{userID}, scope)
	if err != nil || !allowed {
		return false, err
	}
	predicates := []query.Predicate{query.Equal("user_id", userID), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted")}
	if !scope.Unrestricted {
		predicates = append(predicates, userDataScopePredicate(scope))
	}
	statement, arguments, err := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).Set("status", string(status)).SetExpression("version", query.Add(query.Column("version"), query.Value(1))).Set("updated_at", timevalue.Millis(s.now())).Where(query.And(predicates...)).Build()
	if err != nil {
		return false, fmt.Errorf("build identity user status update: %w", err)
	}
	result, err := execer.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return false, err
	}
	statement, arguments, err = query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_tenant_memberships", tenantID).
		Set("status", string(status)).Set("updated_at", timevalue.Millis(s.now())).Where(query.Equal("user_id", userID)).Build()
	if err != nil {
		return false, err
	}
	if _, err := execer.ExecContext(ctx, statement, arguments...); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) DisableWithinDataScope(ctx context.Context, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) (int, bool, error) {
	tenantID, err := tenant(tenantID)
	if err != nil {
		return 0, false, err
	}
	if executor := identitytransaction.ExecutorFromContext(ctx); executor != nil {
		return s.disableWithinDataScopeWithExecutor(ctx, executor, tenantID, userID, scope)
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback()
	revokedCount, allowed, err := s.disableWithinDataScopeWithExecutor(ctx, tx, tenantID, userID, scope)
	if err != nil || !allowed {
		return 0, allowed, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return revokedCount, true, nil
}

func (s *Store) disableWithinDataScopeWithExecutor(ctx context.Context, execer mutationExecer, tenantID, userID string, scope identitymodel.IdentityDataScopeFilter) (int, bool, error) {
	allowed, err := scopedUserMutationCandidatesExist(ctx, execer, s.backend.SQLRenderer(), tenantID, []string{userID}, scope)
	if err != nil || !allowed {
		return 0, false, err
	}
	predicates := []query.Predicate{query.Equal("user_id", userID), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted")}
	if !scope.Unrestricted {
		predicates = append(predicates, userDataScopePredicate(scope))
	}
	now := s.now()
	statement, arguments, err := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).
		Set("status", string(identitymodel.IdentityStatusDisabled)).
		SetExpression("version", query.Add(query.Column("version"), query.Value(1))).
		Set("updated_at", timevalue.Millis(now)).
		Where(query.And(predicates...)).
		Build()
	if err != nil {
		return 0, false, fmt.Errorf("build scoped identity account disable: %w", err)
	}
	result, err := execer.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return 0, false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	if changed != 1 {
		return 0, false, nil
	}
	statement, arguments, err = query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_tenant_memberships", tenantID).
		Set("status", string(identitymodel.IdentityStatusDisabled)).Set("updated_at", timevalue.Millis(now)).Where(query.Equal("user_id", userID)).Build()
	if err != nil {
		return 0, false, err
	}
	if _, err := execer.ExecContext(ctx, statement, arguments...); err != nil {
		return 0, false, err
	}
	statement, arguments, err = query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Set("revoked_at", timevalue.Millis(now)).
		Set("updated_at", timevalue.Millis(now)).
		Where(query.And(query.Equal("user_id", userID), query.Equal("revoked_at", int64(0)))).
		Build()
	if err != nil {
		return 0, false, fmt.Errorf("build identity refresh-token revocation: %w", err)
	}
	revoked, err := execer.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return 0, false, err
	}
	revokedCount, err := revoked.RowsAffected()
	if err != nil {
		return 0, false, err
	}
	return int(revokedCount), true, nil
}

func selectUsers(renderer ormdialect.Renderer, tenantID string) *query.SelectBuilder {
	return query.NewTenantSelectBuilder(renderer, "_identity_users", tenantID).Columns("id", "user_id", "name", "given_name", "middle_name", "family_name", "name_prefix", "name_suffix", "native_name", "name_locale", "email", "phone", "account_type", "locale", "timezone", "org_id", "support_org_id", "manager_user_id", "reporting_path", "worker_no", "worker_type", "work_status", "start_date", "end_date", "status", "version", "created_at", "updated_at")
}

func scopedUserMutationCandidatesExist(ctx context.Context, tx mutationExecer, renderer ormdialect.Renderer, tenantID string, userIDs []string, scope identitymodel.IdentityDataScopeFilter) (bool, error) {
	if len(userIDs) == 0 {
		return true, nil
	}
	values := make([]any, 0, len(userIDs))
	seen := make(map[string]struct{}, len(userIDs))
	for _, userID := range userIDs {
		userID = strings.TrimSpace(userID)
		if userID == "" {
			return false, fmt.Errorf("user id is required")
		}
		if _, duplicate := seen[userID]; duplicate {
			return false, fmt.Errorf("duplicate user id %q", userID)
		}
		seen[userID] = struct{}{}
		values = append(values, userID)
	}
	predicates := []query.Predicate{query.In("user_id", values...), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted")}
	if !scope.Unrestricted {
		predicates = append(predicates, userDataScopePredicate(scope))
	}
	statement, arguments, err := query.NewTenantSelectBuilder(renderer, "_identity_users", tenantID).
		Columns("user_id").
		Where(query.And(predicates...)).
		Build()
	if err != nil {
		return false, fmt.Errorf("build scoped identity user mutation candidate query: %w", err)
	}
	rows, err := tx.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	matched := 0
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			return false, err
		}
		matched++
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return matched == len(userIDs), nil
}
func scan(scanner interface{ Scan(...any) error }) (identitymodel.IdentityUser, error) {
	var item identitymodel.IdentityUser
	var accountType, workerType, workStatus, status string
	var organizationUnitID, supportOrganizationUnitID, managerUserID, startDate, endDate sql.NullString
	var createdAt, updatedAt int64
	err := scanner.Scan(&item.ID, &item.UserID, &item.Name, &item.GivenName, &item.MiddleName, &item.FamilyName, &item.NamePrefix, &item.NameSuffix, &item.NativeName, &item.NameLocale, &item.Email, &item.Phone, &accountType, &item.Locale, &item.Timezone, &organizationUnitID, &supportOrganizationUnitID, &managerUserID, &item.ReportingPath, &item.WorkerNo, &workerType, &workStatus, &startDate, &endDate, &status, &item.Version, &createdAt, &updatedAt)
	item.AccountType, item.Status = identitymodel.IdentityAccountType(accountType), identitymodel.IdentityStatus(status)
	item.OrgID = organizationUnitID.String
	item.SupportOrgID = supportOrganizationUnitID.String
	item.ManagerUserID = managerUserID.String
	item.WorkerType, item.WorkStatus = identitymodel.IdentityWorkerType(workerType), identitymodel.IdentityWorkStatus(workStatus)
	item.StartDate, item.EndDate = startDate.String, endDate.String
	item.CreatedAt, item.UpdatedAt = timevalue.String(createdAt), timevalue.String(updatedAt)
	return item, err
}

func nullable(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}
func tenant(value string) (string, error) {
	id, err := identitymodel.NewTenantID(value)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func loginNameWriteError(err error) error {
	return err
}

// GlobalLoginNameAvailable validates that a seed login either has no
// installation subject yet or belongs to the same stable subject ID.
func (s *Store) GlobalLoginNameAvailable(ctx context.Context, _, userID, login string) (bool, error) {
	key := identitymodel.IdentityLoginNameKey(login)
	if key == nil {
		return true, nil
	}
	statement, args, err := query.NewSelectBuilder(s.backend.SQLRenderer(), "_identity_subjects").Columns("subject_id").Where(query.Equal("login_name_key", key)).Limit(1).Build()
	if err != nil {
		return false, err
	}
	var foundSubject string
	err = s.backend.QueryIdentityRowContext(ctx, statement, args...).Scan(&foundSubject)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return foundSubject == strings.TrimSpace(userID), nil
}

// GlobalLoginTenant resolves only a subject with exactly one active Tenant
// membership. Multi-membership subjects proceed through authenticated Tenant
// selection and are intentionally not guessed here.
func (s *Store) GlobalLoginTenant(ctx context.Context, login string) (string, bool, error) {
	key := identitymodel.IdentityLoginNameKey(login)
	if key == nil {
		return "", false, nil
	}
	statement, args, err := query.NewSelectBuilder(s.backend.SQLRenderer(), "_identity_subjects").
		Columns("subject_id").
		Where(query.And(
			query.Or(query.Equal("login_name_key", key), query.Equal("subject_id", strings.TrimSpace(login))),
			query.Equal("status", string(identitymodel.IdentityStatusActive)),
		)).
		Limit(1).
		Build()
	if err != nil {
		return "", false, err
	}
	var subjectID string
	if err := s.backend.QueryIdentityRowContext(ctx, statement, args...).Scan(&subjectID); err == sql.ErrNoRows {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	statement, args, err = query.NewSelectBuilder(s.backend.SQLRenderer(), "_identity_tenant_memberships").
		Columns("tenant_id").
		Where(query.And(query.Equal("subject_id", subjectID), query.Equal("status", string(identitymodel.IdentityStatusActive)))).
		OrderBy(query.Ascending("tenant_id")).
		Limit(2).
		Build()
	if err != nil {
		return "", false, err
	}
	rows, err := s.backend.QueryIdentityContext(ctx, statement, args...)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	tenantID := ""
	for rows.Next() {
		var candidate string
		if err := rows.Scan(&candidate); err != nil {
			return "", false, err
		}
		candidate = strings.TrimSpace(candidate)
		if tenantID != "" && tenantID != candidate {
			return "", false, nil
		}
		tenantID = candidate
	}
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	return tenantID, tenantID != "", nil
}
