package auth

import (
	"context"
	"database/sql"
	"fmt"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-orm/query"
)

const authTenantLoginPolicyTable = "_identity_auth_login_policies"

func (s AuthStore) GetAuthTenantLoginPolicy(ctx context.Context, tenantID string) (authmodel.AuthTenantLoginPolicy, bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, false, err
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), authTenantLoginPolicyTable, tenantID).
		Columns("local_password_enabled", "require_mfa_when_enrolled", "revision", "updated_by", "created_at", "updated_at").Limit(1).Build()
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, false, fmt.Errorf("build tenant login policy lookup: %w", err)
	}
	policy := authmodel.AuthTenantLoginPolicy{TenantID: tenantID}
	var createdAt, updatedAt int64
	err = s.db.QueryRowContext(ctx, statement, arguments...).Scan(
		&policy.LocalPasswordEnabled, &policy.RequireMFAWhenEnrolled, &policy.Revision, &policy.UpdatedBy, &createdAt, &updatedAt,
	)
	if err == sql.ErrNoRows {
		return authmodel.AuthTenantLoginPolicy{}, false, nil
	}
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, false, err
	}
	policy.CreatedAt, policy.UpdatedAt = identitypersistence.TimeString(createdAt), identitypersistence.TimeString(updatedAt)
	return policy, true, nil
}

func (s AuthStore) PublishAuthTenantLoginPolicy(ctx context.Context, policy authmodel.AuthTenantLoginPolicy, expectedRevision int64) (bool, error) {
	tenantID, err := authTenantID(policy.TenantID)
	if err != nil {
		return false, err
	}
	if expectedRevision < 0 {
		return false, fmt.Errorf("tenant login policy revision is invalid")
	}
	if expectedRevision == 0 {
		statement, arguments, buildErr := query.NewTenantInsertBuilder(s.store.SQLRenderer(), authTenantLoginPolicyTable, tenantID).
			Columns("local_password_enabled", "require_mfa_when_enrolled", "revision", "updated_by", "created_at", "updated_at").
			Values(policy.LocalPasswordEnabled, policy.RequireMFAWhenEnrolled, int64(1), policy.UpdatedBy, identitypersistence.TimeMillis(policy.CreatedAt), identitypersistence.TimeMillis(policy.UpdatedAt)).
			OnConflictDoNothing("tenant_id").Build()
		if buildErr != nil {
			return false, fmt.Errorf("build tenant login policy insert: %w", buildErr)
		}
		result, execErr := s.db.ExecContext(ctx, statement, arguments...)
		if execErr != nil {
			return false, execErr
		}
		changed, rowsErr := result.RowsAffected()
		return changed == 1, rowsErr
	}
	statement, arguments, err := query.NewTenantUpdateBuilder(s.store.SQLRenderer(), authTenantLoginPolicyTable, tenantID).
		Set("local_password_enabled", policy.LocalPasswordEnabled).
		Set("require_mfa_when_enrolled", policy.RequireMFAWhenEnrolled).
		Set("revision", expectedRevision+1).
		Set("updated_by", policy.UpdatedBy).
		Set("updated_at", identitypersistence.TimeMillis(policy.UpdatedAt)).
		Where(query.Equal("revision", expectedRevision)).Build()
	if err != nil {
		return false, fmt.Errorf("build tenant login policy update: %w", err)
	}
	result, err := s.db.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}
