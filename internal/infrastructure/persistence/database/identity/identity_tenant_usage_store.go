package identity

import (
	"context"
	"fmt"
	"strings"

	"github.com/domainry/domainry-foundation/apperror"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-orm/query"
)

// CountIdentityTenantUsage executes exactly one bounded GROUP BY query for
// the trusted catalog page. The application merges zero-account Tenants;
// persistence never loads user rows or person-identifying columns.
func (s *SQLIdentityStore) CountIdentityTenantUsage(ctx context.Context, tenantIDs []string) ([]identitymodel.IdentityTenantUsageGroup, error) {
	if len(tenantIDs) == 0 {
		return []identitymodel.IdentityTenantUsageGroup{}, nil
	}
	values, err := identityTenantUsageScopeValues(tenantIDs)
	if err != nil {
		return nil, err
	}
	statement, arguments, err := query.NewSelectBuilder(s.sqlRenderer(), "_identity_users").
		Projections(
			query.Project(query.Column("tenant_id")),
			query.Project(query.Column("account_type")),
			query.Project(query.Column("status")),
			query.Project(query.CountAll()),
		).
		Where(query.In("tenant_id", values...)).
		GroupBy(query.Column("tenant_id"), query.Column("account_type"), query.Column("status")).
		OrderBy(
			query.Ascending("tenant_id"),
			query.Ascending("account_type"),
			query.Ascending("status"),
		).
		Build()
	if err != nil {
		return nil, fmt.Errorf("build Identity Tenant usage aggregate query: %w", err)
	}
	rows, err := s.reader(ctx).QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := make([]identitymodel.IdentityTenantUsageGroup, 0)
	for rows.Next() {
		var group identitymodel.IdentityTenantUsageGroup
		if err := rows.Scan(&group.TenantID, &group.AccountType, &group.Status, &group.Count); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return groups, nil
}

// CountIdentityTenantActiveHumanAccountsWithActiveRole executes one
// additional bounded aggregate query. The inner ORM query de-duplicates active
// human user IDs that have at least one active role assignment; only the outer
// Tenant/count scalars cross the persistence boundary.
func (s *SQLIdentityStore) CountIdentityTenantActiveHumanAccountsWithActiveRole(ctx context.Context, tenantIDs []string) ([]identitymodel.IdentityTenantActiveHumanRoleCount, error) {
	if len(tenantIDs) == 0 {
		return []identitymodel.IdentityTenantActiveHumanRoleCount{}, nil
	}
	values, err := identityTenantUsageScopeValues(tenantIDs)
	if err != nil {
		return nil, err
	}
	distinctUsers := query.NewSelectBuilder(s.sqlRenderer(), "_identity_users").Alias("usage_user").
		Distinct().
		Projections(
			query.Project(query.QualifiedColumn("usage_user", "tenant_id")),
			query.Project(query.QualifiedColumn("usage_user", "user_id")),
		).
		Join(query.InnerJoin("_identity_user_role_assignments", "usage_assignment", query.And(
			query.EqualExpressions(query.QualifiedColumn("usage_user", "tenant_id"), query.QualifiedColumn("usage_assignment", "tenant_id")),
			query.EqualExpressions(query.QualifiedColumn("usage_user", "user_id"), query.QualifiedColumn("usage_assignment", "user_id")),
		))).
		Where(query.And(
			query.InExpression(query.QualifiedColumn("usage_user", "tenant_id"), values...),
			query.EqualValue(query.QualifiedColumn("usage_user", "account_type"), string(identitymodel.IdentityAccountHuman)),
			query.EqualValue(query.QualifiedColumn("usage_user", "status"), string(identitymodel.IdentityStatusActive)),
			query.EqualValue(query.QualifiedColumn("usage_assignment", "status"), "active"),
		))
	statement, arguments, err := query.NewSelectFromSubquery(s.sqlRenderer(), distinctUsers, "eligible_usage_user").
		Projections(
			query.Project(query.QualifiedColumn("eligible_usage_user", "tenant_id")),
			query.Project(query.CountAll()),
		).
		GroupBy(query.QualifiedColumn("eligible_usage_user", "tenant_id")).
		OrderBy(query.Ascending("tenant_id")).
		Build()
	if err != nil {
		return nil, fmt.Errorf("build active human Identity Tenant role usage aggregate query: %w", err)
	}
	rows, err := s.reader(ctx).QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := make([]identitymodel.IdentityTenantActiveHumanRoleCount, 0)
	for rows.Next() {
		var count identitymodel.IdentityTenantActiveHumanRoleCount
		if err := rows.Scan(&count.TenantID, &count.Count); err != nil {
			return nil, err
		}
		counts = append(counts, count)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return counts, nil
}

func identityTenantUsageScopeValues(tenantIDs []string) ([]any, error) {
	if len(tenantIDs) > 100 {
		return nil, identityTenantUsageStoreError(apperror.KindBadRequest, "backend.identity.tenant_usage_page_size_invalid")
	}
	values := make([]any, len(tenantIDs))
	seen := make(map[string]struct{}, len(tenantIDs))
	for index, value := range tenantIDs {
		tenantID := strings.TrimSpace(value)
		if tenantID == "" || tenantID != value {
			return nil, identityTenantUsageStoreError(apperror.KindBadRequest, "backend.identity.tenant_usage_catalog_scope_invalid")
		}
		if _, err := identitymodel.NewTenantID(tenantID); err != nil {
			return nil, identityTenantUsageStoreError(apperror.KindBadRequest, "backend.identity.tenant_usage_catalog_scope_invalid")
		}
		if _, duplicate := seen[tenantID]; duplicate {
			return nil, identityTenantUsageStoreError(apperror.KindBadRequest, "backend.identity.tenant_usage_catalog_scope_invalid")
		}
		seen[tenantID] = struct{}{}
		values[index] = tenantID
	}
	return values, nil
}

func identityTenantUsageStoreError(kind apperror.ErrorKind, code string) error {
	return &apperror.AppError{Kind: kind, Code: code}
}
