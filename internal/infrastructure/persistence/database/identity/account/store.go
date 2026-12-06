package account

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/timevalue"
	identitytransaction "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"

	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
)

type Backend interface {
	DB() *sql.DB
	SQLRenderer() ormdialect.Renderer
}

type Store struct {
	backend Backend
	now     func() string
}

func New(backend Backend, now func() string) Store { return Store{backend: backend, now: now} }

func (s Store) Disable(ctx context.Context, tenantID, userID string) (int, error) {
	if executor := identitytransaction.ExecutorFromContext(ctx); executor != nil {
		return s.disable(ctx, executor, tenantID, userID)
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	revokedCount, err := s.disable(ctx, tx, tenantID, userID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revokedCount, nil
}

func (s Store) disable(ctx context.Context, executor identitytransaction.Executor, tenantID, userID string) (int, error) {
	statement, arguments, err := query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_users", tenantID).
		Set("status", "disabled").
		SetExpression("version", query.Add(query.Column("version"), query.Value(1))).
		Set("updated_at", timevalue.Millis(s.now())).
		Where(query.And(query.Equal("user_id", userID), query.NotEqual("status", "erased"), query.NotEqual("status", "deleted"))).
		Build()
	if err != nil {
		return 0, fmt.Errorf("build identity account disable: %w", err)
	}
	result, err := executor.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if changed != 1 {
		return 0, fmt.Errorf("identity user %q not found", userID)
	}
	now := timevalue.Millis(s.now())
	statement, arguments, err = query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_tenant_memberships", tenantID).
		Set("status", "disabled").Set("updated_at", now).Where(query.Equal("user_id", userID)).Build()
	if err != nil {
		return 0, fmt.Errorf("build Identity Tenant membership disable: %w", err)
	}
	if _, err := executor.ExecContext(ctx, statement, arguments...); err != nil {
		return 0, err
	}
	statement, arguments, err = query.NewTenantUpdateBuilder(s.backend.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Set("revoked_at", now).
		Set("updated_at", now).
		Where(query.And(query.Equal("user_id", userID), query.Equal("revoked_at", int64(0)))).
		Build()
	if err != nil {
		return 0, fmt.Errorf("build identity refresh-token revocation: %w", err)
	}
	revoked, err := executor.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	revokedCount, err := revoked.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(revokedCount), nil
}
