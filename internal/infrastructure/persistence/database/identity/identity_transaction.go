package identity

import (
	"context"
	"database/sql"

	identityrepository "github.com/domainry/domainry-identity/internal/domain/identity/repository"
	identitytransaction "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	ormdriver "github.com/domainry/domainry-orm/driver"
)

type writeTransactionStarter interface {
	BeginWrite(context.Context, *sql.DB) (ormdriver.Transaction, error)
}

func (s *SQLIdentityStore) beginIdentityWrite(ctx context.Context) (ormdriver.Transaction, error) {
	if starter, ok := s.engine.(writeTransactionStarter); ok {
		return starter.BeginWrite(ctx, s.db)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return ormdriver.StandardTransaction{Tx: tx}, nil
}

// WithinIdentityTransaction joins a host-owned Runtime transaction when one
// is present. Otherwise Identity owns the lifecycle and commits only after all
// user, role, profile, receipt, session, and audit effects succeed.
func (s *SQLIdentityStore) WithinIdentityTransaction(ctx context.Context, operation func(context.Context) error) error {
	if operation == nil {
		return nil
	}
	if identitytransaction.ExecutorFromContext(ctx) != nil {
		return operation(ctx)
	}
	tx, err := s.beginIdentityWrite(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := operation(identitytransaction.WithExecutor(ctx, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

var _ identityrepository.IdentityTransactionManager = (*SQLIdentityStore)(nil)
