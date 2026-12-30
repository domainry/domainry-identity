package identity

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	"testing"
)

func TestAuthoringMutationsStayInsideHostTransaction(t *testing.T) {
	pool := &identitySQLState{beginErr: errors.New("nested transaction")}
	store, closeStore := scriptedSQLIdentity(pool)
	defer closeStore()
	state := &identitySQLState{querySteps: []identitySQLQueryStep{{columns: []string{"user_id"}, rows: [][]driver.Value{{"user"}}}}}
	db := sql.OpenDB(identitySQLConnector{state: state})
	defer db.Close()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx := transaction.WithExecutor(t.Context(), tx)
	changed, err := store.UpdateIdentityUsersWithinDataScopeAtomically(ctx, "tenant-primary", []identitymodel.IdentityUser{{UserID: "user", Name: "Updated"}}, identitymodel.IdentityDataScopeFilter{Unrestricted: true})
	if err != nil || !changed {
		t.Fatalf("user update %v: %v", changed, err)
	}
	if err := store.SetIdentityRoleMenus(ctx, "tenant-primary", "role", []string{"menu"}); err != nil {
		t.Fatal(err)
	}
	if state.execCount != 3 || pool.execCount != 0 || pool.queryCount != 0 {
		t.Fatalf("transaction writes=%d outside writes=%d outside reads=%d", state.execCount, pool.execCount, pool.queryCount)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("caller lost control of transaction: %v", err)
	}
}
