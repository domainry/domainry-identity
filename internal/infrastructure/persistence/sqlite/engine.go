package sqlite

import (
	"context"
	"database/sql"

	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/driver"
	sqlitemigration "github.com/domainry/domainry-identity/internal/infrastructure/persistence/sqlite/migration"
	sqliteprimarykey "github.com/domainry/domainry-identity/internal/infrastructure/persistence/sqlite/primarykey"
	sqliteschema "github.com/domainry/domainry-identity/internal/infrastructure/persistence/sqlite/schema"
	ormdriver "github.com/domainry/domainry-orm/driver"
	ormsqlite "github.com/domainry/domainry-orm/sqlite"
)

type Engine struct {
	Dialect
	driver.MigrationProfile
	driver.PrimaryKeyProfile
	driver.SchemaProfile
}

func NewEngine() Engine {
	return Engine{Dialect: Dialect{}, MigrationProfile: sqlitemigration.NewProfile(), PrimaryKeyProfile: sqliteprimarykey.NewProfile(), SchemaProfile: sqliteschema.NewProfile()}
}

// Reserve the writer before scope reads. A deferred WAL snapshot cannot
// be upgraded after another connection has committed.
func (Engine) BeginWrite(ctx context.Context, db *sql.DB) (ormdriver.Transaction, error) {
	return ormsqlite.NewProfile().BeginWrite(ctx, db)
}
