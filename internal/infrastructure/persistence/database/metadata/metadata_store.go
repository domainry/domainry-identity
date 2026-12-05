package metadata

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	shareddefinition "github.com/domainry/domainry-foundation/definition"
	"github.com/domainry/domainry-foundation/requestcontext"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	manifestmodel "github.com/domainry/domainry-identity/internal/domain/manifest/model"
	metadatamodel "github.com/domainry/domainry-identity/internal/domain/metadata/model"
	metadatarepository "github.com/domainry/domainry-identity/internal/domain/metadata/repository"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	metadatamodulehost "github.com/domainry/domainry-metadata-sdk/modulehost"
)

type MetadataStore struct {
	store    *database.IdentityStore
	db       *sql.DB
	tenantID string
}

var _ metadatarepository.MetadataRepository = MetadataStore{}

func NewMetadataStore(store *database.IdentityStore, tenantIDs ...string) MetadataStore {
	tenantID := ""
	if len(tenantIDs) > 0 {
		tenantID = strings.TrimSpace(tenantIDs[0])
	}
	return MetadataStore{store: store, db: store.DB(), tenantID: tenantID}
}

func (r MetadataStore) tenantTenantID(ctx context.Context) string {
	if tenantID := strings.TrimSpace(requestcontext.TenantID(ctx)); tenantID != "" {
		return tenantID
	}
	return strings.TrimSpace(r.tenantID)
}

func (r MetadataStore) database() *sql.DB {
	if r.db != nil {
		return r.db
	}
	return r.store.DB()
}

func (r MetadataStore) SnapshotRevision(ctx context.Context, scope identitymodel.SystemScope) (string, error) {
	if err := requireMetadataInstallationScope(scope); err != nil {
		return "", err
	}
	executor := transaction.Executor(r.database())
	if actionExecutor := transaction.ExecutorFromContext(ctx); actionExecutor != nil {
		executor = actionExecutor
	}
	binding := r.store.Metadata()
	if binding == nil || binding.Definitions() == nil {
		return "", fmt.Errorf("Metadata definitions are unavailable")
	}
	snapshot, err := binding.Definitions().Snapshot(
		metadatamodulehost.WithExecutor(ctx, executor),
		shareddefinition.Query{CrossOwner: true},
	)
	if err != nil {
		return "", fmt.Errorf("load active Definition snapshot: %w", err)
	}
	return shareddefinition.SnapshotRevision(snapshot), nil
}

func (r MetadataStore) MigrationPlan(ctx context.Context, scope identitymodel.SystemScope, _ manifestmodel.ManifestSchema) ([]metadatamodel.MetadataMigrationStep, error) {
	if err := requireMetadataInstallationScope(scope); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return []metadatamodel.MetadataMigrationStep{}, nil
}

func (r MetadataStore) SyncManifest(ctx context.Context, scope identitymodel.SystemScope, _ manifestmodel.ManifestSchema) error {
	if err := requireMetadataInstallationScope(scope); err != nil {
		return err
	}
	return ctx.Err()
}

func recordMutationTxOptions() *sql.TxOptions {
	return &sql.TxOptions{Isolation: sql.LevelSerializable}
}
