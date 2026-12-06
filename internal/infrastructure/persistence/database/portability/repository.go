package portability

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	shareddefinition "github.com/domainry/domainry-foundation/definition"
	portabilityapplication "github.com/domainry/domainry-identity/internal/application/portability"
	portabilitymodel "github.com/domainry/domainry-identity/internal/domain/portability"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	"github.com/domainry/domainry-orm/batch"
	"github.com/domainry/domainry-orm/query"
)

type SQLRepository struct {
	store *database.IdentityStore
}

type datasetQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func NewSQLRepository(store *database.IdentityStore) (*SQLRepository, error) {
	if store == nil || store.DB() == nil {
		return nil, fmt.Errorf("Identity portability database is required")
	}
	return &SQLRepository{store: store}, nil
}

func (repository *SQLRepository) Inventory(ctx context.Context, tenantID string) (portabilitymodel.Inventory, error) {
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return portabilitymodel.Inventory{}, fmt.Errorf("Identity portability tenant is required")
	}
	inventory := portabilitymodel.Inventory{
		TenantID:       tenantID,
		DatasetCounts:  map[string]int64{},
		ExcludedCounts: map[string]int64{},
		ProviderKeys:   []string{},
	}
	for _, spec := range portableDatasetSpecs {
		count, err := repository.datasetCount(ctx, repository.store.DB(), spec, tenantID)
		if err != nil {
			return portabilitymodel.Inventory{}, err
		}
		inventory.DatasetCounts[spec.name] = count
	}
	for name, table := range excludedTenantTables {
		var count int64
		var err error
		if name == "credentials" {
			count, err = repository.installationCredentialCount(ctx, repository.store.DB(), tenantID)
		} else {
			count, err = repository.tenantCount(ctx, repository.store.DB(), table, "tenant_id", tenantID)
		}
		if err != nil {
			return portabilitymodel.Inventory{}, err
		}
		inventory.ExcludedCounts[name] = count
	}
	statement, arguments, err := query.NewTenantSelectBuilder(repository.store.SQLRenderer, "_identity_auth_provider_credentials", tenantID).
		Columns("provider_key").OrderBy(query.Ascending("provider_key")).Build()
	if err != nil {
		return portabilitymodel.Inventory{}, fmt.Errorf("build Identity provider inventory: %w", err)
	}
	rows, err := repository.store.DB().QueryContext(ctx, statement, arguments...)
	if err != nil {
		return portabilitymodel.Inventory{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var provider string
		if err := rows.Scan(&provider); err != nil {
			return portabilitymodel.Inventory{}, err
		}
		inventory.ProviderKeys = append(inventory.ProviderKeys, provider)
	}
	return inventory, rows.Err()
}

func (repository *SQLRepository) installationCredentialCount(ctx context.Context, queryer datasetQueryer, tenantID string) (int64, error) {
	credentialSubjectID := query.QualifiedColumn("credential", "subject_id")
	statement, arguments, err := query.NewSelectBuilder(repository.store.SQLRenderer, "_identity_credentials").Alias("credential").
		Projections(query.Project(query.CountAll())).
		Where(query.Exists("_identity_tenant_memberships", query.And(
			query.Equal("tenant_id", tenantID),
			query.EqualExpressions(query.Column("subject_id"), credentialSubjectID),
		))).Build()
	if err != nil {
		return 0, fmt.Errorf("build installation credential inventory: %w", err)
	}
	var count int64
	if err := queryer.QueryRowContext(ctx, statement, arguments...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (repository *SQLRepository) MetadataSchemaSHA256(ctx context.Context) (string, error) {
	definitions := repository.store.Definitions()
	if definitions == nil {
		return "", fmt.Errorf("identity.portability_metadata_definitions_unavailable")
	}
	snapshot, err := definitions.Snapshot(ctx, shareddefinition.Query{CrossOwner: true})
	if err != nil {
		return "", fmt.Errorf("load Identity portability Definition snapshot: %w", err)
	}
	return shareddefinition.SnapshotRevision(snapshot), nil
}

func (repository *SQLRepository) Export(ctx context.Context, tenantID string) ([]portabilitymodel.Dataset, []portabilitymodel.ProviderReference, map[string]int64, error) {
	tenantID = strings.TrimSpace(tenantID)
	datasets := make([]portabilitymodel.Dataset, 0, len(portableDatasetSpecs))
	for _, spec := range portableDatasetSpecs {
		dataset, err := repository.exportDataset(ctx, spec, tenantID)
		if err != nil {
			return nil, nil, nil, err
		}
		datasets = append(datasets, dataset)
	}
	providers, err := repository.providerReferences(ctx, tenantID)
	if err != nil {
		return nil, nil, nil, err
	}
	inventory, err := repository.Inventory(ctx, tenantID)
	if err != nil {
		return nil, nil, nil, err
	}
	return datasets, providers, inventory.ExcludedCounts, nil
}

func (repository *SQLRepository) FreezeWrites(ctx context.Context, tenantID, evidence, operator string, now time.Time) (portabilitymodel.WriteFence, error) {
	return repository.store.FreezeIdentityWrites(ctx, tenantID, evidence, operator, now)
}

func (repository *SQLRepository) ReleaseWriteFence(ctx context.Context, tenantID, operator string, now time.Time) (portabilitymodel.WriteFence, error) {
	return repository.store.ReleaseIdentityWriteFence(ctx, tenantID, operator, now)
}

func (repository *SQLRepository) VerifyWriteFreeze(ctx context.Context, tenantID string) error {
	frozen, err := repository.store.IdentityWritesFrozen(ctx, tenantID)
	if err != nil {
		return err
	}
	if !frozen {
		return fmt.Errorf("identity.portability_write_freeze_not_active")
	}
	return nil
}

func (repository *SQLRepository) VerifyProviderReadiness(ctx context.Context, tenantID string, references []portabilitymodel.ProviderReference) error {
	for _, reference := range references {
		queryValue, arguments, err := query.NewTenantSelectBuilder(repository.store.SQLRenderer, "_identity_auth_provider_credentials", tenantID).
			Columns("configuration_json", "secret_envelope").Where(query.Equal("provider_key", reference.ProviderKey)).Build()
		if err != nil {
			return fmt.Errorf("build Identity provider readiness read: %w", err)
		}
		var configuration, secretEnvelope string
		if err := repository.store.DB().QueryRowContext(ctx, queryValue, arguments...).Scan(&configuration, &secretEnvelope); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("identity.portability_provider_not_ready: %s", reference.ProviderKey)
			}
			return err
		}
		if strings.TrimSpace(secretEnvelope) == "" {
			return fmt.Errorf("identity.portability_provider_secret_not_ready: %s", reference.ProviderKey)
		}
		var source, target map[string]any
		if json.Unmarshal(reference.Configuration, &source) != nil || json.Unmarshal([]byte(configuration), &target) != nil {
			return fmt.Errorf("identity.portability_provider_configuration_invalid: %s", reference.ProviderKey)
		}
		for _, field := range []string{"type", "issuer"} {
			if strings.TrimSpace(fmt.Sprint(source[field])) != strings.TrimSpace(fmt.Sprint(target[field])) {
				return fmt.Errorf("identity.portability_provider_configuration_mismatch: %s.%s", reference.ProviderKey, field)
			}
		}
	}
	return nil
}

func (repository *SQLRepository) Import(ctx context.Context, bundle portabilitymodel.Bundle, idempotencyKey string, importedAt time.Time) (portabilitymodel.ImportReceipt, error) {
	if err := bundle.Validate(); err != nil {
		return portabilitymodel.ImportReceipt{}, err
	}
	if err := validateImportDatasets(bundle); err != nil {
		return portabilitymodel.ImportReceipt{}, err
	}
	metadataSchemaSHA256, err := repository.MetadataSchemaSHA256(ctx)
	if err != nil {
		return portabilitymodel.ImportReceipt{}, err
	}
	if metadataSchemaSHA256 != bundle.MetadataSchemaSHA256 {
		return portabilitymodel.ImportReceipt{}, fmt.Errorf("identity.portability_metadata_schema_mismatch")
	}
	tx, err := repository.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return portabilitymodel.ImportReceipt{}, err
	}
	defer tx.Rollback()
	targetPopulated := false
	for _, spec := range portableDatasetSpecs {
		count, countErr := repository.datasetCount(ctx, tx, spec, bundle.TenantID)
		if countErr != nil {
			return portabilitymodel.ImportReceipt{}, countErr
		}
		if count != 0 {
			targetPopulated = true
		}
	}
	counts := map[string]int64{}
	for _, dataset := range bundle.Datasets {
		counts[dataset.Name] = int64(len(dataset.Records))
	}
	if targetPopulated {
		if err := repository.verifyAuthorizationState(ctx, tx, bundle); err != nil {
			return portabilitymodel.ImportReceipt{}, fmt.Errorf("identity.portability_target_not_empty: %w", err)
		}
		return portabilitymodel.ImportReceipt{
			ReceiptID: importReceiptID(bundle.TenantID, bundle.ContentSHA256, idempotencyKey), TenantID: bundle.TenantID,
			ContentSHA256: bundle.ContentSHA256, IdempotencyKey: idempotencyKey, ImportedCounts: counts, ImportedAt: importedAt.UTC(), Replayed: true,
		}, nil
	}

	counts = map[string]int64{}
	for _, dataset := range bundle.Datasets {
		spec, _ := datasetSpecNamed(dataset.Name)
		imported, importErr := repository.importDataset(ctx, tx, spec, dataset.Records, bundle.TenantID)
		if importErr != nil {
			return portabilitymodel.ImportReceipt{}, importErr
		}
		counts[dataset.Name] = imported
	}
	if err := repository.verifyAuthorizationState(ctx, tx, bundle); err != nil {
		return portabilitymodel.ImportReceipt{}, err
	}
	receipt := portabilitymodel.ImportReceipt{
		ReceiptID:      importReceiptID(bundle.TenantID, bundle.ContentSHA256, idempotencyKey),
		TenantID:       bundle.TenantID,
		ContentSHA256:  bundle.ContentSHA256,
		IdempotencyKey: idempotencyKey,
		ImportedCounts: counts,
		ImportedAt:     importedAt.UTC(),
	}
	if err := tx.Commit(); err != nil {
		return portabilitymodel.ImportReceipt{}, err
	}
	return receipt, nil
}

// importDataset decodes one table's complete portable dataset before writing
// bounded multi-row INSERT statements. Different tables remain separate
// because they have different schemas and foreign-key ordering, but records in
// one dataset never cause one database round-trip per row.
func (repository *SQLRepository) importDataset(ctx context.Context, tx *sql.Tx, spec datasetSpec, records []portabilitymodel.Record, tenantID string) (int64, error) {
	if len(records) == 0 {
		return 0, nil
	}
	if spec.installationSubjects {
		return repository.importInstallationSubjects(ctx, tx, spec, records, tenantID)
	}
	rows := make([][]any, len(records))
	var columns []string
	for index, record := range records {
		values, err := importValues(spec, record, tenantID)
		if err != nil {
			return 0, err
		}
		rowColumns, tenantValues, err := tenantDatasetFields(spec, values)
		if err != nil {
			return 0, err
		}
		if index == 0 {
			columns = rowColumns
		}
		rows[index] = tenantValues
	}
	ranges, err := (batch.Parameters{Max: repository.store.MaxParameters(), PerItem: len(spec.columns)}).Ranges(len(rows))
	if err != nil {
		return 0, fmt.Errorf("plan Identity dataset %s import batches: %w", spec.name, err)
	}
	for _, batchRange := range ranges {
		insert := query.NewTenantInsertBuilder(repository.store.SQLRenderer, spec.table, tenantID).Columns(columns...)
		for _, values := range rows[batchRange.Start:batchRange.End] {
			insert.Values(values...)
		}
		queryValue, arguments, err := insert.Build()
		if err != nil {
			return 0, fmt.Errorf("build Identity dataset %s batch import: %w", spec.name, err)
		}
		if _, err := tx.ExecContext(ctx, queryValue, arguments...); err != nil {
			return 0, fmt.Errorf("import Identity dataset %s batch: %w", spec.name, err)
		}
	}
	return int64(len(rows)), nil
}

func (repository *SQLRepository) exportDataset(ctx context.Context, spec datasetSpec, tenantID string) (portabilitymodel.Dataset, error) {
	return repository.exportDatasetFrom(ctx, repository.store.DB(), spec, tenantID)
}

func (repository *SQLRepository) exportDatasetFrom(ctx context.Context, queryer datasetQueryer, spec datasetSpec, tenantID string) (portabilitymodel.Dataset, error) {
	if spec.installationSubjects {
		return repository.exportInstallationSubjects(ctx, queryer, spec, tenantID)
	}
	if spec.tenant != query.TenantIDColumn {
		return portabilitymodel.Dataset{}, fmt.Errorf("Identity portability dataset %s has unsupported tenant column %s", spec.name, spec.tenant)
	}
	selectBuilder := query.NewTenantSelectBuilder(repository.store.SQLRenderer, spec.table, tenantID).Columns(spec.columns...)
	if len(spec.orderBy) > 0 {
		orders := make([]query.Order, 0, len(spec.orderBy))
		for _, column := range spec.orderBy {
			orders = append(orders, query.Ascending(column))
		}
		selectBuilder.OrderBy(orders...)
	}
	queryValue, arguments, err := selectBuilder.Build()
	if err != nil {
		return portabilitymodel.Dataset{}, fmt.Errorf("build Identity dataset %s export: %w", spec.name, err)
	}
	rows, err := queryer.QueryContext(ctx, queryValue, arguments...)
	if err != nil {
		return portabilitymodel.Dataset{}, fmt.Errorf("export Identity dataset %s: %w", spec.name, err)
	}
	defer rows.Close()
	dataset := portabilitymodel.Dataset{Name: spec.name, Records: []portabilitymodel.Record{}}
	for rows.Next() {
		values := make([]any, len(spec.columns))
		destinations := make([]any, len(values))
		for index := range values {
			destinations[index] = &values[index]
		}
		if err := rows.Scan(destinations...); err != nil {
			return portabilitymodel.Dataset{}, err
		}
		record := portabilitymodel.Record{}
		for index, column := range spec.columns {
			raw, encodeErr := portableValue(values[index])
			if encodeErr != nil {
				return portabilitymodel.Dataset{}, fmt.Errorf("encode %s.%s: %w", spec.name, column, encodeErr)
			}
			record[column] = raw
		}
		dataset.Records = append(dataset.Records, record)
	}
	return dataset, rows.Err()
}

func (repository *SQLRepository) exportInstallationSubjects(ctx context.Context, queryer datasetQueryer, spec datasetSpec, tenantID string) (portabilitymodel.Dataset, error) {
	subjectID := query.QualifiedColumn("subject", "subject_id")
	selectBuilder := query.NewSelectBuilder(repository.store.SQLRenderer, spec.table).Alias("subject").
		Columns(spec.columns...).
		Where(query.Exists("_identity_tenant_memberships", query.And(
			query.Equal("tenant_id", tenantID),
			query.EqualExpressions(query.Column("subject_id"), subjectID),
		)))
	if len(spec.orderBy) > 0 {
		orders := make([]query.Order, 0, len(spec.orderBy))
		for _, column := range spec.orderBy {
			orders = append(orders, query.Ascending(column))
		}
		selectBuilder.OrderBy(orders...)
	}
	statement, arguments, err := selectBuilder.Build()
	if err != nil {
		return portabilitymodel.Dataset{}, fmt.Errorf("build Identity installation subject export: %w", err)
	}
	rows, err := queryer.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return portabilitymodel.Dataset{}, fmt.Errorf("export Identity installation subjects: %w", err)
	}
	defer rows.Close()
	dataset := portabilitymodel.Dataset{Name: spec.name, Records: []portabilitymodel.Record{}}
	for rows.Next() {
		record, err := scanPortableRecord(rows, spec)
		if err != nil {
			return portabilitymodel.Dataset{}, err
		}
		dataset.Records = append(dataset.Records, record)
	}
	return dataset, rows.Err()
}

func (repository *SQLRepository) importInstallationSubjects(ctx context.Context, tx *sql.Tx, spec datasetSpec, records []portabilitymodel.Record, tenantID string) (int64, error) {
	type subjectRow struct {
		subjectID string
		values    []any
		record    portabilitymodel.Record
	}
	decoded := make([]subjectRow, 0, len(records))
	ids := make([]any, 0, len(records))
	for _, record := range records {
		values, err := importValues(spec, record, tenantID)
		if err != nil {
			return 0, err
		}
		subjectID := strings.TrimSpace(fmt.Sprint(values[0]))
		if subjectID == "" {
			return 0, fmt.Errorf("identity.portability_subject_id_required")
		}
		decoded = append(decoded, subjectRow{subjectID: subjectID, values: values, record: record})
		ids = append(ids, subjectID)
	}

	existing := map[string]portabilitymodel.Record{}
	ranges, err := (batch.Parameters{Max: repository.store.MaxParameters(), PerItem: 1, MaxItems: 500}).Ranges(len(ids))
	if err != nil {
		return 0, fmt.Errorf("plan Identity installation subject lookup batches: %w", err)
	}
	for _, batchRange := range ranges {
		statement, arguments, err := query.NewSelectBuilder(repository.store.SQLRenderer, spec.table).
			Columns(spec.columns...).
			Where(query.In("subject_id", ids[batchRange.Start:batchRange.End]...)).Build()
		if err != nil {
			return 0, fmt.Errorf("build Identity installation subject lookup: %w", err)
		}
		rows, err := tx.QueryContext(ctx, statement, arguments...)
		if err != nil {
			return 0, fmt.Errorf("lookup Identity installation subjects: %w", err)
		}
		for rows.Next() {
			record, scanErr := scanPortableRecord(rows, spec)
			if scanErr != nil {
				rows.Close()
				return 0, scanErr
			}
			var subjectID string
			if err := json.Unmarshal(record["subject_id"], &subjectID); err != nil {
				rows.Close()
				return 0, fmt.Errorf("decode existing Identity installation subject id: %w", err)
			}
			existing[subjectID] = record
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, err
		}
		rows.Close()
	}

	missing := make([][]any, 0, len(decoded))
	for _, subject := range decoded {
		if current, found := existing[subject.subjectID]; found {
			if !portableRecordsEqual(spec, current, subject.record) {
				return 0, fmt.Errorf("identity.portability_subject_conflict: %s", subject.subjectID)
			}
			continue
		}
		missing = append(missing, subject.values)
	}
	if len(missing) == 0 {
		return int64(len(decoded)), nil
	}
	insertRanges, err := (batch.Parameters{Max: repository.store.MaxParameters(), PerItem: len(spec.columns)}).Ranges(len(missing))
	if err != nil {
		return 0, fmt.Errorf("plan Identity installation subject insert batches: %w", err)
	}
	for _, batchRange := range insertRanges {
		insert := query.NewInsertBuilder(repository.store.SQLRenderer, spec.table).Columns(spec.columns...)
		for _, values := range missing[batchRange.Start:batchRange.End] {
			insert.Values(values...)
		}
		statement, arguments, err := insert.Build()
		if err != nil {
			return 0, fmt.Errorf("build Identity installation subject import: %w", err)
		}
		if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
			return 0, fmt.Errorf("import Identity installation subjects: %w", err)
		}
	}
	return int64(len(decoded)), nil
}

func scanPortableRecord(rows *sql.Rows, spec datasetSpec) (portabilitymodel.Record, error) {
	values := make([]any, len(spec.columns))
	destinations := make([]any, len(values))
	for index := range values {
		destinations[index] = &values[index]
	}
	if err := rows.Scan(destinations...); err != nil {
		return nil, err
	}
	record := portabilitymodel.Record{}
	for index, column := range spec.columns {
		raw, err := portableValue(values[index])
		if err != nil {
			return nil, fmt.Errorf("encode %s.%s: %w", spec.name, column, err)
		}
		record[column] = raw
	}
	return record, nil
}

func portableRecordsEqual(spec datasetSpec, left, right portabilitymodel.Record) bool {
	for _, column := range spec.columns {
		if string(left[column]) != string(right[column]) {
			return false
		}
	}
	return true
}

func (repository *SQLRepository) datasetCount(ctx context.Context, queryer datasetQueryer, spec datasetSpec, tenantID string) (int64, error) {
	if !spec.installationSubjects {
		return repository.tenantCount(ctx, queryer, spec.table, spec.tenant, tenantID)
	}
	subjectID := query.QualifiedColumn("subject", "subject_id")
	statement, arguments, err := query.NewSelectBuilder(repository.store.SQLRenderer, spec.table).Alias("subject").
		Projections(query.Project(query.CountAll())).
		Where(query.Exists("_identity_tenant_memberships", query.And(
			query.Equal("tenant_id", tenantID),
			query.EqualExpressions(query.Column("subject_id"), subjectID),
		))).Build()
	if err != nil {
		return 0, fmt.Errorf("build Identity installation subject inventory: %w", err)
	}
	var count int64
	if err := queryer.QueryRowContext(ctx, statement, arguments...).Scan(&count); err != nil {
		return 0, fmt.Errorf("inventory Identity installation subjects: %w", err)
	}
	return count, nil
}

func (repository *SQLRepository) verifyAuthorizationState(ctx context.Context, queryer datasetQueryer, bundle portabilitymodel.Bundle) error {
	datasets := make([]portabilitymodel.Dataset, 0, len(portableDatasetSpecs))
	for _, spec := range portableDatasetSpecs {
		dataset, err := repository.exportDatasetFrom(ctx, queryer, spec, bundle.TenantID)
		if err != nil {
			return err
		}
		datasets = append(datasets, dataset)
	}
	digest, err := portabilitymodel.AuthorizationStateDigest(datasets)
	if err != nil {
		return err
	}
	if digest != bundle.AuthorizationStateSHA256 {
		return fmt.Errorf("identity.portability_authorization_parity_failed")
	}
	return nil
}

func (repository *SQLRepository) providerReferences(ctx context.Context, tenantID string) ([]portabilitymodel.ProviderReference, error) {
	queryValue, arguments, err := query.NewTenantSelectBuilder(repository.store.SQLRenderer, "_identity_auth_provider_credentials", tenantID).
		Columns("provider_key", "configuration_json").OrderBy(query.Ascending("provider_key")).Build()
	if err != nil {
		return nil, fmt.Errorf("build Identity provider reference list: %w", err)
	}
	rows, err := repository.store.DB().QueryContext(ctx, queryValue, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	references := []portabilitymodel.ProviderReference{}
	for rows.Next() {
		var key, configuration string
		if err := rows.Scan(&key, &configuration); err != nil {
			return nil, err
		}
		var document any
		if err := json.Unmarshal([]byte(configuration), &document); err != nil {
			return nil, fmt.Errorf("decode provider reference %s: %w", key, err)
		}
		canonical, err := json.Marshal(document)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(canonical)
		references = append(references, portabilitymodel.ProviderReference{ProviderKey: key, Configuration: canonical, ConfigurationHash: hex.EncodeToString(digest[:]), SecretRequired: true})
	}
	return references, rows.Err()
}

func (repository *SQLRepository) tenantCount(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, table, tenantColumn, tenantID string) (int64, error) {
	if tenantColumn != query.TenantIDColumn {
		return 0, fmt.Errorf("inventory Identity table %s has unsupported tenant column %s", table, tenantColumn)
	}
	queryValue, arguments, err := query.NewTenantSelectBuilder(repository.store.SQLRenderer, table, tenantID).
		Projections(query.Project(query.CountAll())).Build()
	if err != nil {
		return 0, fmt.Errorf("build inventory Identity table %s count: %w", table, err)
	}
	var count int64
	if err := queryer.QueryRowContext(ctx, queryValue, arguments...).Scan(&count); err != nil {
		return 0, fmt.Errorf("inventory Identity table %s: %w", table, err)
	}
	return count, nil
}

func tenantDatasetFields(spec datasetSpec, values []any) ([]string, []any, error) {
	if len(values) != len(spec.columns) {
		return nil, nil, fmt.Errorf("Identity portability dataset %s column/value count mismatch", spec.name)
	}
	columns := make([]string, 0, len(spec.columns)-1)
	tenantValues := make([]any, 0, len(values)-1)
	tenantFound := false
	for index, column := range spec.columns {
		if column == spec.tenant {
			tenantFound = true
			continue
		}
		columns = append(columns, column)
		tenantValues = append(tenantValues, values[index])
	}
	if spec.tenant != query.TenantIDColumn || !tenantFound {
		return nil, nil, fmt.Errorf("Identity portability dataset %s must declare tenant_id", spec.name)
	}
	return columns, tenantValues, nil
}

func validateImportDatasets(bundle portabilitymodel.Bundle) error {
	if len(bundle.Datasets) != len(portableDatasetSpecs) {
		return fmt.Errorf("identity.portability_dataset_set_invalid")
	}
	for _, dataset := range bundle.Datasets {
		spec, found := datasetSpecNamed(dataset.Name)
		if !found {
			return fmt.Errorf("identity.portability_dataset_unsupported: %s", dataset.Name)
		}
		for _, record := range dataset.Records {
			if len(record) != len(spec.columns) {
				return fmt.Errorf("identity.portability_record_shape_invalid: %s", dataset.Name)
			}
			for _, column := range spec.columns {
				if _, exists := record[column]; !exists {
					return fmt.Errorf("identity.portability_record_column_missing: %s.%s", dataset.Name, column)
				}
			}
		}
	}
	return nil
}

func portableValue(value any) (json.RawMessage, error) {
	switch typed := value.(type) {
	case nil:
		return json.RawMessage("null"), nil
	case []byte:
		return json.Marshal(string(typed))
	case time.Time:
		return json.Marshal(typed.UTC().UnixMilli())
	default:
		return json.Marshal(typed)
	}
}

func importValues(spec datasetSpec, record portabilitymodel.Record, tenantID string) ([]any, error) {
	values := make([]any, 0, len(spec.columns))
	for _, column := range spec.columns {
		value, err := importValue(record[column])
		if err != nil {
			return nil, fmt.Errorf("decode %s.%s: %w", spec.name, column, err)
		}
		if column == spec.tenant && fmt.Sprint(value) != tenantID {
			return nil, fmt.Errorf("identity.portability_record_tenant_mismatch: %s", spec.name)
		}
		values = append(values, value)
	}
	return values, nil
}

func importValue(raw json.RawMessage) (any, error) {
	if string(raw) == "null" {
		return nil, nil
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	switch typed := value.(type) {
	case string, bool, nil:
		return typed, nil
	case json.Number:
		if integer, err := strconv.ParseInt(string(typed), 10, 64); err == nil {
			return integer, nil
		}
		return strconv.ParseFloat(string(typed), 64)
	default:
		return nil, fmt.Errorf("composite database value is not supported")
	}
}

func importReceiptID(tenantID, contentHash, idempotencyKey string) string {
	sum := sha256.Sum256([]byte(tenantID + "\x00" + contentHash + "\x00" + idempotencyKey))
	return "identity-import:" + hex.EncodeToString(sum[:])[:24]
}

var _ portabilityapplication.Repository = (*SQLRepository)(nil)
