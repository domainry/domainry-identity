package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/timevalue"
	"github.com/domainry/domainry-orm/query"
)

func (s *SQLIdentityStore) ListIdentityProjectRoleCatalogs(ctx context.Context) ([]identitymodel.IdentityProjectRoleCatalog, error) {
	statement, arguments, err := query.NewSelectBuilder(s.SQLRenderer(), "_identity_project_role_catalogs").
		Columns("source_owner", "objects_json", "sha256").
		OrderBy(query.Ascending("source_owner")).
		Build()
	if err != nil {
		return nil, fmt.Errorf("build project role catalog list: %w", err)
	}
	rows, err := s.QueryIdentityContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []identitymodel.IdentityProjectRoleCatalog{}
	for rows.Next() {
		var catalog identitymodel.IdentityProjectRoleCatalog
		var objectsJSON string
		if err := rows.Scan(&catalog.SourceOwner, &objectsJSON, &catalog.SHA256); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(objectsJSON), &catalog.Objects); err != nil {
			return nil, fmt.Errorf("decode project role catalog %q objects: %w", catalog.SourceOwner, err)
		}
		result = append(result, catalog)
	}
	return result, rows.Err()
}

func (s *SQLIdentityStore) UpsertIdentityProjectRoleCatalog(ctx context.Context, catalog identitymodel.IdentityProjectRoleCatalog) error {
	catalog.SourceOwner = strings.TrimSpace(catalog.SourceOwner)
	catalog.SHA256 = strings.TrimSpace(catalog.SHA256)
	if catalog.SourceOwner == "" || catalog.SHA256 == "" {
		return fmt.Errorf("project role catalog source owner and digest are required")
	}
	objects := append([]definitionmodel.ObjectSchema(nil), catalog.Objects...)
	objectsJSON, err := json.Marshal(objects)
	if err != nil {
		return fmt.Errorf("encode project role catalog %q objects: %w", catalog.SourceOwner, err)
	}
	now := timevalue.Millis(nowString())
	insert := query.NewInsertBuilder(s.SQLRenderer(), "_identity_project_role_catalogs").
		Columns("source_owner", "objects_json", "sha256", "created_at", "updated_at").
		Values(catalog.SourceOwner, string(objectsJSON), catalog.SHA256, now, now)
	s.ApplyUpsert(insert, []string{"source_owner"}, "objects_json", "sha256", "updated_at")
	statement, arguments, err := insert.Build()
	if err != nil {
		return fmt.Errorf("build project role catalog upsert: %w", err)
	}
	if _, err := s.DB().ExecContext(ctx, statement, arguments...); err != nil {
		return fmt.Errorf("upsert project role catalog %q: %w", catalog.SourceOwner, err)
	}
	return nil
}
