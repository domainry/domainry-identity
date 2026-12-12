package identity

import (
	"context"
	"fmt"
	"sort"
	"strings"

	definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func (s *MemoryIdentityStore) ListIdentityProjectRoleCatalogs(context.Context) ([]identitymodel.IdentityProjectRoleCatalog, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]identitymodel.IdentityProjectRoleCatalog, 0, len(s.projectRoleCatalogs))
	for _, catalog := range s.projectRoleCatalogs {
		catalog.Objects = cloneProjectRoleCatalogObjects(catalog.Objects)
		result = append(result, catalog)
	}
	sort.Slice(result, func(left, right int) bool { return result[left].SourceOwner < result[right].SourceOwner })
	return result, nil
}

func (s *MemoryIdentityStore) UpsertIdentityProjectRoleCatalog(_ context.Context, catalog identitymodel.IdentityProjectRoleCatalog) error {
	catalog.SourceOwner = strings.TrimSpace(catalog.SourceOwner)
	catalog.SHA256 = strings.TrimSpace(catalog.SHA256)
	if catalog.SourceOwner == "" || catalog.SHA256 == "" {
		return fmt.Errorf("project role catalog source owner and digest are required")
	}
	catalog.Objects = cloneProjectRoleCatalogObjects(catalog.Objects)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.projectRoleCatalogs[catalog.SourceOwner] = catalog
	return nil
}

func cloneProjectRoleCatalogObjects(source []definitionmodel.ObjectSchema) []definitionmodel.ObjectSchema {
	result := append([]definitionmodel.ObjectSchema(nil), source...)
	for index := range result {
		result[index].Fields = append([]definitionmodel.FieldSchema(nil), source[index].Fields...)
	}
	return result
}
