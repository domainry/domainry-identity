package identity_test

import (
	"path/filepath"
	"testing"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	persistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestOrganizationUnitSearchIsPagedTenantScopedAndDataScoped(t *testing.T) {
	database, err := persistence.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "organization-search.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), database.DB(), database.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	fixtures := []struct {
		tenantID string
		unit     identitymodel.IdentityOrganizationUnit
	}{
		{"tenant-primary", identitymodel.IdentityOrganizationUnit{OrganizationUnitID: "org-root", Code: "ROOT", Name: "Company", NodeType: "company", Path: "/org-root", Status: identitymodel.IdentityStatusActive}},
		{"tenant-primary", identitymodel.IdentityOrganizationUnit{OrganizationUnitID: "org-sales", Code: "SALES", Name: "Sales", NodeType: "department", Path: "/org-root/org-sales", Depth: 1, SortOrder: 10, Status: identitymodel.IdentityStatusActive}},
		{"tenant-primary", identitymodel.IdentityOrganizationUnit{OrganizationUnitID: "org-finance", Code: "FIN", Name: "Finance", NodeType: "department", Path: "/org-root/org-finance", Depth: 1, SortOrder: 20, Status: identitymodel.IdentityStatusDisabled}},
		{"tenant-other", identitymodel.IdentityOrganizationUnit{OrganizationUnitID: "org-other", Code: "SALES", Name: "Other Sales", NodeType: "department", Path: "/org-other", Status: identitymodel.IdentityStatusActive}},
	}
	for _, fixture := range fixtures {
		if err := store.UpsertIdentityOrganizationUnit(t.Context(), fixture.tenantID, fixture.unit); err != nil {
			t.Fatal(err)
		}
	}
	page, err := store.SearchIdentityOrganizationUnitsWithinDataScope(t.Context(), "tenant-primary", identitymodel.IdentityListQuery{
		Search: "sales", SearchFields: []string{"name", "code", "organization_unit_id", "path"},
		PageSize: 1, Sort: []identitymodel.IdentitySortRule{{Field: "name", Direction: "asc"}, {Field: "id", Direction: "asc"}},
	}, identitymodel.IdentityDataScopeFilter{Unrestricted: true})
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].OrganizationUnitID != "org-sales" || page.HasNext {
		t.Fatalf("search page=%+v err=%v", page, err)
	}
	page, err = store.SearchIdentityOrganizationUnitsWithinDataScope(t.Context(), "tenant-primary", identitymodel.IdentityListQuery{
		PageSize: 1, Filters: map[string]any{"status": "active"}, Sort: []identitymodel.IdentitySortRule{{Field: "id", Direction: "asc"}},
	}, identitymodel.IdentityDataScopeFilter{OwnerOrgIDs: []string{"org-sales", "org-finance"}})
	if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].OrganizationUnitID != "org-sales" {
		t.Fatalf("scoped page=%+v err=%v", page, err)
	}
}
