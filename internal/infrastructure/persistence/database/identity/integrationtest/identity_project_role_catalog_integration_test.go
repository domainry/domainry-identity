package identity_test

import (
	"path/filepath"
	"testing"

	definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestIdentityProjectRoleCatalogPersistsBySourceOwner(t *testing.T) {
	store, err := database.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "project-role-catalog.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	repository, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	catalog := identitymodel.IdentityProjectRoleCatalog{
		SourceOwner: "project:workplace",
		Objects:     []definitionmodel.ObjectSchema{{Key: "booking", Fields: []definitionmodel.FieldSchema{{Key: "title"}}}},
		SHA256:      "digest-1",
	}
	if err := repository.UpsertIdentityProjectRoleCatalog(t.Context(), catalog); err != nil {
		t.Fatal(err)
	}
	catalog.Objects = []definitionmodel.ObjectSchema{{Key: "meeting_room"}}
	catalog.SHA256 = "digest-2"
	if err := repository.UpsertIdentityProjectRoleCatalog(t.Context(), catalog); err != nil {
		t.Fatal(err)
	}
	items, err := repository.ListIdentityProjectRoleCatalogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].SourceOwner != catalog.SourceOwner || items[0].SHA256 != "digest-2" || len(items[0].Objects) != 1 || items[0].Objects[0].Key != "meeting_room" {
		t.Fatalf("catalogs=%#v", items)
	}
}
