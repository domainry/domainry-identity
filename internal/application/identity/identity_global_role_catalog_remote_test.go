package identity

import (
	"encoding/json"
	"testing"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
)

type projectObjectCatalogRuntimeStub struct {
	byOwner map[string][]definitionmodel.ObjectSchema
}

func (stub *projectObjectCatalogRuntimeStub) ReplaceProjectObjectsForOwner(owner string, objects []definitionmodel.ObjectSchema) error {
	if stub.byOwner == nil {
		stub.byOwner = map[string][]definitionmodel.ObjectSchema{}
	}
	stub.byOwner[owner] = append([]definitionmodel.ObjectSchema(nil), objects...)
	return nil
}

func TestGlobalRoleCatalogPersistsAndProjectsRemoteApplicationObjects(t *testing.T) {
	repository := identitypersistence.NewMemoryIdentityStore()
	runtime := &projectObjectCatalogRuntimeStub{}
	service, err := NewIdentityGlobalRoleCatalogApplicationService(repository, repository, NewIdentityApplicationService(repository, nil), runtime, "tenant-primary")
	if err != nil {
		t.Fatal(err)
	}
	objects, err := json.Marshal([]definitionmodel.ObjectSchema{{Key: "booking", Fields: []definitionmodel.FieldSchema{{Key: "title"}}}})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := service.Reconcile(t.Context(), identitysdk.ProjectRoleCatalog{
		SourceOwner: "project:workplace",
		Objects:     objects,
		Roles:       []identitysdk.ProjectRoleDefinition{{Key: "administrator", Name: "Administrator"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if receipt.SourceOwner != "project:workplace" || receipt.Published != 1 || receipt.SHA256 == "" {
		t.Fatalf("receipt=%+v", receipt)
	}
	if projected := runtime.byOwner["project:workplace"]; len(projected) != 1 || projected[0].Key != "booking" || len(projected[0].Fields) != 1 {
		t.Fatalf("projected objects=%#v", projected)
	}
	persisted, err := repository.ListIdentityProjectRoleCatalogs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted) != 1 || persisted[0].SourceOwner != "project:workplace" || persisted[0].SHA256 != receipt.SHA256 || len(persisted[0].Objects) != 1 {
		t.Fatalf("persisted catalogs=%#v", persisted)
	}
}
