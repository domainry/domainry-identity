package identity_test

import (
	"context"
	"path/filepath"
	"testing"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	persistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestInstallationSubjectAllowsTheSameIdentityInTwoTenants(t *testing.T) {
	database, err := persistence.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "global-login.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.CloseContext(context.Background()) })
	if err := database.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), database.DB(), database.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	a := identitymodel.IdentityUser{UserID: "user-a", Name: "Admin A", Email: " Admin@Example.Test ", Status: identitymodel.IdentityStatusActive}
	if err := store.UpsertIdentityUser(t.Context(), "tenant-a", a); err != nil {
		t.Fatal(err)
	}
	b := identitymodel.IdentityUser{UserID: "user-a", Name: "Admin A in B", Email: "admin@example.test", Status: identitymodel.IdentityStatusActive}
	if err := store.UpsertIdentityUser(t.Context(), "tenant-b", b); err != nil {
		t.Fatal(err)
	}
	subject, found, err := store.FindIdentitySubjectByLogin(t.Context(), "ADMIN@example.test")
	if err != nil || !found || subject.SubjectID != "user-a" {
		t.Fatalf("subject=%#v found=%v err=%v", subject, found, err)
	}
	memberships, err := store.ListActiveIdentityTenantMemberships(t.Context(), subject.SubjectID)
	if err != nil || len(memberships) != 2 || memberships[0].TenantID != "tenant-a" || memberships[1].TenantID != "tenant-b" {
		t.Fatalf("memberships=%#v err=%v", memberships, err)
	}

	conflict := identitymodel.IdentityUser{UserID: "user-b", Name: "Other Person", Email: "admin@example.test", Status: identitymodel.IdentityStatusActive}
	if err := store.CreateIdentityUser(t.Context(), "tenant-c", conflict); err == nil {
		t.Fatal("another subject acquired the installation login")
	}
	if _, found, err := store.GetIdentityUser(t.Context(), "tenant-c", conflict.UserID); err != nil || found {
		t.Fatalf("conflicting user transaction was not rolled back: found=%v err=%v", found, err)
	}

	var indexCount int
	if err := database.DB().QueryRowContext(t.Context(), `SELECT count(*) FROM pragma_index_list('_identity_subjects') WHERE name='uniq_identity_subject_login' AND "unique"=1`).Scan(&indexCount); err != nil || indexCount != 1 {
		t.Fatal("installation subject login index unavailable", err)
	}
}
