package identity_test

import (
	"path/filepath"
	"testing"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	persistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestInstallationSubjectOwnsTwoTenantMemberships(t *testing.T) {
	database, err := persistence.OpenContext(t.Context(), config.Config{
		DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "identity-subject-membership.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), database.DB(), database.PersistenceEngine(), database.DatabaseSchema())
	if err != nil {
		t.Fatal(err)
	}

	if err := store.CreateIdentitySubject(t.Context(), identitymodel.IdentitySubject{
		SubjectID: "subject-1", LoginName: " Person@Example.Test ", Status: identitymodel.IdentityStatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		if err := store.UpsertIdentityUser(t.Context(), tenantID, identitymodel.IdentityUser{
			UserID: "subject-1", Name: "Person", Email: "person+" + tenantID + "@example.test", Status: identitymodel.IdentityStatusActive,
		}); err != nil {
			t.Fatal(err)
		}
	}

	subject, found, err := store.FindIdentitySubjectByLogin(t.Context(), "person@example.test")
	if err != nil || !found || subject.SubjectID != "subject-1" || subject.LoginName != "person@example.test" {
		t.Fatalf("subject=%#v found=%v err=%v", subject, found, err)
	}
	memberships, err := store.ListActiveIdentityTenantMemberships(t.Context(), subject.SubjectID)
	if err != nil || len(memberships) != 2 || memberships[0].TenantID != "tenant-a" || memberships[1].TenantID != "tenant-b" {
		t.Fatalf("memberships=%#v err=%v", memberships, err)
	}
	for _, membership := range memberships {
		resolved, found, lookupErr := store.GetActiveIdentityTenantMembership(t.Context(), membership.TenantID, subject.SubjectID)
		if lookupErr != nil || !found || resolved.UserID != subject.SubjectID {
			t.Fatalf("membership=%#v found=%v err=%v", resolved, found, lookupErr)
		}
	}
}

func TestSubjectAndMembershipNaturalKeysRejectAmbiguity(t *testing.T) {
	database, err := persistence.OpenContext(t.Context(), config.Config{
		DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "identity-subject-uniqueness.db"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), database.DB(), database.PersistenceEngine(), database.DatabaseSchema())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateIdentitySubject(t.Context(), identitymodel.IdentitySubject{SubjectID: "subject-1", LoginName: "person@example.test", Status: identitymodel.IdentityStatusActive}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateIdentitySubject(t.Context(), identitymodel.IdentitySubject{SubjectID: "subject-2", LoginName: "PERSON@example.test", Status: identitymodel.IdentityStatusActive}); err == nil {
		t.Fatal("duplicate installation login was accepted")
	}
	if err := store.UpsertIdentityUser(t.Context(), "tenant-a", identitymodel.IdentityUser{UserID: "subject-1", Name: "Person", Email: "tenant-person@example.test", Status: identitymodel.IdentityStatusActive}); err != nil {
		t.Fatal(err)
	}
	membership := identitymodel.IdentityTenantMembership{SubjectID: "subject-1", TenantID: "tenant-a", UserID: "subject-1", Status: identitymodel.IdentityStatusActive}
	if err := store.CreateIdentityTenantMembership(t.Context(), membership); err == nil {
		t.Fatal("duplicate Tenant membership was accepted")
	}
	foreignUser := membership
	foreignUser.UserID = "different-user"
	if err := store.CreateIdentityTenantMembership(t.Context(), foreignUser); err == nil {
		t.Fatal("membership with a different Tenant user identity was accepted")
	}
}
