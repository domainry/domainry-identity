package auth

import (
	"testing"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
)

func TestFederatedLoginTenantResolvesWithoutConsumingTransaction(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identityStore, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStoreWithKeyProvider(identityStore, store.SecretKeyProvider())
	now := time.Date(2026, time.August, 27, 12, 0, 0, 0, time.UTC)
	challenge := authmodel.AuthProviderChallenge{
		TenantID: "tenant-primary", Provider: "oidc", State: "opaque-state",
		ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
	}
	if err := repository.CreateAuthLoginTransaction(t.Context(), challenge); err != nil {
		t.Fatal(err)
	}
	if tenantID, found, err := repository.FederatedLoginTenant(t.Context(), "oidc", challenge.State, now); err != nil || !found || tenantID != "tenant-primary" {
		t.Fatalf("tenant=%q found=%v err=%v", tenantID, found, err)
	}
	if _, found, err := repository.ConsumeAuthLoginTransaction(t.Context(), "tenant-b", "oidc", challenge.State, now); err != nil || found {
		t.Fatalf("cross-tenant consume found=%v err=%v", found, err)
	}
	if _, found, err := repository.ConsumeAuthLoginTransaction(t.Context(), "tenant-primary", "oidc", challenge.State, now); err != nil || !found {
		t.Fatalf("consume found=%v err=%v", found, err)
	}
	if tenantID, found, err := repository.FederatedLoginTenant(t.Context(), "oidc", challenge.State, now); err != nil || found || tenantID != "" {
		t.Fatalf("consumed tenant=%q found=%v err=%v", tenantID, found, err)
	}
}

func TestFederatedLoginTenantFailsClosedForAmbiguousState(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identityStore, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStoreWithKeyProvider(identityStore, store.SecretKeyProvider())
	now := time.Date(2026, time.August, 27, 12, 0, 0, 0, time.UTC)
	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		if err := repository.CreateAuthLoginTransaction(t.Context(), authmodel.AuthProviderChallenge{
			TenantID:  tenantID,
			Provider:  "oidc",
			State:     "shared-opaque-state",
			ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano),
		}); err != nil {
			t.Fatalf("create %s login transaction: %v", tenantID, err)
		}
	}
	if tenantID, found, err := repository.FederatedLoginTenant(t.Context(), "oidc", "shared-opaque-state", now); err != nil || found || tenantID != "" {
		t.Fatalf("ambiguous tenant=%q found=%v err=%v", tenantID, found, err)
	}
}
