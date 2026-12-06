package auth

import (
	"path/filepath"
	"testing"
	"time"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestMonitoringSnapshotCountsLogicalSessionsAndLockouts(t *testing.T) {
	store, err := database.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "auth-monitoring.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identityStore, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identityStore)
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	for _, userID := range []string{"user-a", "user-b"} {
		ensureAuthTestSubject(t, repository, "tenant-primary", userID)
	}
	for _, token := range []identitymodel.AuthRefreshToken{
		{UserID: "user-a", SessionID: "session-a", TokenHash: "token-a1", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)},
		{UserID: "user-a", SessionID: "session-a", TokenHash: "token-a2", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)},
		{UserID: "user-b", SessionID: "session-b", TokenHash: "token-b", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339Nano)},
		{UserID: "user-c", SessionID: "expired", TokenHash: "token-expired", ExpiresAt: now.Add(-time.Hour).Format(time.RFC3339Nano)},
	} {
		if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-primary", token); err != nil {
			t.Fatal(err)
		}
	}
	for _, credential := range []identitymodel.IdentityCredential{
		{UserID: "user-a", PasswordHash: "hash-a", LockedUntil: now.Add(time.Minute).Format(time.RFC3339Nano)},
		{UserID: "user-b", PasswordHash: "hash-b", LockedUntil: now.Add(-time.Minute).Format(time.RFC3339Nano)},
	} {
		if err := repository.UpsertIdentityCredential(t.Context(), "tenant-primary", credential); err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := repository.MonitoringSnapshot(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ActiveSessions != 2 || snapshot.CredentialCount != 2 || snapshot.LockedCredentials != 1 {
		t.Fatalf("snapshot=%+v", snapshot)
	}
}

func TestMonitoringSnapshotRejectsUnavailableStore(t *testing.T) {
	if _, err := (AuthStore{}).MonitoringSnapshot(t.Context(), time.Now()); err == nil {
		t.Fatal("zero-value Auth store was reported as available")
	}
}
