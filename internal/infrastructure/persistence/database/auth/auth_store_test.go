// Auth store tests.
package auth

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"

	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"

	"github.com/domainry/domainry-foundation/idempotency"
	"github.com/domainry/domainry-foundation/mutation"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestAuthSessionStateRevocationConcurrencyAndRestartPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "session-revocation.db")
	open := func() (*database.IdentityStore, AuthStore) {
		store, err := database.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: dbPath})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.EnsureIdentitySchema(t.Context()); err != nil {
			store.Close()
			t.Fatal(err)
		}
		identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
		if err != nil {
			store.Close()
			t.Fatal(err)
		}
		return store, NewAuthStore(identity)
	}
	store, repository := open()
	now := time.Now().UTC()
	tokens := []identitymodel.AuthRefreshToken{
		{UserID: "user", SessionID: "session-current", TokenHash: "current", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
		{UserID: "user", SessionID: "session-other", TokenHash: "other-a", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
		{UserID: "user", SessionID: "session-other", TokenHash: "other-b", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
		{UserID: "other-user", SessionID: "session-foreign", TokenHash: "foreign", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)},
		{UserID: "user", SessionID: "session-expired", TokenHash: "expired", ExpiresAt: now.Add(-time.Minute).Format(time.RFC3339)},
	}
	for _, token := range tokens {
		if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-a", token); err != nil {
			store.Close()
			t.Fatal(err)
		}
	}
	if state, err := repository.AuthSessionState(t.Context(), "tenant-a", "user", "session-current", now); err != nil || state != authrepository.AuthSessionStateActive {
		store.Close()
		t.Fatalf("current state=%q err=%v", state, err)
	}
	counts := make(chan int, 2)
	errs := make(chan error, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			count, err := repository.RevokeOtherAuthSessions(t.Context(), "tenant-a", "user", "session-current", now.Format(time.RFC3339))
			counts <- count
			errs <- err
		}()
	}
	wait.Wait()
	close(counts)
	close(errs)
	total := 0
	for count := range counts {
		total += count
	}
	for err := range errs {
		if err != nil {
			store.Close()
			t.Fatalf("concurrent revoke error=%v", err)
		}
	}
	if total != 1 {
		store.Close()
		t.Fatalf("logical sessions revoked=%d, want 1", total)
	}
	if state, _ := repository.AuthSessionState(t.Context(), "tenant-a", "user", "session-current", now); state != authrepository.AuthSessionStateActive {
		store.Close()
		t.Fatalf("current session state=%q", state)
	}
	if state, _ := repository.AuthSessionState(t.Context(), "tenant-a", "user", "session-other", now); state != authrepository.AuthSessionStateRevoked {
		store.Close()
		t.Fatalf("other session state=%q", state)
	}
	store.Close()
	store, repository = open()
	defer store.Close()
	if state, _ := repository.AuthSessionState(t.Context(), "tenant-a", "user", "session-other", now); state != authrepository.AuthSessionStateRevoked {
		t.Fatalf("restarted revoked state=%q", state)
	}
	if state, _ := repository.AuthSessionState(t.Context(), "tenant-a", "other-user", "session-foreign", now); state != authrepository.AuthSessionStateActive {
		t.Fatalf("cross-user session state=%q", state)
	}
	if count, err := repository.RevokeAuthRefreshTokensForUser(t.Context(), "tenant-a", "user", now.Format(time.RFC3339)); err != nil || count != 1 {
		t.Fatalf("force logout count=%d err=%v", count, err)
	}
	if state, _ := repository.AuthSessionState(t.Context(), "tenant-a", "user", "session-current", now); state != authrepository.AuthSessionStateRevoked {
		t.Fatalf("force-logged-out state=%q", state)
	}
}

func TestRefreshTokenRotationIsAtomicUnderConcurrency(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	now := time.Now().UTC()
	old := identitymodel.AuthRefreshToken{UserID: "user", SessionID: "session", TokenHash: "old-hash", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-primary", old); err != nil {
		t.Fatal(err)
	}
	var successes atomic.Int32
	var wait sync.WaitGroup
	for index := range 32 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			replacement := identitymodel.AuthRefreshToken{UserID: "user", SessionID: "session", TokenHash: fmt.Sprintf("hash-%d", index), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
			rotated, rotateErr := repository.RotateAuthRefreshToken(t.Context(), "tenant-primary", old.TokenHash, now.Format(time.RFC3339), replacement)
			if rotateErr != nil {
				t.Errorf("rotate: %v", rotateErr)
				return
			}
			if rotated {
				successes.Add(1)
			}
		}()
	}
	wait.Wait()
	if successes.Load() != 1 {
		t.Fatalf("atomic rotation successes=%d want 1", successes.Load())
	}
	tokens, err := repository.ListAuthRefreshTokensForUser(t.Context(), "tenant-primary", "user")
	if err != nil || len(tokens) != 2 {
		t.Fatalf("tokens=%#v err=%v", tokens, err)
	}
}

func TestCrossTenantRefreshRotationRollsBackSourceRevocationWhenTargetInsertFails(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	now := time.Now().UTC()
	source := identitymodel.AuthRefreshToken{UserID: "source-user", SessionID: "source-session", TokenHash: "source-hash", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	conflict := identitymodel.AuthRefreshToken{UserID: "target-user", SessionID: "existing-session", TokenHash: "target-conflict", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-source", source); err != nil {
		t.Fatal(err)
	}
	if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-target", conflict); err != nil {
		t.Fatal(err)
	}
	replacement := identitymodel.AuthRefreshToken{UserID: "target-user", SessionID: "target-session", TokenHash: conflict.TokenHash, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	if rotated, err := repository.RotateAuthRefreshTokenAcrossTenants(t.Context(), "tenant-source", "tenant-target", source.TokenHash, now.Format(time.RFC3339), replacement); err == nil || rotated {
		t.Fatalf("conflicting target insert rotated=%v err=%v", rotated, err)
	}
	loaded, found, err := repository.GetAuthRefreshTokenByHash(t.Context(), "tenant-source", source.TokenHash)
	if err != nil || !found || loaded.RevokedAt != "" {
		t.Fatalf("source token was not rolled back: token=%#v found=%v err=%v", loaded, found, err)
	}
	replacement.TokenHash = "target-replacement"
	rotated, err := repository.RotateAuthRefreshTokenAcrossTenants(t.Context(), "tenant-source", "tenant-target", source.TokenHash, now.Format(time.RFC3339), replacement)
	if err != nil || !rotated {
		t.Fatalf("cross-Tenant rotation rotated=%v err=%v", rotated, err)
	}
	loaded, found, err = repository.GetAuthRefreshTokenByHash(t.Context(), "tenant-source", source.TokenHash)
	if err != nil || !found || loaded.RevokedAt == "" || loaded.ReplacedByHash != replacement.TokenHash {
		t.Fatalf("source token was not revoked: token=%#v found=%v err=%v", loaded, found, err)
	}
	loaded, found, err = repository.GetAuthRefreshTokenByHash(t.Context(), "tenant-target", replacement.TokenHash)
	if err != nil || !found || loaded.UserID != replacement.UserID || loaded.SessionID != replacement.SessionID {
		t.Fatalf("target token missing: token=%#v found=%v err=%v", loaded, found, err)
	}
}

func TestTenantSelectionConsumeAndFirstSessionCreationAreAtomic(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	now := time.Now().UTC()
	selection := authmodel.AuthTenantSelectionCredential{
		TokenHash: "selection-hash", SubjectID: "subject", ApplicationKey: "orders-runtime",
		AuthenticationTime: now.Unix(), AuthenticationMethods: []string{"pwd"}, AssuranceLevel: "urn:domainry:acr:1",
		ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339), CreatedAt: now.Format(time.RFC3339),
	}
	if err := repository.CreateAuthTenantSelectionCredential(t.Context(), selection); err != nil {
		t.Fatal(err)
	}
	conflict := identitymodel.AuthRefreshToken{UserID: "target-user", SessionID: "existing", TokenHash: "target-conflict", ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-target", conflict); err != nil {
		t.Fatal(err)
	}
	replacement := identitymodel.AuthRefreshToken{UserID: "target-user", SessionID: "selected", TokenHash: conflict.TokenHash, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	if consumed, err := repository.ConsumeAuthTenantSelectionCredentialAndCreateRefreshToken(t.Context(), selection.TokenHash, selection.ApplicationKey, now.Format(time.RFC3339), "tenant-target", replacement); err == nil || consumed {
		t.Fatalf("conflicting first session consumed=%v err=%v", consumed, err)
	}
	loaded, found, err := repository.GetAuthTenantSelectionCredential(t.Context(), selection.TokenHash, selection.ApplicationKey)
	if err != nil || !found || loaded.ConsumedAt != "" {
		t.Fatalf("failed first-session insert consumed selection: selection=%#v found=%v err=%v", loaded, found, err)
	}
	replacement.TokenHash = "selected-refresh"
	consumed, err := repository.ConsumeAuthTenantSelectionCredentialAndCreateRefreshToken(t.Context(), selection.TokenHash, selection.ApplicationKey, now.Format(time.RFC3339), "tenant-target", replacement)
	if err != nil || !consumed {
		t.Fatalf("consume selection consumed=%v err=%v", consumed, err)
	}
	if consumed, err := repository.ConsumeAuthTenantSelectionCredentialAndCreateRefreshToken(t.Context(), selection.TokenHash, selection.ApplicationKey, now.Add(time.Second).Format(time.RFC3339), "tenant-target", replacement); err != nil || consumed {
		t.Fatalf("selection replay consumed=%v err=%v", consumed, err)
	}
	loaded, found, err = repository.GetAuthTenantSelectionCredential(t.Context(), selection.TokenHash, selection.ApplicationKey)
	if err != nil || !found || loaded.ConsumedAt == "" {
		t.Fatalf("selection consume was not persisted: selection=%#v found=%v err=%v", loaded, found, err)
	}
}

func TestLoginFailureCounterIsAtomicUnderConcurrency(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	credential := identitymodel.IdentityCredential{UserID: "login-user", PasswordHash: "hash", PasswordUpdatedAt: "2026-08-17T00:00:00Z"}
	ensureAuthTestSubject(t, repository, "tenant-primary", credential.UserID)
	if err := repository.UpsertIdentityCredential(t.Context(), "tenant-primary", credential); err != nil {
		t.Fatal(err)
	}
	const attempts = 16
	lockedUntil := "2026-08-17T01:00:00Z"
	var wait sync.WaitGroup
	for range attempts {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := repository.RecordIdentityLoginFailure(t.Context(), "tenant-primary", credential.UserID, 5, lockedUntil, "2026-08-17T00:00:01Z"); err != nil {
				t.Errorf("record login failure: %v", err)
			}
		}()
	}
	wait.Wait()
	loaded, found, err := repository.GetIdentityCredential(t.Context(), "tenant-primary", credential.UserID)
	if err != nil || !found || loaded.FailedLoginCount != attempts || loaded.LockedUntil != lockedUntil {
		t.Fatalf("credential=%#v found=%v err=%v", loaded, found, err)
	}
}

func TestAuthMutationCompletionMapsOwnerAndFencingMismatchToLeaseLost(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	installAndBindAuthTestSharedOperations(t, identity)
	repository := NewAuthStore(identity, store.IdempotencyMetrics(t.Context()))
	now := time.Date(2026, 7, 19, 18, 0, 0, 0, time.UTC)
	claim, err := repository.TryBeginAuthMutation(t.Context(), "tenant-a", authmodel.AuthMutationClaimRequest{Receipt: authmodel.AuthMutationReceipt{TenantID: "tenant-a", UseCase: "auth.password_reset", TargetID: "user-a", ActorID: "actor-a", IdempotencyKey: "reset-a"}, RequestFingerprint: "fingerprint", LeaseOwner: "runtime-a", LeaseTTL: time.Minute, Now: now})
	if err != nil || claim.Decision != idempotency.DecisionAcquired {
		t.Fatalf("claim=%#v err=%v", claim, err)
	}
	_, err = repository.CompleteAuthMutation(t.Context(), "tenant-a", authmodel.AuthMutationCompletion{ReceiptID: claim.Receipt.ID, LeaseOwner: "runtime-b", FencingToken: claim.Receipt.FencingToken, Result: true, ExpiresAt: now.Add(time.Hour), Now: now})
	if !mutation.IsMutationConflict(err, mutation.MutationConflictLeaseLost) {
		t.Fatalf("wrong owner error=%v", err)
	}
}

func TestAuthStoreContractAndCancellation(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	credential := identitymodel.IdentityCredential{UserID: "auth-user", PasswordHash: "hash", PasswordUpdatedAt: "2026-07-12T00:00:00Z"}
	ensureAuthTestSubject(t, repository, "tenant-primary", credential.UserID)
	if err := repository.UpsertIdentityCredential(t.Context(), "tenant-primary", credential); err != nil {
		t.Fatalf("upsert credential: %v", err)
	}
	loaded, found, err := repository.GetIdentityCredential(t.Context(), "tenant-primary", credential.UserID)
	if err != nil || !found || loaded.PasswordHash != credential.PasswordHash {
		t.Fatalf("credential=%#v found=%v err=%v", loaded, found, err)
	}
	token := identitymodel.AuthRefreshToken{UserID: credential.UserID, SessionID: "session-context", TokenHash: "token-context", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-primary", token); err != nil {
		t.Fatalf("create refresh token: %v", err)
	}
	if tokens, err := repository.ListAuthRefreshTokensForUser(t.Context(), "tenant-primary", credential.UserID); err != nil || len(tokens) != 1 {
		t.Fatalf("tokens=%#v err=%v", tokens, err)
	}
	account := identitymodel.IdentityExternalAccount{ExternalAccountID: "external-context", UserID: credential.UserID, Provider: "oidc", ProviderSubject: "subject-context"}
	if err := repository.UpsertIdentityExternalAccount(t.Context(), "tenant-primary", account); err != nil {
		t.Fatalf("upsert external account: %v", err)
	}
	if accounts, err := repository.ListIdentityExternalAccounts(t.Context(), "tenant-primary", credential.UserID); err != nil || len(accounts) != 1 {
		t.Fatalf("accounts=%#v err=%v", accounts, err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := repository.GetIdentityCredential(cancelled, "tenant-primary", credential.UserID); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled credential query error=%v", err)
	}
	if err := repository.CreateAuthRefreshToken(cancelled, "tenant-primary", identitymodel.AuthRefreshToken{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled token insert error=%v", err)
	}
}

func TestAuthStoreReadyRejectsZeroValue(t *testing.T) {
	if (AuthStore{}).Ready() {
		t.Fatal("zero-value AuthStore reported ready")
	}
}

func TestIdentityCredentialBelongsToInstallationSubjectAcrossTenants(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identities, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identities)
	const subjectID = "shared-subject"
	ensureAuthTestSubject(t, repository, "tenant-a", subjectID)
	ensureAuthTestSubject(t, repository, "tenant-b", subjectID)
	credential := identitymodel.IdentityCredential{UserID: subjectID, PasswordHash: "shared-hash", FailedLoginCount: 2, PasswordUpdatedAt: "2026-12-01T00:00:00Z"}
	if err := repository.UpsertIdentityCredential(t.Context(), "tenant-a", credential); err != nil {
		t.Fatal(err)
	}
	loaded, found, err := repository.GetIdentityCredential(t.Context(), "tenant-b", subjectID)
	if err != nil || !found || loaded.PasswordHash != credential.PasswordHash || loaded.FailedLoginCount != credential.FailedLoginCount {
		t.Fatalf("tenant B credential=%#v found=%v err=%v", loaded, found, err)
	}
	if err := repository.RecordIdentityLoginFailure(t.Context(), "tenant-b", subjectID, 3, "2026-12-01T01:00:00Z", "2026-12-01T00:30:00Z"); err != nil {
		t.Fatal(err)
	}
	loaded, found, err = repository.GetIdentityCredential(t.Context(), "tenant-a", subjectID)
	if err != nil || !found || loaded.FailedLoginCount != 3 || loaded.LockedUntil != "2026-12-01T01:00:00Z" {
		t.Fatalf("tenant A credential after tenant B failure=%#v found=%v err=%v", loaded, found, err)
	}
}

func TestAuthStoreTenantIsolationContract(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	if err := identity.UpsertIdentityUser(t.Context(), "tenant-a", identitymodel.IdentityUser{
		UserID: "invited-user", Name: "Invited User", Email: "invited@example.test", Status: identitymodel.IdentityStatusActive,
	}); err != nil {
		t.Fatalf("upsert invited identity user: %v", err)
	}
	if tenantID, found, err := repository.GlobalLoginTenant(t.Context(), " INVITED@EXAMPLE.TEST "); err != nil || !found || tenantID != "tenant-a" {
		t.Fatalf("global login tenant=%q found=%v err=%v", tenantID, found, err)
	}
	if tenantID, found, err := repository.GlobalLoginTenant(t.Context(), "missing@example.test"); err != nil || found || tenantID != "" {
		t.Fatalf("missing global login tenant=%q found=%v err=%v", tenantID, found, err)
	}

	credentialA := identitymodel.IdentityCredential{UserID: "auth-user-a", PasswordHash: "hash-a", PasswordUpdatedAt: "2026-07-19T00:00:00Z"}
	credentialB := identitymodel.IdentityCredential{UserID: "auth-user-b", PasswordHash: "hash-b", PasswordUpdatedAt: "2026-07-19T00:00:00Z"}
	ensureAuthTestSubject(t, repository, "tenant-a", credentialA.UserID)
	ensureAuthTestSubject(t, repository, "tenant-b", credentialB.UserID)
	if err := repository.UpsertIdentityCredential(t.Context(), "tenant-a", credentialA); err != nil {
		t.Fatalf("upsert tenant A credential: %v", err)
	}
	if err := repository.UpsertIdentityCredential(t.Context(), "tenant-b", credentialB); err != nil {
		t.Fatalf("upsert tenant B credential: %v", err)
	}
	if _, found, err := repository.GetIdentityCredential(t.Context(), "tenant-b", credentialA.UserID); err != nil || found {
		t.Fatalf("tenant B observed tenant A credential: found=%v err=%v", found, err)
	}

	expiresAt := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	tokenA := identitymodel.AuthRefreshToken{UserID: credentialA.UserID, SessionID: "session-a", TokenHash: "shared-token-hash", ExpiresAt: expiresAt}
	tokenB := identitymodel.AuthRefreshToken{UserID: credentialB.UserID, SessionID: "session-b", TokenHash: "shared-token-hash", ExpiresAt: expiresAt}
	if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-a", tokenA); err != nil {
		t.Fatalf("create tenant A token: %v", err)
	}
	if tenantID, found, err := repository.GlobalRefreshTokenTenant(t.Context(), tokenA.TokenHash); err != nil || !found || tenantID != "tenant-a" {
		t.Fatalf("global refresh tenant=%q found=%v err=%v", tenantID, found, err)
	}
	if err := repository.CreateAuthRefreshToken(t.Context(), "tenant-b", tokenB); err != nil {
		t.Fatalf("create tenant B token: %v", err)
	}
	if tenantID, found, err := repository.GlobalRefreshTokenTenant(t.Context(), tokenA.TokenHash); err != nil || found || tenantID != "" {
		t.Fatalf("ambiguous global refresh tenant=%q found=%v err=%v", tenantID, found, err)
	}
	loadedA, found, err := repository.GetAuthRefreshTokenByHash(t.Context(), "tenant-a", tokenA.TokenHash)
	if err != nil || !found || loadedA.TokenHash != tokenA.TokenHash {
		t.Fatalf("tenant A token=%#v found=%v err=%v", loadedA, found, err)
	}
	loadedB, found, err := repository.GetAuthRefreshTokenByHash(t.Context(), "tenant-b", tokenB.TokenHash)
	if err != nil || !found || loadedB.TokenHash != tokenB.TokenHash {
		t.Fatalf("tenant B token=%#v found=%v err=%v", loadedB, found, err)
	}
	if err := repository.RevokeAuthRefreshToken(t.Context(), "tenant-b", tokenA.TokenHash, "2026-07-19T01:00:00Z", ""); err != nil {
		t.Fatalf("cross-tenant revoke: %v", err)
	}
	loadedA, found, err = repository.GetAuthRefreshTokenByHash(t.Context(), "tenant-a", tokenA.TokenHash)
	if err != nil || !found || loadedA.RevokedAt != "" {
		t.Fatalf("cross-tenant revoke changed tenant A token: %#v found=%v err=%v", loadedA, found, err)
	}

	accountA := identitymodel.IdentityExternalAccount{ExternalAccountID: "external-a", UserID: credentialA.UserID, Provider: "oidc", ProviderSubject: "shared-subject"}
	accountB := identitymodel.IdentityExternalAccount{ExternalAccountID: "external-b", UserID: credentialB.UserID, Provider: "oidc", ProviderSubject: "tenant-b-subject"}
	if err := repository.UpsertIdentityExternalAccount(t.Context(), "tenant-a", accountA); err != nil {
		t.Fatalf("upsert tenant A account: %v", err)
	}
	if tenantID, found, err := repository.GlobalExternalAccountTenant(t.Context(), "OIDC", accountA.ProviderSubject); err != nil || !found || tenantID != "tenant-a" {
		t.Fatalf("global external account tenant=%q found=%v err=%v", tenantID, found, err)
	}
	duplicate := accountB
	duplicate.ExternalAccountID = "external-ambiguous"
	duplicate.ProviderSubject = accountA.ProviderSubject
	if err := repository.UpsertIdentityExternalAccount(t.Context(), "tenant-b", duplicate); err != nil {
		t.Fatalf("upsert ambiguous provider subject: %v", err)
	}
	if tenantID, found, err := repository.GlobalExternalAccountTenant(t.Context(), accountA.Provider, accountA.ProviderSubject); err != nil || found || tenantID != "" {
		t.Fatalf("ambiguous external account tenant=%q found=%v err=%v", tenantID, found, err)
	}
	if err := repository.UpsertIdentityExternalAccount(t.Context(), "tenant-b", accountB); err != nil {
		t.Fatalf("upsert tenant B account: %v", err)
	}
	if tenantID, found, err := repository.GlobalExternalAccountTenant(t.Context(), accountB.Provider, accountB.ProviderSubject); err != nil || !found || tenantID != "tenant-b" {
		t.Fatalf("tenant B external account tenant=%q found=%v err=%v", tenantID, found, err)
	}
	sameTenantDuplicate := accountB
	sameTenantDuplicate.ExternalAccountID = "external-b-duplicate"
	if err := repository.UpsertIdentityExternalAccount(t.Context(), "tenant-b", sameTenantDuplicate); err != nil {
		t.Fatalf("upsert same-Tenant ambiguous provider subject: %v", err)
	}
	if tenantID, found, err := repository.GlobalExternalAccountTenant(t.Context(), accountB.Provider, accountB.ProviderSubject); err != nil || found || tenantID != "" {
		t.Fatalf("same-Tenant ambiguous external account tenant=%q found=%v err=%v", tenantID, found, err)
	}
	accountsA, err := repository.ListIdentityExternalAccounts(t.Context(), "tenant-a", "")
	if err != nil || len(accountsA) != 1 || accountsA[0].ExternalAccountID != accountA.ExternalAccountID {
		t.Fatalf("tenant A accounts=%#v err=%v", accountsA, err)
	}
	if err := repository.RemoveIdentityExternalAccount(t.Context(), "tenant-b", accountA.ExternalAccountID); err != nil {
		t.Fatalf("cross-tenant account removal: %v", err)
	}
	accountsA, err = repository.ListIdentityExternalAccounts(t.Context(), "tenant-a", credentialA.UserID)
	if err != nil || len(accountsA) != 1 || accountsA[0].ExternalAccountID != accountA.ExternalAccountID {
		t.Fatalf("cross-tenant removal changed tenant A account: %#v err=%v", accountsA, err)
	}
}

func TestAuthStoreMFAFactorLifecycleAndTenantIsolation(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	factor := identitymodel.IdentityMFAFactor{
		MFAFactorID: "factor-a", UserID: "user-a", Type: "webauthn", Label: "Security key",
		Provider: "oidc", ProviderRef: "provider-factor-a", Status: "active",
		VerifiedAt: "2026-07-25T00:00:00Z", LastUsedAt: "2026-07-25T01:00:00Z",
	}
	if err := repository.UpsertIdentityMFAFactor(t.Context(), "tenant-a", factor); err != nil {
		t.Fatal(err)
	}
	factors, err := repository.ListIdentityMFAFactors(t.Context(), "tenant-a", "user-a")
	if err != nil || len(factors) != 1 || factors[0].ProviderRef != factor.ProviderRef || factors[0].CreatedAt == "" || factors[0].UpdatedAt == "" {
		t.Fatalf("factors=%#v err=%v", factors, err)
	}
	if other, err := repository.ListIdentityMFAFactors(t.Context(), "tenant-b", "user-a"); err != nil || len(other) != 0 {
		t.Fatalf("cross-tenant factors=%#v err=%v", other, err)
	}
	factor.Label, factor.CreatedAt = "Renamed key", factors[0].CreatedAt
	if err := repository.UpsertIdentityMFAFactor(t.Context(), "tenant-a", factor); err != nil {
		t.Fatal(err)
	}
	factors, err = repository.ListIdentityMFAFactors(t.Context(), "tenant-a", "user-a")
	if err != nil || len(factors) != 1 || factors[0].Label != "Renamed key" {
		t.Fatalf("updated factors=%#v err=%v", factors, err)
	}
	if err := repository.RevokeIdentityMFAFactor(t.Context(), "tenant-b", "user-a", factor.MFAFactorID); err == nil {
		t.Fatal("cross-tenant factor revoke succeeded")
	}
	if err := repository.RevokeIdentityMFAFactor(t.Context(), "tenant-a", "user-a", factor.MFAFactorID); err != nil {
		t.Fatal(err)
	}
	factors, err = repository.ListIdentityMFAFactors(t.Context(), "tenant-a", "user-a")
	if err != nil || len(factors) != 1 || factors[0].Status != "disabled" {
		t.Fatalf("revoked factors=%#v err=%v", factors, err)
	}
}

func TestAuthStoreRejectsMissingTenantContract(t *testing.T) {
	store := openStoreForGeneratedListTest(t)
	defer store.Close()
	if err := store.EnsureIdentitySchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identity, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := NewAuthStore(identity)
	now := time.Now().UTC()
	checks := []struct {
		name string
		call func() error
	}{
		{"get credential", func() error { _, _, err := repository.GetIdentityCredential(t.Context(), "", "user"); return err }},
		{"upsert credential", func() error {
			return repository.UpsertIdentityCredential(t.Context(), "", identitymodel.IdentityCredential{})
		}},
		{"record login", func() error { return repository.RecordIdentityLoginSuccess(t.Context(), "", "user", "") }},
		{"create refresh token", func() error {
			return repository.CreateAuthRefreshToken(t.Context(), "", identitymodel.AuthRefreshToken{})
		}},
		{"get refresh token", func() error { _, _, err := repository.GetAuthRefreshTokenByHash(t.Context(), "", "hash"); return err }},
		{"revoke refresh token", func() error { return repository.RevokeAuthRefreshToken(t.Context(), "", "token", "", "") }},
		{"list refresh tokens", func() error { _, err := repository.ListAuthRefreshTokensForUser(t.Context(), "", "user"); return err }},
		{"revoke user refresh tokens", func() error {
			_, err := repository.RevokeAuthRefreshTokensForUser(t.Context(), "", "user", "")
			return err
		}},
		{"list external accounts", func() error { _, err := repository.ListIdentityExternalAccounts(t.Context(), "", "user"); return err }},
		{"upsert external account", func() error {
			return repository.UpsertIdentityExternalAccount(t.Context(), "", identitymodel.IdentityExternalAccount{})
		}},
		{"remove external account", func() error { return repository.RemoveIdentityExternalAccount(t.Context(), "", "account") }},
		{"list MFA factors", func() error { _, err := repository.ListIdentityMFAFactors(t.Context(), "", "user"); return err }},
		{"upsert MFA factor", func() error {
			return repository.UpsertIdentityMFAFactor(t.Context(), "", identitymodel.IdentityMFAFactor{})
		}},
		{"revoke MFA factor", func() error { return repository.RevokeIdentityMFAFactor(t.Context(), "", "user", "factor") }},
		{"begin mutation", func() error {
			_, err := repository.TryBeginAuthMutation(t.Context(), "", authmodel.AuthMutationClaimRequest{})
			return err
		}},
		{"complete mutation", func() error {
			_, err := repository.CompleteAuthMutation(t.Context(), "", authmodel.AuthMutationCompletion{Now: now})
			return err
		}},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			if err := check.call(); err == nil {
				t.Fatal("missing tenant was accepted")
			}
		})
	}
}

func openStoreForGeneratedListTest(t *testing.T) *database.IdentityStore {
	t.Helper()
	store, err := database.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "auth.db")})
	if err != nil {
		t.Fatal(err)
	}
	return store
}
