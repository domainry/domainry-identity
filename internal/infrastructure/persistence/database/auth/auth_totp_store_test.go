package auth

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
	"github.com/domainry/domainry-orm/query"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func newTOTPRepository(t *testing.T) AuthStore {
	t.Helper()
	store := openStoreForGeneratedListTest(t)
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	identities, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	return NewAuthStoreWithKeyProvider(identities, store.SecretKeyProvider())
}

func TestScopedTOTPRevocationCannotDisableReplacement(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		checkScopedTOTPRevocation(t, newTOTPRepository(t))
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		dsn := strings.TrimSpace(os.Getenv("RUNTIME_POSTGRES_TEST_DSN"))
		if dsn == "" {
			if strings.EqualFold(strings.TrimSpace(os.Getenv("RUNTIME_POSTGRES_TEST_REQUIRED")), "true") {
				t.Fatal("RUNTIME_POSTGRES_TEST_DSN is required by the PostgreSQL integration gate")
			}
			t.Skip("RUNTIME_POSTGRES_TEST_DSN is not configured")
		}
		schema := fmt.Sprintf("totp_scoped_revoke_%d", time.Now().UnixNano())
		admin, err := pgx.Connect(t.Context(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			defer admin.Close(ctx)
			if _, err := admin.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
				t.Error(err)
			}
		})
		if _, err := admin.Exec(t.Context(), "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		connection, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		connection.RuntimeParams["search_path"] = schema
		pool := stdlib.OpenDB(*connection)
		t.Cleanup(func() { _ = pool.Close() })
		store, err := database.OpenBorrowedContext(t.Context(), config.Config{
			DatabaseDriver: "postgres", DatabaseSchema: schema, IdentityDataSecretKey: "totp-revoke-postgres-test-key",
		}, pool)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.EnsureIdentitySchema(t.Context()); err != nil {
			t.Fatal(err)
		}
		identities, err := identitypersistence.NewSQLIdentityStore(t.Context(), pool, store.PersistenceEngine())
		if err != nil {
			t.Fatal(err)
		}
		checkScopedTOTPRevocation(t, NewAuthStoreWithKeyProvider(identities, store.SecretKeyProvider()))
	})
}

func checkScopedTOTPRevocation(t *testing.T, repository AuthStore) {
	t.Helper()
	const tenantID, userID = "tenant-primary", "totp-user"
	if err := repository.store.UpsertIdentityUser(t.Context(), tenantID, identitymodel.IdentityUser{
		UserID: userID, Name: "Target", OrgID: "engineering", Status: identitymodel.IdentityStatusActive,
	}); err != nil {
		t.Fatal(err)
	}
	readFactor := func() identitymodel.IdentityMFAFactor {
		t.Helper()
		factors, err := repository.ListIdentityMFAFactors(t.Context(), tenantID, userID)
		if err != nil || len(factors) != 1 {
			t.Fatalf("expected one factor, got %d: %v", len(factors), err)
		}
		return factors[0]
	}
	scope := identitymodel.IdentityDataScopeFilter{OwnerOrgIDs: []string{"engineering"}}
	now := time.Unix(1111111109, 0).UTC()
	enrollTOTP(t, repository, now)
	if _, valid, err := consumeTOTP(t.Context(), repository, "enroll", authmodel.TOTPEnrollmentPurpose, "081804", now); err != nil || !valid {
		t.Fatalf("confirm first enrollment: %t, %v", valid, err)
	}
	original := readFactor()
	if visible, changed, err := repository.RevokeIdentityMFAFactorWithinDataScope(t.Context(), tenantID, userID, original.MFAFactorID, scope); err != nil || !visible || !changed {
		t.Fatalf("revoke original factor: %t, %t, %v", visible, changed, err)
	}
	statement, args, err := query.NewTenantSelectBuilder(repository.store.SQLRenderer(), "_identity_mfa_factors", tenantID).
		Columns("totp_secret").Where(query.Equal("mfa_factor_id", original.MFAFactorID)).Build()
	if err != nil {
		t.Fatal(err)
	}
	var secret sql.NullString
	if err := repository.db.QueryRowContext(t.Context(), statement, args...).Scan(&secret); err != nil || secret.Valid {
		t.Fatalf("revoked factor retained an encrypted secret: %v", err)
	}
	newEnrollment := totpChallenge("replacement", authmodel.TOTPEnrollmentPurpose, now)
	newEnrollment.RequestID = "replacement-generation"
	const replacementSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	if err := repository.CreateTOTPEnrollment(t.Context(), newEnrollment, authmodel.TOTPSecret{Secret: replacementSecret}); err != nil {
		t.Fatal(err)
	}
	if visible, changed, err := repository.RevokeIdentityMFAFactorWithinDataScope(t.Context(), tenantID, userID, original.MFAFactorID, scope); err != nil || !visible || changed {
		t.Fatalf("stale revoke while replacement pending: %t, %t, %v", visible, changed, err)
	}
	// Both confirmations use the very same instant. The timestamp cannot distinguish them.
	if _, valid, err := consumeTOTP(t.Context(), repository, "replacement", authmodel.TOTPEnrollmentPurpose, authenticatorCode(t, replacementSecret, now.Unix()/30), now); err != nil || !valid {
		t.Fatalf("confirm replacement: %t, %v", valid, err)
	}
	replacement := readFactor()
	if replacement.MFAFactorID == original.MFAFactorID || replacement.VerifiedAt != original.VerifiedAt {
		t.Fatal("replacement must have a new ID even at the same verification time")
	}
	if visible, changed, err := repository.RevokeIdentityMFAFactorWithinDataScope(t.Context(), tenantID, userID, original.MFAFactorID, scope); err != nil || !visible || changed {
		t.Fatalf("stale revoke after replacement confirmed: %t, %t, %v", visible, changed, err)
	}
	state, err := repository.TOTPFactorState(t.Context(), tenantID, userID)
	if err != nil || !state.Enabled || state.Generation != newEnrollment.RequestID {
		t.Fatalf("replacement is no longer usable: %v", err)
	}
}
func totpChallenge(state, purpose string, now time.Time) authmodel.AuthProviderChallenge {
	return authmodel.AuthProviderChallenge{TenantID: "tenant-primary", UserID: "totp-user", Provider: authmodel.TOTPProvider, Type: "totp", Purpose: purpose, State: state, RequestID: "enrollment-generation", Status: authmodel.AuthChallengeStatusActive, ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339)}
}
func enrollTOTP(t *testing.T, repository AuthStore, now time.Time) {
	t.Helper()
	if err := repository.CreateTOTPEnrollment(t.Context(), totpChallenge("enroll", authmodel.TOTPEnrollmentPurpose, now), authmodel.TOTPSecret{Secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}); err != nil {
		t.Fatal(err)
	}
}
func consumeTOTP(ctx context.Context, repository AuthStore, state, purpose, code string, now time.Time) (authmodel.AuthProviderChallenge, bool, error) {
	return repository.ConsumeAuthOTPTransaction(ctx, "tenant-primary", authmodel.TOTPProvider, state, code, []string{purpose}, "totp-user", 3, now)
}

func TestTOTPEnrollmentEncryptionPurposeScopeReplayAndDisable(t *testing.T) {
	repository := newTOTPRepository(t)
	now := time.Unix(1111111109, 0).UTC()
	enrollTOTP(t, repository, now)
	state, err := repository.TOTPFactorState(t.Context(), "tenant-primary", "totp-user")
	if err != nil || state.Enabled {
		t.Fatalf("pending enrollment enabled: %+v %v", state, err)
	}
	statement, args, err := query.NewTenantSelectBuilder(repository.store.SQLRenderer(), "_identity_mfa_factors", "tenant-primary").
		Columns("mfa_factor_id", "totp_secret").
		Where(query.And(query.Equal("user_id", "totp-user"), query.Equal("factor_type", "totp"), query.Equal("provider", authmodel.TOTPProvider))).
		Limit(1).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	var factorID, envelope string
	if err := repository.db.QueryRowContext(t.Context(), statement, args...).Scan(&factorID, &envelope); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(envelope, "GEZDGNBV") || strings.Contains(envelope, "12345678901234567890") {
		t.Fatal("TOTP key is not encrypted")
	}
	if _, valid, err := consumeTOTP(t.Context(), repository, "enroll", authmodel.AuthChallengePurposeLoginMFA, "081804", now); err != nil || valid {
		t.Fatal("enrollment accepted by login")
	}
	if _, valid, err := repository.ConsumeAuthOTPTransaction(t.Context(), "tenant-other", authmodel.TOTPProvider, "enroll", "081804", []string{authmodel.TOTPEnrollmentPurpose}, "totp-user", 3, now); err != nil || valid {
		t.Fatal("cross-tenant enrollment accepted")
	}
	if _, valid, err := repository.ConsumeAuthOTPTransaction(t.Context(), "tenant-primary", authmodel.TOTPProvider, "enroll", "081804", []string{authmodel.TOTPEnrollmentPurpose}, "other-user", 3, now); err != nil || valid {
		t.Fatal("cross-user enrollment accepted")
	}
	if _, valid, err := consumeTOTP(t.Context(), repository, "enroll", authmodel.TOTPEnrollmentPurpose, "081804", now); err != nil || !valid {
		t.Fatalf("confirmation failed: valid=%v err=%v", valid, err)
	}
	state, err = repository.TOTPFactorState(t.Context(), "tenant-primary", "totp-user")
	if err != nil || !state.Enabled {
		t.Fatalf("confirmed factor unavailable: %+v %v", state, err)
	}
	if err := repository.CreateTOTPEnrollment(t.Context(), totpChallenge("replace", authmodel.TOTPEnrollmentPurpose, now), authmodel.TOTPSecret{Secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}); err == nil {
		t.Fatal("active factor replaced without verification")
	}
	for _, id := range []string{"action-one", "action-two"} {
		if err := repository.CreateAuthLoginTransaction(t.Context(), totpChallenge(id, authmodel.AuthChallengePurposeAction, now)); err != nil {
			t.Fatal(err)
		}
	}
	if _, valid, err := consumeTOTP(t.Context(), repository, "action-one", authmodel.AuthChallengePurposeAction, "081804", now); err != nil || valid {
		t.Fatal("enrollment code reused for action")
	}
	next := time.Unix(1111111111, 0).UTC()
	if _, valid, err := consumeTOTP(t.Context(), repository, "action-one", authmodel.AuthChallengePurposeAction, "050471", next); err != nil || !valid {
		t.Fatalf("next step rejected: %v", err)
	}
	if _, valid, err := consumeTOTP(t.Context(), repository, "action-two", authmodel.AuthChallengePurposeAction, "050471", next); err != nil || valid {
		t.Fatal("same step reused on another challenge")
	}
	// Administrative revocation immediately invalidates outstanding challenges.
	if err := repository.RevokeIdentityMFAFactor(t.Context(), "tenant-primary", "totp-user", factorID); err != nil {
		t.Fatal(err)
	}
	state, err = repository.TOTPFactorState(t.Context(), "tenant-primary", "totp-user")
	if err != nil || state.Enabled {
		t.Fatal("revocation did not take effect")
	}
}

func TestTOTPFailuresSurviveNewChallengesAndPendingReplacement(t *testing.T) {
	repository := newTOTPRepository(t)
	now := time.Unix(1111111109, 0).UTC()
	enrollTOTP(t, repository, now)
	for _, id := range []string{"wrong-a", "wrong-b", "wrong-c"} {
		if err := repository.CreateAuthLoginTransaction(t.Context(), totpChallenge(id, authmodel.TOTPEnrollmentPurpose, now)); err != nil {
			t.Fatal(err)
		}
		if _, valid, err := consumeTOTP(t.Context(), repository, id, authmodel.TOTPEnrollmentPurpose, "999999", now); err != nil || valid {
			t.Fatalf("failure: %v", err)
		}
	}
	// Starting binding again must preserve the factor's lockout budget.
	replacement := totpChallenge("enroll-again", authmodel.TOTPEnrollmentPurpose, now)
	if err := repository.CreateTOTPEnrollment(t.Context(), replacement, authmodel.TOTPSecret{Secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}); err != nil {
		t.Fatal(err)
	}
	if _, valid, err := consumeTOTP(t.Context(), repository, "enroll-again", authmodel.TOTPEnrollmentPurpose, "081804", now); err != nil || valid {
		t.Fatal("new enrollment bypassed factor lockout")
	}
}
