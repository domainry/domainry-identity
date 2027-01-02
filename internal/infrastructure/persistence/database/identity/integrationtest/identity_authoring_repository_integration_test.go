package identity_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/idempotency"
	identityauthoring "github.com/domainry/domainry-identity/internal/application/authoring"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	persistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	authpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/auth"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
	ormdriver "github.com/domainry/domainry-orm/driver"
	ormsqlite "github.com/domainry/domainry-orm/sqlite"
)

func TestIdentityAuthoringRepositoryUsesSharedLeasedOperations(t *testing.T) {
	identityStore, err := persistence.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "authoring-operations.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = identityStore.Close() })
	if err := identityStore.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), identityStore.DB(), identityStore.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	repository := identitypersistence.NewIdentityAuthoringRepository(store)
	now := time.Date(2026, 9, 22, 12, 0, 0, 0, time.UTC)
	candidate := identityauthoring.Receipt{
		OperationID: "authoring-1", TenantID: "tenant-primary", UseCase: "identity.roles.update",
		ResourceType: "identity_role", TargetID: "role-1", ActorID: "admin-1",
		IdempotencyKey: "authoring-key", RequestFingerprint: "fingerprint-1", Status: idempotency.StatusProcessing,
		LeaseOwner: "worker-1", LeaseExpiresAt: now.Add(time.Second), FencingToken: 1, CreatedAt: now, UpdatedAt: now,
	}
	if _, err := repository.Claim(t.Context(), candidate, time.Second); err == nil || !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("unbound shared Operations error=%v", err)
	}
	bindSharedOperations(t, store)
	claim, err := repository.Claim(t.Context(), candidate, time.Second)
	if err != nil || claim.Decision != idempotency.DecisionAcquired {
		t.Fatalf("claim=%#v err=%v", claim, err)
	}
	inProgress, err := repository.Claim(t.Context(), candidate, time.Second)
	if err != nil || inProgress.Decision != idempotency.DecisionInProgress {
		t.Fatalf("in-progress=%#v err=%v", inProgress, err)
	}
	conflictCandidate := candidate
	conflictCandidate.RequestFingerprint = "fingerprint-2"
	conflict, err := repository.Claim(t.Context(), conflictCandidate, time.Second)
	if err != nil || conflict.Decision != idempotency.DecisionFingerprintConflict {
		t.Fatalf("conflict=%#v err=%v", conflict, err)
	}
	reclaimCandidate := candidate
	reclaimCandidate.LeaseOwner = "worker-2"
	reclaimCandidate.UpdatedAt = now.Add(2 * time.Second)
	reclaimed, err := repository.Claim(t.Context(), reclaimCandidate, time.Second)
	if err != nil || reclaimed.Decision != idempotency.DecisionAcquired || reclaimed.Receipt.FencingToken != 2 {
		t.Fatalf("reclaimed=%#v err=%v", reclaimed, err)
	}
	if _, err := repository.Complete(t.Context(), identityauthoring.Completion{
		OperationID: candidate.OperationID, TenantID: candidate.TenantID, LeaseOwner: candidate.LeaseOwner,
		FencingToken: candidate.FencingToken, Status: idempotency.StatusSucceeded, Result: []byte(`{"ok":true}`), CompletedAt: now.Add(3 * time.Second),
	}); !errors.Is(err, identityauthoring.ErrLeaseLost) {
		t.Fatalf("stale authoring completion error=%v", err)
	}
	completed, err := repository.Complete(t.Context(), identityauthoring.Completion{
		OperationID: reclaimed.Receipt.OperationID, TenantID: reclaimed.Receipt.TenantID, LeaseOwner: reclaimed.Receipt.LeaseOwner,
		FencingToken: reclaimed.Receipt.FencingToken, Status: idempotency.StatusSucceeded, Result: []byte(`{"ok":true}`), CompletedAt: now.Add(3 * time.Second),
	})
	if err != nil || completed.Status != idempotency.StatusSucceeded {
		t.Fatalf("completed=%#v err=%v", completed, err)
	}
	replay, err := repository.Claim(t.Context(), reclaimCandidate, time.Second)
	if err != nil || replay.Decision != idempotency.DecisionReplay {
		t.Fatalf("replay=%#v err=%v", replay, err)
	}
	var operationCount, legacyTableCount int
	if err := identityStore.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _operations WHERE tenant_id='tenant-primary' AND owner='identity' AND kind='identity.authoring' AND idempotency_key='authoring-key' AND status='succeeded' AND fencing_token=2`).Scan(&operationCount); err != nil || operationCount != 1 {
		t.Fatalf("shared authoring operation count=%d err=%v", operationCount, err)
	}
	if err := identityStore.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_identity_authoring_receipts'`).Scan(&legacyTableCount); err != nil || legacyTableCount != 0 {
		t.Fatalf("legacy authoring receipt table count=%d err=%v", legacyTableCount, err)
	}
}

func TestManagedOrganizationAuthoringCommitsDataAndReceiptTogether(t *testing.T) {
	identityStore, err := persistence.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "authoring-transaction.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = identityStore.Close() })
	if err := identityStore.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), identityStore.DB(), identityStore.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	bindSharedOperations(t, store)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	service := identityauthoring.NewService(identitypersistence.NewIdentityAuthoringRepository(store), store.WithinIdentityTransaction, func() time.Time { return now }, func() string { return "worker-1" })
	principal := identitymodel.Principal{Known: true, TenantID: "tenant-primary", UserID: "admin-1"}
	scope := identitymodel.IdentityDataScopeFilter{Unrestricted: true}
	unit := identitymodel.IdentityOrganizationUnit{
		OrganizationUnitID: "org-atomic", Code: "ATOMIC", Name: "Atomic", NodeType: "department", Path: "/org-atomic", Status: identitymodel.IdentityStatusActive,
	}
	current := func(ctx context.Context) (any, bool, error) {
		return store.GetIdentityOrganizationUnitWithinDataScope(ctx, principal.TenantID, unit.OrganizationUnitID, scope)
	}
	injected := errors.New("injected audit failure")
	_, err = service.ExecuteUpsert(t.Context(), identityauthoring.UpsertRequest{
		CapabilityKey: "identity.organization_unit", ResourceID: unit.OrganizationUnitID,
		BuilderTaskID: "organization-create", IdempotencyKey: "organization-create-failed", ExpectedResourceHash: "empty", Payload: unit,
	}, principal, func(context.Context) error { return nil }, current, func(ctx context.Context) (any, error) {
		allowed, writeErr := store.UpsertIdentityOrganizationUnitsWithinDataScopeAtomically(ctx, principal.TenantID, []identitymodel.IdentityOrganizationUnit{unit}, scope)
		if writeErr != nil || !allowed {
			return nil, writeErr
		}
		return nil, injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("failure error=%v", err)
	}
	if _, found, loadErr := store.GetIdentityOrganizationUnitWithinDataScope(t.Context(), principal.TenantID, unit.OrganizationUnitID, scope); loadErr != nil || found {
		t.Fatalf("failed managed write persisted organization: found=%t err=%v", found, loadErr)
	}
	var failedReceipts int
	if err := identityStore.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _operations WHERE tenant_id='tenant-primary' AND owner='identity' AND kind='identity.authoring' AND idempotency_key='organization-create-failed' AND status='failed'`).Scan(&failedReceipts); err != nil || failedReceipts != 1 {
		t.Fatalf("failed receipt count=%d err=%v", failedReceipts, err)
	}
	result, err := service.ExecuteUpsert(t.Context(), identityauthoring.UpsertRequest{
		CapabilityKey: "identity.organization_unit", ResourceID: unit.OrganizationUnitID,
		BuilderTaskID: "organization-create", IdempotencyKey: "organization-create-succeeded", ExpectedResourceHash: "empty", Payload: unit,
	}, principal, func(context.Context) error { return nil }, current, func(ctx context.Context) (any, error) {
		allowed, writeErr := store.UpsertIdentityOrganizationUnitsWithinDataScopeAtomically(ctx, principal.TenantID, []identitymodel.IdentityOrganizationUnit{unit}, scope)
		if writeErr != nil || !allowed {
			return nil, writeErr
		}
		return unit, nil
	})
	if err != nil || result.OperationID == "" || result.ResourceHash == "" {
		t.Fatalf("success result=%+v err=%v", result, err)
	}
	if _, found, loadErr := store.GetIdentityOrganizationUnitWithinDataScope(t.Context(), principal.TenantID, unit.OrganizationUnitID, scope); loadErr != nil || !found {
		t.Fatalf("successful managed write missing organization: found=%t err=%v", found, loadErr)
	}
	var succeededReceipts int
	if err := identityStore.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _operations WHERE tenant_id='tenant-primary' AND owner='identity' AND kind='identity.authoring' AND idempotency_key='organization-create-succeeded' AND status='succeeded'`).Scan(&succeededReceipts); err != nil || succeededReceipts != 1 {
		t.Fatalf("succeeded receipt count=%d err=%v", succeededReceipts, err)
	}
}

func TestManagedMemberProvisioningRollsBackCredentialAndNeverPersistsPlaintext(t *testing.T) {
	identityStore, err := persistence.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "member-authoring-transaction.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = identityStore.Close() })
	if err := identityStore.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), identityStore.DB(), identityStore.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	bindSharedOperations(t, store)
	credentials := authpersistence.NewAuthStore(store)
	now := time.Date(2026, 12, 13, 13, 0, 0, 0, time.UTC)
	service := identityauthoring.NewService(identitypersistence.NewIdentityAuthoringRepository(store), store.WithinIdentityTransaction, func() time.Time { return now }, func() string { return "member-worker" })
	principal := identitymodel.Principal{Known: true, TenantID: "tenant-primary", UserID: "admin-1"}
	scope := identitymodel.IdentityDataScopeFilter{Unrestricted: true}
	failedUser := identitymodel.IdentityUser{UserID: "member-failed", Name: "Failed Member", Email: "failed@example.test", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive}
	currentFailed := func(ctx context.Context) (any, bool, error) {
		return store.GetIdentityUserWithinDataScope(ctx, principal.TenantID, failedUser.UserID, scope)
	}
	injected := errors.New("injected required audit failure")
	_, err = service.ExecuteUpsert(t.Context(), identityauthoring.UpsertRequest{
		CapabilityKey: "identity.user", ResourceID: failedUser.UserID, BuilderTaskID: "member-create",
		IdempotencyKey: "member-create-failed", ExpectedResourceHash: "empty", Payload: failedUser,
	}, principal, func(context.Context) error { return nil }, currentFailed, func(ctx context.Context) (any, error) {
		if createErr := store.CreateIdentityUser(ctx, principal.TenantID, failedUser); createErr != nil {
			return nil, createErr
		}
		if credentialErr := credentials.UpsertIdentityCredential(ctx, principal.TenantID, identitymodel.IdentityCredential{
			UserID: failedUser.UserID, PasswordHash: "bcrypt-hash-failed", MustChangePassword: true,
		}); credentialErr != nil {
			return nil, credentialErr
		}
		return nil, injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("failure error=%v", err)
	}
	if _, found, loadErr := store.GetIdentityUserWithinDataScope(t.Context(), principal.TenantID, failedUser.UserID, scope); loadErr != nil || found {
		t.Fatalf("failed member persisted: found=%t err=%v", found, loadErr)
	}
	if _, found, loadErr := credentials.GetIdentityCredential(t.Context(), principal.TenantID, failedUser.UserID); loadErr != nil || found {
		t.Fatalf("failed credential persisted: found=%t err=%v", found, loadErr)
	}

	plaintextSentinel := "Plaintext-Initial-Password-Must-Not-Persist"
	succeededUser := identitymodel.IdentityUser{UserID: "member-succeeded", Name: "Succeeded Member", Email: "succeeded@example.test", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive}
	currentSucceeded := func(ctx context.Context) (any, bool, error) {
		return store.GetIdentityUserWithinDataScope(ctx, principal.TenantID, succeededUser.UserID, scope)
	}
	executions := 0
	request := identityauthoring.UpsertRequest{
		CapabilityKey: "identity.user", ResourceID: succeededUser.UserID, BuilderTaskID: "member-create",
		IdempotencyKey: "member-create-succeeded", ExpectedResourceHash: "empty", Payload: succeededUser,
	}
	result, err := service.ExecuteUpsert(t.Context(), request, principal, func(context.Context) error { return nil }, currentSucceeded, func(ctx context.Context) (any, error) {
		executions++
		if createErr := store.CreateIdentityUser(ctx, principal.TenantID, succeededUser); createErr != nil {
			return nil, createErr
		}
		if credentialErr := credentials.UpsertIdentityCredential(ctx, principal.TenantID, identitymodel.IdentityCredential{
			UserID: succeededUser.UserID, PasswordHash: "bcrypt-hash-succeeded", MustChangePassword: true,
		}); credentialErr != nil {
			return nil, credentialErr
		}
		return succeededUser, nil
	})
	if err != nil || result.OperationID == "" || result.ResourceHash == "" || result.Replayed {
		t.Fatalf("success result=%+v err=%v", result, err)
	}
	var persistedResult string
	if err := identityStore.DB().QueryRowContext(t.Context(), `SELECT result_json FROM _operations WHERE tenant_id='tenant-primary' AND owner='identity' AND kind='identity.authoring' AND idempotency_key='member-create-succeeded' AND status='succeeded'`).Scan(&persistedResult); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(persistedResult, plaintextSentinel) || strings.Contains(persistedResult, "bcrypt-hash-succeeded") || strings.Contains(persistedResult, "password_hash") {
		t.Fatalf("credential material entered authoring receipt: %s", persistedResult)
	}
	replayed, err := service.ExecuteUpsert(t.Context(), request, principal, func(context.Context) error { return nil }, currentSucceeded, func(context.Context) (any, error) {
		executions++
		return map[string]any{"initial_password": plaintextSentinel}, nil
	})
	if err != nil || !replayed.Replayed || executions != 1 {
		t.Fatalf("replay=%+v executions=%d err=%v", replayed, executions, err)
	}
	if encoded, marshalErr := json.Marshal(replayed.Value); marshalErr != nil || strings.Contains(string(encoded), plaintextSentinel) {
		t.Fatalf("plaintext entered replay: value=%s err=%v", encoded, marshalErr)
	}
}

func TestIdentityWriteReservesSQLiteBeforeRoleScopeRead(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "roles.db")
	host, err := persistence.OpenContext(ctx, config.Config{DatabaseDriver: "sqlite", DBPath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	if err := host.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	// A second connection with no busy timeout makes the interleaving deterministic.
	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	newStore := func(db *sql.DB) *identitypersistence.SQLIdentityStore {
		store, err := identitypersistence.NewSQLIdentityStore(ctx, db, host.PersistenceEngine())
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	store, worker := newStore(host.DB()), newStore(other)
	const tenant = "tenant-primary"
	user := identitymodel.IdentityUser{UserID: "member", Name: "Member", Email: "member@example.test"}
	if err := store.CreateIdentityUser(ctx, tenant, user); err != nil {
		t.Fatal(err)
	}
	assignment := identitymodel.IdentityUserRoleAssignment{UserID: user.UserID, RoleID: "role-reviewer", Source: "manual", Status: "active"}
	if err := store.AssignIdentityUserRole(ctx, tenant, assignment); err != nil {
		t.Fatal(err)
	}
	scope := identitymodel.IdentityDataScopeFilter{Unrestricted: true}
	background := identitymodel.IdentityUser{UserID: "other", Name: "Other", Email: "other@example.test"}
	var concurrent error
	calls := 0
	err = store.WithinIdentityTransaction(ctx, func(tx context.Context) error {
		calls++
		items, err := store.ListIdentityUserRoleAssignmentsWithinDataScope(tx, tenant, user.UserID, scope)
		if err != nil || len(items) != 1 || items[0].Status != "active" {
			t.Fatalf("assignments=%v err=%v", items, err)
		}
		concurrent = worker.CreateIdentityUser(ctx, tenant, background)
		assignment.Status = "revoked"
		return store.WithinIdentityTransaction(tx, func(nested context.Context) error {
			allowed, err := store.AssignIdentityUserRoleWithinDataScope(nested, tenant, assignment, scope)
			if err == nil && !allowed {
				t.Fatal("permitted revoke was denied")
			}
			return err
		})
	})
	if err != nil || calls != 1 || ormsqlite.NewProfile().ClassifyError(concurrent) != ormdriver.ErrorUnavailable {
		t.Fatalf("revoke=%v calls=%d concurrent=%v", err, calls, concurrent)
	}
	if err := worker.CreateIdentityUser(ctx, tenant, background); err != nil {
		t.Fatalf("write reservation was not released: %v", err)
	}
	items, err := worker.ListIdentityUserRoleAssignmentsWithinDataScope(ctx, tenant, user.UserID, scope)
	if err != nil || len(items) != 1 || items[0].Status != "revoked" {
		t.Fatalf("assignments=%v err=%v", items, err)
	}
}

func TestManagedRoleAssignmentRollsBackWithRequiredAuditAndRevokeReplays(t *testing.T) {
	identityStore, err := persistence.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "role-assignment-authoring.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = identityStore.Close() })
	if err := identityStore.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	store, err := identitypersistence.NewSQLIdentityStore(t.Context(), identityStore.DB(), identityStore.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	bindSharedOperations(t, store)
	now := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	service := identityauthoring.NewService(identitypersistence.NewIdentityAuthoringRepository(store), store.WithinIdentityTransaction, func() time.Time { return now }, func() string { return "role-worker" })
	principal := identitymodel.Principal{Known: true, TenantID: "tenant-primary", UserID: "admin-1"}
	scope := identitymodel.IdentityDataScopeFilter{Unrestricted: true}
	user := identitymodel.IdentityUser{UserID: "member-role-target", Name: "Role Target", Email: "role-target@example.test", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive}
	if err := store.CreateIdentityUser(t.Context(), principal.TenantID, user); err != nil {
		t.Fatal(err)
	}
	assignment := identitymodel.IdentityUserRoleAssignment{UserID: user.UserID, RoleID: "role-reviewer", Source: "manual", Status: "active", GrantedBy: principal.UserID, GrantReason: "approved access"}
	current := func(ctx context.Context) (any, bool, error) {
		items, loadErr := store.ListIdentityUserRoleAssignmentsWithinDataScope(ctx, principal.TenantID, user.UserID, scope)
		return items, len(items) > 0, loadErr
	}
	injected := errors.New("injected required role audit failure")
	_, err = service.ExecuteUpsert(t.Context(), identityauthoring.UpsertRequest{
		CapabilityKey: "identity.user_role_assignment", ResourceID: user.UserID, BuilderTaskID: "member-role-assign",
		IdempotencyKey: "member-role-assign-failed", ExpectedResourceHash: "empty", Payload: assignment,
	}, principal, func(context.Context) error { return nil }, current, func(ctx context.Context) (any, error) {
		allowed, writeErr := store.AssignIdentityUserRoleWithinDataScope(ctx, principal.TenantID, assignment, scope)
		if writeErr != nil || !allowed {
			return nil, writeErr
		}
		return nil, injected
	})
	if !errors.Is(err, injected) {
		t.Fatalf("failure error=%v", err)
	}
	if assignments, loadErr := store.ListIdentityUserRoleAssignmentsWithinDataScope(t.Context(), principal.TenantID, user.UserID, scope); loadErr != nil || len(assignments) != 0 {
		t.Fatalf("failed role assignment persisted: assignments=%#v err=%v", assignments, loadErr)
	}

	result, err := service.ExecuteUpsert(t.Context(), identityauthoring.UpsertRequest{
		CapabilityKey: "identity.user_role_assignment", ResourceID: user.UserID, BuilderTaskID: "member-role-assign",
		IdempotencyKey: "member-role-assign-succeeded", ExpectedResourceHash: "empty", Payload: assignment,
	}, principal, func(context.Context) error { return nil }, current, func(ctx context.Context) (any, error) {
		allowed, writeErr := store.AssignIdentityUserRoleWithinDataScope(ctx, principal.TenantID, assignment, scope)
		if writeErr != nil || !allowed {
			return nil, writeErr
		}
		return assignment, nil
	})
	if err != nil || result.OperationID == "" || result.ResourceHash == "" {
		t.Fatalf("assignment result=%+v err=%v", result, err)
	}

	revokeExecutions := 0
	revoke := identityauthoring.CommandRequest{
		UseCase: "identity.user_role_assignment.revoke", ResourceType: "identity.user_role_assignment",
		ResourceID: user.UserID + "/" + assignment.RoleID, IdempotencyKey: "member-role-revoke", Payload: map[string]string{"user_id": user.UserID, "role_id": assignment.RoleID},
	}
	executeRevoke := func(ctx context.Context) (any, error) {
		revokeExecutions++
		revoked := assignment
		revoked.Status = "revoked"
		revoked.RevokedBy = principal.UserID
		revoked.RevokedAt = now.Format(time.RFC3339)
		allowed, writeErr := store.AssignIdentityUserRoleWithinDataScope(ctx, principal.TenantID, revoked, scope)
		if writeErr != nil || !allowed {
			return nil, writeErr
		}
		return map[string]string{"user_id": user.UserID, "role_id": assignment.RoleID}, nil
	}
	first, err := service.ExecuteCommand(t.Context(), revoke, principal, func(context.Context) error { return nil }, executeRevoke)
	if err != nil || first.OperationID == "" || first.Replayed {
		t.Fatalf("first revoke=%+v err=%v", first, err)
	}
	replayed, err := service.ExecuteCommand(t.Context(), revoke, principal, func(context.Context) error { return nil }, executeRevoke)
	if err != nil || !replayed.Replayed || revokeExecutions != 1 {
		t.Fatalf("replayed revoke=%+v executions=%d err=%v", replayed, revokeExecutions, err)
	}
	assignments, err := store.ListIdentityUserRoleAssignmentsWithinDataScope(t.Context(), principal.TenantID, user.UserID, scope)
	if err != nil || len(assignments) != 1 || assignments[0].Status != "revoked" {
		t.Fatalf("revoked assignments=%#v err=%v", assignments, err)
	}
}
