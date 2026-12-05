package module_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/requestcontext"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	principalresolver "github.com/domainry/domainry-identity-sdk/authorization/principal"
	identitymodule "github.com/domainry/domainry-identity/module"
)

func bindSharedSubjectLifecycle(t *testing.T, binding identitysdk.Binding) {
	t.Helper()
	binder, ok := binding.(identitysdk.SubjectLifecyclePersistenceBinding)
	if !ok {
		t.Fatal("module shared subject lifecycle persistence binder missing")
	}
	if err := binder.BindSubjectLifecyclePersistence(); err != nil {
		t.Fatal(err)
	}
}

func TestSubjectErasureThroughModuleRevokesSessionsAndPreservesReceipt(t *testing.T) {
	catalog := identitysdk.ProjectRoleCatalog{
		SourceOwner:                       "application:runtime",
		InitialTenantAdministratorRoleKey: "member",
		Roles: []identitysdk.ProjectRoleDefinition{
			{Key: "member", Name: "Member", Audience: "any", AssignmentMode: "manual", Permissions: []identitysdk.ProjectRolePermission{{PermissionKey: "identity.users.list", DataScope: "owner"}}},
			{Key: "member_onboarding", Name: "Onboarding", Audience: "any", AssignmentMode: "manual", Permissions: []identitysdk.ProjectRolePermission{{PermissionKey: "identity.roles.list", DataScope: "all"}}},
		},
	}
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, catalog)
	request := tenantIdentityBootstrapRequest("tenant-primary", "subject-erasure")
	tx := beginBootstrapTx(t, db)
	receipt, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: tx})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	completeTenantIdentityBootstrap(t, bootstrap, receipt, identitysdk.TenantIdentityBootstrapTransactionCommitted)
	credential, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID})
	if err != nil {
		t.Fatal(err)
	}
	binding, err := testIdentityFactory(identitymodule.Options{DatabaseDriver: "sqlite"}).OpenWithDatabase(t.Context(), identitysdk.ApplicationRef{TenantID: identitysdk.TenantID(request.TenantID), ApplicationKey: "runtime"}, identitysdk.DatabaseHandle{
		Pool: db, Driver: "sqlite", Migrations: &testEmbeddedMigrationRegistrar{}, TenantResolver: testTenantResolver{"tenant-primary": "tenant-primary"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = binding.Close(context.Background()) })
	if err := binding.(identitysdk.BootstrapProjectRoleCatalogBinder).BindBootstrapProjectRoleCatalog(t.Context(), catalog); err != nil {
		t.Fatal(err)
	}

	ctx := requestcontext.WithTenantID(t.Context(), request.TenantID)
	session, err := binding.Authentication().LoginWithPassword(ctx, identitysdk.PasswordLoginRequest{TenantID: identitysdk.TenantID(request.TenantID), Login: credential.LoginID, Password: credential.InitialPassword})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := principalresolver.NewResolver(binding, principalresolver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = resolver.Authenticate(ctx, session.AccessToken); err != nil {
		t.Fatal(err)
	}
	subjects, ok := binding.(identitysdk.SystemSubjectBinding)
	if !ok || subjects.SystemSubjects() == nil {
		t.Fatal("module subject port missing")
	}
	erase := identitysdk.SubjectErasureRequest{TenantID: request.TenantID, SubjectID: request.InitialAdminUserID, RequestID: "erase-1"}
	if _, err = subjects.SystemSubjects().PreviewSubject(ctx, erase.TenantID, erase.SubjectID); err == nil || !strings.Contains(err.Error(), "unbound") {
		t.Fatalf("unbound shared Lifecycle persistence error=%v", err)
	}
	bindSharedSubjectLifecycle(t, binding)
	if _, err = db.ExecContext(ctx, `INSERT INTO _subject_requests(request_id,tenant_id,request_type,kind,status,subject_id,resolved_identity,updated_at,payload_json) VALUES(?,?,'subject_request','erase','executing',?,?,?,'{}')`, erase.RequestID, erase.TenantID, erase.SubjectID, erase.SubjectID, time.Now().UTC().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `INSERT INTO _subject_steps(tenant_id,request_id,owner,operation,payload_json,completed_at) VALUES(?,?,'lifecycle','erase_fence','{}',?)`, erase.TenantID, erase.RequestID, time.Now().UTC().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	wrong := erase
	wrong.TenantID = "other-tenant"
	if _, err = subjects.SystemSubjects().EraseSubjectForRequest(ctx, wrong); err == nil {
		t.Fatal("cross tenant erasure accepted")
	}
	held := erase
	held.LegalHolds = json.RawMessage(`[{}]`)
	if _, err = subjects.SystemSubjects().EraseSubjectForRequest(ctx, held); err == nil {
		t.Fatal("held erasure accepted")
	}
	first, err := subjects.SystemSubjects().EraseSubjectForRequest(ctx, erase)
	if err != nil {
		t.Fatal(err)
	}
	again, err := subjects.SystemSubjects().EraseSubjectForRequest(ctx, erase)
	if err != nil || !reflect.DeepEqual(first, again) {
		t.Fatalf("unstable receipt: %s %s %v", first, again, err)
	}
	if _, err = binding.Authentication().LoginWithPassword(ctx, identitysdk.PasswordLoginRequest{TenantID: identitysdk.TenantID(request.TenantID), Login: credential.LoginID, Password: credential.InitialPassword}); err == nil {
		t.Fatal("erased user logged in")
	}
	if _, err = binding.Principals().Resolve(ctx, identitysdk.PrincipalResolutionRequest{SubjectID: identitysdk.SubjectID(request.InitialAdminUserID)}); err == nil {
		t.Fatal("erased principal recovered")
	}
	if _, err = resolver.Authenticate(ctx, session.AccessToken); err == nil {
		t.Fatal("cached erased bearer authenticated")
	}
	// A fresh resolver must reject a previously valid signed bearer token.
	fresh, err := principalresolver.NewResolver(binding, principalresolver.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.Authenticate(ctx, session.AccessToken); err == nil {
		t.Fatal("erased bearer authenticated")
	}
	exported, err := subjects.SystemSubjects().ExportSubject(ctx, erase.TenantID, erase.SubjectID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exported), credential.LoginID) || !strings.Contains(string(exported), `"status":"erased"`) {
		t.Fatalf("identity data survived: %s", exported)
	}
	var count int
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM _subject_steps WHERE tenant_id=? AND request_id=? AND owner='identity' AND operation='erase'`, erase.TenantID, erase.RequestID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("shared execution step count %d: %v", count, err)
	}
	if err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_identity_subject_erasure_receipts'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("legacy Identity erasure receipt table count %d: %v", count, err)
	}
	var version int64
	if err = db.QueryRowContext(ctx, `SELECT version FROM _identity_users WHERE tenant_id=? AND user_id=?`, erase.TenantID, erase.SubjectID).Scan(&version); err != nil {
		t.Fatal(err)
	}
	next := erase
	next.RequestID = "erase-2"
	if _, err = subjects.SystemSubjects().EraseSubjectForRequest(ctx, next); err == nil {
		t.Fatal("second erasure request bypassed the shared Lifecycle fence")
	}
	var nextVersion int64
	if err = db.QueryRowContext(ctx, `SELECT version FROM _identity_users WHERE tenant_id=? AND user_id=?`, erase.TenantID, erase.SubjectID).Scan(&nextVersion); err != nil || nextVersion != version {
		t.Fatalf("tombstone changed on retry: %d %d %v", version, nextVersion, err)
	}
}
