package module_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identitymodulehost "github.com/domainry/domainry-identity-sdk/modulehost"
	identitymodule "github.com/domainry/domainry-identity/module"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

func TestInstallationAdministratorBootstrapIsEmbeddedAtomicAuditedAndFirstOnly(t *testing.T) {
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, installationBootstrapRoleCatalog())
	tenantRequest := tenantIdentityBootstrapRequest("tenant-primary", "tenant-bootstrap")
	tenantTx := beginBootstrapTx(t, db)
	tenantReceipt, err := bootstrap.BootstrapTenantIdentity(t.Context(), tenantRequest, identitysdk.EmbeddedTransaction{Executor: tenantTx})
	if err != nil {
		_ = tenantTx.Rollback()
		t.Fatal(err)
	}
	if err := tenantTx.Commit(); err != nil {
		t.Fatal(err)
	}
	completeTenantIdentityBootstrap(t, bootstrap, tenantReceipt, identitysdk.TenantIdentityBootstrapTransactionCommitted)
	if err := bootstrap.Close(t.Context()); err != nil {
		t.Fatal(err)
	}

	binding, err := testIdentityFactory(identitymodule.Options{IdentityVersion: "test", DatabaseDriver: "sqlite"}).OpenWithDatabase(
		t.Context(), identitysdk.ApplicationRef{TenantID: "tenant-primary", ApplicationKey: "runtime"},
		identitysdk.DatabaseHandle{Pool: db, Driver: "sqlite", Migrations: &testEmbeddedMigrationRegistrar{}},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = binding.Close(context.Background()) })
	installAndBindModuleSharedOperations(t, db, binding)
	provider, ok := binding.(identitysdk.EmbeddedInstallationAdministratorBootstrapBinding)
	if !ok || provider.InstallationAdministratorBootstrap() == nil {
		t.Fatalf("ordinary embedded binding does not expose startup capability: %T", binding)
	}
	capability := provider.InstallationAdministratorBootstrap()
	request := identitymodulehost.InstallationAdministratorBootstrapRequest{
		ContractVersion: identitymodulehost.CurrentInstallationAdministratorBootstrapContractVersion,
		ContractHash:    identitymodulehost.CurrentInstallationAdministratorBootstrapContractHash,
		InvocationID:    "installation-admin-first", TenantID: "tenant-primary",
		LoginID: "installation-admin@example.test", Name: "Installation Administrator",
	}
	rolledBackTx := beginBootstrapTx(t, db)
	rolledBackReceipt, err := capability.BootstrapInstallationAdministratorV1(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: rolledBackTx})
	if err != nil {
		_ = rolledBackTx.Rollback()
		t.Fatal(err)
	}
	if err := rolledBackTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := capability.CompleteInstallationAdministratorBootstrapV1(t.Context(), identitymodulehost.InstallationAdministratorBootstrapCompletion{
		TenantID: request.TenantID, ReceiptID: rolledBackReceipt.ReceiptID, Outcome: identitysdk.TenantIdentityBootstrapTransactionRolledBack,
	}); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		query string
		args  []any
	}{
		{query: `SELECT COUNT(*) FROM _identity_users WHERE tenant_id=? AND email=?`, args: []any{request.TenantID, request.LoginID}},
		{query: `SELECT COUNT(*) FROM _operations WHERE tenant_id=? AND owner='identity' AND kind='identity.installation_administrator_bootstrap'`, args: []any{request.TenantID}},
		{query: `SELECT COUNT(*) FROM _audit_events WHERE tenant_id=? AND event=?`, args: []any{request.TenantID, "identity.installation_administrator.bootstrap"}},
	} {
		var count int
		if err := db.QueryRowContext(t.Context(), check.query, check.args...).Scan(&count); err != nil || count != 0 {
			t.Fatalf("rolled-back installation administrator state count=%d error=%v", count, err)
		}
	}
	tx := beginBootstrapTx(t, db)
	receipt, err := capability.BootstrapInstallationAdministratorV1(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: tx})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if receipt.Replayed || receipt.RoleKey != identitymodulehost.InstallationAdministratorRoleKey || receipt.UserID == "" || receipt.ReceiptID == "" {
		_ = tx.Rollback()
		t.Fatalf("receipt=%#v", receipt)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := capability.CompleteInstallationAdministratorBootstrapV1(t.Context(), identitymodulehost.InstallationAdministratorBootstrapCompletion{
		TenantID: request.TenantID, ReceiptID: receipt.ReceiptID, Outcome: identitysdk.TenantIdentityBootstrapTransactionCommitted,
	}); err != nil {
		t.Fatal(err)
	}
	credential, err := capability.ClaimInstallationAdministratorCredentialV1(t.Context(), identitymodulehost.InstallationAdministratorCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID})
	if err != nil || credential.LoginID != request.LoginID || credential.InitialPassword == "" || !credential.MustChangePassword {
		t.Fatalf("credential=%#v error=%v", credential, err)
	}
	if err := capability.AcknowledgeInstallationAdministratorCredentialDeliveryV1(t.Context(), identitymodulehost.InstallationAdministratorCredentialDeliveryAcknowledgment{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID}); err != nil {
		t.Fatal(err)
	}
	var operationResourceID, operationReference, operationStatus, operationResult string
	if err := db.QueryRowContext(t.Context(), `SELECT resource_id, reference, status, result_json FROM _operations WHERE tenant_id=? AND owner='identity' AND kind='identity.installation_administrator_bootstrap'`, request.TenantID).
		Scan(&operationResourceID, &operationReference, &operationStatus, &operationResult); err != nil {
		t.Fatal(err)
	}
	var persistedInstallation struct {
		UserID                string `json:"user_id"`
		CredentialClaimedAt   int64  `json:"credential_claimed_at"`
		CredentialDeliveredAt int64  `json:"credential_delivered_at"`
	}
	if err := json.Unmarshal([]byte(operationResult), &persistedInstallation); err != nil {
		t.Fatal(err)
	}
	if operationResourceID != receipt.UserID || operationReference != request.InvocationID || operationStatus != "succeeded" ||
		persistedInstallation.UserID != receipt.UserID || persistedInstallation.CredentialClaimedAt == 0 || persistedInstallation.CredentialDeliveredAt == 0 {
		t.Fatalf("installation administrator operation resource=%q reference=%q status=%q result=%s", operationResourceID, operationReference, operationStatus, operationResult)
	}
	var roleKey, orgID string
	if err := db.QueryRowContext(t.Context(), `SELECT role.role_key, user.org_id FROM _identity_users user JOIN _identity_user_role_assignments assignment ON assignment.tenant_id=user.tenant_id AND assignment.user_id=user.user_id JOIN _identity_roles role ON role.role_id=assignment.role_id WHERE user.tenant_id=? AND user.user_id=?`, request.TenantID, receipt.UserID).Scan(&roleKey, &orgID); err != nil {
		t.Fatal(err)
	}
	if roleKey != identitymodulehost.InstallationAdministratorRoleKey || orgID != tenantRequest.CompanyID {
		t.Fatalf("role=%q org=%q", roleKey, orgID)
	}
	var audits int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _audit_events WHERE tenant_id=? AND event=? AND record_id=?`, request.TenantID, "identity.installation_administrator.bootstrap", receipt.UserID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audits=%d error=%v", audits, err)
	}
	replayTx := beginBootstrapTx(t, db)
	replay, err := capability.BootstrapInstallationAdministratorV1(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: replayTx})
	if err != nil || !replay.Replayed || !replay.CredentialClaimed || !replay.CredentialDelivered {
		_ = replayTx.Rollback()
		t.Fatalf("replay=%#v error=%v", replay, err)
	}
	_ = replayTx.Rollback()
	second := request
	second.InvocationID, second.LoginID = "installation-admin-second", "second-admin@example.test"
	secondTx := beginBootstrapTx(t, db)
	if _, err := capability.BootstrapInstallationAdministratorV1(t.Context(), second, identitysdk.EmbeddedTransaction{Executor: secondTx}); err == nil {
		_ = secondTx.Rollback()
		t.Fatal("second installation administrator issuance was accepted")
	}
	_ = secondTx.Rollback()
}

var errInjectedTenantProvisionFailure = errors.New("injected tenant provisioning failure")

type exactTenantProvisionFailureInjector struct{ target string }

func (injector exactTenantProvisionFailureInjector) InjectTenantProvisionFailure(point string) error {
	if point == injector.target {
		return errInjectedTenantProvisionFailure
	}
	return nil
}

func TestTenantIdentityBootstrapCreatesGraphAndReleasesCredentialAfterCommit(t *testing.T) {
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
	if _, exposed := bootstrap.(identitysdk.EmbeddedTenantProvisioner); exposed {
		t.Fatal("bootstrap binding exposes the earlier role-selectable provisioner")
	}
	request := tenantIdentityBootstrapRequest("tenant-primary", "invocation-primary")
	tx := beginBootstrapTx(t, db)
	receipt, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: tx})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if receipt.Replayed || receipt.ReceiptID == "" || receipt.ContractVersion != identitysdk.TenantIdentityBootstrapContractVersion || receipt.ContractHash != identitysdk.TenantIdentityBootstrapContractHash {
		_ = tx.Rollback()
		t.Fatalf("receipt=%#v", receipt)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID}); err == nil {
		t.Fatal("credential was released before the host reported transaction completion")
	}
	completeTenantIdentityBootstrap(t, bootstrap, receipt, identitysdk.TenantIdentityBootstrapTransactionCommitted)

	assertIdentityRowCount(t, db, "_identity_organization_units", request.TenantID, 1)
	assertIdentityRowCount(t, db, "_identity_users", request.TenantID, 1)
	assertIdentityRowCount(t, db, "_identity_roles", request.TenantID, 0)
	assertIdentityRowCount(t, db, "_identity_user_role_assignments", request.TenantID, 1)
	assertIdentityRowCount(t, db, "_identity_credentials", request.TenantID, 1)
	assertIdentityOperationCount(t, db, request.TenantID, "identity.tenant_bootstrap", 1)
	assertGlobalIdentityRowCount(t, db, "_identity_permissions", 0)

	assertBootstrapOrganizationGraph(t, db, request)
	credential, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID})
	if err != nil || credential.LoginID != "admin@example.test" || credential.InitialPassword != request.InitialAdminPassword || !credential.MustChangePassword {
		t.Fatalf("credential=%#v error=%v", credential, err)
	}
	if _, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID}); err == nil {
		t.Fatal("one-time bootstrap credential was replayed")
	}
	assertBootstrapPasswordNotPersisted(t, db, credential.InitialPassword)
}

func TestTenantIdentityBootstrapCanDisableInitialCredentialRotationOutsideProduction(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("AUTH_INITIAL_CREDENTIAL_ROTATION_REQUIRED", "false")
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
	request := tenantIdentityBootstrapRequest("tenant-local", "invocation-local")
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
	if credential != (identitysdk.TenantIdentityBootstrapOneTimeCredential{LoginID: strings.ToLower(request.InitialAdminLoginID), InitialPassword: request.InitialAdminPassword, MustChangePassword: false}) {
		t.Fatalf("credential=%#v", credential)
	}
	var mustChangePassword bool
	if err := db.QueryRowContext(t.Context(), `SELECT must_change_password FROM _identity_credentials WHERE subject_id=?`, request.InitialAdminUserID).Scan(&mustChangePassword); err != nil {
		t.Fatal(err)
	}
	if mustChangePassword {
		t.Fatal("local bootstrap persisted mandatory initial credential rotation")
	}
}

func TestTenantIdentityBootstrapRequiresTheCompilerOwnedManifestPassword(t *testing.T) {
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
	request := tenantIdentityBootstrapRequest("tenant-password", "invocation-password")
	request.InitialAdminPassword = ""
	tx := beginBootstrapTx(t, db)
	_, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: tx})
	_ = tx.Rollback()
	var identityErr *identitysdk.Error
	if !errors.As(err, &identityErr) || identityErr.Params["field"] != "initial_admin_password" {
		t.Fatalf("missing manifest password error=%v", err)
	}
}

func TestTenantIdentityBootstrapMaterializesM1RolesAndAssignsExplicitAdministrator(t *testing.T) {
	catalog := m1TenantBootstrapRoleCatalog()
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, catalog)
	request := tenantIdentityBootstrapRequest("tenant-m1", "invocation-m1")
	tx := beginBootstrapTx(t, db)
	receipt, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: tx})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if receipt.RoleCatalogSHA256 == "" || receipt.InitialTenantAdministratorRoleKey != "crm_acceptance_admin" {
		_ = tx.Rollback()
		t.Fatalf("receipt role policy=%#v", receipt)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID}); err == nil {
		t.Fatal("M1 credential was released before commit completion")
	}
	completeTenantIdentityBootstrap(t, bootstrap, receipt, identitysdk.TenantIdentityBootstrapTransactionCommitted)
	credential, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID})
	if err != nil || credential.InitialPassword == "" {
		t.Fatalf("credential=%#v error=%v", credential, err)
	}
	assertIdentityRowCount(t, db, "_identity_roles", request.TenantID, 0)
	assertGlobalIdentityRowCount(t, db, "_identity_roles", 5)
	rows, err := db.QueryContext(t.Context(), `SELECT role_key FROM _identity_roles WHERE scope_type='global' ORDER BY role_key`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	if got := strings.Join(keys, ","); got != "crm_acceptance_admin,crm_internal_service,crm_sync_service,sales_director,sales_rep" {
		t.Fatalf("global roles=%q", got)
	}
	var assigned, persistedResult string
	if err := db.QueryRowContext(t.Context(), `SELECT role.role_key FROM _identity_user_role_assignments assignment JOIN _identity_roles role ON role.role_id=assignment.role_id WHERE assignment.tenant_id=? AND assignment.user_id=?`, request.TenantID, request.InitialAdminUserID).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(t.Context(), `SELECT result_json FROM _operations WHERE tenant_id=? AND owner='identity' AND kind='identity.tenant_bootstrap'`, request.TenantID).Scan(&persistedResult); err != nil {
		t.Fatal(err)
	}
	var persisted struct {
		RoleCatalogSHA256                 string `json:"role_catalog_sha256"`
		InitialTenantAdministratorRoleKey string `json:"initial_tenant_administrator_role_key"`
	}
	if err := json.Unmarshal([]byte(persistedResult), &persisted); err != nil {
		t.Fatal(err)
	}
	if assigned != "crm_acceptance_admin" || persisted.RoleCatalogSHA256 != receipt.RoleCatalogSHA256 || persisted.InitialTenantAdministratorRoleKey != "crm_acceptance_admin" {
		t.Fatalf("assigned=%q persisted digest=%q administrator=%q", assigned, persisted.RoleCatalogSHA256, persisted.InitialTenantAdministratorRoleKey)
	}
}

func TestTenantIdentityBootstrapMaterializesProvisionedBusinessProfileRoleWithoutAssigningIt(t *testing.T) {
	catalog := identitysdk.ProjectRoleCatalog{
		SourceOwner:                       "application:runtime",
		InitialTenantAdministratorRoleKey: "admin",
		Roles: []identitysdk.ProjectRoleDefinition{
			{Key: "admin", Name: "Admin", Audience: "user", AssignmentMode: "manual"},
			{Key: "profile_member", Name: "Profile member", Audience: "business_profile", AssignmentMode: "request_only", RequiredBindingKey: "member"},
			{Key: "internal_service", Name: "Internal service", Audience: "service", AssignmentMode: "system_managed"},
		},
	}
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, catalog)
	request := tenantIdentityBootstrapRequest("tenant-profile-role", "invocation-profile-role")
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
	assertIdentityRowCount(t, db, "_identity_roles", request.TenantID, 0)
	assertGlobalIdentityRowCount(t, db, "_identity_roles", 3)
	var assigned string
	if err := db.QueryRowContext(t.Context(), `SELECT role.role_key FROM _identity_user_role_assignments assignment JOIN _identity_roles role ON role.role_id=assignment.role_id WHERE assignment.tenant_id=?`, request.TenantID).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if assigned != "admin" {
		t.Fatalf("business-profile request role was assigned to initial admin: %q", assigned)
	}
}

func TestTenantIdentityBootstrapRolePolicyFailsClosed(t *testing.T) {
	tests := []struct {
		name    string
		catalog identitysdk.ProjectRoleCatalog
		code    string
	}{
		{name: "explicit administrator missing", catalog: identitysdk.ProjectRoleCatalog{InitialTenantAdministratorRoleKey: "missing", Roles: m1TenantBootstrapRoleCatalog().Roles}, code: "identity.tenant_bootstrap_initial_administrator_role_missing"},
		{name: "request-only administrator", catalog: identitysdk.ProjectRoleCatalog{InitialTenantAdministratorRoleKey: "request_admin", Roles: []identitysdk.ProjectRoleDefinition{{Key: "request_admin", Name: "Request admin", Audience: "user", AssignmentMode: "request_only"}}}, code: "identity.tenant_bootstrap_initial_administrator_role_invalid"},
		{name: "business-profile administrator", catalog: identitysdk.ProjectRoleCatalog{InitialTenantAdministratorRoleKey: "profile_admin", Roles: []identitysdk.ProjectRoleDefinition{{Key: "profile_admin", Name: "Profile admin", Audience: "business_profile", AssignmentMode: "manual"}}}, code: "identity.tenant_bootstrap_initial_administrator_role_invalid"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			bootstrap, _ := openTenantIdentityBootstrapUnbound(t)
			test.catalog.SourceOwner = "application:runtime"
			err := bootstrap.BindBootstrapProjectRoleCatalog(t.Context(), test.catalog)
			var sdkErr *identitysdk.Error
			if !errors.As(err, &sdkErr) || sdkErr.Code != test.code {
				t.Fatalf("BindBootstrapProjectRoleCatalog() error=%v, want %s", err, test.code)
			}
		})
	}

	bootstrap, _ := openTenantIdentityBootstrapUnbound(t)
	err := bootstrap.BindBootstrapProjectRoleCatalog(t.Context(), identitysdk.ProjectRoleCatalog{
		SourceOwner: "application:runtime",
		Roles:       m1TenantBootstrapRoleCatalog().Roles,
	})
	var sdkErr *identitysdk.Error
	if !errors.As(err, &sdkErr) || sdkErr.Code != "identity.tenant_bootstrap_initial_administrator_role_required" {
		t.Fatalf("missing explicit M1 administrator error=%v", err)
	}
}

func TestTenantIdentityBootstrapDetectsRoleCatalogDriftOnReplay(t *testing.T) {
	catalog := m1TenantBootstrapRoleCatalog()
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, catalog)
	request := tenantIdentityBootstrapRequest("tenant-catalog-drift", "invocation-catalog-drift")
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
	catalog.Roles[2].Name = "Sales representative changed"
	if err := bootstrap.BindBootstrapProjectRoleCatalog(t.Context(), catalog); err != nil {
		t.Fatal(err)
	}
	replayTx := beginBootstrapTx(t, db)
	_, err = bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: replayTx})
	_ = replayTx.Rollback()
	var sdkErr *identitysdk.Error
	if !errors.As(err, &sdkErr) || sdkErr.Code != "identity.tenant_bootstrap_idempotency_conflict" {
		t.Fatalf("catalog drift replay error=%v", err)
	}
}

func TestTenantIdentityBootstrapReplayAndDuplicateAreDeterministic(t *testing.T) {
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
	request := tenantIdentityBootstrapRequest("tenant-replay", "invocation-replay")
	firstTx := beginBootstrapTx(t, db)
	first, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: firstTx})
	if err != nil {
		_ = firstTx.Rollback()
		t.Fatal(err)
	}
	if err := firstTx.Commit(); err != nil {
		t.Fatal(err)
	}
	completeTenantIdentityBootstrap(t, bootstrap, first, identitysdk.TenantIdentityBootstrapTransactionCommitted)

	replayTx := beginBootstrapTx(t, db)
	replay, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: replayTx})
	if err != nil || !replay.Replayed || replay.ReceiptID != first.ReceiptID {
		_ = replayTx.Rollback()
		t.Fatalf("replay=%#v error=%v", replay, err)
	}
	if err := replayTx.Commit(); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{
		"_identity_organization_units": 1, "_identity_users": 1, "_identity_roles": 0,
		"_identity_user_role_assignments": 1, "_identity_credentials": 1,
	} {
		assertIdentityRowCount(t, db, table, request.TenantID, want)
	}
	assertGlobalIdentityRowCount(t, db, "_identity_roles", 5)
	assertIdentityOperationCount(t, db, request.TenantID, "identity.tenant_bootstrap", 1)

	conflict := request
	conflict.CompanyName = "Changed Company"
	conflictTx := beginBootstrapTx(t, db)
	if _, err := bootstrap.BootstrapTenantIdentity(t.Context(), conflict, identitysdk.EmbeddedTransaction{Executor: conflictTx}); err == nil {
		_ = conflictTx.Rollback()
		t.Fatal("same invocation with a different graph was accepted")
	}
	_ = conflictTx.Rollback()

	duplicate := request
	duplicate.InvocationID = "another-invocation"
	duplicateTx := beginBootstrapTx(t, db)
	if _, err := bootstrap.BootstrapTenantIdentity(t.Context(), duplicate, identitysdk.EmbeddedTransaction{Executor: duplicateTx}); err == nil {
		_ = duplicateTx.Rollback()
		t.Fatal("second bootstrap invocation for one Tenant was accepted")
	}
	_ = duplicateTx.Rollback()
}

func TestTenantIdentityBootstrapRollbackCompletionDestroysVolatileCredential(t *testing.T) {
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
	request := tenantIdentityBootstrapRequest("tenant-host-rollback", "host-rollback")
	tx := beginBootstrapTx(t, db)
	receipt, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: tx})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	completeTenantIdentityBootstrap(t, bootstrap, receipt, identitysdk.TenantIdentityBootstrapTransactionRolledBack)
	if _, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: receipt.ReceiptID}); err == nil {
		t.Fatal("rolled-back bootstrap credential remained claimable")
	}
	assertTenantBootstrapZero(t, db, request.TenantID)

	retryTx := beginBootstrapTx(t, db)
	retry, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: retryTx})
	if err != nil {
		_ = retryTx.Rollback()
		t.Fatal(err)
	}
	if err := retryTx.Commit(); err != nil {
		t.Fatal(err)
	}
	completeTenantIdentityBootstrap(t, bootstrap, retry, identitysdk.TenantIdentityBootstrapTransactionCommitted)
	if _, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: retry.ReceiptID}); err != nil {
		t.Fatal(err)
	}
}

func TestTenantIdentityBootstrapFailsClosedForMissingRoleAndPreexistingCrossTenantParent(t *testing.T) {
	missingRoles := m1TenantBootstrapRoleCatalog().Roles[:3]
	bootstrap, db := openTenantIdentityBootstrapUnbound(t)
	if err := bootstrap.BindBootstrapProjectRoleCatalog(t.Context(), identitysdk.ProjectRoleCatalog{SourceOwner: "application:runtime", Roles: missingRoles}); err == nil {
		t.Fatal("bootstrap binder accepted a catalog without an explicit administrator")
	}
	request := tenantIdentityBootstrapRequest("tenant-missing-role", "missing-role")
	assertTenantBootstrapZero(t, db, request.TenantID)

	complete, completeDB := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
	cross := tenantIdentityBootstrapRequest("tenant-cross-parent", "cross-parent")
	if _, err := completeDB.ExecContext(t.Context(), `INSERT INTO _identity_organization_units (organization_unit_id, tenant_id, code, name, node_type, parent_id, path, ancestor_ids, depth, sort_order, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"orphan-store", cross.TenantID, "ORPHAN", "Orphan", "store", "company-from-another-tenant", "/company-from-another-tenant/orphan-store", `["company-from-another-tenant"]`, 1, 0, "active", int64(1), int64(1)); err != nil {
		t.Fatal(err)
	}
	crossTx := beginBootstrapTx(t, completeDB)
	if _, err := complete.BootstrapTenantIdentity(t.Context(), cross, identitysdk.EmbeddedTransaction{Executor: crossTx}); err == nil {
		_ = crossTx.Rollback()
		t.Fatal("bootstrap adopted a preexisting cross-Tenant parent graph")
	}
	_ = crossTx.Rollback()
	assertIdentityRowCount(t, completeDB, "_identity_organization_units", cross.TenantID, 1)
	for _, table := range []string{"_identity_users", "_identity_roles", "_identity_user_role_assignments", "_identity_credentials"} {
		assertIdentityRowCount(t, completeDB, table, cross.TenantID, 0)
	}
	assertIdentityOperationCount(t, completeDB, cross.TenantID, "identity.tenant_bootstrap", 0)
}

func TestTenantIdentityBootstrapRejectsUnpinnedContract(t *testing.T) {
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
	request := tenantIdentityBootstrapRequest("tenant-contract", "contract")
	request.ContractHash = strings.Repeat("0", 64)
	tx := beginBootstrapTx(t, db)
	if _, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: tx}); err == nil {
		_ = tx.Rollback()
		t.Fatal("unpinned Tenant bootstrap contract was accepted")
	}
	_ = tx.Rollback()
	assertTenantBootstrapZero(t, db, request.TenantID)
}

func TestTenantIdentityBootstrapRollsBackEveryBoundaryAndRetriesCleanly(t *testing.T) {
	points := []string{
		identitysdk.TenantProvisionFailureAfterCompany,
		identitysdk.TenantProvisionFailureAfterIdentityUser,
		identitysdk.TenantProvisionFailureAfterIdentityRole,
		identitysdk.TenantProvisionFailureAfterRoleAssignment,
		identitysdk.TenantProvisionFailureAfterCredential,
		identitysdk.TenantProvisionFailureAfterBootstrapReceipt,
	}
	for _, point := range points {
		t.Run(point, func(t *testing.T) {
			bootstrap, db := openTenantIdentityBootstrapCatalog(t, m1TenantBootstrapRoleCatalog())
			request := tenantIdentityBootstrapRequest("tenant-rollback", "rollback-"+point)
			failedTx := beginBootstrapTx(t, db)
			result, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{
				Executor: failedTx, TenantProvisionFailures: exactTenantProvisionFailureInjector{target: point},
			})
			if !errors.Is(err, errInjectedTenantProvisionFailure) || result != (identitysdk.TenantIdentityBootstrapReceipt{}) {
				_ = failedTx.Rollback()
				t.Fatalf("result=%#v error=%v", result, err)
			}
			if err := failedTx.Rollback(); err != nil {
				t.Fatal(err)
			}
			assertTenantBootstrapZero(t, db, request.TenantID)

			retryTx := beginBootstrapTx(t, db)
			retried, err := bootstrap.BootstrapTenantIdentity(t.Context(), request, identitysdk.EmbeddedTransaction{Executor: retryTx})
			if err != nil || retried.Replayed || retried.ReceiptID == "" {
				_ = retryTx.Rollback()
				t.Fatalf("retry=%#v error=%v", retried, err)
			}
			if err := retryTx.Commit(); err != nil {
				t.Fatal(err)
			}
			completeTenantIdentityBootstrap(t, bootstrap, retried, identitysdk.TenantIdentityBootstrapTransactionCommitted)
			if _, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: request.TenantID, ReceiptID: retried.ReceiptID}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func openTenantIdentityBootstrapCatalog(t *testing.T, catalog identitysdk.ProjectRoleCatalog) (identitysdk.BootstrapBinding, *sql.DB) {
	t.Helper()
	bootstrap, db := openTenantIdentityBootstrapUnbound(t)
	if catalog.SourceOwner == "" {
		catalog.SourceOwner = "application:runtime"
	}
	if err := bootstrap.BindBootstrapProjectRoleCatalog(t.Context(), catalog); err != nil {
		t.Fatal(err)
	}
	return bootstrap, db
}

func openTenantIdentityBootstrapUnbound(t *testing.T) (identitysdk.BootstrapBinding, *sql.DB) {
	t.Helper()
	databasePath := filepath.Join(t.TempDir(), "identity-bootstrap.db")
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	bootstrap, err := testIdentityFactory(identitymodule.Options{IdentityVersion: "test", DatabaseDriver: "sqlite", DatabasePath: databasePath}).OpenBootstrapWithDatabase(
		t.Context(), "runtime", identitysdk.DatabaseHandle{Pool: db, Driver: "sqlite", FilePath: databasePath, Migrations: &testEmbeddedMigrationRegistrar{}},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bootstrap.Close(t.Context()) })
	installAndBindModuleSharedOperations(t, db, bootstrap)
	assertTableAbsent(t, db, "_identity_tenant_bootstrap_receipts")
	assertTableAbsent(t, db, "_identity_installation_administrator_bootstrap_receipts")
	return bootstrap, db
}

func m1TenantBootstrapRoleCatalog() identitysdk.ProjectRoleCatalog {
	return identitysdk.ProjectRoleCatalog{
		SourceOwner:                       "application:runtime",
		InitialTenantAdministratorRoleKey: "crm_acceptance_admin",
		Roles: []identitysdk.ProjectRoleDefinition{
			{Key: "crm_acceptance_admin", Name: "CRM acceptance administrator", Audience: "any", AssignmentMode: "manual"},
			{Key: "sales_director", Name: "Sales director", Audience: "any", AssignmentMode: "manual"},
			{Key: "sales_rep", Name: "Sales representative", Audience: "any", AssignmentMode: "manual"},
			{Key: "crm_internal_service", Name: "CRM internal service", Audience: "service", AssignmentMode: "system_managed"},
			{Key: "crm_sync_service", Name: "CRM sync service", Audience: "service", AssignmentMode: "system_managed"},
		},
	}
}

func installationBootstrapRoleCatalog() identitysdk.ProjectRoleCatalog {
	return identitysdk.ProjectRoleCatalog{
		SourceOwner:                       "application:runtime",
		InitialTenantAdministratorRoleKey: "initial_tenant_admin",
		Roles: []identitysdk.ProjectRoleDefinition{
			{Key: "initial_tenant_admin", Name: "Initial Tenant administrator", Audience: "user", AssignmentMode: "manual"},
			{Key: identitymodulehost.InstallationAdministratorRoleKey, Name: "Installation administrator", Audience: "user", AssignmentMode: "manual"},
		},
	}
}

func completeTenantIdentityBootstrap(t *testing.T, bootstrap identitysdk.BootstrapBinding, receipt identitysdk.TenantIdentityBootstrapReceipt, outcome identitysdk.TenantIdentityBootstrapTransactionOutcome) {
	t.Helper()
	if err := bootstrap.CompleteTenantIdentityBootstrap(t.Context(), identitysdk.TenantIdentityBootstrapCompletion{
		TenantID: receipt.TenantID, ReceiptID: receipt.ReceiptID, Outcome: outcome,
	}); err != nil {
		t.Fatal(err)
	}
}

func tenantIdentityBootstrapRequest(tenantID, invocationID string) identitysdk.TenantIdentityBootstrapRequest {
	login := "ADMIN@EXAMPLE.TEST"
	if tenantID != "tenant-primary" {
		login = tenantID + "-admin@example.test"
	}
	return identitysdk.TenantIdentityBootstrapRequest{
		ContractVersion: identitysdk.TenantIdentityBootstrapContractVersion,
		ContractHash:    identitysdk.TenantIdentityBootstrapContractHash,
		InvocationID:    invocationID, TenantID: tenantID,
		CompanyID: tenantID + "-company", CompanyCode: "COMPANY", CompanyName: "Example Company",
		InitialAdminUserID: tenantID + "-admin", InitialAdminLoginID: login, InitialAdminName: "Initial Admin",
		InitialAdminPassword: "domainry!123",
	}
}

func beginBootstrapTx(t *testing.T, db *sql.DB) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func assertBootstrapOrganizationGraph(t *testing.T, db *sql.DB, request identitysdk.TenantIdentityBootstrapRequest) {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT organization_unit_id, node_type, COALESCE(parent_id, ''), path, ancestor_ids, depth, status FROM _identity_organization_units WHERE tenant_id = ? ORDER BY depth, id`, request.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type organization struct {
		id, nodeType, parentID, path, ancestors, status string
		depth                                           int
	}
	var items []organization
	for rows.Next() {
		var item organization
		if err := rows.Scan(&item.id, &item.nodeType, &item.parentID, &item.path, &item.ancestors, &item.depth, &item.status); err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	if len(items) != 1 || items[0] != (organization{id: request.CompanyID, nodeType: "company", path: "/" + request.CompanyID, ancestors: "[]", status: "active"}) {
		t.Fatalf("organizations=%#v", items)
	}
	var orgID, accountType, status string
	if err := db.QueryRowContext(t.Context(), `SELECT org_id, account_type, status FROM _identity_users WHERE tenant_id = ? AND user_id = ?`, request.TenantID, request.InitialAdminUserID).Scan(&orgID, &accountType, &status); err != nil {
		t.Fatal(err)
	}
	if orgID != request.CompanyID || accountType != "human" || status != "active" {
		t.Fatalf("initial admin org=%q type=%q status=%q", orgID, accountType, status)
	}
}

func assertBootstrapPasswordNotPersisted(t *testing.T, db *sql.DB, password string) {
	t.Helper()
	var fingerprint, metadata, result string
	if err := db.QueryRowContext(t.Context(), `SELECT request_fingerprint, metadata_json, result_json FROM _operations WHERE owner='identity' AND kind='identity.tenant_bootstrap'`).Scan(&fingerprint, &metadata, &result); err != nil {
		t.Fatal(err)
	}
	for _, persisted := range []string{fingerprint, metadata, result} {
		if strings.Contains(persisted, password) {
			t.Fatal("bootstrap receipt persisted the initial password")
		}
	}
	var passwordHash string
	if err := db.QueryRowContext(t.Context(), `SELECT password_hash FROM _identity_credentials`).Scan(&passwordHash); err != nil {
		t.Fatal(err)
	}
	if passwordHash == password || strings.Contains(passwordHash, password) {
		t.Fatal("credential row persisted the initial password")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)); err != nil {
		t.Fatalf("returned one-time password does not match persisted hash: %v", err)
	}
}

func assertTenantBootstrapZero(t *testing.T, db *sql.DB, tenantID string) {
	t.Helper()
	for _, table := range []string{
		"_identity_organization_units", "_identity_users", "_identity_roles", "_identity_user_role_assignments",
		"_identity_credentials", "_identity_permissions", "_identity_applications",
	} {
		assertIdentityRowCount(t, db, table, tenantID, 0)
	}
	assertIdentityOperationCount(t, db, tenantID, "identity.tenant_bootstrap", 0)
}

func assertIdentityOperationCount(t *testing.T, db *sql.DB, tenantID, kind string, want int) {
	t.Helper()
	var count int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _operations WHERE tenant_id=? AND owner='identity' AND kind=?`, tenantID, kind).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("operation kind %s tenant %s count=%d want=%d", kind, tenantID, count, want)
	}
}

func assertTableAbsent(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	var count int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("obsolete table %s is still installed", table)
	}
}

func assertIdentityRowCount(t *testing.T, db *sql.DB, table, tenantID string, want int) {
	t.Helper()
	var count int
	statement := `SELECT COUNT(*) FROM "` + table + `" WHERE "tenant_id" = ?`
	if table == "_identity_credentials" {
		statement = `SELECT COUNT(*) FROM _identity_credentials AS credential WHERE EXISTS (` +
			`SELECT 1 FROM _identity_tenant_memberships AS membership WHERE membership.tenant_id = ? AND membership.subject_id = credential.subject_id)`
	}
	if err := db.QueryRowContext(t.Context(), statement, tenantID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("%s tenant %s count=%d want=%d", table, tenantID, count, want)
	}
}

func assertGlobalIdentityRowCount(t *testing.T, db *sql.DB, table string, want int) {
	t.Helper()
	statement := `SELECT COUNT(*) FROM "` + table + `"`
	if table == "_identity_roles" {
		statement += ` WHERE scope_type='global'`
	}
	var count int
	if err := db.QueryRowContext(t.Context(), statement).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("%s global count=%d want=%d", table, count, want)
	}
}
