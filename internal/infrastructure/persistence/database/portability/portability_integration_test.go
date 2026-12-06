package portability_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	auditsdk "github.com/domainry/domainry-audit-sdk"
	auditmoduleimpl "github.com/domainry/domainry-audit/module"
	portabilityapplication "github.com/domainry/domainry-identity/internal/application/portability"
	portabilitymodel "github.com/domainry/domainry-identity/internal/domain/portability"
	identityauditmodule "github.com/domainry/domainry-identity/internal/infrastructure/auditmodule"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	portabilitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/portability"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestEmbeddedTenantExportImportIsDeterministicAndSecretFree(t *testing.T) {
	now := time.Date(2026, time.August, 27, 12, 0, 0, 0, time.UTC)
	source := openIdentityStore(t, "source.db")
	seedPortableTenant(t, source, now)
	sourceRepository, err := portabilitypersistence.NewSQLRepository(source)
	if err != nil {
		t.Fatal(err)
	}
	sourceService, err := portabilityapplication.NewService(sourceRepository, portabilityapplication.Options{
		Clock: func() time.Time { return now }, SchemaVersion: database.CurrentIdentitySchemaVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sourceService.FreezeWrites(t.Context(), "tenant-a", "freeze-ticket-42", "migration-operator"); err == nil || !strings.Contains(err.Error(), "not bound") {
		t.Fatalf("unbound shared tenant operation control error=%v", err)
	}
	bindSharedTenantOperationControls(t, source)

	dryRun, err := sourceService.Export(t.Context(), portabilityapplication.ExportRequest{TenantID: "tenant-a", SourceMode: "module", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if dryRun.Bundle != nil || dryRun.Inventory.DatasetCounts["subjects"] != 1 || dryRun.Inventory.DatasetCounts["tenant_memberships"] != 1 || dryRun.Inventory.DatasetCounts["users"] != 1 || dryRun.Inventory.DatasetCounts["applications"] != 2 || dryRun.Inventory.DatasetCounts["workflow_workload_bindings"] != 1 || dryRun.Inventory.ExcludedCounts["credentials"] != 1 || dryRun.Inventory.ExcludedCounts["provider_secrets"] != 1 {
		t.Fatalf("unexpected dry-run inventory: %+v", dryRun)
	}
	if _, err := sourceService.Export(t.Context(), portabilityapplication.ExportRequest{TenantID: "tenant-a", SourceMode: "module"}); err == nil || !strings.Contains(err.Error(), "write_freeze_not_active") {
		t.Fatalf("unfrozen export was accepted: %v", err)
	}
	if fence, err := sourceService.FreezeWrites(t.Context(), "tenant-a", "freeze-ticket-42", "migration-operator"); err != nil || fence.State != "frozen" {
		t.Fatalf("write fence=%+v err=%v", fence, err)
	}
	if fence, err := sourceService.FreezeWrites(t.Context(), "tenant-a", "freeze-ticket-42", "another-operator"); err != nil || fence.State != "frozen" || fence.FrozenBy != "migration-operator" {
		t.Fatalf("idempotent write fence=%+v err=%v", fence, err)
	}
	if _, err := sourceService.FreezeWrites(t.Context(), "tenant-a", "different-ticket", "migration-operator"); err == nil || !strings.Contains(err.Error(), "write_fence_already_active") {
		t.Fatalf("active fence was overwritten: %v", err)
	}
	var activeControls int
	if err := source.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _operation_controls WHERE system_purpose='tenant_control' AND control_kind='write_fence' AND owner='tenant-a' AND state='active'`).Scan(&activeControls); err != nil || activeControls != 1 {
		t.Fatalf("shared active tenant control count=%d err=%v", activeControls, err)
	}
	var legacyTables int
	if err := source.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_identity_tenant_write_fences'`).Scan(&legacyTables); err != nil || legacyTables != 0 {
		t.Fatalf("legacy Identity tenant write-fence table count=%d err=%v", legacyTables, err)
	}
	assertWriteFenceEvents(t, source, 1, "frozen")

	exported, err := sourceService.Export(t.Context(), portabilityapplication.ExportRequest{
		TenantID: "tenant-a", SourceMode: "module",
	})
	if err != nil {
		t.Fatal(err)
	}
	if exported.Bundle == nil || exported.Bundle.ContentSHA256 == "" {
		t.Fatalf("missing export bundle: %+v", exported)
	}
	raw, err := json.Marshal(exported.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"password_hash", "refresh-token-secret", "provider-secret-envelope"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("portable bundle leaked %q: %s", forbidden, raw)
		}
	}
	if len(exported.Bundle.ProviderReferences) != 1 || exported.Bundle.ProviderReferences[0].ProviderKey != "oidc" || !exported.Bundle.ProviderReferences[0].SecretRequired {
		t.Fatalf("provider references=%+v", exported.Bundle.ProviderReferences)
	}

	repeated, err := sourceService.Export(t.Context(), portabilityapplication.ExportRequest{
		TenantID: "tenant-a", SourceMode: "module",
	})
	if err != nil || repeated.Bundle.ContentSHA256 != exported.Bundle.ContentSHA256 || repeated.Bundle.ExportID != exported.Bundle.ExportID {
		t.Fatalf("repeated export=%+v err=%v", repeated.Bundle, err)
	}

	target := openIdentityStore(t, "target.db")
	targetRepository, err := portabilitypersistence.NewSQLRepository(target)
	if err != nil {
		t.Fatal(err)
	}
	seedTargetProvider(t, target, now)
	targetService, err := portabilityapplication.NewService(targetRepository, portabilityapplication.Options{
		Clock: func() time.Time { return now.Add(time.Minute) }, SchemaVersion: database.CurrentIdentitySchemaVersion,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := portabilityapplication.ImportRequest{Bundle: *exported.Bundle, IdempotencyKey: "cutover-42"}
	dryImport := request
	dryImport.DryRun = true
	if result, err := targetService.Import(t.Context(), dryImport); err != nil || result.Receipt != nil {
		t.Fatalf("dry import result=%+v err=%v", result, err)
	}
	result, err := targetService.Import(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Receipt == nil || result.Receipt.ImportedCounts["subjects"] != 1 || result.Receipt.ImportedCounts["tenant_memberships"] != 1 || result.Receipt.ImportedCounts["users"] != 1 || result.Receipt.ImportedCounts["applications"] != 2 || result.Receipt.ImportedCounts["workflow_workload_bindings"] != 1 || !result.Receipt.AuthorizationOK || !result.Receipt.SessionsRevoked || !result.Receipt.CredentialsReset || !result.Receipt.MFAReenrollment {
		t.Fatalf("import receipt=%+v", result.Receipt)
	}
	var subjects, memberships, users, applications, permissions, workloads, credentials, sessions, providerCredentials int
	for query, countDestination := range map[string]*int{
		`SELECT COUNT(*) FROM _identity_subjects WHERE subject_id='user-1'`:                    &subjects,
		`SELECT COUNT(*) FROM _identity_tenant_memberships WHERE tenant_id='tenant-a'`:         &memberships,
		`SELECT COUNT(*) FROM _identity_users WHERE tenant_id='tenant-a'`:                      &users,
		`SELECT COUNT(*) FROM _identity_applications WHERE tenant_id='tenant-a'`:               &applications,
		`SELECT COUNT(*) FROM _identity_permissions`:                                           &permissions,
		`SELECT COUNT(*) FROM _identity_workflow_workload_bindings WHERE tenant_id='tenant-a'`: &workloads,
		`SELECT COUNT(*) FROM _identity_credentials`:                                           &credentials,
		`SELECT COUNT(*) FROM _identity_auth_refresh_tokens WHERE tenant_id='tenant-a'`:        &sessions,
		`SELECT COUNT(*) FROM _identity_auth_provider_credentials WHERE tenant_id='tenant-a'`:  &providerCredentials,
	} {
		if err := target.DB().QueryRowContext(t.Context(), query).Scan(countDestination); err != nil {
			t.Fatal(err)
		}
	}
	if subjects != 1 || memberships != 1 || users != 1 || applications != 2 || permissions != 0 || workloads != 1 || credentials != 0 || sessions != 0 || providerCredentials != 1 {
		t.Fatalf("imported subjects=%d memberships=%d users=%d applications=%d permissions=%d workloads=%d credentials=%d sessions=%d provider_credentials=%d", subjects, memberships, users, applications, permissions, workloads, credentials, sessions, providerCredentials)
	}
	for _, retiredTable := range []string{"_identity_authorization_catalogs", "_identity_authorization_catalog_revisions"} {
		var count int
		if err := target.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, retiredTable).Scan(&count); err != nil || count != 0 {
			t.Fatalf("retired authorization table %s count=%d err=%v", retiredTable, count, err)
		}
	}
	replay, err := targetService.Import(t.Context(), request)
	if err != nil || replay.Receipt == nil || !replay.Receipt.Replayed {
		t.Fatalf("replay=%+v err=%v", replay.Receipt, err)
	}
	if _, err := target.DB().ExecContext(t.Context(), `UPDATE _identity_roles SET label='Tampered' WHERE tenant_id='tenant-a' AND role_id='role-1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := targetService.Import(t.Context(), request); err == nil || !strings.Contains(err.Error(), "authorization_parity_failed") {
		t.Fatalf("tampered target replay accepted: %v", err)
	}
	if fence, err := sourceService.ReleaseWriteFence(t.Context(), "tenant-a", "rollback-operator"); err != nil || fence.State != "released" || fence.ReleasedBy != "rollback-operator" {
		t.Fatalf("released fence=%+v err=%v", fence, err)
	}
	assertWriteFenceEvents(t, source, 2, "released")
}

func assertWriteFenceEvents(t *testing.T, store *database.IdentityStore, wantCount int, wantEvent string) {
	t.Helper()
	var count int
	if err := store.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _audit_events WHERE tenant_id='tenant-a' AND object_key='_operation_controls'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != wantCount {
		t.Fatalf("write-fence event count=%d want=%d", count, wantCount)
	}
	var matching int
	if err := store.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _audit_events WHERE tenant_id='tenant-a' AND object_key='_operation_controls' AND event=?`, "identity.portability_write_fence."+wantEvent).Scan(&matching); err != nil {
		t.Fatal(err)
	}
	if matching != 1 {
		t.Fatalf("write-fence event %q count=%d want=1", wantEvent, matching)
	}
}

func TestImportRejectsMissingCutoverEvidence(t *testing.T) {
	bundle := portabilitymodel.Bundle{}
	if err := bundle.Finalize(); err == nil {
		t.Fatal("invalid portability bundle was finalized")
	}
}

func openIdentityStore(t *testing.T, name string) *database.IdentityStore {
	t.Helper()
	store, err := database.OpenContext(t.Context(), config.Config{
		DatabaseDriver: "sqlite",
		DBPath:         filepath.Join(t.TempDir(), name),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	auditBinding, err := auditmoduleimpl.NewFactory(auditmoduleimpl.Options{}).OpenModule(
		t.Context(), auditsdk.ApplicationRef{InstallationID: "identity-portability-test"}, identityauditmodule.NewHost(store),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditBinding.Close(t.Context()) })
	if err := store.BindAudit(auditBinding); err != nil {
		t.Fatal(err)
	}
	return store
}

func bindSharedTenantOperationControls(t *testing.T, store *database.IdentityStore) {
	t.Helper()
	if _, err := store.DB().ExecContext(t.Context(), `CREATE TABLE IF NOT EXISTS _operation_controls (
		system_purpose TEXT NOT NULL,
		control_kind TEXT NOT NULL,
		owner TEXT NOT NULL,
		state TEXT NOT NULL,
		reason TEXT NOT NULL,
		reference TEXT NOT NULL DEFAULT '',
		updated_by TEXT NOT NULL,
		revision BIGINT NOT NULL,
		updated_at BIGINT NOT NULL,
		PRIMARY KEY(system_purpose,control_kind,owner)
	)`); err != nil {
		t.Fatal(err)
	}
	store.BindOperationsPersistence()
}

func seedPortableTenant(t *testing.T, store *database.IdentityStore, now time.Time) {
	t.Helper()
	timestamp := now.UnixMilli()
	for _, application := range []struct{ id, key, redirects string }{
		{id: "application-admin", key: "identity-admin", redirects: `["https://admin.example/callback"]`},
		{id: "application-runtime", key: "orders-runtime", redirects: `[]`},
	} {
		if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_applications
			(application_id, tenant_id, application_key, redirect_urls_json, status, created_at, updated_at)
			VALUES (?, 'tenant-a', ?, ?, 'active', ?, ?)`, application.id, application.key, application.redirects, timestamp, timestamp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_workflow_workload_bindings
		(tenant_id, application_key, subject_id, workflow_key, definition_version_id, definition_version, role_key, action_keys_json, release_id, release_digest, source_kind, source_id, status, created_at, updated_at)
		VALUES ('tenant-a', 'orders-runtime', 'workflow:customer_sync', 'customer_sync', 'workflow-version-1', 1, 'project_viewer', '["customer.read"]', 'workflow-release:release-1', 'release-1', 'deployment_control_plane', 'orders-runtime', 'active', ?, ?)`, timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	for _, permission := range []struct {
		id, key, action, status string
		enabled                 bool
	}{
		{id: "permission-read", key: "customer.read", action: "read", status: "active", enabled: true},
		{id: "permission-export", key: "customer.export", action: "export", status: "active", enabled: false},
	} {
		if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_permissions
			(permission_key, module_key, group_key, resource_key, operation_key, label, description, category, source_kind, source_owner, grant_mode, scope_kind, object_key, default_locale, i18n_json, definition_status, enabled, definition_hash, source_snapshot_hash, created_at, updated_at)
			VALUES (?, 'crm', 'customer', 'customer', ?, ?, '', 'CRM', 'object_default', 'application:orders-runtime', 'direct', 'record', 'customer', 'en', '{"en":{"module_label":"CRM","group_label":"Customers","resource_label":"Customers","operation_label":"Action","label":"Customer action"}}', ?, ?, ?, ?, ?, ?)`,
			permission.key, permission.action, permission.key, permission.status, permission.enabled, strings.Repeat("a", 64), strings.Repeat("b", 64), timestamp, timestamp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_users
		(user_id, tenant_id, name, given_name, middle_name, family_name, name_prefix, name_suffix, native_name, name_locale, email, phone, account_type, locale, timezone, status, version, created_at, updated_at)
        VALUES (?, ?, ?, '', '', '', '', '', '', '', ?, '', 'human', '', '', 'active', 1, ?, ?)`,
		"user-1", "tenant-a", "User One", "user@example.com", timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_subjects
		(subject_id, login_name, login_name_key, status, version, created_at, updated_at)
		VALUES (?, ?, ?, 'active', 1, ?, ?)`, "user-1", "user@example.com", "user@example.com", timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_tenant_memberships
		(subject_id, tenant_id, user_id, status, created_at, updated_at)
		VALUES (?, ?, ?, 'active', ?, ?)`, "user-1", "tenant-a", "user-1", timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_roles
		(role_id, tenant_id, scope_type, source_owner, role_key, label, description, definition_json, status, created_at, updated_at)
		VALUES (?, ?, 'tenant', ?, ?, ?, '', ?, 'active', ?, ?)`, "role-1", "tenant-a", "tenant:tenant-a", "reader", "Reader", `{"key":"reader","name":"Reader"}`, timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_user_role_assignments
		(tenant_id, user_id, role_id, binding_key, profile_id, source, status, valid_from, valid_until, granted_by, grant_reason, revoked_by, revoked_at, revoke_reason, expires_at, created_at, updated_at)
		VALUES (?, ?, ?, NULL, NULL, 'manual', 'active', 0, 0, 'admin', '', NULL, 0, NULL, 0, ?, ?)`,
		"tenant-a", "user-1", "role-1", timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_credentials
		(subject_id, password_hash, password_updated_at, failed_login_count, locked_until, last_login_at, must_change_password, created_at, updated_at)
		VALUES (?, ?, ?, 0, 0, 0, 0, ?, ?)`, "user-1", "password_hash", timestamp, timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_auth_refresh_tokens
		(tenant_id, user_id, session_id, audience, active_role, token_hash, expires_at, revoked_at, replaced_by_hash, last_used_at, created_at, updated_at)
		VALUES (?, ?, ?, 'runtime', 'engineer', ?, ?, 0, NULL, 0, ?, ?)`,
		"tenant-a", "user-1", "session-1", "refresh-token-secret", now.Add(time.Hour).UnixMilli(), timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
	providerConfiguration := `{"provider_key":"oidc","tenant_id":"tenant-a","type":"oidc","issuer":"https://issuer.example","client_id":"client-a","auto_create_users":false}`
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_auth_provider_credentials
        (tenant_id, provider_key, configuration_json, secret_envelope, updated_by, created_at, updated_at)
        VALUES (?, 'oidc', ?, 'provider-secret-envelope', 'admin', ?, ?)`, "tenant-a", providerConfiguration, timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
}

func seedTargetProvider(t *testing.T, store *database.IdentityStore, now time.Time) {
	t.Helper()
	timestamp := now.UnixMilli()
	providerConfiguration := `{"provider_key":"oidc","tenant_id":"tenant-a","type":"oidc","issuer":"https://issuer.example","client_id":"saas-client","auto_create_users":false}`
	if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO _identity_auth_provider_credentials
        (tenant_id, provider_key, configuration_json, secret_envelope, updated_by, created_at, updated_at)
        VALUES (?, 'oidc', ?, 'target-provider-secret-envelope', 'operator', ?, ?)`, "tenant-a", providerConfiguration, timestamp, timestamp); err != nil {
		t.Fatal(err)
	}
}
