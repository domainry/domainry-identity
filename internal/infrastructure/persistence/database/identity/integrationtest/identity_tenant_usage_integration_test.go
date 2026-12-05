package identity_test

import (
	"fmt"
	"path/filepath"
	"testing"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	. "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestTenantIdentityUsageStoreGroupsOnlyBoundedIdentityAccountDimensions(t *testing.T) {
	store, err := OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "tenant-usage.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	repository, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	users := []struct {
		tenantID    string
		id          string
		accountType identitymodel.IdentityAccountType
		status      identitymodel.IdentityStatus
	}{
		{"tenant-a", "a-human-active-1", identitymodel.IdentityAccountHuman, identitymodel.IdentityStatusActive},
		{"tenant-a", "a-human-active-2", identitymodel.IdentityAccountHuman, identitymodel.IdentityStatusActive},
		{"tenant-a", "a-human-disabled", identitymodel.IdentityAccountHuman, identitymodel.IdentityStatusDisabled},
		{"tenant-a", "a-human-deleted", identitymodel.IdentityAccountHuman, identitymodel.IdentityStatusDeleted},
		{"tenant-a", "a-service-active", identitymodel.IdentityAccountService, identitymodel.IdentityStatusActive},
		{"tenant-a", "a-service-disabled", identitymodel.IdentityAccountService, identitymodel.IdentityStatusDisabled},
		{"tenant-a", "a-automation-deleted", identitymodel.IdentityAccountAutomation, identitymodel.IdentityStatusDeleted},
		{"tenant-b", "b-automation-active", identitymodel.IdentityAccountAutomation, identitymodel.IdentityStatusActive},
		{"tenant-b", "b-human-active", identitymodel.IdentityAccountHuman, identitymodel.IdentityStatusActive},
		{"tenant-inactive", "inactive-human", identitymodel.IdentityAccountHuman, identitymodel.IdentityStatusActive},
	}
	for _, record := range users {
		if err := repository.UpsertIdentityUser(t.Context(), record.tenantID, identitymodel.IdentityUser{
			UserID: record.id, Name: record.id, Email: record.id + "@example.test", AccountType: record.accountType,
			Status: record.status, Version: 1, ReportingPath: "/" + record.id,
		}); err != nil {
			t.Fatalf("insert %s: %v", record.id, err)
		}
	}
	assignments := []struct {
		tenantID string
		userID   string
		roleID   string
		status   string
	}{
		{"tenant-a", "a-human-active-1", "role-admin", "active"},
		{"tenant-a", "a-human-active-1", "role-staff", "active"},
		{"tenant-a", "a-human-active-2", "role-revoked", "revoked"},
		{"tenant-a", "a-human-disabled", "role-disabled-user", "active"},
		{"tenant-a", "a-human-deleted", "role-deleted-user", "active"},
		{"tenant-a", "a-service-active", "role-service", "active"},
		{"tenant-b", "b-human-active", "role-viewer", "active"},
		{"tenant-b", "b-automation-active", "role-automation", "active"},
		{"tenant-inactive", "inactive-human", "role-outside", "active"},
	}
	for _, assignment := range assignments {
		if err := repository.AssignIdentityUserRole(t.Context(), assignment.tenantID, identitymodel.IdentityUserRoleAssignment{
			UserID: assignment.userID, RoleID: assignment.roleID, Status: assignment.status,
		}); err != nil {
			t.Fatalf("assign %s/%s: %v", assignment.userID, assignment.roleID, err)
		}
	}

	// This foreign application table intentionally contains unrelated people.
	// It is test fixture setup, not Identity persistence; the usage repository
	// must neither read it nor infer an account count from it.
	if _, err := store.DB().ExecContext(t.Context(), `CREATE TABLE employee_profile (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT NOT NULL, employee_profile_id TEXT NOT NULL UNIQUE, name TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 7; index++ {
		if _, err := store.DB().ExecContext(t.Context(), `INSERT INTO employee_profile (tenant_id, employee_profile_id, name) VALUES (?, ?, ?)`, "tenant-a", fmt.Sprintf("employee-%d", index), "Unrelated Employee"); err != nil {
			t.Fatal(err)
		}
	}

	groups, err := repository.CountIdentityTenantUsage(t.Context(), []string{"tenant-a", "tenant-b"})
	if err != nil {
		t.Fatal(err)
	}
	actual := make(map[string]int64, len(groups))
	for _, group := range groups {
		actual[group.TenantID+"/"+string(group.AccountType)+"/"+string(group.Status)] = group.Count
	}
	expected := map[string]int64{
		"tenant-a/human/active":       2,
		"tenant-a/human/disabled":     1,
		"tenant-a/human/deleted":      1,
		"tenant-a/service/active":     1,
		"tenant-a/service/disabled":   1,
		"tenant-a/automation/deleted": 1,
		"tenant-b/automation/active":  1,
		"tenant-b/human/active":       1,
	}
	if len(actual) != len(expected) {
		t.Fatalf("groups=%v want=%v", actual, expected)
	}
	for key, count := range expected {
		if actual[key] != count {
			t.Fatalf("group %s=%d want=%d; all=%v", key, actual[key], count, actual)
		}
	}
	for key := range actual {
		if key == "tenant-inactive/human/active" {
			t.Fatalf("unselected Tenant leaked into aggregate: %v", actual)
		}
	}
	activeRoleCounts, err := repository.CountIdentityTenantActiveHumanAccountsWithActiveRole(t.Context(), []string{"tenant-a", "tenant-b"})
	if err != nil {
		t.Fatal(err)
	}
	actualActiveRoles := make(map[string]int64, len(activeRoleCounts))
	for _, count := range activeRoleCounts {
		actualActiveRoles[count.TenantID] = count.Count
	}
	if len(actualActiveRoles) != 2 || actualActiveRoles["tenant-a"] != 1 || actualActiveRoles["tenant-b"] != 1 {
		t.Fatalf("distinct active human role counts=%v want tenant-a=1 tenant-b=1", actualActiveRoles)
	}

	for _, indexName := range []string{"idx_identity_users_tenant_active_role_usage", "idx_identity_user_roles_tenant_active_usage"} {
		var found int
		if err := store.DB().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, indexName).Scan(&found); err != nil || found != 1 {
			t.Fatalf("supporting index %q found=%d err=%v", indexName, found, err)
		}
	}
}

func TestTenantIdentityUsageStoreEnforcesHardLimitAndUniqueTenantSet(t *testing.T) {
	store, err := OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "tenant-usage-limits.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal(err)
	}
	repository, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		t.Fatal(err)
	}
	tooMany := make([]string, 101)
	for index := range tooMany {
		tooMany[index] = fmt.Sprintf("tenant-%03d", index)
	}
	if _, err := repository.CountIdentityTenantUsage(t.Context(), tooMany); err == nil {
		t.Fatal("aggregate accepted more than the hard Tenant page limit")
	}
	if _, err := repository.CountIdentityTenantUsage(t.Context(), []string{"tenant-a", "tenant-a"}); err == nil {
		t.Fatal("aggregate accepted a duplicate Tenant scope")
	}
	if _, err := repository.CountIdentityTenantActiveHumanAccountsWithActiveRole(t.Context(), tooMany); err == nil {
		t.Fatal("active human role aggregate accepted more than the hard Tenant page limit")
	}
	if _, err := repository.CountIdentityTenantActiveHumanAccountsWithActiveRole(t.Context(), []string{"tenant-a", "tenant-a"}); err == nil {
		t.Fatal("active human role aggregate accepted a duplicate Tenant scope")
	}
}
