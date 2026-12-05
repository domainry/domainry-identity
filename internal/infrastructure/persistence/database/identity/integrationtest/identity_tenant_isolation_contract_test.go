package identity_test

import (
	"errors"
	"path/filepath"
	"testing"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identityrepository "github.com/domainry/domainry-identity/internal/domain/identity/repository"
	persistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestIdentityStoreTenantIsolationContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		assertIdentityRepositoryTenantIsolation(t, identitypersistence.NewMemoryIdentityStore())
	})
	t.Run("sql", func(t *testing.T) {
		store, err := persistence.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "identity-tenant.db")})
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
		assertIdentityRepositoryTenantIsolation(t, repository)
	})
}

type identityTenantRepository interface {
	identityrepository.IdentityRepository
}

func assertIdentityRepositoryTenantIsolation(t *testing.T, repository identityTenantRepository) {
	t.Helper()
	ctx := t.Context()
	const tenantA, tenantB = "tenant-a", "tenant-b"
	organizationUnitA := identitymodel.IdentityOrganizationUnit{OrganizationUnitID: "organization-unit-a", Code: "A", Name: "Organization Unit A", NodeType: identitymodel.IdentityOrganizationUnitType("team"), Path: "/organization-unit-a"}
	organizationUnitB := identitymodel.IdentityOrganizationUnit{OrganizationUnitID: "organization-unit-b", Code: "B", Name: "Organization Unit B", NodeType: identitymodel.IdentityOrganizationUnitType("store"), Path: "/organization-unit-b"}
	userA := identitymodel.IdentityUser{UserID: "user-a", Name: "User A", Email: "a@example.com", OrgID: organizationUnitA.OrganizationUnitID, WorkerNo: "A-001", WorkerType: identitymodel.IdentityWorkerEmployee, WorkStatus: identitymodel.IdentityWorkActive}
	userB := identitymodel.IdentityUser{UserID: "user-b", Name: "User B", Email: "b@example.com", OrgID: organizationUnitB.OrganizationUnitID, WorkerNo: "B-001", WorkerType: identitymodel.IdentityWorkerEmployee, WorkStatus: identitymodel.IdentityWorkActive}
	roleA := identitymodel.IdentityRole{RoleID: "role-a", Key: "role-a", Label: "Role A"}
	roleB := identitymodel.IdentityRole{RoleID: "role-b", Key: "role-b", Label: "Role B"}
	menuA := identitymodel.IdentityMenu{MenuID: "menu-a", SourceOwner: "application:test", Key: "menu-a", Label: "Menu A"}
	menuB := identitymodel.IdentityMenu{MenuID: "menu-b", SourceOwner: "application:test", Key: "menu-b", Label: "Menu B"}

	for _, seed := range []func() error{
		func() error { return repository.UpsertIdentityOrganizationUnit(ctx, tenantA, organizationUnitA) },
		func() error { return repository.UpsertIdentityOrganizationUnit(ctx, tenantB, organizationUnitB) },
		func() error { return repository.UpsertIdentityUser(ctx, tenantA, userA) },
		func() error { return repository.UpsertIdentityUser(ctx, tenantB, userB) },
		func() error { return repository.UpsertIdentityRole(ctx, tenantA, roleA) },
		func() error { return repository.UpsertIdentityRole(ctx, tenantB, roleB) },
		func() error {
			return repository.AssignIdentityUserRole(ctx, tenantA, identitymodel.IdentityUserRoleAssignment{UserID: userA.UserID, RoleID: roleA.RoleID})
		},
		func() error {
			return repository.AssignIdentityUserRole(ctx, tenantB, identitymodel.IdentityUserRoleAssignment{UserID: userB.UserID, RoleID: roleB.RoleID})
		},
		func() error { return repository.UpsertIdentityMenu(ctx, tenantA, menuA) },
		func() error { return repository.UpsertIdentityMenu(ctx, tenantB, menuB) },
		func() error {
			return repository.SetIdentityRoleMenus(ctx, tenantA, roleA.RoleID, []string{menuA.MenuID})
		},
		func() error {
			return repository.SetIdentityRoleMenus(ctx, tenantB, roleB.RoleID, []string{menuB.MenuID})
		},
	} {
		if err := seed(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := repository.CreateIdentityRoleRequest(ctx, tenantA, identitymodel.IdentityRoleRequest{RoleRequestID: "request-a", UserID: userA.UserID, RoleIDs: []string{roleA.RoleID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.CreateIdentityRoleRequest(ctx, tenantB, identitymodel.IdentityRoleRequest{RoleRequestID: "request-b", UserID: userB.UserID, RoleIDs: []string{roleB.RoleID}}); err != nil {
		t.Fatal(err)
	}

	organizationUnits, _ := repository.ListIdentityOrganizationUnits(ctx, tenantA)
	users, _ := repository.ListIdentityUsers(ctx, tenantA)
	roles, _ := repository.ListIdentityRoles(ctx, tenantA)
	assignments, _ := repository.ListIdentityUserRoleAssignments(ctx, tenantA, "")
	menus, _ := repository.ListIdentityMenus(ctx, tenantA)
	roleMenus, _ := repository.ListIdentityRoleMenuAssignments(ctx, tenantA, roleA.RoleID)
	requests, _ := repository.ListIdentityRoleRequests(ctx, tenantA, "", "")
	if len(organizationUnits) != 1 || organizationUnits[0].OrganizationUnitID != organizationUnitA.OrganizationUnitID ||
		len(users) != 1 || users[0].UserID != userA.UserID ||
		len(roles) != 1 || roles[0].RoleID != roleA.RoleID ||
		len(assignments) != 1 || assignments[0].UserID != userA.UserID ||
		len(menus) != 2 || menus[0].MenuID != menuA.MenuID || menus[1].MenuID != menuB.MenuID ||
		len(roleMenus) != 1 || roleMenus[0].MenuID != menuA.MenuID ||
		len(requests) != 1 || requests[0].RoleRequestID != "request-a" {
		t.Fatalf("tenant A leaked or lost data: organizationUnits=%#v users=%#v roles=%#v assignments=%#v menus=%#v roleMenus=%#v requests=%#v", organizationUnits, users, roles, assignments, menus, roleMenus, requests)
	}
	if _, found, err := repository.GetIdentityUser(ctx, tenantB, userA.UserID); err != nil || found {
		t.Fatalf("tenant B read tenant A user: found=%v err=%v", found, err)
	}
	_ = repository.SetIdentityUserStatus(ctx, tenantB, userA.UserID, identitymodel.IdentityStatusDisabled)
	storedA, found, err := repository.GetIdentityUser(ctx, tenantA, userA.UserID)
	if err != nil || !found || storedA.Status != identitymodel.IdentityStatusActive {
		t.Fatalf("cross-tenant status mutation changed A: user=%#v found=%v err=%v", storedA, found, err)
	}

	assertIdentityRepositoryRejectsMissingTenant(t, repository)
}

func assertIdentityRepositoryRejectsMissingTenant(t *testing.T, repository identityTenantRepository) {
	t.Helper()
	ctx := t.Context()
	role := identitymodel.IdentityRole{RoleID: "missing-role"}
	operations := []func() error{
		func() error { _, err := repository.ListIdentityOrganizationUnits(ctx, ""); return err },
		func() error {
			return repository.UpsertIdentityOrganizationUnit(ctx, "", identitymodel.IdentityOrganizationUnit{OrganizationUnitID: "missing"})
		},
		func() error { _, err := repository.ListIdentityUsers(ctx, ""); return err },
		func() error { _, _, err := repository.GetIdentityUser(ctx, "", "user"); return err },
		func() error {
			return repository.UpsertIdentityUser(ctx, "", identitymodel.IdentityUser{UserID: "user"})
		},
		func() error { return repository.UpsertIdentityUsersAtomically(ctx, "", nil) },
		func() error { return repository.RemoveIdentityUser(ctx, "", "user") },
		func() error {
			return repository.SetIdentityUserStatus(ctx, "", "user", identitymodel.IdentityStatusDisabled)
		},
		func() error { return repository.UpsertIdentityRole(ctx, "", role) },
		func() error { return repository.RemoveIdentityRole(ctx, "", role.RoleID) },
		func() error {
			return repository.AssignIdentityUserRole(ctx, "", identitymodel.IdentityUserRoleAssignment{UserID: "user", RoleID: role.RoleID})
		},
		func() error { return repository.RemoveIdentityUserRole(ctx, "", "user", role.RoleID) },
		func() error { _, err := repository.ListIdentityUserRoleAssignments(ctx, "", "user"); return err },
		func() error {
			_, err := repository.CreateIdentityRoleRequest(ctx, "", identitymodel.IdentityRoleRequest{RoleRequestID: "request"})
			return err
		},
		func() error { _, err := repository.ListIdentityRoleRequests(ctx, "", "", ""); return err },
		func() error {
			return repository.UpdateIdentityRoleRequest(ctx, "", identitymodel.IdentityRoleRequest{RoleRequestID: "request"})
		},
	}
	for index, operation := range operations {
		if err := operation(); !errors.Is(err, identitymodel.ErrTenantIDRequired) {
			t.Fatalf("missing tenant operation %d error=%v", index, err)
		}
	}
}
