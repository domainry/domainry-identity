package service

import (
	"testing"

	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func TestIdentityListAssignableRolesUsesExactScopedTargetReads(t *testing.T) {
	repository, service := identityRolesFixture()
	owner := identitymodel.Principal{
		Known:  true,
		UserID: "user-1",
		Role: identitymodel.RoleSchema{Permissions: identityTestScopedRolePermissions(
			identitymodel.IdentityDataScopeOwner,
			identitycontract.IdentityUserRoleAssignmentsAssignableRolesPermission,
		)},
	}

	roles, err := service.ListAssignableRoles(t.Context(), "user-1", owner)
	if err != nil || len(roles) == 0 {
		t.Fatalf("owner assignable roles=%#v err=%v", roles, err)
	}
	if repository.listAssignmentsCalls != 0 || repository.listScopedAssignmentsCalls != 1 || repository.lastScopedAssignmentUserID != "user-1" {
		t.Fatalf("assignable-role lookup escaped scoped target read: unscoped=%d scoped=%d target=%q", repository.listAssignmentsCalls, repository.listScopedAssignmentsCalls, repository.lastScopedAssignmentUserID)
	}

	outsider := owner
	outsider.UserID = "other-user"
	roles, err = service.ListAssignableRoles(t.Context(), "user-1", outsider)
	if err != nil || len(roles) != 0 {
		t.Fatalf("out-of-scope assignable roles=%#v err=%v", roles, err)
	}
	if repository.listScopedAssignmentsCalls != 1 {
		t.Fatalf("out-of-scope target reached assignment lookup: scoped=%d", repository.listScopedAssignmentsCalls)
	}
}

func TestRoleDisabledAfterPublicationCannotBeGranted(t *testing.T) {
	repo, svc := identityRolesFixture()
	ctx := t.Context()
	target := "user-1"
	role := &repo.roles[0]
	role.Definition = identitymodel.RoleSchema{Key: role.Key, Audience: identitymodel.IdentityRoleAudienceUser, AssignmentMode: identitymodel.IdentityRoleAssignmentManual}
	req := identitymodel.IdentityRoleRequest{UserID: target, RoleIDs: []string{role.RoleID}}
	pending, err := svc.CreateRoleRequest(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	actor := identitymodel.Principal{Known: true, UserID: target, Role: identitymodel.RoleSchema{Permissions: identityTestScopedRolePermissions(identitymodel.IdentityDataScopeOwner, identitycontract.IdentityUserRoleAssignmentsAssignableRolesPermission)}}
	listed := func() bool {
		t.Helper()
		roles, err := svc.ListAssignableRoles(ctx, target, actor)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range roles {
			if r.RoleID == role.RoleID {
				return true
			}
		}
		return false
	}
	if !listed() {
		t.Fatal("active role missing")
	}
	role.Status = identitymodel.IdentityStatusDisabled
	if listed() {
		t.Fatal("disabled role still assignable")
	}
	if err := svc.AssignUserRole(ctx, identitymodel.IdentityUserRoleAssignment{UserID: target, RoleID: role.RoleID}); err == nil {
		t.Fatal("disabled manual grant accepted")
	}
	if _, err := svc.CreateRoleRequest(ctx, req); err == nil {
		t.Fatal("disabled role still requestable")
	}
	if _, err := svc.ApproveRoleRequest(ctx, pending.RoleRequestID, "reviewer", "approve"); err == nil {
		t.Fatal("stale approval accepted")
	}
	if len(repo.assignments) != 0 {
		t.Fatal("unexpected role written")
	}
}
