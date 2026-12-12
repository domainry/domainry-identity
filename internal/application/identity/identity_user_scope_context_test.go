package identity

import (
	"testing"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/requestcontext"
	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func TestIdentityUserScopeContextUsesDedicatedActionAndDesiredScope(t *testing.T) {
	orgA := "org-a"
	repository := &identityScopedRepository{
		organizationUnits: []identitymodel.IdentityOrganizationUnit{
			{OrganizationUnitID: "org-a", Name: "A", Code: "A", NodeType: "company", Path: "/org-a", Status: identitymodel.IdentityStatusActive},
			{OrganizationUnitID: "org-a-child", Name: "A child", Code: "A-CHILD", NodeType: "department", ParentID: &orgA, Path: "/org-a/org-a-child", Status: identitymodel.IdentityStatusActive},
			{OrganizationUnitID: "org-b", Name: "B", Code: "B", NodeType: "company", Path: "/org-b", Status: identitymodel.IdentityStatusActive},
		},
		users: []identitymodel.IdentityUser{
			{UserID: "actor", Name: "Actor", Email: "actor@example.com", OrgID: "org-a", ReportingPath: "/actor", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
			{UserID: "target", Name: "Target", Email: "target@example.com", OrgID: "org-a", ReportingPath: "/target", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
			{UserID: "manager", Name: "Manager", Email: "manager@example.com", OrgID: "org-a-child", ReportingPath: "/manager", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
			{UserID: "report", Name: "Report", Email: "report@example.com", OrgID: "org-a", ManagerUserID: "target", ReportingPath: "/target/report", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
		},
	}
	service := NewIdentityApplicationService(repository, nil)
	ctx := requestcontext.WithTenantID(t.Context(), "tenant-a")
	actor := identitymodel.Principal{
		Known: true, TenantID: "tenant-a", UserID: "actor", OrgID: "org-a", OrgScopeIDs: []string{"org-a", "org-a-child"},
		Role: identitymodel.RoleSchema{Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeOrgChild, identitycontract.IdentityUsersScopeContextImpactPermission, identitycontract.IdentityUsersScopeContextUpdatePermission)},
	}

	ordinaryUpdate := repository.users[1]
	ordinaryUpdate.OrgID = "org-a-child"
	ordinaryActor := actor
	ordinaryActor.Role.Permissions = identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, identitycontract.IdentityUsersUpdatePermission)
	if err := service.UpdateUserWithinDataScope(ctx, ordinaryUpdate, ordinaryActor, identitycontract.IdentityUsersUpdatePermission); apperror.CodeOf(err) != "backend.identity.user_scope_context_dedicated_action_required" {
		t.Fatalf("ordinary update scope change error=%v", err)
	}

	input := identitymodel.IdentityUserScopeContextInput{OrgID: "org-a-child", SupportOrgID: "org-a-child", ManagerUserID: "manager"}
	impact, err := service.PreviewUserScopeContextWithinDataScope(ctx, "target", input, actor, identitycontract.IdentityUsersScopeContextImpactPermission)
	if err != nil {
		t.Fatal(err)
	}
	if !impact.ScopeRevisionWillChange || !impact.SessionsRequireReauthorization || impact.AffectedReportingUserCount != 1 || impact.Proposed.OrgID != "org-a-child" {
		t.Fatalf("scope impact=%#v", impact)
	}
	if err := service.UpdateUserScopeContextWithinDataScope(ctx, "target", input, actor, identitycontract.IdentityUsersScopeContextUpdatePermission); err != nil {
		t.Fatal(err)
	}
	if repository.users[1].OrgID != "org-a-child" || repository.users[1].SupportOrgID != "org-a-child" || repository.users[1].ManagerUserID != "manager" {
		t.Fatalf("updated target=%#v", repository.users[1])
	}

	if err := service.UpdateUserScopeContextWithinDataScope(ctx, "target", identitymodel.IdentityUserScopeContextInput{OrgID: "org-b"}, actor, identitycontract.IdentityUsersScopeContextUpdatePermission); apperror.CodeOf(err) != "backend.identity.data_scope_denied" {
		t.Fatalf("out-of-scope move error=%v", err)
	}
}

func TestIdentityUserScopeContextRejectsOwnerSelfEscalation(t *testing.T) {
	repository := &identityScopedRepository{
		organizationUnits: []identitymodel.IdentityOrganizationUnit{{OrganizationUnitID: "org-b", Name: "B", Code: "B", NodeType: "company", Path: "/org-b", Status: identitymodel.IdentityStatusActive}},
		users:             []identitymodel.IdentityUser{{UserID: "actor", Name: "Actor", Email: "actor@example.com", OrgID: "org-a", ReportingPath: "/actor", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1}},
	}
	service := NewIdentityApplicationService(repository, nil)
	actor := identitymodel.Principal{
		Known: true, TenantID: "tenant-a", UserID: "actor", OrgID: "org-a",
		Role: identitymodel.RoleSchema{Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeOwner, identitycontract.IdentityUsersScopeContextUpdatePermission)},
	}
	err := service.UpdateUserScopeContextWithinDataScope(
		requestcontext.WithTenantID(t.Context(), "tenant-a"), "actor", identitymodel.IdentityUserScopeContextInput{OrgID: "org-b"}, actor, identitycontract.IdentityUsersScopeContextUpdatePermission,
	)
	if apperror.CodeOf(err) != "backend.identity.data_scope_denied" {
		t.Fatalf("owner self escalation error=%v", err)
	}
}

func TestIdentityUserScopeContextImpactRejectsOutOfScopeReportingDescendants(t *testing.T) {
	repository := &identityScopedRepository{
		organizationUnits: []identitymodel.IdentityOrganizationUnit{
			{OrganizationUnitID: "org-a", Name: "A", Code: "A", NodeType: "company", Path: "/org-a", Status: identitymodel.IdentityStatusActive},
			{OrganizationUnitID: "org-b", Name: "B", Code: "B", NodeType: "company", Path: "/org-b", Status: identitymodel.IdentityStatusActive},
		},
		users: []identitymodel.IdentityUser{
			{UserID: "actor", Name: "Actor", Email: "actor@example.com", OrgID: "org-a", ReportingPath: "/actor", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
			{UserID: "target", Name: "Target", Email: "target@example.com", OrgID: "org-a", ReportingPath: "/target", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
			{UserID: "manager", Name: "Manager", Email: "manager@example.com", OrgID: "org-a", ReportingPath: "/manager", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
			{UserID: "hidden-report", Name: "Hidden", Email: "hidden@example.com", OrgID: "org-b", ManagerUserID: "target", ReportingPath: "/target/hidden-report", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
		},
	}
	service := NewIdentityApplicationService(repository, nil)
	actor := identitymodel.Principal{
		Known: true, TenantID: "tenant-a", UserID: "actor", OrgID: "org-a", OrgScopeIDs: []string{"org-a"},
		Role: identitymodel.RoleSchema{Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeOrgChild, identitycontract.IdentityUsersScopeContextImpactPermission)},
	}
	_, err := service.PreviewUserScopeContextWithinDataScope(
		requestcontext.WithTenantID(t.Context(), "tenant-a"), "target",
		identitymodel.IdentityUserScopeContextInput{OrgID: "org-a", ManagerUserID: "manager"}, actor, identitycontract.IdentityUsersScopeContextImpactPermission,
	)
	if apperror.CodeOf(err) != "backend.identity.data_scope_denied" {
		t.Fatalf("out-of-scope reporting descendant impact error=%v", err)
	}
}
