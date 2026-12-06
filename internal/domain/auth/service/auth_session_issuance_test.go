package service

import (
	"errors"
	"testing"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func TestSessionIssuance(t *testing.T) {
	fault := errors.New("session issuance fault")
	user := activeExternalIdentityUser("user", "user@example.com")

	t.Run("role lookup failure", func(t *testing.T) {
		auth, identityRepository, _ := newFaultAuthDomainService()
		identityRepository.listAssignmentsErr = fault
		_, err := auth.issueSession(t.Context(), "tenant-primary", user)
		assertExternalAuthFault(t, err, fault)
	})

	t.Run("reconciles profile roles before role lookup", func(t *testing.T) {
		auth, identityRepository, _ := newFaultAuthDomainService()
		identityRepository.reconcileErr = fault
		_, err := auth.issueSession(t.Context(), "tenant-primary", user)
		assertExternalAuthFault(t, err, fault)
		if identityRepository.reconcileCalls.Load() != 1 {
			t.Fatalf("reconcile calls=%d", identityRepository.reconcileCalls.Load())
		}
	})

	t.Run("refresh token write failure", func(t *testing.T) {
		auth, identityRepository, authRepository := newFaultAuthDomainService()
		identityRepository.users = []identitymodel.IdentityUser{user}
		identityRepository.roleAssignments = []identitymodel.IdentityUserRoleAssignment{{UserID: user.UserID, RoleID: "role-sales"}}
		authRepository.createRefreshTokenErr = fault
		_, err := auth.issueSession(t.Context(), "tenant-primary", user)
		assertExternalAuthFault(t, err, fault)
	})

	t.Run("role authorization lookup failure", func(t *testing.T) {
		auth, identityRepository, _ := newFaultAuthDomainService()
		identityRepository.roleAssignments = []identitymodel.IdentityUserRoleAssignment{{UserID: user.UserID, RoleID: "role-sales"}}
		auth.authorization = &faultSessionAuthorization{principalErr: fault}
		_, err := auth.issueSession(t.Context(), "tenant-primary", user)
		assertExternalAuthFault(t, err, fault)
	})

	t.Run("role resolver cannot substitute another role", func(t *testing.T) {
		auth, identityRepository, _ := newFaultAuthDomainService()
		identityRepository.roleAssignments = []identitymodel.IdentityUserRoleAssignment{{UserID: user.UserID, RoleID: "role-sales"}}
		auth.authorization = &faultSessionAuthorization{principal: identitymodel.Principal{
			UserID: user.UserID, Known: true, AuthorizationRevision: "current-revision",
			Role: identitymodel.RoleSchema{Key: "admin", Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, "identity.roles.list")},
		}}
		if _, err := auth.issueSession(t.Context(), "tenant-primary", user); err == nil {
			t.Fatal("role resolver substituted a different role")
		}
	})

	t.Run("success with active roles", func(t *testing.T) {
		auth, identityRepository, authRepository := newFaultAuthDomainService()
		identityRepository.roleAssignments = []identitymodel.IdentityUserRoleAssignment{{UserID: user.UserID, RoleID: "role-sales"}}
		auth.authorization = &faultSessionAuthorization{
			principal: identitymodel.Principal{
				UserID: user.UserID, Known: true, AuthorizationRevision: "current-revision",
				Role: identitymodel.RoleSchema{Key: "sales", Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, "runtime.operations.list_operations", "identity.users.list")},
			},
		}
		authRepository.credentials = map[string]identitymodel.IdentityCredential{
			user.UserID: {UserID: user.UserID, MustChangePassword: true},
		}
		session, err := auth.issueSession(t.Context(), "tenant-primary", user)
		if err != nil {
			t.Fatalf("issue session: %v", err)
		}
		if session.AccessToken == "" || session.RefreshToken == "" || session.DefaultRole != "sales" || session.ActiveRole != "sales" || !session.MustChangePassword ||
			len(session.Permissions) != 2 || len(authRepository.refreshTokens) != 1 {
			t.Fatalf("unexpected issued session: %#v", session)
		}
	})
}
