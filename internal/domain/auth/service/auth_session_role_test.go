package service

import (
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func TestSwitchSessionRoleRotatesTheLogicalSession(t *testing.T) {
	auth, _, repository, accessToken := roleSwitchFixture(t)

	session, err := auth.SwitchSessionRoleForApplication(t.Context(), "tenant-primary", accessToken, "refresh-token", "orders-runtime", "admin")
	if err != nil {
		t.Fatalf("switch session role: %v", err)
	}
	if session.SessionID == "session" || session.ActiveRole != "admin" || session.DefaultRole != "sales" || session.RefreshToken == "refresh-token" {
		t.Fatalf("unexpected switched session: %#v", session)
	}
	if len(session.Permissions) != 1 || session.Permissions[0] != "identity.roles.list" {
		t.Fatalf("switched permissions are not role bounded: %#v", session.Permissions)
	}
	claims, err := auth.VerifyAccessToken(t.Context(), session.AccessToken)
	if err != nil || claims.SessionID != session.SessionID || claims.ActiveRole != "admin" || claims.Audience != "orders-runtime" {
		t.Fatalf("verify switched access token: claims=%#v err=%v", claims, err)
	}
	if _, err := auth.VerifyAccessToken(t.Context(), accessToken); apperror.CodeOf(err) != "auth.session_revoked" {
		t.Fatalf("previous role token remained active: %v", err)
	}
	if len(repository.refreshTokens) != 2 || repository.refreshTokens[0].RevokedAt == "" || repository.refreshTokens[0].ReplacedByHash == "" {
		t.Fatalf("role switch did not atomically rotate refresh state: %#v", repository.refreshTokens)
	}
	replacement := repository.refreshTokens[1]
	if replacement.SessionID != session.SessionID || replacement.ActiveRole != "admin" || replacement.Audience != "orders-runtime" || replacement.RevokedAt != "" {
		t.Fatalf("unexpected replacement refresh state: %#v", replacement)
	}
}

func TestSwitchSessionRoleRejectsUnassignedRoleWithoutMutation(t *testing.T) {
	auth, _, repository, accessToken := roleSwitchFixture(t)

	if _, err := auth.SwitchSessionRoleForApplication(t.Context(), "tenant-primary", accessToken, "refresh-token", "orders-runtime", "customer"); apperror.CodeOf(err) != "identity.session_role_unavailable" {
		t.Fatalf("unassigned role error=%v", err)
	}
	if len(repository.refreshTokens) != 1 || repository.refreshTokens[0].RevokedAt != "" || len(repository.revokedRefreshTokens) != 0 {
		t.Fatalf("rejected role switch mutated refresh state: %#v", repository.refreshTokens)
	}
}

func TestSwitchSessionRoleRejectsMismatchedCredentialsWithoutMutation(t *testing.T) {
	auth, _, repository, _ := roleSwitchFixture(t)
	repository.refreshTokens = append(repository.refreshTokens, identitymodel.AuthRefreshToken{
		UserID: "user", SessionID: "another-session", Audience: "orders-runtime", ActiveRole: "sales",
		TokenHash: "another-token-hash", ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339),
	})
	accessToken := mustSignClaims(t, auth, authmodel.AuthClaims{
		Audience: "orders-runtime", Subject: "user", TenantID: "tenant-primary",
		SessionID: "another-session", ActiveRole: "sales", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})

	if _, err := auth.SwitchSessionRoleForApplication(t.Context(), "tenant-primary", accessToken, "refresh-token", "orders-runtime", "admin"); apperror.CodeOf(err) != "identity.session_credential_mismatch" {
		t.Fatalf("mismatched session credentials error=%v", err)
	}
	if repository.refreshTokens[0].RevokedAt != "" || repository.refreshTokens[1].RevokedAt != "" || len(repository.revokedRefreshTokens) != 0 {
		t.Fatalf("mismatched credentials mutated refresh state: %#v", repository.refreshTokens)
	}
}

func roleSwitchFixture(t *testing.T) (*AuthDomainService, *faultExternalIdentityRepository, *faultExternalAuthRepository, string) {
	t.Helper()
	auth, identities, repository := newFaultAuthDomainService()
	identities.users = []identitymodel.IdentityUser{activeExternalIdentityUser("user", "user@example.com")}
	identities.roleAssignments = []identitymodel.IdentityUserRoleAssignment{
		{UserID: "user", RoleID: "role-sales"},
		{UserID: "user", RoleID: "role-admin"},
	}
	record := validRefreshRecord("refresh-token", "user")
	record.Audience = "orders-runtime"
	repository.refreshTokens = []identitymodel.AuthRefreshToken{record}
	accessToken := mustSignClaims(t, auth, authmodel.AuthClaims{
		Audience: "orders-runtime", Subject: "user", TenantID: "tenant-primary",
		SessionID: "session", ActiveRole: "sales", ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	return auth, identities, repository, accessToken
}
