package service

import (
	"context"
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func TestSwitchSessionTenantRotatesAcrossOneInstallationSubject(t *testing.T) {
	auth, repository, accessToken := tenantSwitchFixture(t)

	session, err := auth.SwitchSessionTenantForApplication(t.Context(), "tenant-primary", "tenant-target", accessToken, "refresh-token", "orders-runtime")
	if err != nil {
		t.Fatalf("switch session Tenant: %v", err)
	}
	if session.TenantID != "tenant-target" || session.User.UserID != "target-user" || session.SessionID == "session" {
		t.Fatalf("unexpected target Tenant session: %#v", session)
	}
	if repository.currentTenantID != "tenant-primary" || repository.targetTenantID != "tenant-target" {
		t.Fatalf("cross-Tenant rotation scope was not preserved: %#v", repository)
	}
	if len(repository.refreshTokens) != 2 || repository.refreshTokens[0].RevokedAt == "" || repository.refreshTokens[1].UserID != "target-user" {
		t.Fatalf("cross-Tenant refresh state was not atomically replaced: %#v", repository.refreshTokens)
	}
	if _, err := auth.VerifyAccessToken(t.Context(), accessToken); apperror.CodeOf(err) != "auth.session_revoked" {
		t.Fatalf("source Tenant access token remained active: %v", err)
	}
	claims, err := auth.VerifyAccessToken(t.Context(), session.AccessToken)
	if err != nil || claims.TenantID != "tenant-target" || claims.Subject != "target-user" || claims.SessionID != session.SessionID {
		t.Fatalf("verify target Tenant access token: claims=%#v err=%v", claims, err)
	}
}

func TestSwitchSessionTenantRejectsUnrelatedTargetMembershipWithoutMutation(t *testing.T) {
	auth, repository, accessToken := tenantSwitchFixture(t)
	repository.memberships["tenant-target"] = identitymodel.IdentityTenantMembership{
		SubjectID: "another-subject", TenantID: "tenant-target", UserID: "target-user", Status: identitymodel.IdentityStatusActive,
	}

	if _, err := auth.SwitchSessionTenantForApplication(t.Context(), "tenant-primary", "tenant-target", accessToken, "refresh-token", "orders-runtime"); apperror.CodeOf(err) != "identity.tenant_membership_unavailable" {
		t.Fatalf("unrelated membership error=%v", err)
	}
	assertTenantSwitchDidNotMutate(t, repository)
}

func TestSwitchSessionTenantEnforcesTargetLoginPolicyBeforeRotation(t *testing.T) {
	auth, repository, accessToken := tenantSwitchFixture(t)
	repository.policies["tenant-target"] = authmodel.AuthTenantLoginPolicy{TenantID: "tenant-target", LocalPasswordEnabled: false}

	if _, err := auth.SwitchSessionTenantForApplication(t.Context(), "tenant-primary", "tenant-target", accessToken, "refresh-token", "orders-runtime"); apperror.CodeOf(err) != "auth.password_login_disabled" {
		t.Fatalf("target password policy error=%v", err)
	}
	assertTenantSwitchDidNotMutate(t, repository)
}

func TestSwitchSessionTenantRequiresTargetMFAAssuranceBeforeRotation(t *testing.T) {
	auth, repository, accessToken := tenantSwitchFixture(t)
	repository.policies["tenant-target"] = authmodel.AuthTenantLoginPolicy{TenantID: "tenant-target", LocalPasswordEnabled: true, RequireMFAWhenEnrolled: true}
	repository.factors["tenant-target"] = []identitymodel.IdentityMFAFactor{{UserID: "target-user", Status: "active", VerifiedAt: time.Now().UTC().Format(time.RFC3339)}}

	if _, err := auth.SwitchSessionTenantForApplication(t.Context(), "tenant-primary", "tenant-target", accessToken, "refresh-token", "orders-runtime"); apperror.CodeOf(err) != "identity.session_tenant_assurance_required" {
		t.Fatalf("target MFA assurance error=%v", err)
	}
	assertTenantSwitchDidNotMutate(t, repository)
}

func TestTenantSelectionCredentialCreatesExactlyOneFirstTenantSession(t *testing.T) {
	auth, repository, _ := tenantSwitchFixture(t)

	selection, err := auth.IssueTenantSelectionCredential(t.Context(), "installation-subject", "orders-runtime", authmodel.AuthenticationContext{
		AuthenticationTime: time.Now().Add(-time.Minute).Unix(), Methods: []string{"pwd"}, AssuranceLevel: "urn:domainry:acr:1",
	})
	if err != nil {
		t.Fatalf("issue Tenant selection: %v", err)
	}
	if selection.Credential == "" || len(selection.Memberships) != 2 || selection.Memberships[0].TenantID != "tenant-primary" || selection.Memberships[1].TenantID != "tenant-target" {
		t.Fatalf("unexpected Tenant selection: %#v", selection)
	}
	session, err := auth.CompleteTenantSelectionForApplication(t.Context(), "tenant-target", selection.Credential, "orders-runtime")
	if err != nil {
		t.Fatalf("complete Tenant selection: %v", err)
	}
	if session.TenantID != "tenant-target" || session.User.UserID != "target-user" || !repository.selectionConsumed {
		t.Fatalf("unexpected selected session: session=%#v consumed=%v", session, repository.selectionConsumed)
	}
	if _, err := auth.CompleteTenantSelectionForApplication(t.Context(), "tenant-primary", selection.Credential, "orders-runtime"); apperror.CodeOf(err) != "auth.tenant_selection_reused" {
		t.Fatalf("selection replay error=%v", err)
	}
}

func TestTenantMembershipsForSessionUsesTenantSelectionPolicy(t *testing.T) {
	auth, repository, _ := tenantSwitchFixture(t)
	authentication := authmodel.AuthenticationContext{
		AuthenticationTime: time.Now().Add(-time.Minute).Unix(), Methods: []string{"pwd"}, AssuranceLevel: "urn:domainry:acr:1",
	}

	memberships, err := auth.TenantMembershipsForSession(t.Context(), "tenant-primary", "source-user", "orders-runtime", authentication)
	if err != nil {
		t.Fatalf("project session Tenant memberships: %v", err)
	}
	if len(memberships) != 2 || memberships[0].TenantID != "tenant-primary" || memberships[1].TenantID != "tenant-target" {
		t.Fatalf("unexpected session Tenant memberships: %#v", memberships)
	}
	if repository.selection.TokenHash != "" {
		t.Fatal("session membership projection created a one-time selection credential")
	}

	repository.policies["tenant-target"] = authmodel.AuthTenantLoginPolicy{TenantID: "tenant-target", LocalPasswordEnabled: false}
	memberships, err = auth.TenantMembershipsForSession(t.Context(), "tenant-primary", "source-user", "orders-runtime", authentication)
	if err != nil {
		t.Fatalf("project policy-filtered Tenant memberships: %v", err)
	}
	if len(memberships) != 1 || memberships[0].TenantID != "tenant-primary" {
		t.Fatalf("target Tenant policy was not applied to session memberships: %#v", memberships)
	}
}

func assertTenantSwitchDidNotMutate(t *testing.T, repository *tenantSwitchAuthRepository) {
	t.Helper()
	if len(repository.refreshTokens) != 1 || repository.refreshTokens[0].RevokedAt != "" || repository.currentTenantID != "" || repository.targetTenantID != "" {
		t.Fatalf("rejected Tenant switch mutated refresh state: %#v", repository.refreshTokens)
	}
}

func tenantSwitchFixture(t *testing.T) (*AuthDomainService, *tenantSwitchAuthRepository, string) {
	t.Helper()
	base, identities, baseRepository := newFaultAuthDomainService()
	identities.users = []identitymodel.IdentityUser{
		activeExternalIdentityUser("source-user", "source@example.com"),
		activeExternalIdentityUser("target-user", "target@example.com"),
	}
	identities.roleAssignments = []identitymodel.IdentityUserRoleAssignment{
		{UserID: "source-user", RoleID: "role-sales"},
		{UserID: "target-user", RoleID: "role-admin"},
	}
	record := validRefreshRecord("refresh-token", "source-user")
	record.Audience = "orders-runtime"
	record.AuthenticationTime = time.Now().Add(-time.Minute).Unix()
	record.AuthenticationMethods = []string{"pwd"}
	record.AssuranceLevel = "urn:domainry:acr:1"
	baseRepository.refreshTokens = []identitymodel.AuthRefreshToken{record}
	repository := &tenantSwitchAuthRepository{
		faultExternalAuthRepository: baseRepository,
		memberships: map[string]identitymodel.IdentityTenantMembership{
			"tenant-primary": {SubjectID: "installation-subject", TenantID: "tenant-primary", UserID: "source-user", Status: identitymodel.IdentityStatusActive},
			"tenant-target":  {SubjectID: "installation-subject", TenantID: "tenant-target", UserID: "target-user", Status: identitymodel.IdentityStatusActive},
		},
		applications: map[string]authmodel.AuthApplicationRegistration{
			"tenant-primary": {TenantID: "tenant-primary", ApplicationKey: "orders-runtime", Status: authmodel.AuthApplicationActive},
			"tenant-target":  {TenantID: "tenant-target", ApplicationKey: "orders-runtime", Status: authmodel.AuthApplicationActive},
		},
		policies: map[string]authmodel.AuthTenantLoginPolicy{
			"tenant-primary": {TenantID: "tenant-primary", LocalPasswordEnabled: true},
			"tenant-target":  {TenantID: "tenant-target", LocalPasswordEnabled: true},
		},
		factors: map[string][]identitymodel.IdentityMFAFactor{},
	}
	auth := NewAuthDomainService(identities, repository, "test-secret", "Password@2026", 0, 0, 0, 0, 0, 0, base.passwordPolicy)
	accessToken := mustSignClaims(t, auth, authmodel.AuthClaims{
		Audience: "orders-runtime", Subject: "source-user", TenantID: "tenant-primary",
		SessionID: "session", ExpiresAt: time.Now().Add(time.Hour).Unix(),
		AuthenticationTime: record.AuthenticationTime, AuthenticationMethods: record.AuthenticationMethods, AssuranceLevel: record.AssuranceLevel,
	})
	return auth, repository, accessToken
}

type tenantSwitchAuthRepository struct {
	*faultExternalAuthRepository
	memberships       map[string]identitymodel.IdentityTenantMembership
	applications      map[string]authmodel.AuthApplicationRegistration
	policies          map[string]authmodel.AuthTenantLoginPolicy
	factors           map[string][]identitymodel.IdentityMFAFactor
	currentTenantID   string
	targetTenantID    string
	selection         authmodel.AuthTenantSelectionCredential
	selectionConsumed bool
}

func (r *tenantSwitchAuthRepository) ActiveIdentitySubjectForUser(_ context.Context, tenantID, userID string) (string, bool, error) {
	membership, found := r.memberships[tenantID]
	if !found || membership.UserID != userID || membership.Status != identitymodel.IdentityStatusActive {
		return "", false, nil
	}
	return membership.SubjectID, true, nil
}

func (r *tenantSwitchAuthRepository) GetActiveIdentityTenantMembership(_ context.Context, tenantID, subjectID string) (identitymodel.IdentityTenantMembership, bool, error) {
	membership, found := r.memberships[tenantID]
	if !found || membership.SubjectID != subjectID || membership.Status != identitymodel.IdentityStatusActive {
		return identitymodel.IdentityTenantMembership{}, false, nil
	}
	return membership, true, nil
}

func (r *tenantSwitchAuthRepository) ListActiveIdentityTenantMemberships(_ context.Context, subjectID string) ([]identitymodel.IdentityTenantMembership, error) {
	result := make([]identitymodel.IdentityTenantMembership, 0, len(r.memberships))
	for _, membership := range r.memberships {
		if membership.SubjectID == subjectID && membership.Status == identitymodel.IdentityStatusActive {
			result = append(result, membership)
		}
	}
	return result, nil
}

func (r *tenantSwitchAuthRepository) CreateAuthTenantSelectionCredential(_ context.Context, credential authmodel.AuthTenantSelectionCredential) error {
	r.selection = credential
	r.selectionConsumed = false
	return nil
}

func (r *tenantSwitchAuthRepository) GetAuthTenantSelectionCredential(_ context.Context, tokenHash, applicationKey string) (authmodel.AuthTenantSelectionCredential, bool, error) {
	if r.selection.TokenHash != tokenHash || r.selection.ApplicationKey != applicationKey {
		return authmodel.AuthTenantSelectionCredential{}, false, nil
	}
	selection := r.selection
	if r.selectionConsumed {
		selection.ConsumedAt = time.Now().UTC().Format(time.RFC3339)
	}
	return selection, true, nil
}

func (r *tenantSwitchAuthRepository) ConsumeAuthTenantSelectionCredentialAndCreateRefreshToken(_ context.Context, tokenHash, applicationKey, consumedAt, _ string, replacement identitymodel.AuthRefreshToken) (bool, error) {
	if r.selectionConsumed || r.selection.TokenHash != tokenHash || r.selection.ApplicationKey != applicationKey {
		return false, nil
	}
	r.selectionConsumed = true
	r.selection.ConsumedAt = consumedAt
	r.refreshTokens = append(r.refreshTokens, replacement)
	return true, nil
}

func (r *tenantSwitchAuthRepository) RotateAuthRefreshTokenAcrossTenants(ctx context.Context, currentTenantID, targetTenantID, tokenHash, revokedAt string, replacement identitymodel.AuthRefreshToken) (bool, error) {
	rotated, err := r.RotateAuthRefreshToken(ctx, currentTenantID, tokenHash, revokedAt, replacement)
	if rotated && err == nil {
		r.currentTenantID, r.targetTenantID = currentTenantID, targetTenantID
	}
	return rotated, err
}

func (r *tenantSwitchAuthRepository) GetAuthApplication(_ context.Context, tenantID, applicationKey string) (authmodel.AuthApplicationRegistration, bool, error) {
	application, found := r.applications[tenantID]
	if !found || application.ApplicationKey != applicationKey {
		return authmodel.AuthApplicationRegistration{}, false, nil
	}
	return application, true, nil
}

func (r *tenantSwitchAuthRepository) UpsertAuthApplications(context.Context, string, []authmodel.AuthApplicationRegistration) error {
	return nil
}

func (r *tenantSwitchAuthRepository) AuthorizationRedirectRegistered(context.Context, string, string, string) (bool, error) {
	return false, nil
}

func (r *tenantSwitchAuthRepository) GetAuthTenantLoginPolicy(_ context.Context, tenantID string) (authmodel.AuthTenantLoginPolicy, bool, error) {
	policy, found := r.policies[tenantID]
	return policy, found, nil
}

func (r *tenantSwitchAuthRepository) PublishAuthTenantLoginPolicy(context.Context, authmodel.AuthTenantLoginPolicy, int64) (bool, error) {
	return false, nil
}

func (r *tenantSwitchAuthRepository) ListIdentityMFAFactors(_ context.Context, tenantID, _ string) ([]identitymodel.IdentityMFAFactor, error) {
	return append([]identitymodel.IdentityMFAFactor(nil), r.factors[tenantID]...), nil
}

func (r *tenantSwitchAuthRepository) UpsertIdentityMFAFactor(context.Context, string, identitymodel.IdentityMFAFactor) error {
	return nil
}

func (r *tenantSwitchAuthRepository) RevokeIdentityMFAFactor(context.Context, string, string, string) error {
	return nil
}
