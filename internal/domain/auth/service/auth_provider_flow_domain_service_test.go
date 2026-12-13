// Auth-provider flow domain service tests.
package service

import authpolicy "github.com/domainry/domainry-identity/internal/domain/auth/policy"

import authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/domainry/domainry-foundation/requestcontext"
	authcontract "github.com/domainry/domainry-identity/internal/domain/auth/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type tenantCapturingProviderResolver struct {
	tenantID string
}

func (r *tenantCapturingProviderResolver) ResolveFind(ctx context.Context, _ string) (authmodel.AuthProviderConfig, bool, error) {
	r.tenantID = requestcontext.TenantID(ctx)
	return authmodel.AuthProviderConfig{}, false, nil
}

func (r *tenantCapturingProviderResolver) ResolveEnabled(ctx context.Context, _ string) (authmodel.AuthProviderConfig, bool, error) {
	r.tenantID = requestcontext.TenantID(ctx)
	return authmodel.AuthProviderConfig{}, false, nil
}

func (r *tenantCapturingProviderResolver) ResolveFirstByTypeAndPurpose(ctx context.Context, _, _ string) (authmodel.AuthProviderConfig, bool, error) {
	r.tenantID = requestcontext.TenantID(ctx)
	return authmodel.AuthProviderConfig{}, false, nil
}

func (*tenantCapturingProviderResolver) AuthExternalLoginPolicy(context.Context, authmodel.AuthProviderConfig) authmodel.AuthExternalLoginPolicy {
	return authmodel.AuthExternalLoginPolicy{}
}

func TestAuthProviderFlowBindsTenantBeforeProviderResolution(t *testing.T) {
	resolver := &tenantCapturingProviderResolver{}
	_, _ = NewAuthProviderFlowDomainService(nil, resolver).Start(t.Context(), "tenant-a", "oidc", "GET", "")
	if resolver.tenantID != "tenant-a" {
		t.Fatalf("provider resolver tenant=%q", resolver.tenantID)
	}
}

type authProviderCallbackAdapterProbe struct {
	called bool
	input  authmodel.AuthProviderCallbackInput
}

type authProviderPasswordAdapterStub struct {
	assertion authmodel.AuthExternalIdentityAssertion
	err       error
}

func (stub authProviderPasswordAdapterStub) Authenticate(context.Context, string, authmodel.AuthProviderConfig, string, string) (authmodel.AuthExternalIdentityAssertion, error) {
	return stub.assertion, stub.err
}

func (authProviderPasswordAdapterStub) Probe(context.Context, authmodel.AuthProviderConfig) error {
	return nil
}

func TestLDAPProviderPasswordLoginReusesVerifiedExternalIdentityProvisioning(t *testing.T) {
	auth, identityRepository, authRepository := newFaultAuthDomainService()
	providers := NewAuthProviderDomainService([]map[string]any{{
		"key": "ldap", "label": "AD / LDAP", "type": "ldap", "enabled": true,
		"auto_create_users": true, "default_role_key": "sales",
	}}, true)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	assertion := authmodel.AuthExternalIdentityAssertion{
		Provider: "ldap", Subject: "objectguid:stable-user-id", Email: "employee@example.test",
		DisplayName: "Directory Employee", ProviderSubjectVerified: true,
	}
	session, err := flows.LoginWithProviderPassword(t.Context(), "tenant-application", "ldap", "employee", "secret", "enterprise", authProviderPasswordAdapterStub{assertion: assertion})
	if err != nil || session.User.Email != assertion.Email || len(session.AuthenticationMethods) != 1 || session.AuthenticationMethods[0] != "ldap" {
		t.Fatalf("session=%#v err=%v", session, err)
	}
	if len(identityRepository.users) != 1 || len(authRepository.accounts) != 1 || authRepository.accounts[0].ProviderSubject != assertion.Subject {
		t.Fatalf("users=%#v accounts=%#v", identityRepository.users, authRepository.accounts)
	}
	_, err = flows.LoginWithProviderPassword(t.Context(), "tenant-application", "ldap", "employee", "wrong", "enterprise", authProviderPasswordAdapterStub{err: authcontract.ErrAuthProviderInvalidCredentials})
	if authProviderTestErrorCode(err) != "auth.invalid_credentials" {
		t.Fatalf("invalid credential error=%v", err)
	}
}

func TestOAuth2StartAdaptsWeChatClientParameterWithoutWeakeningState(t *testing.T) {
	auth := NewAuthDomainService(nil, nil, "secret", "", 0, 0, 0, 0, 0, 0, authpolicy.AuthPasswordPolicy{})
	providers := NewAuthProviderDomainService([]map[string]any{{"key": "wechat_web", "type": "oauth2", "adapter": "wechat_web", "enabled": true, "auth_url": "https://open.weixin.qq.com/connect/oauth2/authorize", "client_id": "app-id", "redirect_url": "https://app/callback", "scope": "snsapi_userinfo"}}, false)
	started, err := NewAuthProviderFlowDomainService(auth, providers).Start(t.Context(), "tenant-primary", "wechat_web", "GET", "")
	parsed, parseErr := url.Parse(started.AuthURL)
	if err != nil || parseErr != nil || parsed.Query().Get("appid") != "app-id" || parsed.Query().Get("client_id") != "" || parsed.Query().Get("state") == "" || parsed.Fragment != "wechat_redirect" {
		t.Fatalf("started=%#v parsed=%#v err=%v parseErr=%v", started, parsed, err, parseErr)
	}
}

func (p *authProviderCallbackAdapterProbe) Exchange(_ context.Context, _ string, _ authmodel.AuthProviderConfig, _ authmodel.AuthProviderChallenge, input authmodel.AuthProviderCallbackInput) (authmodel.AuthExternalIdentityAssertion, error) {
	p.called, p.input = true, input
	return authmodel.AuthExternalIdentityAssertion{}, errors.New("exchange stopped")
}

func TestAuthProviderFlowServiceOwnsStartDispatchAndChallengeState(t *testing.T) {
	auth := NewAuthDomainService(nil, nil, "secret", "", 0, 0, 0, 0, 0, 0, authpolicy.AuthPasswordPolicy{})
	providers := NewAuthProviderDomainService([]map[string]any{{"key": "oidc", "type": "oidc", "enabled": true, "auth_url": "https://id.example/auth", "client_id": "client", "redirect_url": "https://app.example/callback", "scope": "openid"}, {"key": "otp", "type": "otp", "enabled": true, "otp_provider": "mock"}, {"key": "disabled", "type": "oidc", "enabled": false}}, false)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	started, err := flows.Start(t.Context(), "tenant-primary", "oidc", "GET", "")
	if err != nil || started.State == "" || started.AuthURL == "" {
		t.Fatalf("oidc start=%#v err=%v", started, err)
	}
	config, challenge, err := flows.ConsumeCallbackChallenge(t.Context(), "tenant-primary", "oidc", started.State)
	if err != nil || config.Key != "oidc" || challenge.Provider != "oidc" {
		t.Fatalf("challenge=%#v config=%#v err=%v", challenge, config, err)
	}
	otp, err := flows.Start(t.Context(), "tenant-primary", "otp", "POST", "10000000002")
	if err != nil || otp.State == "" || otp.Code == "" {
		t.Fatalf("otp start=%#v err=%v", otp, err)
	}
	if _, err := flows.Start(t.Context(), "tenant-primary", "otp", "GET", ""); authProviderTestErrorCode(err) != "auth.provider_start_requires_post" {
		t.Fatalf("otp method err=%v", err)
	}
	if _, err := flows.Start(t.Context(), "tenant-primary", "disabled", "GET", ""); authProviderTestErrorCode(err) != "auth.provider_not_configured" {
		t.Fatalf("disabled err=%v", err)
	}
}

func TestAuthProviderFlowUsesNeutralCallbackAdapterAfterConsumingState(t *testing.T) {
	auth := NewAuthDomainService(nil, nil, "secret", "", 0, 0, 0, 0, 0, 0, authpolicy.AuthPasswordPolicy{})
	providers := NewAuthProviderDomainService([]map[string]any{{"key": "oidc", "type": "oidc", "enabled": true, "auth_url": "https://id.example/auth", "client_id": "client", "redirect_url": "https://app.example/callback"}}, false)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	started, err := flows.Start(t.Context(), "tenant-primary", "oidc", "GET", "")
	if err != nil {
		t.Fatal(err)
	}
	probe := &authProviderCallbackAdapterProbe{}
	input := authmodel.AuthProviderCallbackInput{Method: "POST", Values: map[string]string{"code": "code-1"}}
	if _, err := flows.ExchangeAndCompleteCallback(t.Context(), "tenant-primary", "oidc", started.State, input, probe); err == nil || !probe.called || probe.input.Values["code"] != "code-1" {
		t.Fatalf("adapter called=%v input=%#v err=%v", probe.called, probe.input, err)
	}
	if _, _, err := flows.ConsumeCallbackChallenge(t.Context(), "tenant-primary", "oidc", started.State); authProviderTestErrorCode(err) != "auth.provider_state_invalid" {
		t.Fatalf("callback state was not consumed once: %v", err)
	}
}

func TestFederatedCallbackAutoCreatesAndBindsUnlinkedIdentityInChallengeTenant(t *testing.T) {
	auth, identityRepository, authRepository := newFaultAuthDomainService()
	providers := NewAuthProviderDomainService([]map[string]any{{
		"key": "oidc", "type": "oidc", "enabled": true,
		"auth_url": "https://id.example/auth", "client_id": "client", "redirect_url": "https://app.example/callback",
		"auto_create_users": true, "default_role_key": "sales",
	}}, true)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	started, err := flows.Start(t.Context(), "tenant-application", "oidc", "GET", "")
	if err != nil {
		t.Fatal(err)
	}
	assertion := authmodel.AuthExternalIdentityAssertion{Provider: "oidc", Subject: "unlinked-subject", Email: "unlinked@example.test", DisplayName: "Unlinked User", ProviderSubjectVerified: true}
	session, err := flows.ExchangeAndCompleteCallback(t.Context(), "tenant-application", "oidc", started.State, authmodel.AuthProviderCallbackInput{}, assertionAdapter{assertion: assertion})
	if err != nil || session.User.Email != assertion.Email || session.User.Name != assertion.DisplayName {
		t.Fatalf("session=%#v err=%v", session, err)
	}
	if len(identityRepository.users) != 1 || len(authRepository.accounts) != 1 || authRepository.accounts[0].UserID != identityRepository.users[0].UserID || authRepository.accounts[0].ProviderSubject != assertion.Subject {
		t.Fatalf("users=%#v accounts=%#v", identityRepository.users, authRepository.accounts)
	}
	if len(identityRepository.roleAssignments) != 1 || identityRepository.roleAssignments[0].UserID != identityRepository.users[0].UserID || identityRepository.roleAssignments[0].RoleID != "role-sales" {
		t.Fatalf("role assignments=%#v", identityRepository.roleAssignments)
	}
}

func TestFederatedCallbackBindsPreProvisionedUserByEmailWithoutAutoCreate(t *testing.T) {
	auth, identityRepository, authRepository := newFaultAuthDomainService()
	identityRepository.users = []identitymodel.IdentityUser{activeExternalIdentityUser("existing-user", "existing@example.test")}
	authRepository.loginTenants["existing@example.test"] = "tenant-invited"
	providers := NewAuthProviderDomainService([]map[string]any{{
		"key": "feishu", "type": "oidc", "enabled": true,
		"auth_url": "https://accounts.feishu.cn/open-apis/authen/v1/authorize", "client_id": "client", "redirect_url": "https://app.example/callback",
		"scope":             "openid contact:user.email:readonly",
		"auto_create_users": false,
		"default_role_key":  "sales",
	}}, true)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	started, err := flows.Start(t.Context(), "tenant-application", "feishu", "GET", "")
	if err != nil {
		t.Fatal(err)
	}
	if parsed, parseErr := url.Parse(started.AuthURL); parseErr != nil || parsed.Query().Get("scope") != "contact:user.email:readonly" {
		t.Fatalf("Feishu authorization URL must remove only the OIDC pseudo-scope: %q err=%v", started.AuthURL, parseErr)
	}
	assertion := authmodel.AuthExternalIdentityAssertion{Provider: "feishu", Subject: "feishu-subject", Email: "existing@example.test", ProviderSubjectVerified: true}
	session, err := flows.ExchangeAndCompleteCallback(t.Context(), "tenant-application", "feishu", started.State, authmodel.AuthProviderCallbackInput{}, assertionAdapter{assertion: assertion})
	if err != nil || session.User.UserID != "existing-user" || session.TenantID != "tenant-invited" {
		t.Fatalf("session=%#v err=%v", session, err)
	}
	if len(identityRepository.users) != 1 || len(authRepository.accounts) != 1 || authRepository.accounts[0].UserID != "existing-user" || authRepository.accounts[0].ProviderSubject != assertion.Subject {
		t.Fatalf("users=%#v accounts=%#v", identityRepository.users, authRepository.accounts)
	}
	if len(identityRepository.roleAssignments) != 1 || identityRepository.roleAssignments[0].UserID != "existing-user" || identityRepository.roleAssignments[0].RoleID != "role-sales" {
		t.Fatalf("role assignments=%#v", identityRepository.roleAssignments)
	}
}

func TestFederatedCallbackRejectsUnlinkedIdentityWhenAutoCreateIsDisabled(t *testing.T) {
	auth, identityRepository, authRepository := newFaultAuthDomainService()
	providers := NewAuthProviderDomainService([]map[string]any{{
		"key": "oidc", "type": "oidc", "enabled": true,
		"auth_url": "https://id.example/auth", "client_id": "client", "redirect_url": "https://app.example/callback",
		"auto_create_users": false,
	}}, false)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	started, err := flows.Start(t.Context(), "tenant-application", "oidc", "GET", "")
	if err != nil {
		t.Fatal(err)
	}
	assertion := authmodel.AuthExternalIdentityAssertion{Provider: "oidc", Subject: "unlinked-subject", Email: "unlinked@example.test", ProviderSubjectVerified: true}
	if _, err := flows.ExchangeAndCompleteCallback(t.Context(), "tenant-application", "oidc", started.State, authmodel.AuthProviderCallbackInput{}, assertionAdapter{assertion: assertion}); authProviderTestErrorCode(err) != "auth.external_account_unlinked" {
		t.Fatalf("unlinked callback error=%v", err)
	}
	if len(identityRepository.users) != 0 || len(authRepository.accounts) != 0 {
		t.Fatalf("users=%#v accounts=%#v", identityRepository.users, authRepository.accounts)
	}
}

func TestTenantManagedProviderKeepsAuthenticatedSessionInChallengeTenant(t *testing.T) {
	auth, _, authRepository := newFaultAuthDomainService()
	authRepository.loginTenants["employee@example.test"] = "tenant-other"
	providers := NewAuthProviderDomainService([]map[string]any{{
		"key": "enterprise_oidc", "type": "oidc", "enabled": true, "configured_from": "setup",
		"auth_url": "https://id.example/authorize", "client_id": "client", "redirect_url": "https://app.example/callback",
		"auto_create_users": true, "default_role_key": "sales",
	}}, true)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	started, err := flows.Start(t.Context(), "tenant-enterprise", "enterprise_oidc", "GET", "")
	if err != nil {
		t.Fatal(err)
	}
	assertion := authmodel.AuthExternalIdentityAssertion{
		Provider: "enterprise_oidc", Subject: "employee", Email: "employee@example.test", ProviderSubjectVerified: true,
	}
	session, err := flows.ExchangeAndCompleteCallback(t.Context(), "tenant-enterprise", "enterprise_oidc", started.State, authmodel.AuthProviderCallbackInput{}, assertionAdapter{assertion: assertion})
	if err != nil || session.TenantID != "tenant-enterprise" {
		t.Fatal("tenant-managed identity must create a session only for the tenant that started the login", err)
	}
}

func TestVerifiedOIDCCallbackLinksOnlyTheAuthenticatedChallengeUser(t *testing.T) {
	auth, identityRepository, authRepository := newFaultAuthDomainService()
	identityRepository.users = []identitymodel.IdentityUser{activeExternalIdentityUser("user-current", "current@example.test")}
	providers := NewAuthProviderDomainService([]map[string]any{{
		"key": "feishu", "type": "oidc", "enabled": true,
		"auth_url": "https://open.feishu.cn/open-apis/authen/v1/authorize", "client_id": "client", "redirect_url": "https://app.example/callback",
	}}, false)
	flows := NewAuthProviderFlowDomainService(auth, providers)
	started, err := flows.StartExternalAccountLinkForApplication(t.Context(), "tenant-application", "user-current", "feishu", "aurora", "https://aurora.example/sso/callback")
	if err != nil {
		t.Fatal(err)
	}
	challenge := auth.challenges[started.State]
	if challenge.Purpose != authmodel.AuthChallengePurposeLink || challenge.UserID != "user-current" || challenge.ReturnURL != "https://aurora.example/sso/callback" {
		t.Fatalf("link challenge=%#v", challenge)
	}
	assertion := authmodel.AuthExternalIdentityAssertion{Provider: "feishu", Subject: "verified-feishu-user", Email: "current@example.test", ProviderSubjectVerified: true}
	session, completed, err := flows.ExchangeAndCompleteCallbackWithChallenge(t.Context(), "tenant-application", "feishu", started.State, authmodel.AuthProviderCallbackInput{}, assertionAdapter{assertion: assertion})
	if err != nil || session.User.UserID != "user-current" || completed.Purpose != authmodel.AuthChallengePurposeLink {
		t.Fatalf("session=%#v challenge=%#v err=%v", session, completed, err)
	}
	if len(authRepository.accounts) != 1 || authRepository.accounts[0].UserID != "user-current" || authRepository.accounts[0].ProviderSubject != "verified-feishu-user" {
		t.Fatalf("linked accounts=%#v", authRepository.accounts)
	}
	if _, _, err := flows.ExchangeAndCompleteCallbackWithChallenge(t.Context(), "tenant-application", "feishu", started.State, authmodel.AuthProviderCallbackInput{}, assertionAdapter{assertion: assertion}); authProviderTestErrorCode(err) != "auth.provider_state_invalid" {
		t.Fatalf("link callback replay error=%v", err)
	}
}

func TestExternalAccountLinkRejectsUnverifiedOrMismatchedProviderAssertions(t *testing.T) {
	for _, test := range []struct {
		name      string
		assertion authmodel.AuthExternalIdentityAssertion
		wantCode  string
	}{
		{name: "unverified", assertion: authmodel.AuthExternalIdentityAssertion{Provider: "feishu", Subject: "subject"}, wantCode: "auth.external_account_unverified"},
		{name: "provider mismatch", assertion: authmodel.AuthExternalIdentityAssertion{Provider: "other", Subject: "subject", ProviderSubjectVerified: true}, wantCode: "auth.external_account_provider_mismatch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			auth, identityRepository, authRepository := newFaultAuthDomainService()
			identityRepository.users = []identitymodel.IdentityUser{activeExternalIdentityUser("user-current", "current@example.test")}
			providers := NewAuthProviderDomainService([]map[string]any{{"key": "feishu", "type": "oidc", "enabled": true, "auth_url": "https://open.feishu.cn/authorize", "client_id": "client", "redirect_url": "https://app.example/callback"}}, false)
			flows := NewAuthProviderFlowDomainService(auth, providers)
			started, err := flows.StartExternalAccountLinkForApplication(t.Context(), "tenant-application", "user-current", "feishu", "aurora", "https://aurora.example/sso/callback")
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = flows.ExchangeAndCompleteCallbackWithChallenge(t.Context(), "tenant-application", "feishu", started.State, authmodel.AuthProviderCallbackInput{}, assertionAdapter{assertion: test.assertion})
			if authProviderTestErrorCode(err) != test.wantCode || len(authRepository.accounts) != 0 {
				t.Fatalf("error=%v accounts=%#v", err, authRepository.accounts)
			}
		})
	}
}

func TestOTPChallengeCannotBeConsumedOrInvalidatedAcrossTenants(t *testing.T) {
	auth := NewAuthDomainService(nil, nil, "secret", "", 0, 0, 0, 0, 0, 0, authpolicy.AuthPasswordPolicy{})
	started, err := auth.BeginOTPLogin(t.Context(), "tenant-a", "otp", "+10000000002")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-b", "otp", started.State, started.Code); authProviderTestErrorCode(err) != "auth.provider_state_invalid" {
		t.Fatalf("cross-tenant consume error=%v", err)
	}
	assertion, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-a", "otp", started.State, started.Code)
	if err != nil || assertion.Phone != "+10000000002" || assertion.Email != "10000000002@otp.identity.invalid" || assertion.DisplayName != "+10000000002" {
		t.Fatalf("tenant A challenge was invalidated: assertion=%#v err=%v", assertion, err)
	}
}

func authProviderTestErrorCode(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
