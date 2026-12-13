package auth

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/idempotency"
	"github.com/domainry/domainry-foundation/requestcontext"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type authProviderEdgeWriter struct {
	credential  authmodel.AuthProviderCredential
	err         error
	request     authmodel.AuthProviderCredentialUpsertRequest
	provider    string
	calls       int
	credentials map[string][]authmodel.AuthProviderCredential
	listErr     error
}

func (w *authProviderEdgeWriter) PublishAuthProviderCredential(_ context.Context, provider string, request authmodel.AuthProviderCredentialUpsertRequest, principal identitymodel.Principal) (authmodel.AuthProviderCredential, bool, error) {
	w.calls++
	w.provider, w.request = provider, request
	if w.err == nil {
		if w.credentials == nil {
			w.credentials = map[string][]authmodel.AuthProviderCredential{}
		}
		w.credentials[principal.TenantID] = []authmodel.AuthProviderCredential{w.credential}
	}
	return w.credential, w.err == nil, w.err
}

func (w *authProviderEdgeWriter) TryBeginAuthMutation(_ context.Context, _ string, request authmodel.AuthMutationClaimRequest) (authmodel.AuthMutationClaimResult, error) {
	receipt := request.Receipt
	receipt.ID, receipt.LeaseOwner, receipt.FencingToken = "provider-receipt", request.LeaseOwner, 1
	return authmodel.AuthMutationClaimResult{Decision: idempotency.DecisionAcquired, Receipt: receipt}, nil
}

func (w *authProviderEdgeWriter) CompleteAuthMutation(context.Context, string, authmodel.AuthMutationCompletion) (authmodel.AuthMutationReceipt, error) {
	return authmodel.AuthMutationReceipt{}, nil
}

func (w *authProviderEdgeWriter) ListAuthProviderCredentials(_ context.Context, tenantID string) ([]authmodel.AuthProviderCredential, error) {
	return append([]authmodel.AuthProviderCredential(nil), w.credentials[tenantID]...), w.listErr
}

func TestAuthProviderSaveSetupEdges(t *testing.T) {
	config := map[string]any{"key": "oidc", "type": "oidc", "issuer": "issuer", "auth_url": "auth", "token_url": "token", "userinfo_url": "user-info", "scope": "openid", "redirect_url": "redirect"}
	principal := authMutationPrincipal()
	invalidTenant := principal
	invalidTenant.TenantID = " "
	if _, _, err := NewAuthProviderApplicationService([]map[string]any{config}, false).SaveSetup(t.Context(), "oidc", "provider-invalid-tenant", authmodel.AuthProviderCredentialUpsertRequest{}, invalidTenant); apperror.CodeOf(err) != "backend.tenant_scope_required" {
		t.Fatalf("invalid tenant error=%v", err)
	}
	nonAdmin := principal
	nonAdmin.Role.Permissions = nil
	if _, _, err := NewAuthProviderApplicationService([]map[string]any{config}, false).SaveSetup(t.Context(), "oidc", "provider-non-admin", authmodel.AuthProviderCredentialUpsertRequest{}, nonAdmin); apperror.CodeOf(err) != "auth.permission_denied" {
		t.Fatalf("non-admin error=%v", err)
	}
	if _, _, err := NewAuthProviderApplicationService([]map[string]any{config}, false).SaveSetup(t.Context(), "oidc", "provider-unknown-principal", authmodel.AuthProviderCredentialUpsertRequest{}, identitymodel.Principal{}); apperror.CodeOf(err) != "auth.token_required" {
		t.Fatalf("unknown principal error=%v", err)
	}
	if _, _, err := NewAuthProviderApplicationService([]map[string]any{config}, false).SaveSetup(t.Context(), "oidc", "provider-missing-writer", authmodel.AuthProviderCredentialUpsertRequest{}, principal); apperror.CodeOf(err) != "auth.provider_credential_writer_not_configured" {
		t.Fatalf("missing writer error=%v", err)
	}
	writer := &authProviderEdgeWriter{err: errors.New("write failed")}
	service := NewAuthProviderApplicationService([]map[string]any{config}, false, writer)
	if _, _, err := service.SaveSetup(t.Context(), "missing", "provider-missing", authmodel.AuthProviderCredentialUpsertRequest{}, principal); apperror.CodeOf(err) != "auth.provider_unknown" {
		t.Fatalf("unknown provider error=%v", err)
	}
	writer.err = nil
	writer.credential = authmodel.AuthProviderCredential{ProviderKey: "partner_oidc", Type: "oidc", Issuer: "https://id.example", AuthURL: "https://id.example/authorize", ClientID: "client", ClientSecret: "secret", RedirectURL: "https://app.example/callback"}
	custom, _, err := service.SaveSetup(t.Context(), "partner_oidc", "provider-custom", authmodel.AuthProviderCredentialUpsertRequest{Type: "oidc", Issuer: "https://id.example", AuthURL: "https://id.example/authorize", ClientID: "client", ClientSecret: "secret", RedirectURL: "https://app.example/callback"}, principal)
	if err != nil || !custom.Enabled || custom.Key != "partner_oidc" {
		t.Fatalf("custom provider=%+v err=%v", custom, err)
	}
	if effective, ok, resolveErr := service.ResolveFind(requestcontext.WithTenantID(t.Context(), principal.TenantID), "partner_oidc"); resolveErr != nil || !ok || effective.ClientID != "client" {
		t.Fatalf("custom provider was not tenant-effective: provider=%+v found=%v err=%v", effective, ok, resolveErr)
	}
	writer.err = errors.New("write failed")
	if _, _, err := service.SaveSetup(t.Context(), "oidc", "provider-write-error", authmodel.AuthProviderCredentialUpsertRequest{}, principal); !errors.Is(err, writer.err) {
		t.Fatalf("writer error=%v", err)
	}
	if writer.request.Type != "oidc" || writer.request.Issuer != "issuer" || writer.request.AuthURL != "auth" || writer.request.TokenURL != "token" || writer.request.UserInfoURL != "user-info" || writer.request.Scope != "openid" || writer.request.RedirectURL != "redirect" {
		t.Fatalf("defaults not applied: %+v", writer.request)
	}

	writer.err = nil
	writer.credential = authmodel.AuthProviderCredential{ProviderKey: "oidc", Type: "oidc", ClientID: "client", ClientSecret: "secret", RedirectURL: "redirect", AutoCreateUsers: true, DefaultRoleKey: "operator", RoleMappings: []authmodel.AuthProviderRoleMapping{{Claim: "groups", Match: "ops", RoleKey: "operator"}}, UpdatedAt: "now"}
	updated, _, err := service.SaveSetup(t.Context(), "OIDC", "provider-update", authmodel.AuthProviderCredentialUpsertRequest{Type: "oidc", Issuer: "custom-issuer"}, principal)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Enabled || updated.ClientID != "client" || !updated.ClientSecretConfigured || updated.ConfiguredFrom != "setup" || len(updated.RoleMappings) != 1 {
		t.Fatalf("updated=%+v", updated)
	}
	if writer.request.Type != "oidc" || writer.request.Issuer != "custom-issuer" {
		t.Fatalf("explicit request overwritten: %+v", writer.request)
	}
	if _, _, err := service.SaveSetup(t.Context(), "oidc", "provider-type-change", authmodel.AuthProviderCredentialUpsertRequest{Type: "custom"}, principal); apperror.CodeOf(err) != "auth.provider_type_change_not_allowed" {
		t.Fatalf("unsupported provider type error=%v", err)
	}
	explicit := authmodel.AuthProviderCredentialUpsertRequest{Type: "oidc", Issuer: "i", AuthURL: "a", TokenURL: "t", UserInfoURL: "u", Scope: "s", RedirectURL: "r"}
	if _, _, err := service.SaveSetup(t.Context(), "oidc", "provider-explicit", explicit, principal); err != nil || !reflect.DeepEqual(writer.request, explicit) {
		t.Fatalf("explicit request=%+v err=%v", writer.request, err)
	}
}

func TestAuthProviderResolutionIsTenantScoped(t *testing.T) {
	reader := &authProviderEdgeWriter{credentials: map[string][]authmodel.AuthProviderCredential{
		"tenant-a": {{ProviderKey: "oidc", Type: "oidc", ClientID: "tenant-a-client", ClientSecret: "tenant-a-secret", Issuer: "https://a.example", AuthURL: "https://a.example/authorize", RedirectURL: "https://app.example/a"}},
		"tenant-b": {{ProviderKey: "oidc", Type: "oidc", ClientID: "tenant-b-client", ClientSecret: "tenant-b-secret", Issuer: "https://b.example", AuthURL: "https://b.example/authorize", RedirectURL: "https://app.example/b"}},
	}}
	service := NewAuthProviderApplicationService([]map[string]any{{"key": "oidc", "type": "oidc"}}, false, reader)
	providerA, foundA, errA := service.ResolveEnabled(requestcontext.WithTenantID(t.Context(), "tenant-a"), "oidc")
	providerB, foundB, errB := service.ResolveEnabled(requestcontext.WithTenantID(t.Context(), "tenant-b"), "oidc")
	if errA != nil || errB != nil || !foundA || !foundB || providerA.ClientID != "tenant-a-client" || providerB.ClientID != "tenant-b-client" || providerA.ClientSecret == providerB.ClientSecret {
		t.Fatalf("tenant providers crossed: a=%+v/%v/%v b=%+v/%v/%v", providerA, foundA, errA, providerB, foundB, errB)
	}
	if _, _, err := service.ResolveEnabled(t.Context(), "oidc"); apperror.CodeOf(err) != "backend.tenant_scope_required" {
		t.Fatalf("missing tenant scope accepted: %v", err)
	}
	reader.listErr = errors.New("read failed")
	if _, _, err := service.ResolveEnabled(requestcontext.WithTenantID(t.Context(), "tenant-a"), "oidc"); apperror.CodeOf(err) != "auth.provider_configuration_unavailable" {
		t.Fatalf("credential read failure was not fail-closed: %v", err)
	}
}

func TestAuthProviderCredentialProjectionEdges(t *testing.T) {
	otp := NewAuthProviderApplicationService([]map[string]any{{"key": "otp", "type": "otp"}}, false)
	config, _, _ := otp.ResolveFind(t.Context(), "otp")
	authProviderApplyCredential(&config, authmodel.AuthProviderCredential{Type: "otp", OTPProvider: "whatsapp", ConnectionKey: "otp-primary", RoleMappings: []authmodel.AuthProviderRoleMapping{{Claim: "team", Match: "support", RoleKey: "agent"}}})
	if !config.Enabled || config.ConnectionKey != "otp-primary" || len(config.RoleMappings) != 1 {
		t.Fatalf("otp config=%+v", config)
	}

	merged := MergeTypedAuthProviderCredentials([]map[string]any{{"key": "OIDC", "type": "oidc"}, {"key": "local", "type": "password"}}, []authmodel.AuthProviderCredential{{ProviderKey: " oidc ", Type: "oidc", Issuer: "https://id.example", AuthURL: "https://id.example/authorize", ClientID: "client", ClientSecret: "secret", RedirectURL: "redirect"}})
	if len(merged) != 2 || merged[0]["enabled"] != true || merged[1]["enabled"] != false {
		t.Fatalf("merged=%#v", merged)
	}

	if NewAuthProviderFlowApplicationService(nil, nil).AuthProviderFlowDomainService == nil {
		t.Fatal("nil-owner provider flow was not constructed")
	}
	authService := &AuthApplicationService{}
	providerService := NewAuthProviderApplicationService(nil, false)
	if NewAuthProviderFlowApplicationService(authService, providerService).AuthProviderFlowDomainService == nil {
		t.Fatal("provider flow owners were not wired")
	}
}

func TestOTPProviderAllowedPurposesAreValidatedAndApplied(t *testing.T) {
	writer := &authProviderEdgeWriter{credential: authmodel.AuthProviderCredential{
		ProviderKey: "sms", Type: "otp", OTPProvider: "mock", AllowedPurposes: []string{authmodel.AuthChallengePurposeAction},
	}}
	service := NewAuthProviderApplicationService([]map[string]any{{"key": "sms", "type": "otp"}}, false, writer)
	config, _, err := service.SaveSetup(t.Context(), "sms", "provider-sms", authmodel.AuthProviderCredentialUpsertRequest{
		Type: "otp", OTPProvider: "mock", AllowedPurposes: []string{authmodel.AuthChallengePurposeAction},
	}, authMutationPrincipal())
	if err != nil || !config.Enabled || !config.SupportsChallengePurpose(authmodel.AuthChallengePurposeAction) || config.SupportsChallengePurpose(authmodel.AuthChallengePurposeLoginMFA) {
		t.Fatalf("action-only config=%+v err=%v", config, err)
	}
	for _, purposes := range [][]string{{}, {"unknown"}, {authmodel.AuthChallengePurposeAction, authmodel.AuthChallengePurposeAction}} {
		calls := writer.calls
		if _, _, err := service.SaveSetup(t.Context(), "sms", "provider-invalid-purpose", authmodel.AuthProviderCredentialUpsertRequest{Type: "otp", OTPProvider: "mock", AllowedPurposes: purposes}, authMutationPrincipal()); apperror.CodeOf(err) != "auth.provider_allowed_purposes_invalid" || writer.calls != calls {
			t.Fatalf("purposes=%#v calls=%d error=%v", purposes, writer.calls, err)
		}
	}
}

func TestLINEProviderCanSelectLIFFTokenExchangeWithoutClientSecret(t *testing.T) {
	writer := &authProviderEdgeWriter{credential: authmodel.AuthProviderCredential{
		ProviderKey: "line", Type: "code_exchange", Adapter: "line_liff", ClientID: "channel-id", AutoCreateUsers: true, DefaultRoleKey: "member_onboarding",
	}}
	service := NewAuthProviderApplicationService([]map[string]any{{"key": "line", "type": "oidc"}}, false, writer)
	config, _, err := service.SaveSetup(t.Context(), "line", "provider-line", authmodel.AuthProviderCredentialUpsertRequest{
		Type: "code_exchange", Adapter: "line_liff", ClientID: "channel-id", AutoCreateUsers: boolPointer(true), DefaultRoleKey: "member_onboarding",
	}, authMutationPrincipal())
	if err != nil || !config.Enabled || config.ClientID != "channel-id" || config.ClientSecretConfigured || config.DefaultRoleKey != "member_onboarding" {
		t.Fatalf("LINE LIFF config=%+v err=%v", config, err)
	}
}

func boolPointer(value bool) *bool { return &value }
