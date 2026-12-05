package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authpolicy "github.com/domainry/domainry-identity/internal/domain/auth/policy"
)

func newChallengeTestAuth(cooldown time.Duration, attempts int) *AuthDomainService {
	return NewAuthDomainService(nil, nil, "secret", "", 0, 0, 0, 0, cooldown, attempts, authpolicy.AuthPasswordPolicy{})
}

func TestProviderAndSAMLChallengeValidationLifecycle(t *testing.T) {
	auth := newChallengeTestAuth(0, 2)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, call := range []func() error{
		func() error {
			_, err := auth.BeginProviderLogin(cancelled, "tenant-a", "oidc", "https://id.example/auth", "client", "https://app.example/callback", "openid")
			return err
		},
		func() error {
			_, err := auth.BeginSAMLLogin(cancelled, "tenant-a", "saml", "https://id.example/sso", "entity", "https://app.example/acs")
			return err
		},
		func() error {
			_, err := auth.ConsumeProviderChallenge(cancelled, "tenant-a", "oidc", "state")
			return err
		},
	} {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation error=%v", err)
		}
	}
	for _, tenant := range []string{"", "   "} {
		if _, err := auth.BeginProviderLogin(t.Context(), tenant, "oidc", "https://id.example/auth", "client", "https://app.example/callback", "openid"); err == nil {
			t.Fatalf("invalid tenant %q accepted", tenant)
		}
		if _, err := auth.BeginSAMLLogin(t.Context(), tenant, "saml", "https://id.example/sso", "entity", "https://app.example/acs"); err == nil {
			t.Fatalf("invalid SAML tenant %q accepted", tenant)
		}
	}
	for _, provider := range []string{"", "local"} {
		if _, err := auth.BeginProviderLogin(t.Context(), "tenant-a", provider, "https://id.example/auth", "client", "https://app.example/callback", "openid"); err == nil {
			t.Fatalf("invalid provider %q accepted", provider)
		}
		if _, err := auth.BeginSAMLLogin(t.Context(), "tenant-a", provider, "https://id.example/sso", "entity", "https://app.example/acs"); err == nil {
			t.Fatalf("invalid SAML provider %q accepted", provider)
		}
	}
	started, err := auth.BeginProviderLogin(t.Context(), " tenant-a ", " OIDC ", "https://id.example/auth", "client", "https://app.example/callback", "openid profile")
	if err != nil || started.Provider != "oidc" || started.State == "" || started.Nonce == "" || !strings.Contains(started.AuthURL, "state=") || !strings.Contains(started.AuthURL, "nonce=") {
		t.Fatalf("OIDC start=%+v err=%v", started, err)
	}
	authorizationURL, err := url.Parse(started.AuthURL)
	if err != nil {
		t.Fatal(err)
	}
	storedChallenge := auth.challenges[started.State]
	verifierDigest := sha256.Sum256([]byte(storedChallenge.CodeVerifier))
	if got, want := authorizationURL.Query().Get("code_challenge"), base64.RawURLEncoding.EncodeToString(verifierDigest[:]); got != want {
		t.Fatalf("code_challenge = %q, want digest of stored code_verifier %q", got, want)
	}
	if got := authorizationURL.Query().Get("code_challenge_method"); got != "S256" {
		t.Fatalf("code_challenge_method = %q", got)
	}
	if _, err := auth.ConsumeProviderChallenge(t.Context(), "tenant-a", "saml", started.State); err == nil {
		t.Fatal("provider mismatch accepted")
	}
	if _, err := auth.ConsumeProviderChallenge(t.Context(), "tenant-a", "oidc", started.State); err == nil {
		t.Fatal("mismatched consume should invalidate the state")
	}
	saml, err := auth.BeginSAMLLogin(t.Context(), "tenant-a", "SAML", "https://id.example/sso", "entity", "https://app.example/acs")
	if err != nil || saml.Provider != "saml" || saml.State == "" || saml.Nonce != "" || !strings.Contains(saml.AuthURL, "SAMLRequest=") {
		t.Fatalf("SAML start=%+v err=%v", saml, err)
	}
	challenge, err := auth.ConsumeProviderChallenge(t.Context(), "tenant-a", "saml", saml.State)
	if err != nil || challenge.TenantID != "tenant-a" {
		t.Fatalf("challenge=%+v err=%v", challenge, err)
	}
	if _, err := auth.ConsumeProviderChallenge(t.Context(), "tenant-a", "saml", saml.State); err == nil {
		t.Fatal("consumed SAML state replayed")
	}
	for state, challenge := range map[string]authmodel.AuthProviderChallenge{
		"expired":    {Provider: "oidc", TenantID: "tenant-a", ExpiresAt: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)},
		"bad-tenant": {Provider: "oidc", TenantID: "", ExpiresAt: time.Now().UTC().Add(time.Minute).Format(time.RFC3339)},
	} {
		auth.challenges[state] = challenge
		if _, err := auth.ConsumeProviderChallenge(t.Context(), "tenant-a", "oidc", state); err == nil || auth.challenges[state].State != "" {
			t.Fatalf("invalid stored challenge %q accepted or retained", state)
		}
	}
	for _, input := range []struct{ provider, state string }{{"", "state"}, {"oidc", ""}} {
		if _, err := auth.ConsumeProviderChallenge(t.Context(), "tenant-a", input.provider, input.state); err == nil {
			t.Fatalf("invalid consume input=%+v accepted", input)
		}
	}
}

func TestOTPChallengeRateLimitAttemptsExpiryAndTenantIsolation(t *testing.T) {
	auth := newChallengeTestAuth(time.Hour, 2)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := auth.BeginOTPLogin(cancelled, "tenant-a", "otp", "10000000002"); !errors.Is(err, context.Canceled) {
		t.Fatalf("begin cancellation=%v", err)
	}
	if _, err := auth.ConsumeOTPChallenge(cancelled, "tenant-a", "otp", "state", "code"); !errors.Is(err, context.Canceled) {
		t.Fatalf("consume cancellation=%v", err)
	}
	for _, input := range []struct{ tenant, provider, phone string }{
		{"", "otp", "10000000002"}, {"   ", "otp", "10000000002"}, {"tenant-a", "", "10000000002"}, {"tenant-a", "otp", ""},
	} {
		if _, err := auth.BeginOTPLogin(t.Context(), input.tenant, input.provider, input.phone); err == nil {
			t.Fatalf("invalid OTP start=%+v accepted", input)
		}
	}
	started, err := auth.BeginOTPLogin(t.Context(), "tenant-a", "OTP", " 10000000002 ")
	if err != nil || started.Code == "" || len(started.Code) != 6 {
		t.Fatalf("OTP start=%+v err=%v", started, err)
	}
	if _, err := auth.BeginOTPLogin(t.Context(), "tenant-a", "otp", "10000000002"); err == nil {
		t.Fatal("OTP resend cooldown was not enforced")
	}
	if _, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-b", "otp", started.State, started.Code); err == nil {
		t.Fatal("cross-tenant OTP accepted")
	}
	if _, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-a", "otp", started.State, "wrong"); err == nil || auth.challenges[started.State].Attempts != 1 {
		t.Fatalf("first wrong attempt err=%v challenge=%+v", err, auth.challenges[started.State])
	}
	if _, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-a", "otp", started.State, "wrong"); err == nil {
		t.Fatal("second wrong attempt accepted")
	}
	if _, ok := auth.challenges[started.State]; ok {
		t.Fatal("OTP challenge retained after max attempts")
	}
	if _, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-a", "otp", started.State, started.Code); err == nil {
		t.Fatal("exhausted OTP challenge accepted")
	}

	auth.otpResendCooldown = 0
	valid, err := auth.BeginOTPLogin(t.Context(), "tenant-a", "otp", "10000000003")
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-a", "otp", valid.State, " "+valid.Code+" ")
	if err != nil || assertion.Provider != "otp" || assertion.Subject != "+10000000003" || assertion.Email != "10000000003@otp.identity.invalid" || assertion.Metadata != `{"source":"otp","phone_verified":true}` {
		t.Fatalf("assertion=%+v err=%v", assertion, err)
	}
	auth.challenges["expired"] = authmodel.AuthProviderChallenge{TenantID: "tenant-a", Provider: "otp", State: "expired", Code: "123456", ExpiresAt: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)}
	if _, err := auth.ConsumeOTPChallenge(t.Context(), "tenant-a", "otp", "expired", "123456"); err == nil {
		t.Fatal("expired OTP accepted")
	}
	for _, input := range []struct{ tenant, provider, state string }{{"", "otp", "state"}, {"tenant-a", "", "state"}, {"tenant-a", "otp", ""}} {
		if _, err := auth.ConsumeOTPChallenge(t.Context(), input.tenant, input.provider, input.state, "code"); err == nil {
			t.Fatalf("invalid OTP consume=%+v accepted", input)
		}
	}
}
