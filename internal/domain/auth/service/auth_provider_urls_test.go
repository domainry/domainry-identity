package service

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/crewjam/saml"
)

func TestOIDCProviderAuthorizationURL(t *testing.T) {
	if buildProviderAuthURL(" ", "client", "callback", "scope", "state", "nonce") != "" {
		t.Fatal("blank provider URL must remain blank")
	}
	if buildProviderAuthURL("%", "client", "callback", "scope", "state", "nonce") != "" {
		t.Fatal("invalid provider URL must remain blank")
	}

	withoutOptional := parseProviderURL(t, buildProviderAuthURL("https://identity.example/authorize", " client ", " callback ", " ", " state ", " "))
	if withoutOptional.Get("client_id") != "client" || withoutOptional.Get("scope") != "" || withoutOptional.Get("nonce") != "" {
		t.Fatalf("unexpected base provider query: %v", withoutOptional)
	}
	withOptional := parseProviderURL(t, buildProviderAuthURL("https://identity.example/authorize?existing=value", "client", "callback", "openid profile", "state", "nonce"))
	if withOptional.Get("scope") != "openid profile" || withOptional.Get("nonce") != "nonce" || withOptional.Get("existing") != "value" {
		t.Fatalf("unexpected optional provider query: %v", withOptional)
	}
}

func TestSAMLProviderAuthorizationURL(t *testing.T) {
	if buildSAMLProviderAuthURL(" ", "entity", "callback", "state") != "" {
		t.Fatal("blank SAML URL must remain blank")
	}
	if buildSAMLProviderAuthURL("%", "entity", "callback", "state") != "" {
		t.Fatal("invalid SAML URL must remain blank")
	}
	redirect := buildSAMLProviderAuthURL("https://identity.example/sso", " entity ", " callback ", " relay ")
	query := parseProviderURL(t, redirect)
	if query.Get("RelayState") != "relay" {
		t.Fatalf("unexpected relay state: %v", query)
	}
	request, err := saml.NewIdpAuthnRequest(&saml.IdentityProvider{}, httptest.NewRequest(http.MethodGet, redirect, nil))
	if err != nil {
		t.Fatal(err)
	}
	var authorization saml.AuthnRequest
	if err := xml.Unmarshal(request.RequestBuffer, &authorization); err != nil || authorization.AssertionConsumerServiceURL != "callback" ||
		authorization.Issuer == nil || authorization.Issuer.Value != "entity" || authorization.IssueInstant.IsZero() || authorization.ProtocolBinding != saml.HTTPPostBinding {
		t.Fatalf("unexpected SAML redirect request: %v", err)
	}
}

func parseProviderURL(t *testing.T, value string) url.Values {
	t.Helper()
	parsed, err := url.Parse(value)
	if err != nil {
		t.Fatalf("parse provider URL %q: %v", value, err)
	}
	return parsed.Query()
}
