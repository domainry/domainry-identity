package remotesdk

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	identitysdk "github.com/domainry/domainry-identity-sdk"
)

type browserAuthorizationTestBinding struct {
	identitysdk.Binding
	request identitysdk.BrowserAuthorizationRequest
}

type browserLoginOutcomeTestBinding struct {
	identitysdk.Binding
	challenge *browserLoginOutcomeTestAuthentication
}

func (binding *browserLoginOutcomeTestBinding) ChallengeAuthentication() identitysdk.ChallengeAuthentication {
	return binding.challenge
}

type browserLoginOutcomeTestAuthentication struct {
	identitysdk.ChallengeAuthentication
}

func (*browserLoginOutcomeTestAuthentication) LoginWithPasswordOutcome(_ context.Context, request identitysdk.PasswordLoginRequest) (identitysdk.AuthenticationOutcome, error) {
	return identitysdk.AuthenticationOutcome{
		Status: identitysdk.AuthenticationStatusAuthenticated,
		Session: &identitysdk.AuthSession{
			TenantID: "tenant-a", AccessToken: "access-a", RefreshToken: "refresh-a",
		},
	}, nil
}

func (binding *browserAuthorizationTestBinding) AuthorizeBrowserApplication(_ context.Context, request identitysdk.BrowserAuthorizationRequest) (identitysdk.BrowserAuthorizationResult, error) {
	binding.request = request
	return identitysdk.BrowserAuthorizationResult{AuthorizationCode: "code-a", ReturnURL: request.ReturnURL, State: request.State}, nil
}

func TestBrowserAuthorizationRequiresExactSourceApplicationCredential(t *testing.T) {
	registry, err := NewBrowserApplicationRegistry(
		map[string][]string{"praxis-console": {"https://console.example.test/auth/callback"}},
		map[string]string{"praxis-console": "console-browser-credential"},
	)
	if err != nil {
		t.Fatal(err)
	}
	binding := &browserAuthorizationTestBinding{}
	mux := http.NewServeMux()
	RegisterRoutes(mux, binding, browserAuthorizationTestSupport(), nil, registry)

	input := browserAuthorizationRequest{
		SourceApplicationKey: "praxis-secret", TargetApplicationKey: "praxis-control", RefreshToken: "refresh-a",
		ReturnURL: "https://console.example.test/auth/callback", State: "state-a",
		CodeChallenge: "abcdefghijklmnopqrstuvwxyzABCDEFGH012345678", CodeChallengeMethod: "S256",
	}
	response := serveBrowserAuthorization(t, mux, input, "console-browser-credential")
	if response.Code != http.StatusUnauthorized || binding.request.SourceApplicationKey != "" {
		t.Fatalf("status=%d request=%+v", response.Code, binding.request)
	}

	input.SourceApplicationKey = "praxis-console"
	response = serveBrowserAuthorization(t, mux, input, "console-browser-credential")
	if response.Code != http.StatusOK || binding.request.SourceApplicationKey != "praxis-console" || binding.request.TargetApplicationKey != "praxis-control" || binding.request.RefreshToken != "refresh-a" {
		t.Fatalf("status=%d request=%+v", response.Code, binding.request)
	}
}

func TestGlobalBrowserLoginReturnsAuthenticationOutcome(t *testing.T) {
	registry, err := NewBrowserApplicationRegistry(
		map[string][]string{"praxis-console": {"https://console.example.test/auth/callback"}},
		map[string]string{"praxis-console": "console-browser-credential"},
	)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterRoutes(mux, &browserLoginOutcomeTestBinding{challenge: &browserLoginOutcomeTestAuthentication{}}, browserAuthorizationTestSupport(), nil, registry)
	body, err := json.Marshal(identitysdk.PasswordLoginRequest{ApplicationKey: "praxis-console", Login: "admin@example.com", Password: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/identity/browser/login", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer console-browser-credential")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	var outcome identitysdk.AuthenticationOutcome
	if err := json.Unmarshal(response.Body.Bytes(), &outcome); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || outcome.Status != identitysdk.AuthenticationStatusAuthenticated || outcome.Session == nil || outcome.Session.RefreshToken != "refresh-a" {
		t.Fatalf("status=%d outcome=%+v", response.Code, outcome)
	}
}

func TestGlobalBrowserProviderCatalogDoesNotCrossTenantBoundary(t *testing.T) {
	registry, err := NewBrowserApplicationRegistry(
		map[string][]string{"praxis-console": {"https://console.example.test/auth/callback"}},
		map[string]string{"praxis-console": "console-browser-credential"},
	)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterRoutes(mux, &browserAuthorizationTestBinding{}, browserAuthorizationTestSupport(), nil, registry)
	request := httptest.NewRequest(http.MethodGet, "/identity/browser/providers", nil)
	request.Header.Set("Authorization", "Bearer console-browser-credential")
	request.Header.Set("X-Domainry-Application-Key", "praxis-console")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "[]\n" {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/identity/browser/providers?tenant_id=tenant-a", nil)
	request.Header.Set("Authorization", "Bearer console-browser-credential")
	request.Header.Set("X-Domainry-Application-Key", "praxis-console")
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("tenant selector status=%d body=%s", response.Code, response.Body.String())
	}
}

func serveBrowserAuthorization(t *testing.T, handler http.Handler, input browserAuthorizationRequest, credential string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/identity/browser/authorize", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+credential)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func browserAuthorizationTestSupport() Support {
	return Support{
		DecodeJSON: func(response http.ResponseWriter, request *http.Request, value any) bool {
			if err := json.NewDecoder(request.Body).Decode(value); err != nil {
				response.WriteHeader(http.StatusBadRequest)
				return false
			}
			return true
		},
		WriteJSON: func(response http.ResponseWriter, status int, value any) {
			response.Header().Set("Content-Type", "application/json")
			response.WriteHeader(status)
			_ = json.NewEncoder(response).Encode(value)
		},
		WriteError: func(response http.ResponseWriter, _ *http.Request, status int, _ string, _ ...string) {
			response.WriteHeader(status)
		},
		WriteServiceError: func(response http.ResponseWriter, _ *http.Request, _ error) {
			response.WriteHeader(http.StatusInternalServerError)
		},
	}
}

var _ identitysdk.BrowserSingleSignOn = (*browserAuthorizationTestBinding)(nil)
