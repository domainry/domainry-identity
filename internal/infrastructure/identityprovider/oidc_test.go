package identityprovider

import authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestStandardOIDCUsesVerifiedAccountEmail(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const clientID = "praxis-browser"
	const redirectURL = "https://console.example.com/api/auth/providers/company/callback"
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const nonce = "test-browser-nonce"
	opts := (&jose.SignerOptions{}).WithHeader("kid", "oidc-fixture")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, idEmail, userEmail, wantEmail string
		idVerified, userVerified            bool
	}{
		{name: "signed verified address", idEmail: "Member@example.com", idVerified: true, userEmail: "profile@example.com", wantEmail: "member@example.com"},
		{name: "verified address from matching subject profile", userEmail: "member@example.com", userVerified: true, wantEmail: "member@example.com"},
		{name: "provider has no verified address", idEmail: "member@example.com", userEmail: "member@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)
			previous := callbackHTTPClient
			callbackHTTPClient = server.Client()
			t.Cleanup(func() { callbackHTTPClient = previous })
			issuer := server.URL + "/"
			writeJSON := func(w http.ResponseWriter, value any) {
				w.Header().Set("Content-Type", "application/json")
				if err := json.NewEncoder(w).Encode(value); err != nil {
					t.Error("could not write the OIDC fixture response")
				}
			}
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, map[string]any{
					"issuer": issuer, "authorization_endpoint": server.URL + "/authorize",
					"token_endpoint": server.URL + "/token", "userinfo_endpoint": server.URL + "/userinfo",
					"jwks_uri": server.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
					"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
				})
			})
			mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
					{Key: &key.PublicKey, KeyID: "oidc-fixture", Algorithm: "RS256", Use: "sig"},
				}})
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				client, secret, ok := r.BasicAuth()
				if !ok || client != clientID || secret != "fixture-client-secret" || r.FormValue("code_verifier") != verifier || r.FormValue("redirect_uri") != redirectURL {
					t.Error("token request did not preserve the configured client, callback, and verifier")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				now := time.Now()
				claims, err := json.Marshal(map[string]any{
					"iss": issuer, "aud": clientID, "sub": "employee-1", "nonce": nonce,
					"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
					"email": tc.idEmail, "email_verified": tc.idVerified,
				})
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				signed, err := signer.Sign(claims)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				token, err := signed.CompactSerialize()
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				writeJSON(w, map[string]string{"access_token": "fixture-access-token", "token_type": "Bearer", "id_token": token})
			})
			mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer fixture-access-token" {
					t.Error("userinfo request did not use the provider access token")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				writeJSON(w, map[string]any{"sub": "employee-1", "email": tc.userEmail, "email_verified": tc.userVerified})
			})
			assertion, err := ExchangeOIDCCallback(t.Context(), "company", "fixture-code", authmodel.AuthProviderConfig{
				Issuer: issuer, AuthURL: server.URL + "/authorize", TokenURL: server.URL + "/token", UserInfoURL: server.URL + "/userinfo",
				ClientID: clientID, ClientSecret: "fixture-client-secret", RedirectURL: redirectURL,
			}, authmodel.AuthProviderChallenge{State: "fixture-state", Nonce: nonce, CodeVerifier: verifier})
			if err != nil {
				t.Fatal(err)
			}
			if !assertion.ProviderSubjectVerified || assertion.Subject != "employee-1" || assertion.Email != tc.wantEmail ||
				assertion.Claims["email"] != tc.wantEmail || (assertion.Claims["email_verified"] == "true") != (tc.wantEmail != "") {
				t.Fatal("OIDC callback did not return the verified subject and account email")
			}
		})
	}
}

func TestExchangeOIDCCallbackRejectsUnverifiedOAuthUserInfoFlow(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if got := r.FormValue("code"); got != "callback-code" {
			t.Fatalf("code = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"token-value"}`))
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer token-value" {
			t.Fatalf("authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sub":"subject-1","email":"USER@example.com","name":"User One"}`))
	})
	if _, err := ExchangeOIDCCallback(t.Context(), "oidc", "callback-code", authmodel.AuthProviderConfig{TokenURL: server.URL + "/token", UserInfoURL: server.URL + "/userinfo", ClientID: "client", ClientSecret: "secret"}, authmodel.AuthProviderChallenge{State: "state"}); err == nil {
		t.Fatal("OAuth-only userinfo flow was accepted as OIDC")
	}
}

func TestExchangeFeishuCallbackSendsBoundPKCEVerifier(t *testing.T) {
	const codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const codeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	digest := sha256.Sum256([]byte(codeVerifier))
	if got := base64.RawURLEncoding.EncodeToString(digest[:]); got != codeChallenge {
		t.Fatalf("code_challenge = %q, want %q", got, codeChallenge)
	}

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Code         string `json:"code"`
			CodeVerifier string `json:"code_verifier"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		verifierDigest := sha256.Sum256([]byte(payload.CodeVerifier))
		if payload.Code != "code" || base64.RawURLEncoding.EncodeToString(verifierDigest[:]) != codeChallenge {
			http.Error(w, "PKCE verification failed", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"code":0,"access_token":"feishu-token"}`))
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer feishu-token" {
			t.Fatal("missing bearer token")
		}
		_, _ = w.Write([]byte(`{"code":0,"data":{"union_id":"union-1","name":"Feishu User"}}`))
	})
	config := authmodel.AuthProviderConfig{TokenURL: server.URL + "/token", UserInfoURL: server.URL + "/userinfo"}
	assertion, err := ExchangeOIDCCallback(t.Context(), "feishu", "code", config, authmodel.AuthProviderChallenge{State: "state", CodeVerifier: codeVerifier})
	if err != nil {
		t.Fatal(err)
	}
	if assertion.Provider != "feishu" || assertion.Subject != "union-1" || !assertion.ProviderSubjectVerified {
		t.Fatalf("assertion = %#v", assertion)
	}
	if _, err := ExchangeOIDCCallback(t.Context(), "feishu", "code", config, authmodel.AuthProviderChallenge{State: "state"}); err == nil {
		t.Fatal("missing PKCE verifier was accepted")
	}
	if _, err := ExchangeOIDCCallback(t.Context(), "feishu", "code", config, authmodel.AuthProviderChallenge{State: "state", CodeVerifier: "wrong-verifier"}); err == nil {
		t.Fatal("incorrect PKCE verifier was accepted")
	}
}
