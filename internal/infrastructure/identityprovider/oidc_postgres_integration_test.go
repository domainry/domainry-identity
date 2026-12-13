package identityprovider_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auditcontract "github.com/domainry/domainry-audit-sdk/contract"
	auditmodule "github.com/domainry/domainry-audit/module"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	"github.com/domainry/domainry-identity-sdk/browsergateway"
	"github.com/domainry/domainry-identity-sdk/remote"
	"github.com/domainry/domainry-identity/internal/composition"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	"github.com/domainry/domainry-identity/internal/infrastructure/identityprovider"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	"github.com/domainry/domainry-identity/internal/platform/config"
	httpserver "github.com/domainry/domainry-identity/internal/transport/http/server"
	metadatamodule "github.com/domainry/domainry-metadata/module"
	"github.com/go-jose/go-jose/v4"
)

const (
	oidcBrowserApp         = "praxis-console"
	oidcBrowserSecret      = "isolated-console-browser-credential"
	oidcFixtureClient      = "praxis-oidc-fixture-client"
	oidcFixtureSecret      = "isolated-oidc-client-credential"
	oidcEnterprise         = "oidc-enrollment.example.edu"
	oidcFixtureProvider    = "corporate_oidc"
	oidcFixtureFailureBody = "fixture-private-upstream-diagnostic"
)

const (
	oidcDiscoveryUnavailable = iota + 1
	oidcTokenUnavailable
	oidcKeysUnavailable
	oidcUserInfoUnavailable
	oidcTokenRejected
)

func TestEnterpriseOIDCPostgresBrowserLogin(t *testing.T) {
	dsn := os.Getenv("DOMAINRY_IDENTITY_OIDC_TEST_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL database is required")
	}
	parsedDSN, err := url.Parse(dsn)
	if err != nil || parsedDSN.Scheme != "postgresql" || parsedDSN.Hostname() != "127.0.0.1" ||
		!strings.HasPrefix(parsedDSN.Path, "/praxis_identity_test_") || parsedDSN.User == nil ||
		parsedDSN.User.Username() != strings.TrimPrefix(parsedDSN.Path, "/") {
		t.Fatal("OIDC acceptance requires a dedicated loopback PostgreSQL database and matching role")
	}

	idp, providerFailure := newPostgresOIDCProvider(t)
	owner := httptest.NewUnstartedServer(nil)
	t.Cleanup(owner.Close)
	ownerOrigin := "http://" + owner.Listener.Addr().String()
	console := httptest.NewUnstartedServer(nil)
	t.Cleanup(console.Close)
	consoleOrigin := "http://" + console.Listener.Addr().String()
	returnURL := consoleOrigin + "/auth/callback"
	providerPath := "/api/auth/providers/" + oidcFixtureProvider
	callbackURL := consoleOrigin + providerPath + "/callback"

	cfg := config.FromEnv()
	cfg.Environment = "development"
	cfg.DatabaseDriver, cfg.DatabaseDSN, cfg.DatabaseSchema = "postgres", dsn, "public"
	cfg.DatabaseMigrationMode = "apply"
	cfg.ManifestPath = filepath.Join(t.TempDir(), "domainry.template.json")
	if err := os.WriteFile(cfg.ManifestPath, []byte(`{
		"schema_version": "2", "template_id": "oidc_fixture", "name": "OIDC fixture", "version": "1.0.0",
		"objects": [],
		"roles": [{"key":"member","name":"Member","audience":"user","assignment_mode":"manual","risk_level":"normal","permissions":[]}]
	}`), 0o600); err != nil {
		t.Fatal("write the fixture member role")
	}
	cfg.IdentityTenantID, cfg.AuthIssuer = "tenant-primary", ownerOrigin
	cfg.AuthDefaultPassword, cfg.AuthInitialCredentialRotationRequired = "Domainry!123", false
	cfg.IdentityGlobalBrowserCredentials = map[string]string{oidcBrowserApp: oidcBrowserSecret}
	cfg.IdentityGlobalBrowserApplications = map[string][]string{oidcBrowserApp: {returnURL}}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("open isolated PostgreSQL pool")
	}
	t.Cleanup(func() { _ = db.Close() })
	var empty bool
	if err := db.QueryRowContext(t.Context(), "SELECT NOT EXISTS (SELECT 1 FROM pg_catalog.pg_tables WHERE schemaname = 'public')").Scan(&empty); err != nil || !empty {
		t.Fatal("OIDC acceptance database must start empty")
	}
	store, err := database.OpenBorrowedContext(t.Context(), cfg, db)
	if err != nil {
		t.Fatal("open isolated Identity database", err)
	}
	if err := store.EnsureSchema(t.Context()); err != nil {
		t.Fatal("prepare isolated Identity schema", err)
	}
	core, err := composition.New(t.Context(), cfg, store, composition.Options{
		TenantID: cfg.IdentityTenantID, AuditFactory: auditmodule.NewFactory(auditmodule.Options{}), MetadataFactory: metadatamodule.NewFactory(),
	})
	if err != nil {
		t.Fatal("assemble isolated Identity", err)
	}
	t.Cleanup(func() { _ = core.CloseContext(t.Context()) })
	if err := core.Binding.(identitysdk.OperationsPersistenceBinding).BindOperationsPersistence(); err != nil {
		t.Fatal("bind operations persistence", err)
	}
	if err := core.Binding.(identitysdk.SubjectLifecyclePersistenceBinding).BindSubjectLifecyclePersistence(); err != nil {
		t.Fatal("bind subject persistence", err)
	}
	app := identitysdk.ApplicationKey(cfg.IdentityBrowserApplicationKey)
	if _, err := core.Binding.Applications().Register(t.Context(), identitysdk.ApplicationRegistration{
		Application: identitysdk.ApplicationRef{TenantID: identitysdk.TenantID(cfg.IdentityTenantID), ApplicationKey: app},
	}); err != nil {
		t.Fatal("register the fixture administrator application", err)
	}
	admin, err := core.Binding.Authentication().LoginWithPassword(t.Context(), identitysdk.PasswordLoginRequest{
		TenantID: identitysdk.TenantID(cfg.IdentityTenantID), ApplicationKey: app, Login: "admin@example.com", Password: cfg.AuthDefaultPassword,
	})
	if err != nil || admin.AccessToken == "" {
		t.Fatal("sign in as the fixture administrator", err)
	}
	principal, err := core.Auth.PrincipalFromBearer(t.Context(), "Bearer "+admin.AccessToken, "fixture-domain-owner")
	if err != nil {
		t.Fatal("resolve the fixture administrator")
	}
	domain, err := core.Auth.CreateEnterpriseDomain(t.Context(), principal, authmodel.AuthEnterpriseDomainCreate{Domain: oidcEnterprise})
	if err != nil {
		t.Fatal("create the enterprise domain", err)
	}
	core.Auth.ConfigureEnterpriseDomainResolver(fixtureOIDCTXTRecord{name: domain.DNSRecordName, value: domain.DNSRecordValue})
	verification, err := core.Auth.PrepareEnterpriseDomainVerification(t.Context(), principal, domain.DomainID, domain.Revision)
	if err != nil {
		t.Fatal("verify the enterprise TXT record", err)
	}
	if _, err := core.Auth.CommitEnterpriseDomainVerification(t.Context(), principal, verification); err != nil {
		t.Fatal("publish the verified enterprise domain", err)
	}
	verifiedEvents, err := core.AuditBinding.Reader().List(t.Context(), cfg.IdentityTenantID, auditcontract.Query{
		Event: "auth_enterprise_domain_verified", RecordID: domain.DomainID, Limit: 10,
	})
	if err != nil || len(verifiedEvents) != 1 || verifiedEvents[0].ActorID != principal.UserID {
		t.Fatal("domain verification must write the tenant administrator's audit event")
	}
	assertOIDCAuditHasNoSecrets(t, verifiedEvents[0], domain.DNSRecordValue, admin.AccessToken)
	autoEnroll := true
	if _, _, err := core.ProviderConfiguration.SaveSetup(t.Context(), oidcFixtureProvider, "fixture-oidc-setup", authmodel.AuthProviderCredentialUpsertRequest{
		Label: "Enterprise OIDC", Type: "oidc", Issuer: idp.URL, AuthURL: idp.URL + "/authorize", TokenURL: idp.URL + "/token",
		UserInfoURL: idp.URL + "/userinfo", Scope: "openid email", ClientID: oidcFixtureClient, ClientSecret: oidcFixtureSecret,
		RedirectURL: callbackURL, AutoCreateUsers: &autoEnroll, DefaultRoleKey: "member",
	}, principal); err != nil {
		t.Fatal("save the tenant OIDC provider", err)
	}
	service, err := httpserver.NewWithCore(t.Context(), cfg, core)
	if err != nil {
		t.Fatal("mount Identity owner routes", err)
	}
	owner.Config.Handler = service.Routes()
	owner.Start()
	factory := remote.NewFactory(remote.Config{
		Endpoint: owner.URL, Issuer: ownerOrigin, Audience: oidcBrowserApp, BrowserApplicationCredential: oidcBrowserSecret,
	})
	binding, err := factory.Open(t.Context(), identitysdk.ApplicationRef{ApplicationKey: oidcBrowserApp})
	if err != nil {
		t.Fatal("open the Console Identity client", err)
	}
	t.Cleanup(func() { _ = binding.Close(t.Context()) })
	gateway, err := browsergateway.New(binding, browsergateway.Config{ApplicationKey: oidcBrowserApp, AllowGlobalApplication: true})
	if err != nil {
		t.Fatal("create the Console browser gateway", err)
	}
	consoleRoutes := http.NewServeMux()
	if err := gateway.RegisterRoutes(consoleRoutes, "/api"); err != nil {
		t.Fatal("mount the Console browser gateway", err)
	}
	console.Config.Handler = consoleRoutes
	console.Start()
	browser := console.Client()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	var providers []identitysdk.Provider
	discover := oidcBrowserRequest(t, browser, console.URL+"/api/auth/providers/discover", map[string]string{"enterprise_domain": oidcEnterprise})
	readOIDCBrowserResponse(t, discover, http.StatusOK, &providers)
	if len(providers) != 1 || providers[0].Key != oidcFixtureProvider || providers[0].Type != "oidc" || providers[0].Issuer != "" {
		t.Fatal("discovery must expose only the tenant's public OIDC option")
	}

	var previousState string
	for _, account := range []struct {
		name            string
		subject         string
		email           string
		emailVerified   bool
		allowLogin      bool
		providerFailure int32
		failureStatus   int
	}{
		{name: "unverified email", subject: "unverified-fixture-member", email: "member@" + oidcEnterprise},
		{name: "verified email outside admitted domain", subject: "other-domain-member", email: "member@unregistered.example.edu", emailVerified: true},
		{name: "discovery unavailable", subject: "discovery-fixture-member", email: "member@" + oidcEnterprise, emailVerified: true, providerFailure: oidcDiscoveryUnavailable, failureStatus: http.StatusServiceUnavailable},
		{name: "token endpoint unavailable", subject: "exchange-fixture-member", email: "member@" + oidcEnterprise, emailVerified: true, providerFailure: oidcTokenUnavailable, failureStatus: http.StatusServiceUnavailable},
		{name: "keys unavailable", subject: "key-fixture-member", email: "member@" + oidcEnterprise, emailVerified: true, providerFailure: oidcKeysUnavailable, failureStatus: http.StatusServiceUnavailable},
		{name: "userinfo unavailable", subject: "userinfo-fixture-member", email: "member@" + oidcEnterprise, emailVerified: true, providerFailure: oidcUserInfoUnavailable, failureStatus: http.StatusServiceUnavailable},
		{name: "token endpoint rejects the grant", subject: "rejected-fixture-member", email: "member@" + oidcEnterprise, emailVerified: true, providerFailure: oidcTokenRejected, failureStatus: http.StatusForbidden},
		{name: "verified enterprise member", subject: "verified-fixture-member", email: "member@" + oidcEnterprise, emailVerified: true, allowLogin: true},
	} {
		t.Run(account.name, func(t *testing.T) {
			providerFailure.Store(account.providerFailure)
			var challenge identitysdk.ProviderChallenge
			start := oidcBrowserRequest(t, browser, console.URL+providerPath+"/start", map[string]string{
				"return_url": returnURL, "enterprise_domain": oidcEnterprise,
			})
			readOIDCBrowserResponse(t, start, http.StatusOK, &challenge)
			authorization, err := url.Parse(challenge.AuthURL)
			if err != nil || authorization.Scheme+"://"+authorization.Host+authorization.Path != idp.URL+"/authorize" {
				t.Fatal("login must use the configured authorization endpoint")
			}
			query := authorization.Query()
			if challenge.State == "" || challenge.State == previousState || query.Get("state") != challenge.State ||
				query.Get("nonce") == "" || query.Get("code_challenge_method") != "S256" || len(query.Get("code_challenge")) != 43 ||
				query.Get("client_id") != oidcFixtureClient || query.Get("redirect_uri") != callbackURL {
				t.Fatal("login must start with fresh state, nonce, and S256 PKCE for the registered client")
			}
			previousState = challenge.State
			query.Set("fixture_subject", account.subject)
			query.Set("fixture_email", account.email)
			if account.emailVerified {
				query.Set("fixture_verified", "true")
			}
			authorize := oidcBrowserRequest(t, idp.Client(), idp.URL+"/authorize?"+query.Encode(), nil)
			readOIDCBrowserResponse(t, authorize, http.StatusSeeOther, nil)
			callback := authorize.Header.Get("Location")
			if !strings.HasPrefix(callback, callbackURL+"?") {
				t.Fatal("the provider must return to the registered callback")
			}
			result := oidcBrowserRequest(t, browser, callback, nil)
			if !account.allowLogin {
				status := account.failureStatus
				if status == 0 {
					status = http.StatusForbidden
				}
				var failure json.RawMessage
				readOIDCBrowserResponse(t, result, status, &failure)
				if result.Header.Get("Location") != "" || len(result.Cookies()) != 0 {
					t.Fatal("an ineligible enterprise account must not open a session")
				}
				if strings.Contains(string(failure), oidcFixtureFailureBody) ||
					status == http.StatusServiceUnavailable && !strings.Contains(string(failure), `"auth.provider_unavailable"`) {
					t.Fatal("the browser must receive a fixed error without the upstream diagnostic")
				}
				return
			}
			readOIDCBrowserResponse(t, result, http.StatusSeeOther, nil)
			destination, err := url.Parse(result.Header.Get("Location"))
			if err != nil {
				t.Fatal("invalid Console authorization redirect")
			}
			values := destination.Query()
			destination.RawQuery = ""
			if destination.String() != returnURL || values.Get("state") != challenge.State || values.Get("code") == "" {
				t.Fatal("the callback must return one Console authorization code")
			}
			readOIDCBrowserResponse(t, oidcBrowserRequest(t, browser, callback, nil), http.StatusForbidden, nil)
			exchange := map[string]string{"return_url": returnURL, "code": values.Get("code")}
			response := oidcBrowserRequest(t, browser, console.URL+"/api/auth/code/exchange", exchange)
			var session identitysdk.AuthSession
			readOIDCBrowserResponse(t, response, http.StatusOK, &session)
			if session.TenantID != cfg.IdentityTenantID || session.User.Email != account.email || session.DefaultRole != "member" ||
				session.AccessToken == "" || session.RefreshToken != "" || !slices.Contains(session.AuthenticationMethods, "federated") {
				t.Fatalf("unexpected browser session: tenant=%q expected_email=%t role=%q access=%t refresh_in_body=%t methods=%v",
					session.TenantID, session.User.Email == account.email, session.DefaultRole,
					session.AccessToken != "", session.RefreshToken != "", session.AuthenticationMethods)
			}
			cookies := response.Cookies()
			if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].Name != browsergateway.DefaultRefreshCookieName {
				t.Fatal("the refresh credential must be stored in an HttpOnly browser cookie")
			}
			repeated := oidcBrowserRequest(t, browser, console.URL+"/api/auth/code/exchange", exchange)
			readOIDCBrowserResponse(t, repeated, http.StatusForbidden, nil)
			if len(repeated.Cookies()) != 0 {
				t.Fatal("a consumed authorization code must not issue a session")
			}
			browserSession := *browser
			baseTransport := browser.Transport
			browserSession.Transport = oidcSessionTransport{base: baseTransport, cookie: cookies[0]}
			refresh := oidcBrowserRequest(t, &browserSession, console.URL+"/api/auth/refresh", map[string]string{})
			var refreshed identitysdk.AuthSession
			readOIDCBrowserResponse(t, refresh, http.StatusOK, &refreshed)
			rotated := refresh.Cookies()
			if refreshed.SessionID != session.SessionID || refreshed.TenantID != session.TenantID ||
				refreshed.RefreshToken != "" || len(rotated) != 1 || !rotated[0].HttpOnly || rotated[0].Value == cookies[0].Value {
				t.Fatal("the federated session must refresh with a rotated HttpOnly cookie")
			}
			browserSession.Transport = oidcSessionTransport{base: baseTransport, cookie: rotated[0]}
			readOIDCBrowserResponse(t, oidcBrowserRequest(t, &browserSession, console.URL+"/api/auth/logout", map[string]string{}), http.StatusNoContent, nil)
			var expired struct{ Code string }
			readOIDCBrowserResponse(t, oidcBrowserRequest(t, &browserSession, console.URL+"/api/auth/refresh", map[string]string{}), http.StatusForbidden, &expired)
			if expired.Code != "auth.session_expired" {
				t.Fatal("the logged-out federated session must reject further refreshes")
			}
		})
	}
	for _, expectation := range []struct {
		event  string
		result string
		count  int
	}{
		{event: "auth_login_succeeded", result: "success", count: 1},
		{event: "auth_login_failed", result: "failed", count: 7},
	} {
		events, err := core.AuditBinding.Reader().List(t.Context(), cfg.IdentityTenantID, auditcontract.Query{Event: expectation.event, Limit: 20})
		if err != nil {
			t.Fatal("read tenant authentication audit")
		}
		total := 0
		for _, event := range events {
			if event.Metadata["provider"] != oidcFixtureProvider {
				continue
			}
			total++
			if event.Metadata["result"] != expectation.result || event.Metadata["authentication_method"] != "provider" ||
				auditcontract.ClassifyEvent(event) != auditcontract.EventClassOperations {
				t.Fatal("unexpected federated authentication audit classification")
			}
			assertOIDCAuditHasNoSecrets(t, event, oidcFixtureSecret, oidcBrowserSecret, oidcEnterprise,
				"unregistered.example.edu", "fixture-code-", "fixture-access-", oidcFixtureFailureBody)
		}
		if total != expectation.count {
			t.Fatalf("expected %d provider audit events for %s, got %d", expectation.count, expectation.event, total)
		}
	}
}

func assertOIDCAuditHasNoSecrets(t *testing.T, event auditcontract.Event, forbidden ...string) {
	t.Helper()
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal("serialize the audit projection")
	}
	for _, value := range forbidden {
		if value == "" || strings.Contains(string(encoded), value) {
			t.Fatal("audit event contains sensitive input")
		}
	}
}

type oidcSessionTransport struct {
	base   http.RoundTripper
	cookie *http.Cookie
}

func (transport oidcSessionTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = request.Clone(request.Context())
	request.AddCookie(transport.cookie)
	return transport.base.RoundTrip(request)
}

type fixtureOIDCTXTRecord struct{ name, value string }

func (record fixtureOIDCTXTRecord) LookupTXT(_ context.Context, name string) ([]string, error) {
	if name == record.name {
		return []string{record.value}, nil
	}
	return nil, nil
}

func newPostgresOIDCProvider(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal("generate the test provider signing key")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "postgres-oidc-fixture"))
	if err != nil {
		t.Fatal("create the test provider signer")
	}
	type authorization struct {
		subject, email, nonce, challenge, callback string
		verified                                   bool
	}
	var codes sync.Map
	var tokens sync.Map
	var failure atomic.Int32
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	server.Client().CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(identityprovider.UseOIDCTestHTTPClient(server.Client()))
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if failure.Load() == oidcDiscoveryUnavailable {
			http.Error(w, oidcFixtureFailureBody, http.StatusServiceUnavailable)
			return
		}
		writeOIDCFixtureJSON(w, map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
			"userinfo_endpoint": server.URL + "/userinfo", "jwks_uri": server.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"}, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		if failure.Load() == oidcKeysUnavailable {
			http.Error(w, oidcFixtureFailureBody, http.StatusServiceUnavailable)
			return
		}
		writeOIDCFixtureJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "postgres-oidc-fixture", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, request *http.Request) {
		query := request.URL.Query()
		grant := authorization{
			subject: query.Get("fixture_subject"), email: query.Get("fixture_email"), nonce: query.Get("nonce"), challenge: query.Get("code_challenge"),
			callback: query.Get("redirect_uri"), verified: query.Get("fixture_verified") == "true",
		}
		target, err := url.Parse(grant.callback)
		if err != nil || !target.IsAbs() || grant.subject == "" || query.Get("client_id") != oidcFixtureClient {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		code := "fixture-code-" + grant.subject
		codes.Store(code, grant)
		target.RawQuery = url.Values{"code": {code}, "state": {query.Get("state")}}.Encode()
		http.Redirect(w, request, target.String(), http.StatusSeeOther)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, request *http.Request) {
		client, secret, basicAuth := request.BasicAuth()
		if !basicAuth {
			client, secret = request.FormValue("client_id"), request.FormValue("client_secret")
		}
		code := request.FormValue("code")
		record, found := codes.Load(code)
		grant, validGrant := record.(authorization)
		verifier := sha256.Sum256([]byte(request.FormValue("code_verifier")))
		if !found || !validGrant || client != oidcFixtureClient || secret != oidcFixtureSecret ||
			request.FormValue("redirect_uri") != grant.callback || base64.RawURLEncoding.EncodeToString(verifier[:]) != grant.challenge {
			t.Error("provider token exchange must preserve the registered client, callback and PKCE binding")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch failure.Load() {
		case oidcTokenUnavailable:
			http.Error(w, oidcFixtureFailureBody, http.StatusServiceUnavailable)
			return
		case oidcTokenRejected:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			writeOIDCFixtureJSON(w, map[string]string{"error": "invalid_grant", "error_description": oidcFixtureFailureBody})
			return
		}
		if _, found := codes.LoadAndDelete(code); !found {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now()
		claims, err := json.Marshal(map[string]any{
			"iss": server.URL, "aud": oidcFixtureClient, "sub": grant.subject, "nonce": grant.nonce,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "email": grant.email, "email_verified": grant.verified,
		})
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		signed, err := signer.Sign(claims)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		idToken, err := signed.CompactSerialize()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		access := "fixture-access-" + grant.subject
		tokens.Store(access, grant)
		writeOIDCFixtureJSON(w, map[string]string{"access_token": access, "id_token": idToken, "token_type": "Bearer"})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, request *http.Request) {
		if failure.Load() == oidcUserInfoUnavailable {
			http.Error(w, oidcFixtureFailureBody, http.StatusServiceUnavailable)
			return
		}
		record, found := tokens.Load(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		if !found {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		grant := record.(authorization)
		writeOIDCFixtureJSON(w, map[string]any{"sub": grant.subject, "email": grant.email, "email_verified": grant.verified})
	})
	return server, &failure
}

func writeOIDCFixtureJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func oidcBrowserRequest(t *testing.T, browser *http.Client, target string, data map[string]string) *http.Response {
	t.Helper()
	method := http.MethodGet
	var body io.Reader
	if data != nil {
		method = http.MethodPost
		input, err := json.Marshal(data)
		if err != nil {
			t.Fatal("encode browser test input")
		}
		body = strings.NewReader(string(input))
	}
	request, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatal("build browser test request")
	}
	if data != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := browser.Do(request)
	if err != nil {
		t.Fatal("send browser test request")
	}
	return response
}

func readOIDCBrowserResponse(t *testing.T, response *http.Response, status int, value any) {
	t.Helper()
	defer response.Body.Close()
	if response.StatusCode != status {
		var failure struct{ Code string }
		_ = json.NewDecoder(response.Body).Decode(&failure)
		t.Fatalf("HTTP %d, want %d, code=%q", response.StatusCode, status, failure.Code)
	}
	if value != nil && json.NewDecoder(response.Body).Decode(value) != nil {
		t.Fatal("unexpected browser response schema")
	}
}
