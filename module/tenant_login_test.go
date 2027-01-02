package module_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/domainry/domainry-foundation/requestcontext"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityhttpapi "github.com/domainry/domainry-identity-sdk/httpapi"
	identitymodule "github.com/domainry/domainry-identity/module"
)

type testTenantResolver map[identitysdk.TenantID]identitysdk.TenantID

func (r testTenantResolver) ResolveTenant(_ context.Context, ref identitysdk.TenantID) (identitysdk.TenantID, error) {
	if id := r[ref]; id != "" {
		return id, nil
	}
	return "", errors.New("unavailable")
}

func TestEmbeddedHostTenantLoginAfterAtomicBootstrap(t *testing.T) {
	initialCatalog := m1TenantBootstrapRoleCatalog()
	initialCatalog.Roles[0].Permissions = []identitysdk.ProjectRolePermission{
		{PermissionKey: "identity.users.list", DataScope: "all"},
		{PermissionKey: "auth.providers.setup", DataScope: "all"},
	}
	bootstrap, db := openTenantIdentityBootstrapCatalog(t, initialCatalog)
	a := tenantIdentityBootstrapRequest("tenant-primary", "bootstrap-a")
	tx := beginBootstrapTx(t, db)
	receipt, err := bootstrap.BootstrapTenantIdentity(t.Context(), a, identitysdk.EmbeddedTransaction{Executor: tx})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	completeTenantIdentityBootstrap(t, bootstrap, receipt, identitysdk.TenantIdentityBootstrapTransactionCommitted)
	primaryCredential, err := bootstrap.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: a.TenantID, ReceiptID: receipt.ReceiptID})
	if err != nil {
		t.Fatal(err)
	}
	resolver := testTenantResolver{"public-a": "tenant-primary", "tenant-primary": "tenant-primary", "public-b": "tenant-b", "tenant-b": "tenant-b"}
	factory := testIdentityFactory(identitymodule.Options{IdentityVersion: "test", DatabaseDriver: "sqlite"})
	handle := identitysdk.DatabaseHandle{Pool: db, Driver: "sqlite", Migrations: &testEmbeddedMigrationRegistrar{}, TenantResolver: resolver}
	binding, err := factory.OpenWithDatabase(t.Context(), identitysdk.ApplicationRef{TenantID: "tenant-primary", ApplicationKey: "runtime"}, handle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = binding.Close(context.Background()) })
	installAndBindModuleSharedOperations(t, db, binding)
	catalog := initialCatalog
	if catalog.SourceOwner == "" {
		catalog.SourceOwner = "application:runtime"
	}
	if err := binding.(identitysdk.BootstrapProjectRoleCatalogBinder).BindBootstrapProjectRoleCatalog(t.Context(), catalog); err != nil {
		t.Fatal(err)
	}
	provisioner := binding.(identitysdk.TenantIdentityBootstrap)
	b := tenantIdentityBootstrapRequest("tenant-b", "bootstrap-b")
	// A duplicate login in B must roll back the application registration and graph.
	duplicate := b
	duplicate.InitialAdminLoginID = "  admin@example.test  "
	rejectedTx := beginBootstrapTx(t, db)
	if _, err := provisioner.BootstrapTenantIdentity(t.Context(), duplicate, identitysdk.EmbeddedTransaction{Executor: rejectedTx}); err == nil {
		_ = rejectedTx.Rollback()
		t.Fatal("duplicate global login accepted")
	}
	if err := rejectedTx.Rollback(); err != nil {
		t.Fatal(err)
	}
	assertTenantBootstrapZero(t, db, b.TenantID)
	tx = beginBootstrapTx(t, db)
	receipt, err = provisioner.BootstrapTenantIdentity(t.Context(), b, identitysdk.EmbeddedTransaction{Executor: tx})
	if err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := provisioner.CompleteTenantIdentityBootstrap(t.Context(), identitysdk.TenantIdentityBootstrapCompletion{TenantID: b.TenantID, ReceiptID: receipt.ReceiptID, Outcome: identitysdk.TenantIdentityBootstrapTransactionCommitted}); err != nil {
		t.Fatal(err)
	}
	credential, err := provisioner.ClaimTenantIdentityBootstrapCredential(t.Context(), identitysdk.TenantIdentityBootstrapCredentialClaim{TenantID: b.TenantID, ReceiptID: receipt.ReceiptID})
	if err != nil {
		t.Fatal(err)
	}
	assertIdentityRowCount(t, db, "_identity_applications", b.TenantID, 1)
	session, err := binding.Authentication().LoginWithPassword(t.Context(), identitysdk.PasswordLoginRequest{TenantID: "public-b", Login: credential.LoginID, Password: credential.InitialPassword})
	if err != nil {
		t.Fatal("canonical login", err)
	}
	if session.TenantID != b.TenantID || !session.MustChangePassword {
		t.Fatal("invalid B session scope")
	}
	session, err = binding.Credentials().ChangePassword(t.Context(), identitysdk.ChangePasswordRequest{AccessToken: session.AccessToken, CurrentPassword: credential.InitialPassword, NewPassword: "Tenant-B-Test-Password!29", IdempotencyKey: "change-b-password"})
	if err != nil {
		t.Fatal("change password", err)
	}
	session, err = binding.Authentication().RefreshSession(t.Context(), identitysdk.RefreshRequest{TenantID: "tenant-b", RefreshToken: session.RefreshToken})
	if err != nil {
		t.Fatal("refresh", err)
	}
	verified, err := binding.Tokens().Verify(t.Context(), identitysdk.VerifyTokenRequest{AccessToken: session.AccessToken})
	if err != nil {
		t.Fatal("token", err)
	}
	principal, err := binding.Principals().Resolve(requestcontext.WithTenantID(t.Context(), string(verified.TenantID)), identitysdk.PrincipalResolutionRequest{SubjectID: verified.SubjectID})
	if err != nil {
		t.Fatal("principal", err)
	}
	if principal.Principal.TenantID != b.TenantID {
		t.Fatal("principal escaped B")
	}
	// Management requests derive scope from the verified bearer, even without
	// an explicit tenant header; conflicting client scope cannot override it.
	mount := func(app identitysdk.Binding) http.Handler {
		mux := http.NewServeMux()
		for _, adapter := range app.(identityhttpapi.Provider).HTTPAdapters() {
			for _, route := range adapter.Routes() {
				mux.Handle(route.Pattern(), adapter.Handler())
			}
		}
		return mux
	}
	mounted := mount(binding)
	primarySession, err := binding.Authentication().LoginWithPassword(t.Context(), identitysdk.PasswordLoginRequest{TenantID: identitysdk.TenantID(a.TenantID), Login: primaryCredential.LoginID, Password: primaryCredential.InitialPassword})
	if err != nil {
		t.Fatal(err)
	}
	primarySession, err = binding.Credentials().ChangePassword(t.Context(), identitysdk.ChangePasswordRequest{AccessToken: primarySession.AccessToken, CurrentPassword: primaryCredential.InitialPassword, NewPassword: "Tenant-A-Test-Password!29", IdempotencyKey: "change-a-password"})
	if err != nil {
		t.Fatal(err)
	}
	// A provider challenge belongs to the application that started it.
	// Mount B against the same host pool without opening a network listener.
	linked, err := factory.OpenWithDatabase(t.Context(), identitysdk.ApplicationRef{TenantID: "tenant-b", ApplicationKey: "runtime"}, handle)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = linked.Close(context.Background()) })
	assertFederatedLoginResolvesLinkedTenant(t, mounted, mount(linked), primarySession.AccessToken, session.AccessToken)
	unscopedLogin := httptest.NewRecorder()
	unscopedRequest := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(`{"login":"`+b.InitialAdminLoginID+`","password":"Tenant-B-Test-Password!29"}`))
	mounted.ServeHTTP(unscopedLogin, unscopedRequest)
	if unscopedLogin.Code != http.StatusOK || !strings.Contains(unscopedLogin.Body.String(), `"tenant_id":"tenant-b"`) {
		t.Fatalf("unscoped login did not resolve its unique Tenant: status=%d body=%s", unscopedLogin.Code, unscopedLogin.Body.String())
	}
	cookies := unscopedLogin.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value == "" {
		t.Fatalf("unscoped login refresh cookie=%#v", cookies)
	}
	unscopedRefreshRequest := httptest.NewRequest(http.MethodPost, "/auth/refresh", strings.NewReader(`{}`))
	unscopedRefreshRequest.AddCookie(cookies[0])
	unscopedRefresh := httptest.NewRecorder()
	mounted.ServeHTTP(unscopedRefresh, unscopedRefreshRequest)
	if unscopedRefresh.Code != http.StatusOK || !strings.Contains(unscopedRefresh.Body.String(), `"tenant_id":"tenant-b"`) {
		t.Fatalf("unscoped refresh did not recover its Tenant: status=%d body=%s", unscopedRefresh.Code, unscopedRefresh.Body.String())
	}
	for _, header := range []string{"", "tenant-primary"} {
		request := httptest.NewRequest(http.MethodGet, "/identity/users", nil)
		request.Header.Set("Authorization", "Bearer "+session.AccessToken)
		request.Header.Set("X-Tenant-ID", header)
		response := httptest.NewRecorder()
		mounted.ServeHTTP(response, request)
		if header != "" {
			if response.Code != http.StatusForbidden {
				t.Fatalf("conflicting tenant status %d", response.Code)
			}
			continue
		}
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), credential.LoginID) || strings.Contains(response.Body.String(), a.InitialAdminLoginID) {
			t.Fatalf("management request did not remain within B: status %d", response.Code)
		}
	}
	delete(resolver, "public-b")
	delete(resolver, "tenant-b")
	if _, err := binding.Authentication().RefreshSession(t.Context(), identitysdk.RefreshRequest{TenantID: "tenant-b", RefreshToken: session.RefreshToken}); err == nil {
		t.Fatal("inactive refresh accepted")
	}
	if _, err := binding.Authentication().CurrentSession(t.Context(), identitysdk.CurrentSessionRequest{AccessToken: session.AccessToken}); err == nil {
		t.Fatal("inactive token accepted")
	}
}

func assertFederatedLoginResolvesLinkedTenant(t *testing.T, mounted, linked http.Handler, primaryAccessToken, linkedAccessToken string) {
	t.Helper()
	provider := localProvider{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			var payload struct {
				CodeVerifier string `json:"code_verifier"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || strings.TrimSpace(payload.CodeVerifier) == "" {
				http.Error(w, "missing PKCE verifier", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"access_token":"feishu-access"}`))
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer feishu-access" {
				http.Error(w, "invalid token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"union_id":"feishu-user-b","name":"Tenant B User"}}`))
		default:
			http.NotFound(w, r)
		}
	})}

	setupBody := `{"type":"oidc","client_id":"feishu-app","client_secret":"feishu-secret","redirect_url":"http://localhost/auth/providers/feishu/callback","token_url":"https://provider.test/token","userinfo_url":"https://provider.test/userinfo","scope":"openid","auto_create_users":false}`
	setupRequest := httptest.NewRequest(http.MethodPut, "/auth/providers/feishu/setup", strings.NewReader(setupBody))
	setupRequest.Header.Set("Content-Type", "application/json")
	setupRequest.Header.Set("Idempotency-Key", "setup-feishu")
	setupRequest.Header.Set("Authorization", "Bearer "+primaryAccessToken)
	setupResponse := httptest.NewRecorder()
	mounted.ServeHTTP(setupResponse, setupRequest)
	if setupResponse.Code != http.StatusOK {
		t.Fatalf("configure Feishu provider status=%d body=%s", setupResponse.Code, setupResponse.Body.String())
	}

	const returnURL = "http://localhost:3100/auth/callback"
	startLink := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/auth/external-accounts/feishu/link/start", strings.NewReader(`{"return_url":"`+returnURL+`"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+linkedAccessToken)
		request.Header.Set("X-Tenant-ID", "tenant-b")
		response := httptest.NewRecorder()
		mounted.ServeHTTP(response, request)
		return response
	}
	if denied := startLink(); denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "auth.provider_not_configured") {
		t.Fatalf("Tenant B used Tenant A provider settings: status=%d", denied.Code)
	}
	linkedSetup := httptest.NewRequest(http.MethodPut, "/auth/providers/feishu/setup", strings.NewReader(setupBody))
	linkedSetup.Header.Set("Content-Type", "application/json")
	linkedSetup.Header.Set("Idempotency-Key", "setup-feishu")
	linkedSetup.Header.Set("Authorization", "Bearer "+linkedAccessToken)
	linkedResponse := httptest.NewRecorder()
	mounted.ServeHTTP(linkedResponse, linkedSetup)
	if linkedResponse.Code != http.StatusOK {
		t.Fatalf("configure Tenant B provider status=%d body=%s", linkedResponse.Code, linkedResponse.Body.String())
	}
	linkResponse := startLink()
	var linkStarted struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(linkResponse.Body.Bytes(), &linkStarted); err != nil || linkResponse.Code != http.StatusOK || linkStarted.State == "" {
		t.Fatalf("link Tenant B Feishu account status=%d body=%s err=%v", linkResponse.Code, linkResponse.Body.String(), err)
	}
	linkCallback := httptest.NewRecorder()
	mounted.ServeHTTP(linkCallback, provider.bind(httptest.NewRequest(http.MethodGet, "/auth/providers/feishu/callback?code=provider-code&state="+url.QueryEscape(linkStarted.State), nil)))
	if linkCallback.Code != http.StatusSeeOther {
		t.Fatalf("link callback status=%d body=%s", linkCallback.Code, linkCallback.Body.String())
	}

	login := func(app http.Handler) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/auth/providers/feishu/start", strings.NewReader(`{"return_url":"`+returnURL+`"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.ServeHTTP(response, request)
		var started struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &started); err != nil || response.Code != http.StatusOK || started.State == "" {
			t.Fatalf("Feishu start status=%d body=%s err=%v", response.Code, response.Body.String(), err)
		}
		callback := httptest.NewRecorder()
		mounted.ServeHTTP(callback, provider.bind(httptest.NewRequest(http.MethodGet, "/auth/providers/feishu/callback?code=provider-code&state="+url.QueryEscape(started.State), nil)))
		return callback
	}
	if denied := login(mounted); denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "auth.external_account_unlinked") {
		t.Fatalf("default Tenant A used Tenant B account: status=%d", denied.Code)
	}
	callbackResponse := login(linked)
	if callbackResponse.Code != http.StatusSeeOther {
		t.Fatalf("Feishu callback status=%d body=%s", callbackResponse.Code, callbackResponse.Body.String())
	}
	redirect, err := url.Parse(callbackResponse.Header().Get("Location"))
	if err != nil || redirect.Query().Get("code") == "" {
		t.Fatalf("Feishu callback redirect=%q err=%v", callbackResponse.Header().Get("Location"), err)
	}

	exchangeRequest := httptest.NewRequest(http.MethodPost, "/auth/code/exchange", strings.NewReader(`{"code":"`+redirect.Query().Get("code")+`","return_url":"`+returnURL+`"}`))
	exchangeRequest.Header.Set("Content-Type", "application/json")
	exchangeResponse := httptest.NewRecorder()
	mounted.ServeHTTP(exchangeResponse, exchangeRequest)
	if exchangeResponse.Code != http.StatusOK || !strings.Contains(exchangeResponse.Body.String(), `"tenant_id":"tenant-b"`) {
		t.Fatalf("unscoped authorization-code exchange status=%d body=%s", exchangeResponse.Code, exchangeResponse.Body.String())
	}
}
