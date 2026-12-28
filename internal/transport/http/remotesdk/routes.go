package remotesdk

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
)

type applicationServiceTokenAuthority interface {
	IssueAuthenticatedApplicationServiceToken(context.Context, identitysdk.ExchangeApplicationServiceTokenRequest, string) (identitysdk.ApplicationServiceToken, error)
	VerifyApplicationServiceToken(context.Context, identitysdk.VerifyApplicationServiceTokenRequest) (identitysdk.ApplicationServicePrincipal, error)
}

type browserOTPVerifier interface {
	VerifyBrowserOTP(context.Context, identitysdk.ApplicationKey, string, string, string) (identitysdk.AuthenticationOutcome, error)
}

type actionAssuranceBinding interface {
	ActionAssurance() identitysdk.ActionAssurance
}

type browserAuthorizationRequest struct {
	SourceApplicationKey identitysdk.ApplicationKey `json:"source_application_key"`
	TargetApplicationKey identitysdk.ApplicationKey `json:"target_application_key"`
	RefreshToken         string                     `json:"refresh_token"`
	ReturnURL            string                     `json:"return_url"`
	State                string                     `json:"state"`
	CodeChallenge        string                     `json:"code_challenge"`
	CodeChallengeMethod  string                     `json:"code_challenge_method"`
}

type Support struct {
	DecodeJSON        func(http.ResponseWriter, *http.Request, any) bool
	WriteJSON         func(http.ResponseWriter, int, any)
	WriteError        func(http.ResponseWriter, *http.Request, int, string, ...string)
	WriteServiceError func(http.ResponseWriter, *http.Request, error)
}

type RouteRegistrar interface {
	Handle(string, http.Handler)
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}

func (s Support) decodeJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	return s.DecodeJSON(w, r, value)
}

func (s Support) writeJSON(w http.ResponseWriter, status int, value any) {
	s.WriteJSON(w, status, value)
}

func (s Support) writeError(w http.ResponseWriter, r *http.Request, status int, code string, params ...string) {
	s.WriteError(w, r, status, code, params...)
}

func (s Support) writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	s.WriteServiceError(w, r, err)
}

func RegisterRoutes(registrar RouteRegistrar, binding identitysdk.Binding, support Support, credentials *ApplicationCredentialRegistry, browserApplications ...*BrowserApplicationRegistry) {
	var browserRegistry *BrowserApplicationRegistry
	if len(browserApplications) > 0 {
		browserRegistry = browserApplications[0]
	}
	registrar.HandleFunc("GET /identity/discovery", func(w http.ResponseWriter, _ *http.Request) {
		descriptor := binding.Descriptor()
		descriptor.Mode = identitysdk.DeploymentModeSaaS
		// SaaS serves multiple registered applications. The caller's expected
		// audience is client configuration and is verified on every token;
		// discovery describes the issuer and protocol, not one tenant app.
		descriptor.Audience = ""
		support.writeJSON(w, http.StatusOK, descriptor)
	})
	registrar.HandleFunc("POST /identity/browser/login", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.PasswordLoginRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), request.ApplicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		if request.TenantID != "" {
			support.writeError(w, r, http.StatusBadRequest, "identity.tenant_scope_forbidden")
			return
		}
		challengeBinding, ok := binding.(identitysdk.ChallengeAuthenticationBinding)
		if !ok || challengeBinding.ChallengeAuthentication() == nil {
			support.writeError(w, r, http.StatusNotImplemented, "identity.challenge_authentication_unavailable")
			return
		}
		outcome, err := challengeBinding.ChallengeAuthentication().LoginWithPasswordOutcome(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, outcome)
	})
	registrar.HandleFunc("GET /identity/browser/providers", func(w http.ResponseWriter, r *http.Request) {
		applicationKey := identitysdk.ApplicationKey(strings.TrimSpace(r.Header.Get("X-Domainry-Application-Key")))
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), applicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		if strings.TrimSpace(r.Header.Get("X-Domainry-Tenant-ID")) != "" || strings.TrimSpace(r.URL.Query().Get("tenant_id")) != "" {
			support.writeError(w, r, http.StatusBadRequest, "identity.tenant_scope_forbidden")
			return
		}
		// A global login surface cannot choose one tenant's providers before the
		// user's tenant is known. Returning no enterprise providers preserves the
		// password/tenant-discovery path without exposing cross-tenant metadata.
		support.writeJSON(w, http.StatusOK, []identitysdk.Provider{})
	})
	registrar.HandleFunc("POST /identity/browser/providers/discover", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		application := identitysdk.ApplicationKey(strings.TrimSpace(r.Header.Get("X-Domainry-Application-Key")))
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), application) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		var input struct {
			EnterpriseDomain string `json:"enterprise_domain"`
		}
		if !support.decodeJSON(w, r, &input) {
			return
		}
		if strings.TrimSpace(input.EnterpriseDomain) == "" || len(input.EnterpriseDomain) > 253 {
			support.writeError(w, r, http.StatusBadRequest, "identity.enterprise_login_request_invalid")
			return
		}
		providers, err := binding.Authentication().Providers(r.Context(), identitysdk.ProviderQuery{EnterpriseDomain: input.EnterpriseDomain})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, providers)
	})
	registrar.HandleFunc("POST /identity/browser/providers/{provider}/start", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			ApplicationKey   identitysdk.ApplicationKey `json:"application_key"`
			EnterpriseDomain string                     `json:"enterprise_domain,omitempty"`
			ReturnURL        string                     `json:"return_url"`
			Phone            string                     `json:"phone,omitempty"`
		}
		if !support.decodeJSON(w, r, &input) {
			return
		}
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), input.ApplicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		if strings.TrimSpace(input.ReturnURL) == "" {
			support.writeError(w, r, http.StatusBadRequest, "identity.redirect_url_invalid")
			return
		}
		challenge, err := binding.Authentication().BeginFederatedLogin(r.Context(), identitysdk.BeginFederatedLoginRequest{
			ApplicationKey: input.ApplicationKey, Provider: r.PathValue("provider"), ReturnURL: input.ReturnURL, Phone: input.Phone, EnterpriseDomain: input.EnterpriseDomain,
		})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		support.writeJSON(w, http.StatusOK, challenge)
	})
	registrar.HandleFunc("POST /identity/browser/providers/{provider}/verify", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var input struct {
			ApplicationKey identitysdk.ApplicationKey `json:"application_key"`
			State          string                     `json:"state"`
			Code           string                     `json:"code"`
		}
		if !support.decodeJSON(w, r, &input) {
			return
		}
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), input.ApplicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		verifier, ok := binding.(browserOTPVerifier)
		if !ok {
			support.writeError(w, r, http.StatusNotImplemented, "identity.challenge_authentication_unavailable")
			return
		}
		outcome, err := verifier.VerifyBrowserOTP(r.Context(), input.ApplicationKey, r.PathValue("provider"), input.State, input.Code)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, outcome)
	})
	registrar.HandleFunc("POST /identity/browser/refresh", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.RefreshRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), request.ApplicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		request.TenantID = ""
		session, err := binding.Authentication().RefreshSession(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, session)
	})
	// The calling gateway owns the browser cookie. Only an authenticated
	// application may receive the rotated refresh credential in the response.
	registrar.HandleFunc("POST /identity/browser/change-password", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		application := identitysdk.ApplicationKey(strings.TrimSpace(r.Header.Get("X-Domainry-Application-Key")))
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), application) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		var input struct {
			AccessToken     string `json:"access_token"`
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if !support.decodeJSON(w, r, &input) {
			return
		}
		verified, err := binding.Tokens().Verify(r.Context(), identitysdk.VerifyTokenRequest{
			AccessToken: input.AccessToken, Audience: application,
		})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		for _, tenant := range []string{r.Header.Get("X-Tenant-ID"), r.Header.Get("X-Domainry-Tenant-ID"), r.URL.Query().Get("tenant_id")} {
			if tenant != "" && tenant != string(verified.TenantID) {
				support.writeError(w, r, http.StatusForbidden, "auth.tenant_mismatch")
				return
			}
		}
		session, err := binding.Credentials().ChangePassword(r.Context(), identitysdk.ChangePasswordRequest{
			AccessToken: input.AccessToken, CurrentPassword: input.CurrentPassword, NewPassword: input.NewPassword,
			IdempotencyKey: strings.TrimSpace(r.Header.Get("Idempotency-Key")),
		})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, session)
	})
	registrar.HandleFunc("POST /identity/browser/session/tenant", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var request struct {
			TenantID            identitysdk.TenantID       `json:"tenant_id"`
			ApplicationKey      identitysdk.ApplicationKey `json:"application_key"`
			AccessToken         string                     `json:"access_token"`
			RefreshToken        string                     `json:"refresh_token"`
			SelectionCredential string                     `json:"selection_credential"`
		}
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), request.ApplicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		authentication, ok := binding.Authentication().(identitysdk.SessionTenantAuthentication)
		if !ok {
			support.writeError(w, r, http.StatusNotImplemented, "identity.session_tenant_authentication_unavailable")
			return
		}
		var session identitysdk.AuthSession
		var err error
		switch {
		case request.AccessToken != "" && request.RefreshToken != "" && request.SelectionCredential == "":
			session, err = authentication.SwitchSessionTenant(r.Context(), identitysdk.SwitchTenantRequest{
				TenantID: request.TenantID, ApplicationKey: request.ApplicationKey,
				AccessToken: request.AccessToken, RefreshToken: request.RefreshToken,
			})
		case request.SelectionCredential != "" && request.AccessToken == "" && request.RefreshToken == "":
			session, err = authentication.CompleteTenantSelection(r.Context(), identitysdk.CompleteTenantSelectionRequest{
				TenantID: request.TenantID, ApplicationKey: request.ApplicationKey, SelectionCredential: request.SelectionCredential,
			})
		default:
			support.writeError(w, r, http.StatusBadRequest, "identity.session_tenant_switch_invalid")
			return
		}
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, session)
	})
	registrar.HandleFunc("POST /identity/browser/logout", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.LogoutRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), request.ApplicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		request.TenantID = ""
		if err := binding.Authentication().LogoutSession(r.Context(), request); err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	registrar.HandleFunc("POST /identity/browser/authorize", func(w http.ResponseWriter, r *http.Request) {
		var wire browserAuthorizationRequest
		if !support.decodeJSON(w, r, &wire) {
			return
		}
		if browserRegistry == nil || !browserRegistry.Authorize(r.Header.Get("Authorization"), wire.SourceApplicationKey) {
			support.writeError(w, r, http.StatusUnauthorized, "identity.browser_application_credential_invalid")
			return
		}
		authority, ok := binding.(identitysdk.BrowserSingleSignOn)
		if !ok {
			support.writeError(w, r, http.StatusNotImplemented, "identity.browser_sso_unavailable")
			return
		}
		result, err := authority.AuthorizeBrowserApplication(r.Context(), identitysdk.BrowserAuthorizationRequest{
			SourceApplicationKey: wire.SourceApplicationKey,
			TargetApplicationKey: wire.TargetApplicationKey,
			RefreshToken:         wire.RefreshToken,
			ReturnURL:            wire.ReturnURL,
			State:                wire.State,
			CodeChallenge:        wire.CodeChallenge,
			CodeChallengeMethod:  wire.CodeChallengeMethod,
		})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, result)
	})
	registrar.HandleFunc("POST /identity/application-service/token", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.ExchangeApplicationServiceTokenRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if credentials == nil {
			support.writeError(w, r, http.StatusUnauthorized, "identity.application_service_credential_invalid")
			return
		}
		decision, err := credentials.AuthorizeApplicationServiceRequestContext(r.Context(), r.Header.Get("Authorization"), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		writeApplicationCredentialRateLimit(w, decision)
		if !decision.Authenticated {
			support.writeError(w, r, http.StatusUnauthorized, "identity.application_service_credential_invalid")
			return
		}
		if decision.RateLimited {
			support.writeError(w, r, http.StatusTooManyRequests, "identity.application_rate_limited")
			return
		}
		if !decision.ServicePolicyAllowed {
			support.writeError(w, r, http.StatusForbidden, "identity.application_service_policy_denied")
			return
		}
		if decision.TenantID != request.Application.TenantID || decision.ApplicationKey != request.Application.ApplicationKey {
			support.writeError(w, r, http.StatusForbidden, "identity.application_scope_mismatch")
			return
		}
		authority, ok := binding.(applicationServiceTokenAuthority)
		if !ok {
			support.writeError(w, r, http.StatusNotImplemented, "identity.application_service_authentication_unavailable")
			return
		}
		token, err := authority.IssueAuthenticatedApplicationServiceToken(r.Context(), request, decision.CredentialID)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, token)
	})
	registrar.HandleFunc("POST /identity/application-service/verify", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.VerifyApplicationServiceTokenRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		// The verifier is itself an Identity-bound resource application. Its
		// static credential authenticates that exact audience; the caller's
		// short-lived token remains in the JSON body and is never confused with
		// the verifier credential.
		scope := identitysdk.ApplicationScope{TenantID: identitysdk.TenantID(strings.TrimSpace(r.Header.Get("X-Domainry-Tenant-ID"))), ApplicationKey: request.Audience}
		if scope.TenantID == "" {
			scope.TenantID = identitysdk.TenantID(strings.TrimSpace(r.Header.Get("X-Domainry-Identity-Tenant-ID")))
		}
		if credentials == nil {
			support.writeError(w, r, http.StatusUnauthorized, "identity.application_service_verifier_invalid")
			return
		}
		decision := credentials.Authorize(r.Header.Get("Authorization"), scope)
		if scope.TenantID == "" {
			// A global resource application binding has no request-independent
			// Tenant to put in this header. Its static credential is unique
			// across the registry and therefore resolves the exact resource
			// Tenant without trusting an unverified caller-supplied scope.
			decision = credentials.AuthorizeAudience(r.Header.Get("Authorization"), request.Audience)
		}
		writeApplicationCredentialRateLimit(w, decision)
		if !decision.Authenticated {
			support.writeError(w, r, http.StatusUnauthorized, "identity.application_service_verifier_invalid")
			return
		}
		if decision.RateLimited {
			support.writeError(w, r, http.StatusTooManyRequests, "identity.application_rate_limited")
			return
		}
		authority, ok := binding.(applicationServiceTokenAuthority)
		if !ok {
			support.writeError(w, r, http.StatusNotImplemented, "identity.application_service_authentication_unavailable")
			return
		}
		principal, err := authority.VerifyApplicationServiceToken(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		if principal.Audience != decision.ApplicationKey || !decision.Global && principal.Application.TenantID != decision.TenantID {
			support.writeError(w, r, http.StatusUnauthorized, "identity.application_service_verifier_scope_mismatch")
			return
		}
		active, activeErr := credentials.ActiveContext(r.Context(), identitysdk.ApplicationScope{TenantID: principal.Application.TenantID, ApplicationKey: principal.Application.ApplicationKey}, principal.CredentialID)
		if activeErr != nil {
			support.writeServiceError(w, r, activeErr)
			return
		}
		if !active {
			support.writeError(w, r, http.StatusUnauthorized, "identity.application_service_credential_rotated")
			return
		}
		support.writeJSON(w, http.StatusOK, principal)
	})
	registrar.HandleFunc("GET /auth/session", func(w http.ResponseWriter, r *http.Request) {
		token := sdkBearerToken(r.Header.Get("Authorization"))
		if token == "" {
			support.writeError(w, r, http.StatusUnauthorized, "auth.token_required")
			return
		}
		session, err := binding.Authentication().CurrentSession(r.Context(), identitysdk.CurrentSessionRequest{AccessToken: token})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, session)
	})
	registrar.HandleFunc("POST /identity/auth/code/exchange", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.ExchangeAuthorizationCodeRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		session, err := binding.Authentication().ExchangeAuthorizationCode(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, session)
	})
	registrar.HandleFunc("POST /auth/action-assurance/challenges", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.BeginActionAssuranceRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		request.AccessToken = sdkBearerToken(r.Header.Get("Authorization"))
		assurance, ok := binding.(actionAssuranceBinding)
		if !ok || assurance.ActionAssurance() == nil {
			support.writeError(w, r, http.StatusNotImplemented, "identity.action_assurance_unavailable")
			return
		}
		challenge, err := assurance.ActionAssurance().BeginActionAssurance(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, challenge)
	})
	registrar.HandleFunc("POST /auth/action-assurance/challenges/verify", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.VerifyActionAssuranceRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		request.AccessToken = sdkBearerToken(r.Header.Get("Authorization"))
		assurance, ok := binding.(actionAssuranceBinding)
		if !ok || assurance.ActionAssurance() == nil {
			support.writeError(w, r, http.StatusNotImplemented, "identity.action_assurance_unavailable")
			return
		}
		receipt, err := assurance.ActionAssurance().VerifyActionAssurance(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, receipt)
	})
	registrar.HandleFunc("POST /auth/action-assurance/receipts/validate", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.ValidateActionAssuranceReceiptRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		request.AccessToken = sdkBearerToken(r.Header.Get("Authorization"))
		assurance, ok := binding.(actionAssuranceBinding)
		if !ok || assurance.ActionAssurance() == nil {
			support.writeError(w, r, http.StatusNotImplemented, "identity.action_assurance_unavailable")
			return
		}
		receipt, err := assurance.ActionAssurance().ValidateActionAssuranceReceipt(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, receipt)
	})
	registrar.HandleFunc("POST /identity/access-bundle", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ResourceType identitysdk.ResourceType `json:"resource_type"`
			Action       identitysdk.Action       `json:"action"`
		}
		if !support.decodeJSON(w, r, &request) {
			return
		}
		token := sdkBearerToken(r.Header.Get("Authorization"))
		if token == "" {
			support.writeError(w, r, http.StatusUnauthorized, "auth.token_required")
			return
		}
		bundle, err := binding.Authorization().ResolveAccess(r.Context(), identitysdk.AccessBundleRequest{Identity: identitysdk.RequestIdentity{Principal: identitysdk.Principal{Known: true}, AccessToken: token}, ResourceType: request.ResourceType, Action: request.Action})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, bundle)
	})
	registrar.HandleFunc("POST /identity/reauthorize", func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Access identitysdk.AccessRequest `json:"access"`
			Facts  identitysdk.ResourceFacts `json:"facts,omitempty"`
		}
		if !support.decodeJSON(w, r, &request) {
			return
		}
		token := sdkBearerToken(r.Header.Get("Authorization"))
		if token == "" {
			support.writeError(w, r, http.StatusUnauthorized, "auth.token_required")
			return
		}
		decision, err := binding.Authorization().Reauthorize(r.Context(), identitysdk.DecisionRequest{
			Identity: identitysdk.RequestIdentity{
				Principal:   identitysdk.Principal{Known: true},
				AccessToken: token,
			},
			Access: request.Access,
			Facts:  request.Facts,
		})
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, decision)
	})
	registrar.HandleFunc("PUT /identity/applications/current", func(w http.ResponseWriter, r *http.Request) {
		var registration identitysdk.ApplicationRegistration
		if !support.decodeJSON(w, r, &registration) {
			return
		}
		if !authorizeRuntimeApplicationCredential(w, r, support, credentials, browserRegistry, applicationScope(registration.Application)) {
			return
		}
		receipt, err := binding.Applications().Register(r.Context(), registration)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, receipt)
	})
	registrar.HandleFunc("PUT /identity/workflow-workloads", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.ApplyWorkflowWorkloadBindingsRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if !authorizeRuntimeApplicationCredential(w, r, support, credentials, browserRegistry, request.Application) {
			return
		}
		workloads, ok := binding.(identitysdk.WorkflowWorkloadIdentityBinding)
		if !ok || workloads.WorkflowWorkloads() == nil {
			support.writeError(w, r, http.StatusNotImplemented, "identity.workflow_workload_unavailable")
			return
		}
		result, err := workloads.WorkflowWorkloads().ApplyWorkflowWorkloadBindings(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, result)
	})
	registrar.HandleFunc("POST /identity/workflow-workloads/resolve", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.GetWorkflowWorkloadBindingRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if !authorizeRuntimeApplicationCredential(w, r, support, credentials, browserRegistry, request.Application) {
			return
		}
		workloads, ok := binding.(identitysdk.WorkflowWorkloadIdentityBinding)
		if !ok || workloads.WorkflowWorkloads() == nil {
			support.writeError(w, r, http.StatusNotImplemented, "identity.workflow_workload_unavailable")
			return
		}
		result, err := workloads.WorkflowWorkloads().GetWorkflowWorkloadBinding(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, result)
	})
	registrar.HandleFunc("PUT /identity/permissions/reconcile", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.PermissionReconcileRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if !authorizeApplicationCredentialSourceOwner(w, r, support, credentials, catalogApplicationScope(r), request.SourceOwner, browserRegistry) {
			return
		}
		receipt, err := binding.Permissions().Reconcile(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, receipt)
	})
	registrar.HandleFunc("POST /identity/permissions/source-snapshot", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.PermissionSourceSnapshotRequest
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if !authorizeApplicationCredentialSourceOwner(w, r, support, credentials, catalogApplicationScope(r), request.SourceOwner, browserRegistry) {
			return
		}
		reader, ok := binding.Permissions().(identitysdk.PermissionSnapshotReader)
		if !ok {
			support.writeError(w, r, http.StatusNotImplemented, "identity.permission_snapshot_reader_unavailable")
			return
		}
		snapshot, err := reader.CurrentSourceSnapshot(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		if err := snapshot.ValidateFor(request); err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, snapshot)
	})
	registrar.HandleFunc("PUT /identity/project-roles/reconcile", func(w http.ResponseWriter, r *http.Request) {
		var request identitysdk.ProjectRoleCatalog
		if !support.decodeJSON(w, r, &request) {
			return
		}
		if !authorizeApplicationCredentialSourceOwner(w, r, support, credentials, catalogApplicationScope(r), request.SourceOwner, browserRegistry) {
			return
		}
		publisher, ok := binding.(identitysdk.ProjectRoleCatalogPublisher)
		if !ok {
			support.writeError(w, r, http.StatusNotImplemented, "identity.project_role_catalog_unavailable")
			return
		}
		receipt, err := publisher.PublishProjectRoles(r.Context(), request)
		if err != nil {
			support.writeServiceError(w, r, err)
			return
		}
		support.writeJSON(w, http.StatusOK, receipt)
	})
	registerRuntimeProjectionRoutes(registrar, binding, support, credentials, browserRegistry)
	registerSubjectLifecycleRoutes(registrar, binding, support, credentials, browserRegistry)
}

func catalogApplicationScope(r *http.Request) identitysdk.ApplicationScope {
	return identitysdk.ApplicationScope{
		TenantID:       identitysdk.TenantID(strings.TrimSpace(r.Header.Get("X-Domainry-Tenant-ID"))),
		ApplicationKey: identitysdk.ApplicationKey(strings.TrimSpace(r.Header.Get("X-Domainry-Application-Key"))),
	}
}

func authorizeApplicationCredentialSourceOwner(w http.ResponseWriter, r *http.Request, support Support, credentials *ApplicationCredentialRegistry, scope identitysdk.ApplicationScope, sourceOwner string, browserApplications ...*BrowserApplicationRegistry) bool {
	if credentials != nil {
		decision := credentials.AuthorizeSourceOwner(r.Header.Get("Authorization"), scope, sourceOwner)
		if decision.Authenticated {
			if !decision.SourceOwnerAllowed {
				support.writeError(w, r, http.StatusForbidden, "identity.permission_source_owner_forbidden")
				return false
			}
			writeApplicationCredentialRateLimit(w, decision)
			if decision.RateLimited {
				support.writeError(w, r, http.StatusTooManyRequests, "identity.application_rate_limited")
				return false
			}
			return true
		}
	}
	if len(browserApplications) > 0 && browserApplications[0] != nil {
		browserRegistry := browserApplications[0]
		if browserRegistry.Authorize(r.Header.Get("Authorization"), scope.ApplicationKey) {
			if !browserRegistry.AuthorizeSourceOwner(r.Header.Get("Authorization"), scope.ApplicationKey, sourceOwner) {
				support.writeError(w, r, http.StatusForbidden, "identity.permission_source_owner_forbidden")
				return false
			}
			return true
		}
	}
	support.writeError(w, r, http.StatusUnauthorized, "identity.service_credential_required")
	return false
}

func authorizeApplicationCredential(w http.ResponseWriter, r *http.Request, support Support, credentials *ApplicationCredentialRegistry, scope identitysdk.ApplicationScope) bool {
	if credentials == nil {
		support.writeError(w, r, http.StatusUnauthorized, "identity.service_credential_required")
		return false
	}
	decision := credentials.Authorize(r.Header.Get("Authorization"), scope)
	if !decision.Authenticated {
		support.writeError(w, r, http.StatusUnauthorized, "identity.service_credential_required")
		return false
	}
	writeApplicationCredentialRateLimit(w, decision)
	if decision.RateLimited {
		support.writeError(w, r, http.StatusTooManyRequests, "identity.application_rate_limited")
		return false
	}
	return true
}

func writeApplicationCredentialRateLimit(w http.ResponseWriter, decision ApplicationCredentialDecision) {
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(decision.Remaining))
	if !decision.ResetAt.IsZero() {
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(decision.ResetAt.Unix(), 10))
	}
	if decision.RateLimited {
		retryAfter := int(time.Until(decision.ResetAt).Seconds())
		if retryAfter < 1 {
			retryAfter = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
	}
}

func sdkBearerToken(value string) string {
	parts := strings.Fields(strings.TrimSpace(value))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}
