package auth

import (
	"net/http"
	"net/url"
	"strings"

	apperror "github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/requestcontext"
	authcontract "github.com/domainry/domainry-identity/internal/domain/auth/contract"
	authprojection "github.com/domainry/domainry-identity/internal/domain/auth/projection"
)

func (h *AuthHandler) authProviderPasswordLogin(w http.ResponseWriter, r *http.Request) {
	provider := strings.TrimSpace(r.PathValue("provider"))
	var req struct {
		TenantID       string `json:"tenant_id"`
		ApplicationKey string `json:"application_key"`
		Login          string `json:"login"`
		Password       string `json:"password"`
	}
	if !h.decodeJSON(w, r, &req) {
		return
	}
	tenantID, ok := h.requireTenant(w, r, req.TenantID)
	if !ok {
		return
	}
	applicationKey := strings.TrimSpace(req.ApplicationKey)
	if h.applicationRegistered != nil {
		if applicationKey == "" {
			h.writeError(w, r, http.StatusBadRequest, "identity.application_scope_invalid")
			return
		}
		registered, err := h.applicationRegistered(r.Context(), tenantID, applicationKey)
		if err != nil {
			h.writeServiceError(w, r, err)
			return
		}
		if !registered {
			h.writeError(w, r, http.StatusBadRequest, "identity.application_not_registered")
			return
		}
	}
	flow, supported := h.providerFlows.(authProviderPasswordFlow)
	if !supported || h.providerPassword == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.provider_password_login_unavailable")
		return
	}
	result, err := flow.LoginWithProviderPassword(requestcontext.WithTenantID(r.Context(), tenantID), tenantID, provider, req.Login, req.Password, applicationKey, h.providerPassword)
	if err != nil {
		h.providerFailureAudit(r, provider, "password_login")
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

func (h *AuthHandler) authProviderStart(w http.ResponseWriter, r *http.Request) {
	provider := strings.TrimSpace(r.PathValue("provider"))
	var req struct {
		TenantID       string `json:"tenant_id"`
		ApplicationKey string `json:"application_key"`
		ReturnURL      string `json:"return_url"`
		Phone          string `json:"phone"`
	}
	if r.Method == http.MethodPost && r.Body != nil && r.ContentLength != 0 && !h.decodeJSON(w, r, &req) {
		return
	}
	tenantID := valueOrDefault(req.TenantID, r.URL.Query().Get("tenant_id"))
	tenantID, ok := h.requireTenant(w, r, tenantID)
	if !ok {
		return
	}
	flowContext := requestcontext.WithTenantID(r.Context(), tenantID)
	var result authprojection.AuthProviderStartResponse
	var err error
	if extended, ok := h.providerFlows.(authProviderApplicationFlow); ok && (strings.TrimSpace(req.ApplicationKey) != "" || strings.TrimSpace(req.ReturnURL) != "") {
		result, err = extended.StartForApplication(flowContext, tenantID, provider, r.Method, req.Phone, req.ApplicationKey, req.ReturnURL)
	} else {
		result, err = h.providerFlows.Start(flowContext, tenantID, provider, r.Method, req.Phone)
	}
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

func (h *AuthHandler) authProviderVerify(w http.ResponseWriter, r *http.Request) {
	provider := strings.TrimSpace(r.PathValue("provider"))
	var req struct {
		TenantID string `json:"tenant_id"`
		State    string `json:"state"`
		Code     string `json:"code"`
	}
	if !h.decodeJSON(w, r, &req) {
		return
	}
	var tenantID string
	var ok bool
	if strings.TrimSpace(req.TenantID) == "" && strings.TrimSpace(req.State) != "" {
		tenantID, ok = h.requireMutableFederatedLogin(w, r, provider, req.State)
	} else {
		tenantID, ok = h.requireTenant(w, r, req.TenantID)
	}
	if !ok {
		return
	}
	flowContext := requestcontext.WithTenantID(r.Context(), tenantID)
	if challengeAware, ok := h.providerFlows.(authChallengeAwareProviderFlow); ok {
		outcome, err := challengeAware.VerifyOTPOutcome(flowContext, tenantID, provider, req.State, req.Code)
		if err != nil {
			code := apperror.CodeOf(err)
			if code == "auth.provider_state_invalid" {
				h.providerFailureAudit(r, provider, "otp_verify")
				h.writeError(w, r, http.StatusForbidden, code)
				return
			}
			if code == "auth.otp_code_invalid" {
				h.providerFailureAudit(r, provider, "otp_verify")
				h.writeServiceError(w, r, err)
				return
			}
			h.providerFailureAudit(r, provider, "external_login")
			h.writeError(w, r, http.StatusForbidden, "auth.external_account_unlinked")
			return
		}
		h.writeJSON(w, http.StatusOK, outcome)
		return
	}
	result, err := h.providerFlows.VerifyOTP(flowContext, tenantID, provider, req.State, req.Code)
	if err != nil && apperror.CodeOf(err) == "auth.provider_state_invalid" {
		h.providerFailureAudit(r, provider, "otp_verify")
		h.writeError(w, r, http.StatusForbidden, "auth.provider_state_invalid")
		return
	}
	if err != nil {
		h.providerFailureAudit(r, provider, "external_login")
		h.writeError(w, r, http.StatusForbidden, "auth.external_account_unlinked")
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

func (h *AuthHandler) authProviderExchange(w http.ResponseWriter, r *http.Request) {
	provider := strings.TrimSpace(r.PathValue("provider"))
	var req struct {
		TenantID       string `json:"tenant_id"`
		ApplicationKey string `json:"application_key"`
		Code           string `json:"code"`
		IDToken        string `json:"id_token"`
	}
	if !h.decodeJSON(w, r, &req) {
		return
	}
	tenantID, ok := h.requireTenant(w, r, req.TenantID)
	if !ok {
		return
	}
	flow, flowOK := h.providerFlows.(authProviderCodeExchangeFlow)
	adapter, adapterOK := h.providerCallback.(authcontract.AuthProviderCodeExchangeAdapter)
	if !flowOK || !adapterOK {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.provider_code_exchange_unavailable")
		return
	}
	credential := req.Code
	if strings.TrimSpace(req.IDToken) != "" {
		credential = req.IDToken
	}
	result, err := flow.ExchangeCode(requestcontext.WithTenantID(r.Context(), tenantID), tenantID, provider, credential, req.ApplicationKey, adapter)
	if err != nil {
		code := apperror.CodeOf(err)
		if code == "auth.provider_not_configured" || code == "auth.provider_exchange_not_supported" || code == "auth.provider_code_required" {
			h.writeServiceError(w, r, err)
			return
		}
		if code == "auth.provider_code_exchange_failed" {
			h.providerFailureAudit(r, provider, "code_exchange")
			h.writeError(w, r, http.StatusBadGateway, "auth.provider_code_exchange_failed")
			return
		}
		h.providerFailureAudit(r, provider, "external_login")
		h.writeError(w, r, http.StatusForbidden, "auth.external_account_unlinked")
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}

func (h *AuthHandler) authProviderCallback(w http.ResponseWriter, r *http.Request) {
	provider := strings.TrimSpace(r.PathValue("provider"))
	input := callbackInput(r)
	state := strings.TrimSpace(input.Values["state"])
	if state == "" {
		state = strings.TrimSpace(input.Values["RelayState"])
	}
	tenantID, allowed := h.requireMutableFederatedLogin(w, r, provider, state)
	if !allowed {
		return
	}
	result, challenge, err := h.providerFlows.ExchangeAndCompleteCallbackWithChallenge(r.Context(), tenantID, provider, state, input, h.providerCallback)
	code := apperror.CodeOf(err)
	if err != nil && (code == "auth.provider_not_configured" || code == "auth.provider_callback_not_supported") {
		h.writeServiceError(w, r, err)
		return
	}
	if err != nil && code == "auth.provider_state_invalid" {
		h.providerFailureAudit(r, provider, "state")
		h.writeError(w, r, http.StatusForbidden, "auth.provider_state_invalid")
		return
	}
	if err != nil && strings.Contains(err.Error(), "token_exchange") {
		h.providerFailureAudit(r, provider, "token_exchange")
		h.writeError(w, r, http.StatusBadGateway, "auth.provider_token_exchange_not_configured")
		return
	}
	if err != nil {
		h.providerFailureAudit(r, provider, "external_login")
		h.writeError(w, r, http.StatusForbidden, "auth.external_account_unlinked")
		return
	}
	if strings.TrimSpace(challenge.ReturnURL) != "" {
		issuer, ok := h.providerFlows.(authAuthorizationCodeIssuer)
		if !ok {
			h.writeError(w, r, http.StatusServiceUnavailable, "auth.authorization_code_store_unavailable")
			return
		}
		code, issueErr := issuer.IssueAuthorizationCode(r.Context(), challenge.ApplicationKey, challenge.ReturnURL, result)
		if issueErr != nil {
			h.writeServiceError(w, r, issueErr)
			return
		}
		redirect, parseErr := url.Parse(challenge.ReturnURL)
		if parseErr != nil {
			h.writeError(w, r, http.StatusBadRequest, "auth.authorization_code_request_invalid")
			return
		}
		query := redirect.Query()
		query.Set("code", code)
		query.Set("state", challenge.State)
		redirect.RawQuery = query.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
		return
	}
	h.writeJSON(w, http.StatusOK, result)
}
