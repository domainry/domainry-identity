package identity

import (
	"net/http"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
)

func (h *IdentityHandler) getIdentityLoginPolicy(w http.ResponseWriter, r *http.Request) {
	if h.loginPolicies == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.login_policy_unavailable")
		return
	}
	policy, err := h.loginPolicies.TenantLoginPolicy(r.Context(), h.principal(r).TenantID)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusOK, policy)
}

func (h *IdentityHandler) publishIdentityLoginPolicy(w http.ResponseWriter, r *http.Request) {
	if h.loginPolicies == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.login_policy_unavailable")
		return
	}
	input := authmodel.AuthTenantLoginPolicyUpdate{}
	if !h.decodeJSON(w, r, &input) {
		return
	}
	policy, err := h.loginPolicies.PublishTenantLoginPolicy(r.Context(), h.principal(r), input)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusOK, policy)
}
