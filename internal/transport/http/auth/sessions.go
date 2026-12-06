package auth

import (
	"net/http"
	"strings"

	"github.com/domainry/domainry-foundation/requestcontext"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
)

func (h *AuthHandler) authSessionTenant(w http.ResponseWriter, r *http.Request) {
	var request struct {
		TenantID            string `json:"tenant_id"`
		ApplicationKey      string `json:"application_key"`
		RefreshToken        string `json:"refresh_token"`
		SelectionCredential string `json:"selection_credential"`
		RoleKey             string `json:"role_key"`
	}
	if !h.decodeJSON(w, r, &request) {
		return
	}
	targetTenantID, ok := h.requireTenant(w, r, request.TenantID)
	if !ok {
		return
	}
	applicationKey := strings.TrimSpace(request.ApplicationKey)
	accessToken := bearerTokenFromRequest(r)
	refreshToken := strings.TrimSpace(request.RefreshToken)
	selectionCredential := strings.TrimSpace(request.SelectionCredential)
	if applicationKey == "" {
		h.writeError(w, r, http.StatusBadRequest, "identity.application_scope_invalid")
		return
	}
	var (
		session authmodel.AuthSession
		err     error
	)
	switch {
	case accessToken != "" || refreshToken != "":
		if accessToken == "" || refreshToken == "" || selectionCredential != "" {
			h.writeError(w, r, http.StatusBadRequest, "identity.session_tenant_switch_invalid")
			return
		}
		claims, verifyErr := h.passwords.VerifyAccessToken(r.Context(), accessToken)
		if verifyErr != nil {
			h.writeServiceError(w, r, verifyErr)
			return
		}
		session, err = h.passwords.SwitchSessionTenantForApplication(requestcontext.WithTenantID(r.Context(), claims.TenantID), claims.TenantID, targetTenantID, accessToken, refreshToken, applicationKey, request.RoleKey)
	case selectionCredential != "":
		session, err = h.passwords.CompleteTenantSelectionForApplication(r.Context(), targetTenantID, selectionCredential, applicationKey, request.RoleKey)
	default:
		h.writeError(w, r, http.StatusUnauthorized, "auth.tenant_selection_required")
		return
	}
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, session)
}

func (h *AuthHandler) authRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	principal := h.principal(r)
	result, replayed, err := h.passwords.RevokeOtherSessionsIdempotent(r.Context(), principal, bearerTokenFromRequest(r), r.Header.Get("Idempotency-Key"))
	if replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	if h.securityAuditForPrincipal != nil {
		h.securityAuditForPrincipal(r, principal, "auth_other_sessions_revoked", "Revoked other authentication sessions", map[string]any{
			"revoked_sessions":     result.RevokedSessions,
			"current_session_id":   result.CurrentSessionID,
			"idempotency_replayed": replayed,
		})
	}
	h.writeJSON(w, http.StatusOK, result)
}
