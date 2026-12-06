package identity

import (
	"net/http"
	"strings"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func (h *IdentityHandler) listIdentityServiceCredentials(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.PathValue("userID"))
	if !h.requireServiceCredentialOwner(w, r, userID, "identity.service_credentials.list") {
		return
	}
	credentials, err := h.serviceCredentials.List(r.Context(), h.principal(r).TenantID, userID)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, credentials)
}

func (h *IdentityHandler) createIdentityServiceCredential(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.PathValue("userID"))
	if !h.requireServiceCredentialOwner(w, r, userID, "identity.service_credentials.create") {
		return
	}
	var input identitymodel.IdentityServiceCredential
	if !h.decodeJSON(w, r, &input) {
		return
	}
	created, err := h.serviceCredentials.Create(r.Context(), h.principal(r).TenantID, userID, input)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	h.appendIdentityMutationAudit(r, "identity_service_credential_created", "identity_service_credential", created.CredentialID, "Created service account credential", map[string]any{
		"user_id": userID, "application_key": created.ApplicationKey, "audiences": created.Audiences, "grants": created.Grants, "expires_at": created.ExpiresAt,
	})
	h.writeJSON(w, http.StatusCreated, created)
}

func (h *IdentityHandler) rotateIdentityServiceCredential(w http.ResponseWriter, r *http.Request) {
	userID, credentialID := strings.TrimSpace(r.PathValue("userID")), strings.TrimSpace(r.PathValue("credentialID"))
	if !h.requireServiceCredentialOwner(w, r, userID, "identity.service_credentials.rotate") {
		return
	}
	created, err := h.serviceCredentials.Rotate(r.Context(), h.principal(r).TenantID, userID, credentialID)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	h.appendIdentityMutationAudit(r, "identity_service_credential_rotated", "identity_service_credential", created.CredentialID, "Rotated service account credential", map[string]any{
		"user_id": userID, "replaced_credential_id": credentialID, "application_key": created.ApplicationKey,
	})
	h.writeJSON(w, http.StatusCreated, created)
}

func (h *IdentityHandler) revokeIdentityServiceCredential(w http.ResponseWriter, r *http.Request) {
	userID, credentialID := strings.TrimSpace(r.PathValue("userID")), strings.TrimSpace(r.PathValue("credentialID"))
	if !h.requireServiceCredentialOwner(w, r, userID, "identity.service_credentials.revoke") {
		return
	}
	if err := h.serviceCredentials.Revoke(r.Context(), h.principal(r).TenantID, userID, credentialID); err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.appendIdentityMutationAudit(r, "identity_service_credential_revoked", "identity_service_credential", credentialID, "Revoked service account credential", map[string]any{"user_id": userID})
	w.WriteHeader(http.StatusNoContent)
}

func (h *IdentityHandler) requireServiceCredentialOwner(w http.ResponseWriter, r *http.Request, userID, permission string) bool {
	if h.serviceCredentials == nil || h.users == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "identity.service_credential_unavailable")
		return false
	}
	user, found, err := h.users.UserByIDWithinDataScope(r.Context(), userID, h.principal(r), permission)
	if err != nil {
		h.writeServiceError(w, r, err)
		return false
	}
	if !found {
		h.writeError(w, r, http.StatusNotFound, "backend.identity.user_not_found")
		return false
	}
	if user.AccountType != identitymodel.IdentityAccountService && user.AccountType != identitymodel.IdentityAccountAutomation {
		h.writeError(w, r, http.StatusBadRequest, "identity.service_credential_owner_invalid")
		return false
	}
	return true
}
