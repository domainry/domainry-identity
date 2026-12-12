package identity

import (
	"context"
	"net/http"
	"strings"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-identity/internal/domain/auth/contract/credentialemail"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type identityEmailInvitationSecurity interface {
	CheckCredentialEmail(context.Context, string) error
	SendPasswordInvitation(context.Context, string, string) (credentialemail.Receipt, error)
}

type identityEmailInvitationResponse struct {
	identitymodel.IdentityUser
	Invitation    credentialemail.Receipt `json:"invitation"`
	DeliveryError string                  `json:"delivery_error,omitempty"`
}

// This is the product invitation use case, distinct from API provisioning.
// It never issues, stores, or returns an initial/default login password.
func (h *IdentityHandler) inviteIdentityUser(w http.ResponseWriter, r *http.Request) {
	var user identitymodel.IdentityUser
	if !h.decodeJSON(w, r, &user) {
		return
	}
	if user.AccountType != "" && user.AccountType != identitymodel.IdentityAccountHuman {
		h.writeError(w, r, http.StatusBadRequest, "auth.invitation_human_required")
		return
	}
	security, ok := h.userSecurity.(identityEmailInvitationSecurity)
	if !ok {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.credential_email_unavailable")
		return
	}
	principal := h.principal(r)
	if err := security.CheckCredentialEmail(r.Context(), principal.TenantID); err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	user.UserID = strings.TrimSpace(user.UserID)
	result, err := h.executeIdentityAuthoringUpsert(r.Context(), "identity.user", user.UserID, r.Header.Get("Builder-Task-ID"), r.Header.Get("Idempotency-Key"), r.Header.Get("Expected-Schema-Hash"), user, principal,
		func(ctx context.Context) (any, bool, error) {
			return h.users.UserByIDWithinDataScope(ctx, user.UserID, principal, "identity.users.invite")
		},
		func(ctx context.Context) (any, error) {
			if createErr := h.users.CreateUserWithinDataScope(ctx, user, principal, "identity.users.invite"); createErr != nil {
				return nil, createErr
			}
			persisted, found, readErr := h.users.UserByIDWithinDataScope(ctx, user.UserID, principal, "identity.users.invite")
			if readErr != nil {
				return nil, readErr
			}
			if !found {
				return nil, apperror.New(apperror.KindInternal, "backend.identity.user_not_found", nil, nil)
			}
			if auditErr := h.appendRequiredIdentityMutationAudit(ctx, r, principal, "identity_user_invitation_requested", "identity_user", user.UserID, "Created user and requested a one-time password-setup invitation", map[string]any{"status": persisted.Status}); auditErr != nil {
				return nil, auditErr
			}
			return persisted, nil
		})
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	persisted, err := identityUserFromAuthoringValue(result.Value)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	if result.Replayed {
		h.writeServiceError(w, r, apperror.New(apperror.KindConflict, "backend.identity.invitation_already_requested", nil, nil))
		return
	}
	receipt, err := security.SendPasswordInvitation(r.Context(), principal.TenantID, user.UserID)
	response := identityEmailInvitationResponse{IdentityUser: persisted, Invitation: receipt}
	if err != nil {
		// Keep the created account visible and explicitly retryable. Pretending
		// the invite succeeded or deleting a possibly-delivered identity is unsafe.
		response.Invitation.Status = "failed"
		response.DeliveryError = apperror.CodeOf(err)
	}
	h.appendIdentityMutationAudit(r, "identity_user_invitation_delivery_finished", "identity_user", user.UserID, "Finished password-setup invitation delivery attempt", map[string]any{"delivery_status": response.Invitation.Status})
	writeIdentityOperationHeaders(w, result)
	if result.ResourceHash != "" {
		w.Header().Set(identityResourceHashHeader, result.ResourceHash)
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusCreated, response)
}

func (h *IdentityHandler) resendIdentityInvitation(w http.ResponseWriter, r *http.Request) {
	principal := h.principal(r)
	user, found, err := h.users.UserByIDWithinDataScope(r.Context(), strings.TrimSpace(r.PathValue("userID")), principal, "identity.users.invitation_resend")
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	if !found {
		h.writeError(w, r, http.StatusNotFound, "backend.identity.user_not_found")
		return
	}
	security, ok := h.userSecurity.(identityEmailInvitationSecurity)
	if !ok {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.credential_email_unavailable")
		return
	}
	if err := security.CheckCredentialEmail(r.Context(), principal.TenantID); err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	result, err := h.executeIdentityAuthoringCommand(r.Context(), "identity.user.invitation.resend", "identity_user", user.UserID, r.Header.Get("Idempotency-Key"), map[string]any{"action": "resend_password_invitation"}, principal, func(ctx context.Context) (any, error) {
		if auditErr := h.appendRequiredIdentityMutationAudit(ctx, r, principal, "identity_user_invitation_resend_requested", "identity_user", user.UserID, "Requested replacement one-time password-setup link", nil); auditErr != nil {
			return nil, auditErr
		}
		return map[string]any{"user_id": user.UserID}, nil
	})
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	if result.Replayed {
		h.writeServiceError(w, r, apperror.New(apperror.KindConflict, "backend.identity.invitation_already_requested", nil, nil))
		return
	}
	receipt, err := security.SendPasswordInvitation(r.Context(), principal.TenantID, user.UserID)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.appendIdentityMutationAudit(r, "identity_user_invitation_resent", "identity_user", user.UserID, "Sent replacement one-time password-setup link", nil)
	writeIdentityOperationHeaders(w, result)
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusOK, receipt)
}
