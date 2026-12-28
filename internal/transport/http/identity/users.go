package identity

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/domainry/domainry-foundation/apperror"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type identityUserProvisioningResponse struct {
	identitymodel.IdentityUser
	InitialPassword    string `json:"initial_password,omitempty"`
	MustChangePassword bool   `json:"must_change_password"`
}

func (h *IdentityHandler) listIdentityUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.users.ListUsersWithinDataScope(r.Context(), h.principal(r), "identity.users.list")
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, users)
}

func (h *IdentityHandler) searchIdentityUsers(w http.ResponseWriter, r *http.Request) {
	page, err := h.users.SearchUsersWithinDataScope(r.Context(), identityListQuery(r), h.principal(r), "identity.users.search")
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, page)
}

func (h *IdentityHandler) searchIdentityAccounts(w http.ResponseWriter, r *http.Request) {
	if batch, ok := h.userSecurity.(IdentityUserSecurityBatch); ok {
		page, err := h.users.SearchUserProjectionBatchWithinDataScope(r.Context(), identityListQuery(r), h.principal(r), "identity.accounts.search", func(ctx context.Context, tenantID string, userIDs []string) (map[string]identityapplication.IdentityUserProjectionSecuritySummary, error) {
			profiles, readErr := batch.UserProjectionSecurityProfiles(ctx, tenantID, userIDs)
			if readErr != nil {
				return nil, readErr
			}
			summaries := make(map[string]identityapplication.IdentityUserProjectionSecuritySummary, len(profiles))
			for userID, profile := range profiles {
				lastLoginAt := ""
				if profile.Credential != nil {
					lastLoginAt = profile.Credential.LastLoginAt
				}
				summaries[userID] = identityapplication.IdentityUserProjectionSecuritySummary{
					MFAEnabled: profile.MFAEnabled, Locked: profile.Locked, ActiveSessions: profile.ActiveSessions, LastLoginAt: lastLoginAt,
				}
			}
			return summaries, nil
		})
		if err != nil {
			h.writeServiceError(w, r, err)
			return
		}
		h.writeJSON(w, http.StatusOK, page)
		return
	}
	page, err := h.users.SearchUserProjectionWithinDataScope(r.Context(), identityListQuery(r), h.principal(r), "identity.accounts.search", func(ctx context.Context, tenantID, userID string) (identityapplication.IdentityUserProjectionSecuritySummary, error) {
		profile, readErr := h.userSecurity.UserSecurityProfile(ctx, tenantID, userID)
		if readErr != nil {
			return identityapplication.IdentityUserProjectionSecuritySummary{}, readErr
		}
		lastLoginAt := ""
		if profile.Credential != nil {
			lastLoginAt = profile.Credential.LastLoginAt
		}
		return identityapplication.IdentityUserProjectionSecuritySummary{
			MFAEnabled: profile.MFAEnabled, Locked: profile.Locked,
			ActiveSessions: profile.ActiveSessions, LastLoginAt: lastLoginAt,
		}, nil
	})
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, page)
}

func (h *IdentityHandler) getIdentityUser(w http.ResponseWriter, r *http.Request) {
	user, found, err := h.users.UserByIDWithinDataScope(r.Context(), strings.TrimSpace(r.PathValue("userID")), h.principal(r), "identity.users.get")
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	if !found {
		h.writeError(w, r, http.StatusNotFound, "backend.identity.user_not_found")
		return
	}
	h.writeIdentityAuthoringResource(w, r, "identity.user", user.UserID, user)
}

func (h *IdentityHandler) createIdentityUser(w http.ResponseWriter, r *http.Request) {
	var user identitymodel.IdentityUser
	if !h.decodeJSON(w, r, &user) {
		return
	}
	user.UserID = strings.TrimSpace(user.UserID)
	principal := h.principal(r)
	if (user.AccountType == "" || user.AccountType == identitymodel.IdentityAccountHuman) && h.userSecurity == nil {
		h.writeServiceError(w, r, apperror.New(
			apperror.KindInternal,
			"backend.identity.initial_credential_issuer_unavailable",
			nil,
			map[string]string{"user": user.UserID},
		))
		return
	}
	var initialPassword string
	result, err := h.executeIdentityAuthoringUpsert(r.Context(), "identity.user", user.UserID, r.Header.Get("Builder-Task-ID"), r.Header.Get("Idempotency-Key"), r.Header.Get("Expected-Schema-Hash"), user, principal,
		func(ctx context.Context) (any, bool, error) {
			return h.users.UserByIDWithinDataScope(ctx, user.UserID, principal, "identity.users.create")
		},
		func(ctx context.Context) (any, error) {
			if createErr := h.users.CreateUserWithinDataScope(ctx, user, principal, "identity.users.create"); createErr != nil {
				return nil, createErr
			}
			persisted, found, readErr := h.users.UserByIDWithinDataScope(ctx, user.UserID, principal, "identity.users.create")
			if readErr != nil {
				return nil, readErr
			}
			if !found {
				return nil, apperror.New(apperror.KindInternal, "backend.identity.user_not_found", nil, nil)
			}
			summary := "Created non-human identity account"
			if persisted.AccountType != identitymodel.IdentityAccountService && persisted.AccountType != identitymodel.IdentityAccountAutomation {
				initialPassword, readErr = h.userSecurity.IssueInitialPassword(ctx, principal.TenantID, user.UserID)
				if readErr != nil {
					return nil, readErr
				}
				summary = "Created identity user with one-time initial credential"
			}
			if auditErr := h.appendRequiredIdentityMutationAudit(ctx, r, principal, "identity_user_created", "identity_user", user.UserID, summary, map[string]any{"account_type": persisted.AccountType, "status": persisted.Status}); auditErr != nil {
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
	if result.Replayed && persisted.AccountType != identitymodel.IdentityAccountService && persisted.AccountType != identitymodel.IdentityAccountAutomation {
		h.writeServiceError(w, r, apperror.New(apperror.KindConflict, "backend.identity.initial_password_already_issued", nil, nil))
		return
	}
	writeIdentityOperationHeaders(w, result)
	if result.ResourceHash != "" {
		w.Header().Set(identityResourceHashHeader, result.ResourceHash)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	h.writeJSON(w, http.StatusCreated, identityUserProvisioningResponse{
		IdentityUser:       persisted,
		InitialPassword:    initialPassword,
		MustChangePassword: persisted.AccountType != identitymodel.IdentityAccountService && persisted.AccountType != identitymodel.IdentityAccountAutomation,
	})
}

func identityUserFromAuthoringValue(value any) (identitymodel.IdentityUser, error) {
	if user, ok := value.(identitymodel.IdentityUser); ok {
		return user, nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return identitymodel.IdentityUser{}, apperror.New(apperror.KindInternal, "backend.authoring.receipt_result_invalid", err, nil)
	}
	var user identitymodel.IdentityUser
	if err := json.Unmarshal(encoded, &user); err != nil {
		return identitymodel.IdentityUser{}, apperror.New(apperror.KindInternal, "backend.authoring.receipt_result_invalid", err, nil)
	}
	if strings.TrimSpace(user.UserID) == "" {
		return identitymodel.IdentityUser{}, apperror.New(apperror.KindInternal, "backend.authoring.receipt_result_invalid", nil, nil)
	}
	return user, nil
}

func (h *IdentityHandler) updateIdentityUser(w http.ResponseWriter, r *http.Request) {
	var user identitymodel.IdentityUser
	if !h.decodeJSON(w, r, &user) {
		return
	}
	user.UserID = valueOrDefault(strings.TrimSpace(r.PathValue("userID")), user.UserID)
	principal := h.principal(r)
	result, err := h.executeIdentityAuthoringUpsert(r.Context(), "identity.user", user.UserID, r.Header.Get("Builder-Task-ID"), r.Header.Get("Idempotency-Key"), r.Header.Get("Expected-Schema-Hash"), user, principal,
		func(ctx context.Context) (any, bool, error) {
			return h.users.UserByIDWithinDataScope(ctx, user.UserID, principal, "identity.users.update")
		},
		func(ctx context.Context) (any, error) {
			if executeErr := h.users.UpdateUserWithinDataScope(ctx, user, principal, "identity.users.update"); executeErr != nil {
				return nil, executeErr
			}
			if auditErr := h.appendRequiredIdentityMutationAudit(ctx, r, principal, "identity_user_updated", "identity_user", user.UserID, "Updated identity user", map[string]any{"status": user.Status}); auditErr != nil {
				return nil, auditErr
			}
			persisted, found, readErr := h.users.UserByIDWithinDataScope(ctx, user.UserID, principal, "identity.users.update")
			if readErr != nil {
				return nil, readErr
			}
			if !found {
				return nil, &apperror.AppError{Kind: apperror.KindInternal, Code: "backend.identity.user_not_found"}
			}
			return persisted, nil
		})
	h.writeIdentityAuthoringResult(w, r, http.StatusOK, result, err)
}

func (h *IdentityHandler) previewIdentityUserScopeContext(w http.ResponseWriter, r *http.Request) {
	var input identitymodel.IdentityUserScopeContextInput
	if !h.decodeJSON(w, r, &input) {
		return
	}
	impact, err := h.users.PreviewUserScopeContextWithinDataScope(
		r.Context(), strings.TrimSpace(r.PathValue("userID")), input, h.principal(r), identitycontract.IdentityUsersScopeContextImpactPermission,
	)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, impact)
}

func (h *IdentityHandler) updateIdentityUserScopeContext(w http.ResponseWriter, r *http.Request) {
	var request identitymodel.IdentityUserScopeContextUpdateRequest
	if !h.decodeJSON(w, r, &request) {
		return
	}
	request.BusinessReason = strings.TrimSpace(request.BusinessReason)
	if len(request.BusinessReason) < 3 || len(request.BusinessReason) > 512 || strings.ContainsAny(request.BusinessReason, "\x00\r\n<>") {
		h.writeError(w, r, http.StatusBadRequest, "backend.identity.user_scope_context_business_reason_required")
		return
	}
	userID := strings.TrimSpace(r.PathValue("userID"))
	principal := h.principal(r)
	result, err := h.executeIdentityAuthoringUpsert(
		r.Context(), "identity.user", userID, r.Header.Get("Builder-Task-ID"), r.Header.Get("Idempotency-Key"), r.Header.Get("Expected-Schema-Hash"), request, principal,
		func(ctx context.Context) (any, bool, error) {
			return h.users.UserByIDWithinDataScope(ctx, userID, principal, identitycontract.IdentityUsersScopeContextUpdatePermission)
		},
		func(ctx context.Context) (any, error) {
			if updateErr := h.users.UpdateUserScopeContextWithinDataScope(ctx, userID, request.ScopeContext(), principal, identitycontract.IdentityUsersScopeContextUpdatePermission); updateErr != nil {
				return nil, updateErr
			}
			if auditErr := h.appendRequiredIdentityMutationAudit(ctx, r, principal, "identity_user_scope_context_updated", "identity_user", userID, "Updated identity user scope context", map[string]any{"business_reason": request.BusinessReason}); auditErr != nil {
				return nil, auditErr
			}
			updated, found, readErr := h.users.UserByIDWithinDataScope(ctx, userID, principal, identitycontract.IdentityUsersScopeContextUpdatePermission)
			if readErr != nil {
				return nil, readErr
			}
			if !found {
				return nil, apperror.New(apperror.KindInternal, "backend.identity.user_not_found", nil, nil)
			}
			return updated, nil
		},
	)
	h.writeIdentityAuthoringResult(w, r, http.StatusOK, result, err)
}

func (h *IdentityHandler) deleteIdentityUser(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.PathValue("userID"))
	if err := h.users.RemoveUserWithinDataScope(r.Context(), userID, h.principal(r), "identity.users.delete"); err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.appendIdentityMutationAudit(r, "identity_user_deleted", "identity_user", userID, "Deleted identity user", nil)
	w.WriteHeader(http.StatusNoContent)
}

func (h *IdentityHandler) archiveIdentityUser(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ExpectedVersion int64 `json:"expected_version"`
	}
	if !h.decodeJSON(w, r, &input) {
		return
	}
	userID := strings.TrimSpace(r.PathValue("userID"))
	revoked, err := h.users.ArchiveUserWithinDataScope(r.Context(), userID, input.ExpectedVersion, h.principal(r))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.appendIdentityMutationAudit(r, "identity_user_archived", "identity_user", userID, "Archived login account; business history retained", map[string]any{"revoked_sessions": revoked})
	w.WriteHeader(http.StatusNoContent)
}

func (h *IdentityHandler) getIdentityUserDeletionImpact(w http.ResponseWriter, r *http.Request) {
	impact, err := h.users.UserDeletionImpactWithinDataScope(r.Context(), strings.TrimSpace(r.PathValue("userID")), h.principal(r), "identity.users.deletion_impact")
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, impact)
}

func (h *IdentityHandler) getIdentityUserDisableImpact(w http.ResponseWriter, r *http.Request) {
	impact, err := h.users.UserDisableImpactWithinDataScope(r.Context(), strings.TrimSpace(r.PathValue("userID")), h.principal(r), "identity.users.disable_impact")
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, impact)
}

func (h *IdentityHandler) enableIdentityUser(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.PathValue("userID"))
	principal := h.principal(r)
	result, err := h.executeIdentityAuthoringCommand(r.Context(), "identity.user.enable", "identity_user", userID, r.Header.Get("Idempotency-Key"), map[string]any{"status": identitymodel.IdentityStatusActive}, principal, func(ctx context.Context) (any, error) {
		if executeErr := h.users.EnableUserWithinDataScope(ctx, userID, principal, "identity.users.enable"); executeErr != nil {
			return nil, executeErr
		}
		if auditErr := h.appendRequiredIdentityMutationAudit(ctx, r, principal, "identity_user_enabled", "identity_user", userID, "Re-enabled account login without restoring Profile entitlements", nil); auditErr != nil {
			return nil, auditErr
		}
		return map[string]any{"status": identitymodel.IdentityStatusActive}, nil
	})
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeIdentityOperationHeaders(w, result)
	w.WriteHeader(http.StatusNoContent)
}

func (h *IdentityHandler) disableIdentityUser(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.PathValue("userID"))
	principal := h.principal(r)
	result, err := h.executeIdentityAuthoringCommand(r.Context(), "identity.user.disable", "identity_user", userID, r.Header.Get("Idempotency-Key"), map[string]any{"status": identitymodel.IdentityStatusDisabled}, principal, func(ctx context.Context) (any, error) {
		revokedSessions, executeErr := h.users.DisableUserWithinDataScope(ctx, userID, principal, "identity.users.disable", h.userSecurity)
		if executeErr != nil {
			return nil, executeErr
		}
		if auditErr := h.appendRequiredIdentityMutationAudit(ctx, r, principal, "identity_user_disabled", "identity_user", userID, "Disabled identity user", map[string]any{"revoked_sessions": revokedSessions, "business_identities_preserved": true}); auditErr != nil {
			return nil, auditErr
		}
		return map[string]any{"revoked_sessions": revokedSessions, "status": identitymodel.IdentityStatusDisabled}, nil
	})
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeIdentityOperationHeaders(w, result)
	w.WriteHeader(http.StatusNoContent)
}
