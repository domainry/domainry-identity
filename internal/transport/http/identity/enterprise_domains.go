package identity

import (
	"context"
	"net/http"
	"strings"

	identityauthoring "github.com/domainry/domainry-identity/internal/application/authoring"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
)

func (h *IdentityHandler) listIdentityEnterpriseDomains(w http.ResponseWriter, r *http.Request) {
	if h.enterpriseDomains == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.enterprise_domain_unavailable")
		return
	}
	items, err := h.enterpriseDomains.ListEnterpriseDomains(r.Context(), h.principal(r))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusOK, items)
}

func (h *IdentityHandler) createIdentityEnterpriseDomain(w http.ResponseWriter, r *http.Request) {
	if h.enterpriseDomains == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.enterprise_domain_unavailable")
		return
	}
	input := authmodel.AuthEnterpriseDomainCreate{}
	if !h.decodeJSON(w, r, &input) {
		return
	}
	domain, err := authmodel.NormalizeAuthEnterpriseDomain(input.Domain)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	principal := h.principal(r)
	result, err := h.executeIdentityAuthoringCommand(r.Context(), "identity.enterprise_domain.create", "auth_enterprise_domain", domain, r.Header.Get("Idempotency-Key"), input, principal, func(ctx context.Context) (any, error) {
		return h.enterpriseDomains.CreateEnterpriseDomain(ctx, principal, input)
	})
	w.Header().Set("Cache-Control", "no-store")
	h.writeIdentityAuthoringResult(w, r, http.StatusCreated, result, err)
}

func (h *IdentityHandler) verifyIdentityEnterpriseDomain(w http.ResponseWriter, r *http.Request) {
	if h.enterpriseDomains == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.enterprise_domain_unavailable")
		return
	}
	var input struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if !h.decodeJSON(w, r, &input) {
		return
	}
	domainID := strings.TrimSpace(r.PathValue("domainID"))
	principal := h.principal(r)
	result, err := h.executeIdentityPreparedAuthoringCommand(r.Context(), "identity.enterprise_domain.verify", "auth_enterprise_domain", domainID, r.Header.Get("Idempotency-Key"), input, principal, func(ctx context.Context) (identityauthoring.Execute, error) {
		verification, prepareErr := h.enterpriseDomains.PrepareEnterpriseDomainVerification(ctx, principal, domainID, input.ExpectedRevision)
		if prepareErr != nil {
			return nil, prepareErr
		}
		return func(transactionContext context.Context) (any, error) {
			return h.enterpriseDomains.CommitEnterpriseDomainVerification(transactionContext, principal, verification)
		}, nil
	})
	w.Header().Set("Cache-Control", "no-store")
	h.writeIdentityAuthoringResult(w, r, http.StatusOK, result, err)
}
