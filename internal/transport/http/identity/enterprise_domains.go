package identity

import (
	"net/http"
	"strings"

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
	item, err := h.enterpriseDomains.CreateEnterpriseDomain(r.Context(), h.principal(r), input)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusCreated, item)
}

func (h *IdentityHandler) verifyIdentityEnterpriseDomain(w http.ResponseWriter, r *http.Request) {
	if h.enterpriseDomains == nil {
		h.writeError(w, r, http.StatusServiceUnavailable, "auth.enterprise_domain_unavailable")
		return
	}
	item, err := h.enterpriseDomains.VerifyEnterpriseDomain(r.Context(), h.principal(r), strings.TrimSpace(r.PathValue("domainID")))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusOK, item)
}
