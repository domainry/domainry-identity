package identity

import (
	"context"
	"net/http"
	"strings"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/idempotency"
	identityauthoring "github.com/domainry/domainry-identity/internal/application/authoring"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type identityAuthoringCurrent func(context.Context) (any, bool, error)

type identityAuthoringResult = identityauthoring.ExecutionResult

const identityResourceHashHeader = "X-Resource-Hash"

func identityAuthoringResourceHash(capabilityKey, resourceID string, value any, found bool) (string, error) {
	if !found {
		return "empty", nil
	}
	return idempotency.Fingerprint(idempotency.FingerprintInput{
		UseCase:      capabilityKey + ".resource",
		ResourceType: capabilityKey,
		TargetID:     resourceID,
		Payload:      value,
	})
}

func (h *IdentityHandler) writeIdentityAuthoringResource(
	w http.ResponseWriter,
	r *http.Request,
	capabilityKey string,
	resourceID string,
	value any,
) {
	resourceHash, err := identityAuthoringResourceHash(capabilityKey, resourceID, value, true)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	w.Header().Set(identityResourceHashHeader, resourceHash)
	h.writeJSON(w, http.StatusOK, value)
}

func (h *IdentityHandler) executeIdentityAuthoringUpsert(
	ctx context.Context,
	capabilityKey, resourceID, builderTaskID, idempotencyKey, expectedResourceHash string,
	payload any,
	principal identitymodel.Principal,
	current identityAuthoringCurrent,
	execute func(context.Context) (any, error),
) (identityAuthoringResult, error) {
	if h.authoring == nil {
		return identityAuthoringResult{}, apperror.New(apperror.KindUnavailable, idempotency.ErrorCodeReceiptUnavailable, nil, nil)
	}
	return h.authoring.ExecuteUpsert(ctx, identityauthoring.UpsertRequest{
		CapabilityKey: capabilityKey, ResourceID: resourceID, BuilderTaskID: builderTaskID,
		IdempotencyKey: idempotencyKey, ExpectedResourceHash: expectedResourceHash, Payload: payload,
	}, principal,
		func(context.Context) error { return identityAuthoringScopeAllowed(principal) },
		func(transactionContext context.Context) (any, bool, error) { return current(transactionContext) },
		func(transactionContext context.Context) (any, error) { return execute(transactionContext) },
	)
}

func (h *IdentityHandler) executeIdentityAuthoringCommand(
	ctx context.Context,
	useCase, resourceType, resourceID, idempotencyKey string,
	payload any,
	principal identitymodel.Principal,
	execute func(context.Context) (any, error),
) (identityAuthoringResult, error) {
	if h.authoring == nil {
		return identityAuthoringResult{}, apperror.New(apperror.KindUnavailable, idempotency.ErrorCodeReceiptUnavailable, nil, nil)
	}
	return h.authoring.ExecuteCommand(ctx, identityauthoring.CommandRequest{
		UseCase: useCase, ResourceType: resourceType, ResourceID: resourceID,
		IdempotencyKey: idempotencyKey, Payload: payload,
	}, principal, func(context.Context) error {
		return identityAuthoringScopeAllowed(principal)
	}, execute)
}

func (h *IdentityHandler) executeIdentityPreparedAuthoringCommand(
	ctx context.Context,
	useCase, resourceType, resourceID, idempotencyKey string,
	payload any,
	principal identitymodel.Principal,
	prepare identityauthoring.PrepareExecute,
) (identityAuthoringResult, error) {
	if h.authoring == nil {
		return identityAuthoringResult{}, apperror.New(apperror.KindUnavailable, idempotency.ErrorCodeReceiptUnavailable, nil, nil)
	}
	return h.authoring.ExecutePreparedCommand(ctx, identityauthoring.CommandRequest{
		UseCase: useCase, ResourceType: resourceType, ResourceID: resourceID,
		IdempotencyKey: idempotencyKey, Payload: payload,
	}, principal, func(context.Context) error {
		return identityAuthoringScopeAllowed(principal)
	}, prepare)
}

func (h *IdentityHandler) writeIdentityAuthoringResult(w http.ResponseWriter, r *http.Request, status int, result identityAuthoringResult, err error) {
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeIdentityOperationHeaders(w, result)
	if result.ResourceHash != "" {
		w.Header().Set(identityResourceHashHeader, result.ResourceHash)
	}
	if result.OperationID != "" {
		h.writeJSON(w, status, map[string]any{"resource": result.Value, "resource_hash": result.ResourceHash})
		return
	}
	h.writeJSON(w, status, result.Value)
}

func (h *IdentityHandler) writeIdentityAuthoringNoContent(w http.ResponseWriter, r *http.Request, result identityAuthoringResult, err error) {
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	writeIdentityOperationHeaders(w, result)
	if result.ResourceHash != "" {
		w.Header().Set(identityResourceHashHeader, result.ResourceHash)
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeIdentityOperationHeaders(w http.ResponseWriter, result identityAuthoringResult) {
	if strings.TrimSpace(result.OperationID) == "" {
		return
	}
	w.Header().Set("Operation-ID", result.OperationID)
	if result.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
}

func identityAuthoringScopeAllowed(principal identitymodel.Principal) error {
	if !principal.Known || strings.TrimSpace(principal.TenantID) == "" {
		return apperror.New(apperror.KindBadRequest, "backend.tenant_scope_required", nil, nil)
	}
	return nil
}
