package auth

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/idempotency"
	"github.com/domainry/domainry-foundation/requestcontext"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authpolicy "github.com/domainry/domainry-identity/internal/domain/auth/policy"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type authProviderMutationReceipt struct {
	Provider  map[string]any     `json:"provider,omitempty"`
	ErrorKind apperror.ErrorKind `json:"error_kind,omitempty"`
	ErrorCode string             `json:"error_code,omitempty"`
}

func (s *AuthProviderApplicationService) publishSetup(
	ctx context.Context,
	provider string,
	idempotencyKey string,
	request authmodel.AuthProviderCredentialUpsertRequest,
	principal identitymodel.Principal,
	config authmodel.AuthProviderConfig,
) (authmodel.AuthProviderConfig, bool, error) {
	fingerprint, err := idempotency.Fingerprint(idempotency.FingerprintInput{
		UseCase: "auth.provider_setup", ResourceType: "auth_provider", TargetID: provider, Payload: request,
	})
	if err != nil {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable)
	}
	owner := strings.TrimSpace(principal.RequestID)
	if owner == "" {
		owner = requestcontext.RequestID(ctx)
	}
	if owner == "" {
		owner = requestcontext.NewRequestID()
	}
	claim, err := s.mutations.TryBeginAuthMutation(ctx, principal.TenantID, authmodel.AuthMutationClaimRequest{
		Receipt: authmodel.AuthMutationReceipt{
			TenantID: principal.TenantID, UseCase: "auth.provider_setup", TargetID: provider,
			IdempotencyKey: idempotencyKey, ActorID: principal.UserID,
		},
		RequestFingerprint: fingerprint, LeaseOwner: owner, LeaseTTL: 30 * time.Second, Now: time.Now().UTC(),
	})
	if err != nil {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable)
	}
	switch claim.Decision {
	case idempotency.DecisionReplay:
		return replayAuthProviderMutation(claim.Receipt.Result)
	case idempotency.DecisionFingerprintConflict:
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindConflict, idempotency.ErrorCodeKeyReused)
	case idempotency.DecisionInProgress:
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindConflict, idempotency.ErrorCodeInProgress)
	case idempotency.DecisionAcquired:
	default:
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable)
	}
	credential, changed, publishErr := s.credentials.PublishAuthProviderCredential(ctx, provider, request, principal)
	if publishErr != nil {
		return authmodel.AuthProviderConfig{}, false, publishErr
	}
	if !changed {
		publishErr = authProviderApplicationError(apperror.KindConflict, "auth.provider_revision_conflict")
		if err := s.completeProviderMutation(ctx, claim.Receipt, authProviderMutationReceipt{ErrorKind: apperror.KindConflict, ErrorCode: "auth.provider_revision_conflict"}, true); err != nil {
			return authmodel.AuthProviderConfig{}, false, err
		}
		return authmodel.AuthProviderConfig{}, false, publishErr
	}
	authProviderApplyCredential(&config, credential)
	result := config.Clone()
	if err := s.completeProviderMutation(ctx, claim.Receipt, authProviderMutationReceipt{Provider: result.SafeMap()}, false); err != nil {
		return authmodel.AuthProviderConfig{}, false, err
	}
	return result, false, nil
}

func (s *AuthProviderApplicationService) completeProviderMutation(
	ctx context.Context,
	receipt authmodel.AuthMutationReceipt,
	result authProviderMutationReceipt,
	failed bool,
) error {
	retention := authpolicy.AuthMutationSuccessReceiptRetention
	if failed {
		retention = authpolicy.AuthMutationFailureReceiptRetention
	}
	if _, err := s.mutations.CompleteAuthMutation(ctx, receipt.TenantID, authmodel.AuthMutationCompletion{
		ReceiptID: receipt.ID, LeaseOwner: receipt.LeaseOwner, FencingToken: receipt.FencingToken,
		Result: result, ErrorCode: result.ErrorCode, Failed: failed,
		ExpiresAt: time.Now().UTC().Add(retention), Now: time.Now().UTC(),
	}); err != nil {
		return authProviderApplicationError(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable)
	}
	return nil
}

func replayAuthProviderMutation(raw json.RawMessage) (authmodel.AuthProviderConfig, bool, error) {
	var receipt authProviderMutationReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return authmodel.AuthProviderConfig{}, true, authProviderApplicationError(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable)
	}
	if receipt.ErrorCode != "" {
		return authmodel.AuthProviderConfig{}, true, &apperror.AppError{Kind: receipt.ErrorKind, Code: receipt.ErrorCode}
	}
	config := authmodel.AuthProviderConfigFromMap(receipt.Provider)
	if strings.TrimSpace(config.Key) == "" || config.Revision < 1 {
		return authmodel.AuthProviderConfig{}, true, authProviderApplicationError(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable)
	}
	return config, true, nil
}
