package authoring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/idempotency"
	"github.com/domainry/domainry-foundation/requestcontext"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

var (
	ErrLeaseLost          = errors.New("identity authoring lease lost")
	ErrReceiptUnavailable = errors.New("identity authoring receipt unavailable")
)

const defaultLeaseTTL = 30 * time.Second

type Service struct {
	repository  Repository
	transaction Transaction
	now         func() time.Time
	newID       func() string
}

func NewService(repository Repository, transaction Transaction, now func() time.Time, newID func() string) *Service {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if newID == nil {
		newID = requestcontext.NewRequestID
	}
	return &Service{repository: repository, transaction: transaction, now: now, newID: newID}
}

func (s *Service) ExecuteUpsert(
	ctx context.Context,
	request UpsertRequest,
	principal identitymodel.Principal,
	authorize Authorize,
	current CurrentResource,
	execute Execute,
) (ExecutionResult, error) {
	request.CapabilityKey = strings.TrimSpace(request.CapabilityKey)
	request.ResourceID = strings.TrimSpace(request.ResourceID)
	request.BuilderTaskID = strings.TrimSpace(request.BuilderTaskID)
	request.IdempotencyKey = strings.TrimSpace(request.IdempotencyKey)
	request.ExpectedResourceHash = strings.TrimSpace(request.ExpectedResourceHash)
	if authorize == nil || current == nil || execute == nil {
		return ExecutionResult{}, apperror.New(apperror.KindUnavailable, "backend.authoring.owner_contract_unavailable", nil, nil)
	}
	if err := authorize(ctx); err != nil {
		return ExecutionResult{}, err
	}
	if request.CapabilityKey == "" || request.ResourceID == "" || request.BuilderTaskID == "" {
		return ExecutionResult{}, apperror.New(apperror.KindBadRequest, "backend.authoring.request_identity_required", nil, nil)
	}
	if request.IdempotencyKey == "" {
		return ExecutionResult{}, apperror.New(apperror.KindBadRequest, idempotency.ErrorCodeMissingKey, nil, nil)
	}
	if request.ExpectedResourceHash == "" {
		return ExecutionResult{}, apperror.New(apperror.KindBadRequest, "backend.authoring.expected_resource_hash_required", nil, nil)
	}
	if trustedTaskID := TrustedBuilderTaskID(ctx); trustedTaskID != "" && trustedTaskID != request.BuilderTaskID {
		return ExecutionResult{}, apperror.New(apperror.KindForbidden, "backend.authoring.builder_task_mismatch", nil, nil)
	}
	fingerprint, err := idempotency.Fingerprint(idempotency.FingerprintInput{
		UseCase: request.CapabilityKey + ".upsert", ResourceType: request.CapabilityKey, TargetID: request.ResourceID,
		Payload: request.Payload, Preconditions: map[string]any{"builder_task_id": request.BuilderTaskID, "expected_resource_hash": request.ExpectedResourceHash},
	})
	if err != nil {
		return ExecutionResult{}, apperror.New(apperror.KindBadRequest, "backend.authoring.payload_invalid", err, nil)
	}
	return s.executeManaged(ctx, principal, request.IdempotencyKey, request.CapabilityKey+".upsert", request.CapabilityKey, request.ResourceID, fingerprint, func(context.Context) (func(context.Context) (outcome, error), error) {
		return func(transactionContext context.Context) (outcome, error) {
			value, found, loadErr := current(transactionContext)
			if loadErr != nil {
				return outcome{}, loadErr
			}
			actualHash, hashErr := resourceHash(request.CapabilityKey, request.ResourceID, value, found)
			if hashErr != nil {
				return outcome{}, hashErr
			}
			if request.ExpectedResourceHash != actualHash {
				return outcome{}, apperror.New(apperror.KindConflict, "backend.authoring.resource_hash_conflict", nil, map[string]string{"expected": request.ExpectedResourceHash, "actual": actualHash})
			}
			result, executeErr := execute(transactionContext)
			if executeErr != nil {
				return outcome{}, executeErr
			}
			persisted, persistedFound, loadErr := current(transactionContext)
			if loadErr != nil {
				return outcome{}, loadErr
			}
			persistedHash, hashErr := resourceHash(request.CapabilityKey, request.ResourceID, persisted, persistedFound)
			if hashErr != nil {
				return outcome{}, hashErr
			}
			if !persistedFound || persistedHash == "empty" {
				return outcome{}, apperror.New(apperror.KindUnavailable, "backend.authoring.resource_projection_unavailable", nil, nil)
			}
			return outcome{Value: result, ResourceHash: persistedHash}, nil
		}, nil
	})
}

func (s *Service) ExecuteCommand(ctx context.Context, request CommandRequest, principal identitymodel.Principal, authorize Authorize, execute Execute) (ExecutionResult, error) {
	if execute == nil {
		return ExecutionResult{}, apperror.New(apperror.KindUnavailable, "backend.authoring.owner_contract_unavailable", nil, nil)
	}
	return s.executePreparedCommand(ctx, request, principal, authorize, func(context.Context) (Execute, error) {
		return execute, nil
	})
}

func (s *Service) ExecutePreparedCommand(ctx context.Context, request CommandRequest, principal identitymodel.Principal, authorize Authorize, prepare PrepareExecute) (ExecutionResult, error) {
	return s.executePreparedCommand(ctx, request, principal, authorize, prepare)
}

func (s *Service) executePreparedCommand(ctx context.Context, request CommandRequest, principal identitymodel.Principal, authorize Authorize, prepare PrepareExecute) (ExecutionResult, error) {
	request.UseCase = strings.TrimSpace(request.UseCase)
	request.ResourceType = strings.TrimSpace(request.ResourceType)
	request.ResourceID = strings.TrimSpace(request.ResourceID)
	request.IdempotencyKey = strings.TrimSpace(request.IdempotencyKey)
	if request.UseCase == "" || request.ResourceType == "" || request.ResourceID == "" {
		return ExecutionResult{}, apperror.New(apperror.KindBadRequest, "backend.authoring.request_identity_required", nil, nil)
	}
	if request.IdempotencyKey == "" {
		return ExecutionResult{}, apperror.New(apperror.KindBadRequest, idempotency.ErrorCodeMissingKey, nil, nil)
	}
	if authorize == nil || prepare == nil {
		return ExecutionResult{}, apperror.New(apperror.KindUnavailable, "backend.authoring.owner_contract_unavailable", nil, nil)
	}
	if err := authorize(ctx); err != nil {
		return ExecutionResult{}, err
	}
	fingerprint, err := idempotency.Fingerprint(idempotency.FingerprintInput{
		UseCase: request.UseCase, ResourceType: request.ResourceType, TargetID: request.ResourceID, Payload: request.Payload,
	})
	if err != nil {
		return ExecutionResult{}, apperror.New(apperror.KindBadRequest, "backend.authoring.payload_invalid", err, nil)
	}
	return s.executeManaged(ctx, principal, request.IdempotencyKey, request.UseCase, request.ResourceType, request.ResourceID, fingerprint, func(prepareContext context.Context) (func(context.Context) (outcome, error), error) {
		execute, prepareErr := prepare(prepareContext)
		if prepareErr != nil {
			return nil, prepareErr
		}
		if execute == nil {
			return nil, apperror.New(apperror.KindUnavailable, "backend.authoring.owner_contract_unavailable", nil, nil)
		}
		return func(transactionContext context.Context) (outcome, error) {
			value, executeErr := execute(transactionContext)
			return outcome{Value: value}, executeErr
		}, nil
	})
}

type outcome struct {
	Value        any                `json:"value,omitempty"`
	ResourceHash string             `json:"resource_hash,omitempty"`
	ErrorKind    apperror.ErrorKind `json:"error_kind,omitempty"`
	ErrorCode    string             `json:"error_code,omitempty"`
}

func (s *Service) executeManaged(ctx context.Context, principal identitymodel.Principal, key, useCase, resourceType, targetID, fingerprint string, prepare func(context.Context) (func(context.Context) (outcome, error), error)) (ExecutionResult, error) {
	if s == nil || s.repository == nil || s.transaction == nil {
		return ExecutionResult{}, apperror.New(apperror.KindUnavailable, idempotency.ErrorCodeReceiptUnavailable, nil, nil)
	}
	now := s.now().UTC()
	leaseOwner := strings.TrimSpace(s.newID())
	receipt := Receipt{
		OperationID: authoringReceiptID(principal.TenantID, key), TenantID: strings.TrimSpace(principal.TenantID), UseCase: useCase,
		ResourceType: resourceType, TargetID: targetID, ActorID: strings.TrimSpace(principal.UserID), IdempotencyKey: key, RequestFingerprint: fingerprint,
		Status: idempotency.StatusProcessing, LeaseOwner: leaseOwner, LeaseExpiresAt: now.Add(defaultLeaseTTL), FencingToken: 1,
		CreatedAt: now, UpdatedAt: now,
	}
	claim, err := s.repository.Claim(ctx, receipt, defaultLeaseTTL)
	if err != nil {
		return ExecutionResult{}, apperror.New(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable, err, nil)
	}
	switch claim.Decision {
	case idempotency.DecisionFingerprintConflict:
		return ExecutionResult{}, apperror.New(apperror.KindConflict, idempotency.ErrorCodeKeyReused, nil, nil)
	case idempotency.DecisionInProgress:
		return ExecutionResult{}, apperror.New(apperror.KindConflict, idempotency.ErrorCodeInProgress, nil, nil)
	case idempotency.DecisionReplay:
		return replayResult(claim.Receipt)
	case idempotency.DecisionAcquired:
		// continue below
	default:
		return ExecutionResult{}, apperror.New(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable, nil, nil)
	}
	var value outcome
	execute, ownerErr := prepare(ctx)
	var completed Receipt
	var transactionErr error
	if ownerErr == nil {
		transactionErr = s.transaction(ctx, func(transactionContext context.Context) error {
			value, ownerErr = execute(transactionContext)
			if ownerErr != nil {
				return ownerErr
			}
			encoded, marshalErr := json.Marshal(value)
			if marshalErr != nil {
				ownerErr = apperror.New(apperror.KindInternal, "backend.authoring.result_invalid", marshalErr, nil)
				return ownerErr
			}
			var completeErr error
			completed, completeErr = s.repository.Complete(transactionContext, Completion{
				OperationID: claim.Receipt.OperationID, TenantID: claim.Receipt.TenantID, LeaseOwner: claim.Receipt.LeaseOwner,
				FencingToken: claim.Receipt.FencingToken, Status: idempotency.StatusSucceeded, Result: encoded, CompletedAt: s.now().UTC(),
			})
			if completeErr != nil {
				return apperror.New(apperror.KindConflict, idempotency.ErrorCodeLeaseLost, completeErr, nil)
			}
			return nil
		})
	}
	if ownerErr != nil {
		value.ErrorKind = apperror.KindOf(ownerErr)
		value.ErrorCode = apperror.CodeOf(ownerErr)
		encoded, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			ownerErr = apperror.New(apperror.KindInternal, "backend.authoring.result_invalid", marshalErr, nil)
			encoded = []byte(`{"error_kind":"internal","error_code":"backend.authoring.result_invalid"}`)
		}
		completed, completeErr := s.repository.Complete(ctx, Completion{
			OperationID: claim.Receipt.OperationID, TenantID: claim.Receipt.TenantID, LeaseOwner: claim.Receipt.LeaseOwner,
			FencingToken: claim.Receipt.FencingToken, Status: idempotency.StatusFailedTerminal, Result: encoded, CompletedAt: s.now().UTC(),
		})
		if completeErr != nil {
			return ExecutionResult{}, apperror.New(apperror.KindConflict, idempotency.ErrorCodeLeaseLost, completeErr, nil)
		}
		return ExecutionResult{Value: value.Value, OperationID: completed.OperationID, ResourceHash: value.ResourceHash}, ownerErr
	}
	if transactionErr != nil {
		return ExecutionResult{}, transactionErr
	}
	return ExecutionResult{Value: value.Value, OperationID: completed.OperationID, ResourceHash: value.ResourceHash}, nil
}

func replayResult(receipt Receipt) (ExecutionResult, error) {
	var stored struct {
		Value        json.RawMessage    `json:"value"`
		ResourceHash string             `json:"resource_hash"`
		ErrorKind    apperror.ErrorKind `json:"error_kind"`
		ErrorCode    string             `json:"error_code"`
	}
	if err := json.Unmarshal(receipt.Result, &stored); err != nil {
		return ExecutionResult{}, apperror.New(apperror.KindInternal, "backend.authoring.receipt_result_invalid", err, nil)
	}
	var value any
	if len(stored.Value) != 0 && string(stored.Value) != "null" {
		if err := json.Unmarshal(stored.Value, &value); err != nil {
			return ExecutionResult{}, apperror.New(apperror.KindInternal, "backend.authoring.receipt_result_invalid", err, nil)
		}
	}
	result := ExecutionResult{Value: value, OperationID: receipt.OperationID, ResourceHash: stored.ResourceHash, Replayed: true}
	if receipt.Status == idempotency.StatusFailedTerminal {
		return result, apperror.New(stored.ErrorKind, stored.ErrorCode, nil, nil)
	}
	return result, nil
}

func resourceHash(capabilityKey, resourceID string, value any, found bool) (string, error) {
	if !found {
		return "empty", nil
	}
	return idempotency.Fingerprint(idempotency.FingerprintInput{UseCase: capabilityKey + ".resource", ResourceType: capabilityKey, TargetID: resourceID, Payload: value})
}

func authoringReceiptID(tenantID, key string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(tenantID) + "\x00" + strings.TrimSpace(key)))
	return "identity_authoring_" + hex.EncodeToString(sum[:12])
}
