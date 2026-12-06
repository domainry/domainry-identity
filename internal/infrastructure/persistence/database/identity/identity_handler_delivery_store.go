package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/domainry/domainry-foundation/apperror"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identityrepository "github.com/domainry/domainry-identity/internal/domain/identity/repository"
	operationreceipt "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/operationreceipt"
	roleassignmentpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/roleassignment"
	identitytransaction "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	"github.com/domainry/domainry-orm/query"
)

const (
	handlerDeliveryOperationOwner = "identity"
	handlerDeliveryOperationKind  = "identity.handler_delivery"
)

func (s *SQLIdentityStore) GetIdentityHandlerDeliveryReceipt(ctx context.Context, tenantID, idempotencyKey string) (identitymodel.IdentityHandlerDeliveryReceipt, bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, false, err
	}
	if !s.OperationsPersistenceBound() {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, false, fmt.Errorf("identity shared Operations persistence is not bound")
	}
	return s.loadIdentityHandlerDeliveryReceipt(ctx, tenantID, strings.TrimSpace(idempotencyKey))
}

func (s *SQLIdentityStore) ExecuteIdentityHandlerDelivery(ctx context.Context, mutation identitymodel.IdentityHandlerDeliveryMutation) (identitymodel.IdentityHandlerDeliveryReceipt, error) {
	executor := identitytransaction.ExecutorFromContext(ctx)
	if executor == nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, handlerDeliveryStoreError(apperror.KindInternal, "backend.identity.handler_delivery_transaction_required")
	}
	if strings.TrimSpace(mutation.ActorID) == "" || strings.TrimSpace(mutation.IdempotencyKey) == "" || strings.TrimSpace(mutation.RequestFingerprint) == "" {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, handlerDeliveryStoreError(apperror.KindBadRequest, "backend.identity.handler_delivery_invalid")
	}
	if !s.OperationsPersistenceBound() {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, fmt.Errorf("identity shared Operations persistence is not bound")
	}
	if receipt, found, err := s.GetIdentityHandlerDeliveryReceipt(ctx, mutation.TenantID, mutation.IdempotencyKey); err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, err
	} else if found {
		if receipt.RequestFingerprint != mutation.RequestFingerprint {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, handlerDeliveryStoreError(apperror.KindConflict, "backend.idempotency_key_reused")
		}
		receipt.Result.Replayed = true
		return receipt, nil
	}

	switch mutation.Operation {
	case identitymodel.IdentityHandlerUserCreate:
		if err := s.userStore().CreateWithExecutor(ctx, executor, mutation.TenantID, mutation.User); err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, normalizeHandlerDeliveryWriteError(err)
		}
		if err := s.ensureIdentitySubjectMembershipForUser(ctx, executor, mutation.TenantID, mutation.User); err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, normalizeHandlerDeliveryWriteError(err)
		}
	case identitymodel.IdentityHandlerUserUpdate, identitymodel.IdentityHandlerUserDisable:
		updates := append([]identitymodel.IdentityUser{mutation.User}, mutation.RelatedUserUpdates...)
		updated, err := s.userStore().UpdateManyWithExecutorCAS(ctx, executor, mutation.TenantID, updates, mutation.DataScope)
		if err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, err
		}
		if !updated {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, handlerDeliveryStoreError(apperror.KindConflict, "backend.identity.user_version_conflict")
		}
		for _, user := range updates {
			if err := s.ensureIdentitySubjectMembershipForUser(ctx, executor, mutation.TenantID, user); err != nil {
				return identitymodel.IdentityHandlerDeliveryReceipt{}, normalizeHandlerDeliveryWriteError(err)
			}
		}
	default:
		return identitymodel.IdentityHandlerDeliveryReceipt{}, handlerDeliveryStoreError(apperror.KindBadRequest, "backend.identity.handler_delivery_operation_invalid")
	}
	if mutation.Credential != nil {
		if mutation.Operation != identitymodel.IdentityHandlerUserCreate || strings.TrimSpace(mutation.Credential.UserID) != strings.TrimSpace(mutation.User.UserID) || strings.TrimSpace(mutation.Credential.PasswordHash) == "" {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, handlerDeliveryStoreError(apperror.KindBadRequest, "backend.identity.handler_delivery_credential_invalid")
		}
		now := nowString()
		passwordUpdatedAt := strings.TrimSpace(mutation.Credential.PasswordUpdatedAt)
		if passwordUpdatedAt == "" {
			passwordUpdatedAt = now
		}
		statement, arguments, err := query.NewInsertBuilder(s.sqlRenderer(), "_identity_credentials").
			Columns("subject_id", "password_hash", "password_updated_at", "failed_login_count", "locked_until", "last_login_at", "must_change_password", "created_at", "updated_at").
			Values(mutation.Credential.UserID, mutation.Credential.PasswordHash, timeMillis(passwordUpdatedAt), 0, int64(0), int64(0), true, timeMillis(now), timeMillis(now)).Build()
		if err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, fmt.Errorf("build handler delivery credential insert: %w", err)
		}
		if _, err := executor.ExecContext(ctx, statement, arguments...); err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, normalizeHandlerDeliveryWriteError(err)
		}
	}

	statement, arguments, err := query.NewTenantDeleteBuilder(s.sqlRenderer(), "_identity_user_role_assignments", mutation.TenantID).
		Where(query.And(query.Equal("user_id", mutation.User.UserID), query.Equal("source", "manual"))).Build()
	if err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, fmt.Errorf("build exact Identity role reset: %w", err)
	}
	if _, err := executor.ExecContext(ctx, statement, arguments...); err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, err
	}
	if err := roleassignmentpersistence.New(s, nowString).UpsertBatch(ctx, executor, mutation.TenantID, mutation.RoleAssignments); err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, err
	}

	binding := mutation.ProfileBindingResult
	if mutation.ProfileBinding != nil {
		profileReceipt, err := NewIdentityProfileBindingStore(s).ExecuteIdentityProfileBindingMutation(ctx, *mutation.ProfileBinding)
		if err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, err
		}
		binding = &profileReceipt.Binding
	}

	revokedSessions := 0
	for _, userID := range uniqueHandlerDeliveryStrings(mutation.RevokeUserIDs) {
		nowMillis := timeMillis(nowString())
		statement, arguments, err := query.NewTenantUpdateBuilder(s.sqlRenderer(), "_identity_auth_refresh_tokens", mutation.TenantID).
			Set("revoked_at", nowMillis).Set("updated_at", nowMillis).
			Where(query.And(query.Equal("user_id", userID), query.Equal("revoked_at", int64(0)))).Build()
		if err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, fmt.Errorf("build handler delivery session revocation: %w", err)
		}
		result, err := executor.ExecContext(ctx, statement, arguments...)
		if err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return identitymodel.IdentityHandlerDeliveryReceipt{}, err
		}
		revokedSessions += int(count)
	}

	user, found, err := s.GetIdentityUser(ctx, mutation.TenantID, mutation.User.UserID)
	if err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, err
	}
	if !found {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, handlerDeliveryStoreError(apperror.KindInternal, "backend.identity.handler_delivery_user_missing")
	}
	now := nowString()
	result := identitymodel.IdentityHandlerDeliveryResult{
		DeliveryID: handlerDeliveryStableID(mutation.TenantID, mutation.IdempotencyKey), User: user,
		RoleKeys: append([]string(nil), mutation.RoleKeys...), ProfileBinding: binding, RevokedSessions: revokedSessions,
	}
	receipt := identitymodel.IdentityHandlerDeliveryReceipt{
		TenantID: mutation.TenantID, ActorID: mutation.ActorID, IdempotencyKey: mutation.IdempotencyKey,
		RequestFingerprint: mutation.RequestFingerprint, Result: result, CreatedAt: now,
	}
	resultJSON, err := marshalHandlerDeliveryResult(result)
	if err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, err
	}
	relatedIDsJSON, _ := json.Marshal(handlerDeliveryRelatedIDs(mutation))
	if err := operationreceipt.InsertSucceeded(ctx, executor, s.sqlRenderer(), operationreceipt.Succeeded{
		OperationID: result.DeliveryID, TenantID: mutation.TenantID, Owner: handlerDeliveryOperationOwner, Kind: handlerDeliveryOperationKind,
		ActionKey: "identity.handler_delivery." + string(mutation.Operation), ResourceType: "identity_user", ResourceID: mutation.User.UserID,
		IdempotencyKey: mutation.IdempotencyKey, RequestFingerprint: mutation.RequestFingerprint, RequestedBy: mutation.ActorID,
		Reason: "deliver identity handler mutation", ResultJSON: resultJSON, RelatedIDsJSON: relatedIDsJSON, CompletedAt: now,
	}); err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, normalizeHandlerDeliveryWriteError(err)
	}
	return receipt, nil
}

func (s *SQLIdentityStore) loadIdentityHandlerDeliveryReceipt(ctx context.Context, tenantID, idempotencyKey string) (identitymodel.IdentityHandlerDeliveryReceipt, bool, error) {
	operation, found, err := operationreceipt.Load(ctx, s.reader(ctx), s.sqlRenderer(), tenantID, handlerDeliveryOperationOwner, handlerDeliveryOperationKind, idempotencyKey)
	if err != nil || !found {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, found, err
	}
	result, err := unmarshalHandlerDeliveryResult(operation.ResultJSON)
	if err != nil {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, false, fmt.Errorf("decode identity handler delivery operation: %w", err)
	}
	if result.DeliveryID != operation.OperationID || result.User.UserID != operation.ResourceID {
		return identitymodel.IdentityHandlerDeliveryReceipt{}, false, fmt.Errorf("identity shared handler delivery operation scope mismatch")
	}
	return identitymodel.IdentityHandlerDeliveryReceipt{
		TenantID: tenantID, ActorID: operation.RequestedBy, IdempotencyKey: idempotencyKey,
		RequestFingerprint: operation.RequestFingerprint, Result: result, CreatedAt: operation.CreatedAt,
	}, true, nil
}

func handlerDeliveryRelatedIDs(mutation identitymodel.IdentityHandlerDeliveryMutation) []string {
	values := []string{mutation.User.UserID}
	values = append(values, mutation.RevokeUserIDs...)
	for _, assignment := range mutation.RoleAssignments {
		values = append(values, assignment.UserID, assignment.RoleID)
	}
	return uniqueHandlerDeliveryStrings(values)
}

func uniqueHandlerDeliveryStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, found := seen[value]; found {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func handlerDeliveryStableID(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func normalizeHandlerDeliveryWriteError(err error) error {
	if err == nil {
		return nil
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "unique") || strings.Contains(message, "duplicate") {
		return handlerDeliveryStoreError(apperror.KindConflict, "backend.identity.handler_delivery_conflict")
	}
	return err
}

func handlerDeliveryStoreError(kind apperror.ErrorKind, code string) error {
	return &apperror.AppError{Kind: kind, Code: code}
}

var _ identityrepository.IdentityHandlerDeliveryRepository = (*SQLIdentityStore)(nil)
