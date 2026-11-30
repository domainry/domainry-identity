package monitoringmodel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/domainry/domainry-foundation/requestcontext"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	IdentityPermissionReconcileOperation = "identity.permission.reconcile"
	IdentityPermissionStageOperation     = "identity.permission.reconcile.stage"
	IdentityPermissionSpanKind           = "identity"
	identityPermissionExecutionPrefix    = "identitypermission_"
)

var identityTraceErrorCodePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func IdentityPermissionExecutionID(snapshotHash string) string {
	return identityPermissionExecutionPrefix + strings.TrimSpace(snapshotHash)
}

func IdentityPermissionSnapshotHash(executionID string) (string, bool) {
	executionID = strings.TrimSpace(executionID)
	if !strings.HasPrefix(executionID, identityPermissionExecutionPrefix) {
		return "", false
	}
	snapshotHash := strings.TrimPrefix(executionID, identityPermissionExecutionPrefix)
	if matched, _ := regexp.MatchString(`^[a-f0-9]{64}$`, snapshotHash); !matched {
		return "", false
	}
	return snapshotHash, true
}

func IdentityPermissionContentReference(executionID string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(executionID)))
	return "permission_snapshot:" + hex.EncodeToString(digest[:])
}

func StartIdentityPermissionSpan(ctx context.Context, operation, snapshotHash string) (context.Context, trace.Span) {
	executionID := IdentityPermissionExecutionID(snapshotHash)
	ctx = requestcontext.WithOwnerExecutionID(ctx, executionID)
	operationKind := "reconcile"
	if operation == IdentityPermissionStageOperation {
		operationKind = "stage"
	}
	return otel.Tracer("github.com/domainry/domainry-identity/permission").Start(ctx, operation,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(
			attribute.String("domainry.owner", "identity"),
			attribute.String("domainry.module", "identity"),
			attribute.String("domainry.operation.key", operation),
			attribute.String("domainry.operation.kind", operationKind),
			attribute.String("domainry.span.kind", IdentityPermissionSpanKind),
			attribute.String("domainry.execution_id", executionID),
			attribute.String("domainry.content.reference", IdentityPermissionContentReference(executionID)),
		),
	)
}

func FinishIdentityPermissionSpan(span trace.Span, outcome string, err error) {
	if span == nil {
		return
	}
	outcome = strings.TrimSpace(outcome)
	if outcome == "" {
		outcome = "completed"
	}
	if err != nil {
		code := IdentityTraceErrorCode(err)
		outcome = "error"
		span.SetStatus(codes.Error, code)
		span.SetAttributes(
			attribute.String("domainry.error.code", code),
			attribute.String("domainry.error.kind", "permission_reconcile"),
		)
	}
	span.SetAttributes(attribute.String("domainry.outcome", outcome))
	span.End()
}

func IdentityTraceErrorCode(err error) string {
	const fallback = "identity.permission_reconcile_failed"
	if err == nil {
		return fallback
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		candidate := strings.TrimSpace(coded.ErrorCode())
		if identityTraceErrorCodePattern.MatchString(candidate) {
			return candidate
		}
	}
	return fallback
}
