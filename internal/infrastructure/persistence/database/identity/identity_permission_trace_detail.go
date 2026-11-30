package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	actioncontract "github.com/domainry/domainry-foundation/action"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-identity/internal/monitoringmodel"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	"github.com/domainry/domainry-orm/query"
)

const identityTraceDetailOwner = "identity"

type identityPermissionTraceSummary struct {
	SourceOwner string
	Total       int
	Active      int
	Retired     int
	Enabled     int
	Disabled    int
	GrantModes  map[string]int
	ScopeKinds  map[string]int
	CreatedAt   int64
	UpdatedAt   int64
}

func (s *SQLIdentityStore) IdentityTraceDetail(ctx context.Context, request monitoringcontract.TraceDetailRequest, principal monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error) {
	if s == nil || s.db == nil {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, nil)
	}
	if err := request.Validate(); err != nil || request.Owner != identityTraceDetailOwner || request.SpanKind != monitoringmodel.IdentityPermissionSpanKind || !identityTraceDetailOperation(request.OperationKey) || request.Attempt != nil || request.Step != nil {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorInvalid, err)
	}
	snapshotHash, valid := monitoringmodel.IdentityPermissionSnapshotHash(request.OwnerExecutionID)
	if !valid {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorInvalid, nil)
	}
	if err := principal.Validate(); err != nil {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorDenied, err)
	}
	if request.ContentReference != monitoringmodel.IdentityPermissionContentReference(request.OwnerExecutionID) {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorNotFound, nil)
	}
	summary, err := s.identityPermissionTraceSummary(ctx, snapshotHash)
	if err != nil {
		return monitoringcontract.TraceDetail{}, err
	}
	state, err := identityTraceDetailSection("snapshot_state", "Snapshot state", map[string]any{
		"state": "committed", "definition_count": summary.Total,
		"active_count": summary.Active, "retired_count": summary.Retired,
		"enabled_count": summary.Enabled, "disabled_count": summary.Disabled,
	})
	if err != nil {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	shape, err := identityTraceDetailSection("authorization_shape", "Authorization shape", map[string]any{
		"grant_mode_counts": summary.GrantModes, "scope_kind_counts": summary.ScopeKinds,
	})
	if err != nil {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	persistence, err := identityTraceDetailSection("persistence", "Persistence", map[string]any{
		"first_created_at": time.UnixMilli(summary.CreatedAt).UTC(),
		"last_updated_at":  time.UnixMilli(summary.UpdatedAt).UTC(),
	})
	if err != nil {
		return monitoringcontract.TraceDetail{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	return monitoringcontract.TraceDetail{
		ContractVersion: monitoringcontract.TraceDetailContractVersion,
		Owner:           request.Owner, OwnerExecutionID: request.OwnerExecutionID, ContentReference: request.ContentReference,
		SpanKind: request.SpanKind, Title: "Identity permission snapshot",
		Sections: []monitoringcontract.TraceDetailSection{state, shape, persistence},
		Redacted: true, RetrievedAt: time.Now().UTC(),
	}, nil
}

func (s *SQLIdentityStore) identityPermissionTraceSummary(ctx context.Context, snapshotHash string) (identityPermissionTraceSummary, error) {
	statement, arguments, err := query.NewSelectBuilder(s.sqlRenderer(), "_identity_permissions").
		Columns("source_owner", "definition_status", "enabled", "grant_mode", "scope_kind", "created_at", "updated_at").
		Where(query.Equal("source_snapshot_hash", snapshotHash)).Build()
	if err != nil {
		return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	rows, err := s.db.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	defer rows.Close()
	summary := identityPermissionTraceSummary{
		GrantModes: map[string]int{"direct": 0, "bundled": 0, "internal": 0},
		ScopeKinds: map[string]int{"none": 0, "record": 0},
	}
	for rows.Next() {
		var sourceOwner, status, grantMode, scopeKind string
		var enabled bool
		var createdAt, updatedAt int64
		if err := rows.Scan(&sourceOwner, &status, &enabled, &grantMode, &scopeKind, &createdAt, &updatedAt); err != nil {
			return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
		}
		if summary.SourceOwner == "" {
			summary.SourceOwner = sourceOwner
		} else if summary.SourceOwner != sourceOwner {
			return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, fmt.Errorf("Identity permission snapshot owner is inconsistent"))
		}
		switch status {
		case identitymodel.IdentityPermissionDefinitionActive:
			summary.Active++
		case identitymodel.IdentityPermissionDefinitionRetired:
			summary.Retired++
		default:
			return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, fmt.Errorf("Identity permission snapshot status is invalid"))
		}
		if enabled {
			summary.Enabled++
		} else {
			summary.Disabled++
		}
		switch actioncontract.PermissionGrantMode(grantMode) {
		case actioncontract.PermissionGrantDirect, actioncontract.PermissionGrantBundled, actioncontract.PermissionGrantInternal:
			summary.GrantModes[grantMode]++
		default:
			return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, fmt.Errorf("Identity permission snapshot grant mode is invalid"))
		}
		switch actioncontract.PermissionScopeKind(scopeKind) {
		case actioncontract.PermissionScopeNone, actioncontract.PermissionScopeRecord:
			summary.ScopeKinds[scopeKind]++
		default:
			return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, fmt.Errorf("Identity permission snapshot scope kind is invalid"))
		}
		if summary.Total == 0 || createdAt < summary.CreatedAt {
			summary.CreatedAt = createdAt
		}
		if updatedAt > summary.UpdatedAt {
			summary.UpdatedAt = updatedAt
		}
		summary.Total++
	}
	if err := rows.Err(); err != nil {
		return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	if summary.Total == 0 || strings.TrimSpace(summary.SourceOwner) == "" || summary.CreatedAt <= 0 || summary.UpdatedAt <= 0 {
		return identityPermissionTraceSummary{}, identityTraceDetailError(monitoringcontract.TraceDetailErrorNotFound, nil)
	}
	return summary, nil
}

func identityTraceDetailOperation(operation string) bool {
	switch strings.TrimSpace(operation) {
	case monitoringmodel.IdentityPermissionReconcileOperation, monitoringmodel.IdentityPermissionStageOperation:
		return true
	default:
		return false
	}
}

func identityTraceDetailSection(key, label string, value any) (monitoringcontract.TraceDetailSection, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return monitoringcontract.TraceDetailSection{}, err
	}
	originalBytes, truncated := int64(len(payload)), false
	if len(payload) > monitoringcontract.TraceDetailMaxSectionBytes {
		digest := sha256.Sum256(payload)
		payload, err = json.Marshal(map[string]any{"truncated": true, "original_bytes": originalBytes, "content_sha256": hex.EncodeToString(digest[:])})
		if err != nil {
			return monitoringcontract.TraceDetailSection{}, err
		}
		truncated = true
	}
	digest := sha256.Sum256(payload)
	return monitoringcontract.TraceDetailSection{
		Key: key, Label: label, MediaType: monitoringcontract.TraceDetailMediaTypeJSON, Content: payload,
		PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: originalBytes, Truncated: truncated,
		RedactionLabels: []string{"workspace_identity", "subject_identity", "source_owner", "permission_identity", "definition_content", "localization", "object_identity"},
	}, nil
}

func identityTraceDetailError(code monitoringcontract.TraceDetailErrorCode, err error) error {
	return monitoringcontract.NewTraceDetailError(code, err)
}
