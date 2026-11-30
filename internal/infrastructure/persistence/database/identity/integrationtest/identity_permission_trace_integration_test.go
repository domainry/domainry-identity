package identity_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	actioncontract "github.com/domainry/domainry-foundation/action"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	"github.com/domainry/domainry-identity/internal/monitoringmodel"
	"github.com/domainry/domainry-identity/internal/platform/config"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestIdentityPermissionReconcileTraceAndDetailAreDurableAndRedacted(t *testing.T) {
	store, repository := identityPermissionTraceStore(t)
	defer store.Close()
	recorder := identityPermissionTraceRecorder(t)
	traceID, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	spanID, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	parent := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled}))

	const sourceOwner = "application:private-source"
	snapshotHash := strings.Repeat("a", 64)
	definition := identityPermissionTraceDefinition(sourceOwner, snapshotHash, "private_resource.read")
	receipt, err := repository.ReconcileIdentityPermissionDefinitions(parent, identitymodel.IdentityPermissionReconcileRequest{
		SourceOwner: sourceOwner, SnapshotHash: snapshotHash, Definitions: []identitymodel.IdentityPermissionDefinitionRecord{definition},
	})
	if err != nil || receipt.Inserted != 1 {
		t.Fatalf("reconcile receipt=%+v err=%v", receipt, err)
	}
	ended := identityPermissionTraceSpans(recorder, monitoringmodel.IdentityPermissionReconcileOperation)
	if len(ended) != 1 || ended[0].SpanKind() != trace.SpanKindInternal || ended[0].Parent().TraceID() != traceID || ended[0].Parent().SpanID() != spanID {
		t.Fatalf("permission reconcile spans=%+v", ended)
	}
	executionID := monitoringmodel.IdentityPermissionExecutionID(snapshotHash)
	attributes := identityPermissionTraceAttributes(ended[0].Attributes())
	if attributes["domainry.execution_id"] != executionID || attributes["domainry.content.reference"] != monitoringmodel.IdentityPermissionContentReference(executionID) || attributes["domainry.outcome"] != "reconciled" {
		t.Fatalf("attributes=%v", attributes)
	}
	for _, forbidden := range []string{sourceOwner, definition.PermissionKey, definition.Label, definition.ObjectKey, "private-description"} {
		for key, value := range attributes {
			if strings.Contains(key, forbidden) || strings.Contains(value, forbidden) {
				t.Fatalf("private value %q escaped into span: %v", forbidden, attributes)
			}
		}
	}

	request := monitoringcontract.TraceDetailRequest{
		ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: "identity",
		OwnerExecutionID: executionID, ContentReference: monitoringmodel.IdentityPermissionContentReference(executionID),
		SpanKind: monitoringmodel.IdentityPermissionSpanKind, OperationKey: monitoringmodel.IdentityPermissionReconcileOperation,
	}
	principal := monitoringcontract.TraceDetailPrincipal{WorkspaceID: "workspace-private", SubjectID: "operator-private", RequestID: strings.Repeat("1", 32)}
	detail, err := repository.IdentityTraceDetail(t.Context(), request, principal)
	if err != nil || detail.ValidateFor(request) != nil {
		t.Fatalf("detail=%+v err=%v", detail, err)
	}
	encoded, _ := json.Marshal(detail)
	text := string(encoded)
	for _, forbidden := range []string{sourceOwner, definition.PermissionKey, definition.Label, definition.ObjectKey, "private-description", principal.WorkspaceID, principal.SubjectID} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("private value %q escaped into detail: %s", forbidden, text)
		}
	}
	for _, required := range []string{"committed", `"definition_count":1`, `"active_count":1`, `"direct":1`, `"record":1`} {
		if !strings.Contains(text, required) {
			t.Fatalf("authorized evidence %q missing: %s", required, text)
		}
	}
	request.ContentReference = monitoringmodel.IdentityPermissionContentReference(monitoringmodel.IdentityPermissionExecutionID(strings.Repeat("c", 64)))
	if _, err = repository.IdentityTraceDetail(t.Context(), request, principal); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorNotFound {
		t.Fatalf("forged reference err=%v", err)
	}
	request.OwnerExecutionID = "identitypermission_invalid"
	if _, err = repository.IdentityTraceDetail(t.Context(), request, principal); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorInvalid {
		t.Fatalf("invalid execution err=%v", err)
	}
}

func TestIdentityPermissionHostTransactionTraceSaysStagedAndRollbackHasNoDetail(t *testing.T) {
	store, repository := identityPermissionTraceStore(t)
	defer store.Close()
	recorder := identityPermissionTraceRecorder(t)

	const sourceOwner = "application:rolled-back"
	snapshotHash := strings.Repeat("b", 64)
	tx, err := store.DB().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	definition := identityPermissionTraceDefinition(sourceOwner, snapshotHash, "private_resource.write")
	if _, err = repository.ReconcileIdentityPermissionDefinitions(transaction.WithExecutor(t.Context(), tx), identitymodel.IdentityPermissionReconcileRequest{
		SourceOwner: sourceOwner, SnapshotHash: snapshotHash, Definitions: []identitymodel.IdentityPermissionDefinitionRecord{definition},
	}); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	ended := identityPermissionTraceSpans(recorder, monitoringmodel.IdentityPermissionStageOperation)
	if len(ended) != 1 || identityPermissionTraceAttributes(ended[0].Attributes())["domainry.outcome"] != "staged" {
		t.Fatalf("staged span=%+v", ended)
	}
	executionID := monitoringmodel.IdentityPermissionExecutionID(snapshotHash)
	request := monitoringcontract.TraceDetailRequest{
		ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: "identity", OwnerExecutionID: executionID,
		ContentReference: monitoringmodel.IdentityPermissionContentReference(executionID), SpanKind: monitoringmodel.IdentityPermissionSpanKind,
		OperationKey: monitoringmodel.IdentityPermissionStageOperation,
	}
	principal := monitoringcontract.TraceDetailPrincipal{WorkspaceID: "workspace", SubjectID: "operator", RequestID: strings.Repeat("2", 32)}
	if _, err = repository.IdentityTraceDetail(t.Context(), request, principal); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorNotFound {
		t.Fatalf("rolled-back detail err=%v", err)
	}
}

func identityPermissionTraceStore(t *testing.T) (*database.IdentityStore, *identitypersistence.SQLIdentityStore) {
	t.Helper()
	store, err := database.OpenContext(t.Context(), config.Config{DatabaseDriver: "sqlite", DBPath: filepath.Join(t.TempDir(), "identity-permission-trace.db")})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureSchema(t.Context()); err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	repository, err := identitypersistence.NewSQLIdentityStore(t.Context(), store.DB(), store.PersistenceEngine())
	if err != nil {
		_ = store.Close()
		t.Fatal(err)
	}
	return store, repository
}

func identityPermissionTraceDefinition(sourceOwner, snapshotHash, permissionKey string) identitymodel.IdentityPermissionDefinitionRecord {
	return identitymodel.IdentityPermissionDefinitionRecord{
		PermissionKey: permissionKey, ModuleKey: "private-module", GroupKey: "private-group", ResourceKey: "private_resource", OperationKey: "read",
		Label: "private-label", Description: "private-description", Category: "Private", SourceKind: "application", SourceOwner: sourceOwner,
		GrantMode: string(actioncontract.PermissionGrantDirect), ScopeKind: string(actioncontract.PermissionScopeRecord), ObjectKey: "private-object",
		DefaultLocale: "en", I18n: identitymodel.IdentityPermissionLocalizedText{"en": {Label: "private-localized"}},
		DefinitionStatus: identitymodel.IdentityPermissionDefinitionActive, Enabled: true,
		DefinitionHash: strings.Repeat("d", 64), SourceSnapshotHash: snapshotHash,
	}
}

func identityPermissionTraceRecorder(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	previous := otel.GetTracerProvider()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	otel.SetTracerProvider(provider)
	t.Cleanup(func() {
		_ = provider.Shutdown(t.Context())
		otel.SetTracerProvider(previous)
	})
	return recorder
}

func identityPermissionTraceAttributes(values []attribute.KeyValue) map[string]string {
	out := make(map[string]string, len(values))
	for _, value := range values {
		out[string(value.Key)] = value.Value.AsString()
	}
	return out
}

func identityPermissionTraceSpans(recorder *tracetest.SpanRecorder, operation string) []sdktrace.ReadOnlySpan {
	out := []sdktrace.ReadOnlySpan{}
	for _, span := range recorder.Ended() {
		if span.Name() == operation {
			out = append(out, span)
		}
	}
	return out
}
