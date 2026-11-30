package monitoring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	authpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/auth"
	remotesdkhttp "github.com/domainry/domainry-identity/internal/transport/http/remotesdk"
	httpserver "github.com/domainry/domainry-identity/internal/transport/http/server"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	monitoringmodulehost "github.com/domainry/domainry-monitoring-sdk/modulehost"
	monitoringopenmetrics "github.com/domainry/domainry-monitoring-sdk/openmetrics"
)

type monitoringSourceFixture struct {
	http              httpserver.MonitoringSnapshot
	httpAvailable     bool
	database          database.DatabaseMonitoringSnapshot
	databaseAvailable bool
	auth              authpersistence.MonitoringSnapshot
	authErr           error
	publication       identityapplication.PermissionPublicationMonitoringSnapshot
	dependencies      httpserver.DependencyMonitoringSnapshot
}

type traceMonitoringSourceFixture struct {
	monitoringSourceFixture
	detail monitoringcontract.TraceDetail
	err    error
}

type monitoringHostFixture struct {
	provider monitoringmodulehost.Provider
}

func (host monitoringHostFixture) Identity() monitoringcontract.Identity {
	return monitoringcontract.Identity{ServiceName: "domainry-identity", ServiceVersion: "test"}
}

func (host monitoringHostFixture) Providers() []monitoringmodulehost.Provider {
	return []monitoringmodulehost.Provider{host.provider}
}

func (fixture traceMonitoringSourceFixture) IdentityTraceDetail(context.Context, monitoringcontract.TraceDetailRequest, monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error) {
	return fixture.detail, fixture.err
}

func (fixture monitoringSourceFixture) MonitoringSnapshot(time.Time) (httpserver.MonitoringSnapshot, bool) {
	return fixture.http, fixture.httpAvailable
}
func (fixture monitoringSourceFixture) MonitoringDatabaseSnapshot() (database.DatabaseMonitoringSnapshot, bool) {
	return fixture.database, fixture.databaseAvailable
}
func (fixture monitoringSourceFixture) MonitoringAuthSnapshot(context.Context, time.Time) (authpersistence.MonitoringSnapshot, error) {
	return fixture.auth, fixture.authErr
}
func (fixture monitoringSourceFixture) MonitoringPermissionPublicationSnapshot(time.Time) identityapplication.PermissionPublicationMonitoringSnapshot {
	return fixture.publication
}
func (fixture monitoringSourceFixture) MonitoringDependenciesSnapshot() httpserver.DependencyMonitoringSnapshot {
	return fixture.dependencies
}

func TestIdentityMonitoringProviderPublishesAuthoritativeCapacity(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	source := monitoringSourceFixture{
		httpAvailable: true,
		http: httpserver.MonitoringSnapshot{
			HTTP: httpserver.HTTPRateMonitoringSnapshot{
				Available:  true,
				Public:     httpserver.RateLimitMonitoringSnapshot{Used: 4200, Limit: 6000},
				Management: httpserver.RateLimitMonitoringSnapshot{Used: 300, Limit: 3000},
				Operations: httpserver.RateLimitMonitoringSnapshot{Used: 12, Limit: 1200},
			},
			ApplicationRate: remotesdkhttp.ApplicationRateMonitoringSnapshot{Configured: true, PeakUsed: 900, PerScopeLimit: 1200, ScopeCount: 3},
		},
		databaseAvailable: true,
		database:          database.DatabaseMonitoringSnapshot{Ready: true, ReadReady: true, WriteReady: true, MigrationCompatible: true, InUse: 7, MaxOpenConnections: 10, WaitCount: 4, WaitDuration: 500 * time.Millisecond},
		auth:              authpersistence.MonitoringSnapshot{ActiveSessions: 24, LockedCredentials: 1, CredentialCount: 50},
		publication:       identityapplication.PermissionPublicationMonitoringSnapshot{Total: 8, LastSucceededAt: now.Add(-time.Minute)},
		dependencies:      httpserver.DependencyMonitoringSnapshot{AuditAvailable: true, MetadataAvailable: true},
	}
	provider, err := NewProvider(source, "module")
	if err != nil {
		t.Fatal(err)
	}
	provider.now = func() time.Time { return now }
	observation, err := provider.Observe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := observation.Validate(); err != nil {
		t.Fatalf("invalid observation: %v", err)
	}
	if observation.Status != monitoringcontract.OwnerStatusDegraded {
		t.Fatalf("status=%s, want degraded for a real lockout/application pressure", observation.Status)
	}
	assertCapacity := func(key string, current, limit float64, wantLimit bool) {
		t.Helper()
		for _, capacity := range observation.Capacities {
			if capacity.Key != key {
				continue
			}
			if capacity.Current == nil || *capacity.Current != current {
				t.Fatalf("%s current=%v", key, capacity.Current)
			}
			if wantLimit && (capacity.ConfiguredLimit == nil || *capacity.ConfiguredLimit != limit) {
				t.Fatalf("%s limit=%v", key, capacity.ConfiguredLimit)
			}
			if !wantLimit && capacity.ConfiguredLimit != nil {
				t.Fatalf("%s fabricated limit=%v", key, *capacity.ConfiguredLimit)
			}
			return
		}
		t.Fatalf("capacity %s missing", key)
	}
	assertCapacity(capacitySessions, 24, 0, false)
	assertCapacity(capacityDatabasePool, 7, 10, true)
	for _, capacity := range observation.Capacities {
		if capacity.Key == capacityDatabasePool && (capacity.WaitCountTotal == nil || *capacity.WaitCountTotal != 4 || capacity.WaitDurationTotal == nil || *capacity.WaitDurationTotal != .5) {
			t.Fatalf("database wait evidence=%#v", capacity)
		}
	}
	assertCapacity(capacityApplicationRate, 900, 1200, true)
	if len(observation.Queues) != 1 || observation.Queues[0].Depth == nil || *observation.Queues[0].Depth != 0 {
		t.Fatalf("publication queue=%+v", observation.Queues)
	}
	var metrics bytes.Buffer
	if err := monitoringopenmetrics.WriteHost(t.Context(), &metrics, "identity", monitoringHostFixture{provider: provider}); err != nil {
		t.Fatal(err)
	}
	text := metrics.String()
	for _, fragment := range []string{
		`domainry_owner_capacity_current{owner="identity",key="sessions",unit="sessions"} 24`,
		`domainry_owner_capacity_limit{owner="identity",key="db_pool",unit="connections"} 10`,
		`domainry_owner_queue_depth{owner="identity",key="permission_publication"} 0`,
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("metrics missing %q:\n%s", fragment, text)
		}
	}
}

func TestIdentityMonitoringProviderDoesNotTurnCollectionFailureIntoZero(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	provider, err := NewProvider(monitoringSourceFixture{
		authErr:      errors.New("postgres://secret-user:secret-password@private-host/identity"),
		publication:  identityapplication.PermissionPublicationMonitoringSnapshot{},
		dependencies: httpserver.DependencyMonitoringSnapshot{AuditAvailable: true, MetadataAvailable: true},
	}, "saas")
	if err != nil {
		t.Fatal(err)
	}
	provider.now = func() time.Time { return now }
	observation, err := provider.Observe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if observation.Status != monitoringcontract.OwnerStatusUnavailable {
		t.Fatalf("status=%s", observation.Status)
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "secret-password") || strings.Contains(string(encoded), "private-host") {
		t.Fatalf("raw source error leaked: %s", encoded)
	}
	for _, capacity := range observation.Capacities {
		if capacity.Meta.Availability == monitoringcontract.AvailabilityUnknown && capacity.Current != nil {
			t.Fatalf("unknown capacity %s masqueraded as zero", capacity.Key)
		}
	}
}

func TestIdentityMonitoringProviderDelegatesValidatedTraceDetail(t *testing.T) {
	payload := json.RawMessage(`{"state":"committed"}`)
	digest := sha256.Sum256(payload)
	request := monitoringcontract.TraceDetailRequest{
		ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: ownerIdentity,
		OwnerExecutionID: "identitypermission_" + strings.Repeat("a", 64), ContentReference: "permission_snapshot:" + strings.Repeat("b", 64),
		SpanKind: "identity", OperationKey: "identity.permission.reconcile",
	}
	detail := monitoringcontract.TraceDetail{
		ContractVersion: monitoringcontract.TraceDetailContractVersion, Owner: request.Owner,
		OwnerExecutionID: request.OwnerExecutionID, ContentReference: request.ContentReference, SpanKind: request.SpanKind,
		Title: "Identity permission snapshot", Redacted: true, RetrievedAt: time.Now().UTC(),
		Sections: []monitoringcontract.TraceDetailSection{{
			Key: "snapshot_state", Label: "Snapshot state", MediaType: monitoringcontract.TraceDetailMediaTypeJSON,
			Content: payload, PayloadSHA256: hex.EncodeToString(digest[:]), OriginalBytes: int64(len(payload)),
		}},
	}
	provider, err := NewProvider(traceMonitoringSourceFixture{detail: detail}, "module")
	if err != nil {
		t.Fatal(err)
	}
	principal := monitoringcontract.TraceDetailPrincipal{WorkspaceID: "workspace", SubjectID: "operator", RequestID: strings.Repeat("1", 32)}
	resolved, err := provider.ResolveTraceDetail(t.Context(), request, principal)
	if err != nil || resolved.OwnerExecutionID != request.OwnerExecutionID {
		t.Fatalf("detail=%+v err=%v", resolved, err)
	}
	request.Owner = "audit"
	if _, err = provider.ResolveTraceDetail(t.Context(), request, principal); monitoringcontract.TraceDetailErrorCodeOf(err) != monitoringcontract.TraceDetailErrorInvalid {
		t.Fatalf("foreign owner err=%v", err)
	}
}
