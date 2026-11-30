package monitoring

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	authpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/auth"
	remotesdkhttp "github.com/domainry/domainry-identity/internal/transport/http/remotesdk"
	httpserver "github.com/domainry/domainry-identity/internal/transport/http/server"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	"github.com/domainry/domainry-monitoring-sdk/modulehost"
)

const (
	ownerIdentity = "identity"

	capacityAuthLockouts    = "identity.auth_lockouts"
	capacitySessions        = "identity.sessions"
	capacityHTTPPublicRate  = "identity.http_public_rate"
	capacityHTTPMgmtRate    = "identity.http_management_rate"
	capacityHTTPOpsRate     = "identity.http_ops_rate"
	capacityApplicationRate = "identity.application_rate"
	capacityDatabasePool    = "identity.db_pool"

	queuePermissionPublication = "identity.permission_publication"

	dependencyDatabase              = "identity.database"
	dependencyAuthStore             = "identity.auth_store"
	dependencyPermissionPublication = "identity.permission_publication"
	dependencyAudit                 = "identity.audit"
	dependencyMetadata              = "identity.metadata"
	dependencyRuntimeActionUsage    = "identity.runtime_action_usage"
)

// Source is implemented by Identity's assembled HTTP server. Every method
// delegates to the component that owns and enforces the corresponding fact;
// the Monitoring Provider never reads private tables on its own.
type Source interface {
	MonitoringSnapshot(time.Time) (httpserver.MonitoringSnapshot, bool)
	MonitoringDatabaseSnapshot() (database.DatabaseMonitoringSnapshot, bool)
	MonitoringAuthSnapshot(context.Context, time.Time) (authpersistence.MonitoringSnapshot, error)
	MonitoringPermissionPublicationSnapshot(time.Time) identityapplication.PermissionPublicationMonitoringSnapshot
	MonitoringDependenciesSnapshot() httpserver.DependencyMonitoringSnapshot
}

type TraceDetailSource interface {
	IdentityTraceDetail(context.Context, monitoringcontract.TraceDetailRequest, monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error)
}

type Provider struct {
	source     Source
	descriptor monitoringcontract.OwnerDescriptor
	now        func() time.Time
}

func NewProvider(source Source, topology string) (*Provider, error) {
	if source == nil {
		return nil, errors.New("Identity monitoring source is required")
	}
	topology = strings.TrimSpace(topology)
	provider := &Provider{
		source: source,
		descriptor: monitoringcontract.SealOwnerDescriptor(monitoringcontract.OwnerDescriptor{
			Owner: ownerIdentity, Module: "identity", Service: "domainry-identity", Topology: topology, FreshnessSeconds: 60,
			CapacityKeys: []string{
				capacityApplicationRate, capacityAuthLockouts, capacityDatabasePool,
				capacityHTTPMgmtRate, capacityHTTPOpsRate, capacityHTTPPublicRate, capacitySessions,
			},
			QueueKeys: []string{queuePermissionPublication},
			DependencyKeys: []string{
				dependencyAudit, dependencyAuthStore, dependencyDatabase, dependencyMetadata,
				dependencyPermissionPublication, dependencyRuntimeActionUsage,
			},
			SLOKeys: []string{}, ControlKeys: []string{},
		}),
		now: func() time.Time { return time.Now().UTC() },
	}
	if err := provider.descriptor.Validate(); err != nil {
		return nil, err
	}
	return provider, nil
}

func (provider *Provider) Descriptor() monitoringcontract.OwnerDescriptor {
	if provider == nil {
		return monitoringcontract.OwnerDescriptor{}
	}
	return provider.descriptor
}

func (provider *Provider) ResolveTraceDetail(ctx context.Context, request monitoringcontract.TraceDetailRequest, principal monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error) {
	if err := request.Validate(); err != nil || request.Owner != ownerIdentity {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorInvalid, err)
	}
	if err := principal.Validate(); err != nil {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorDenied, err)
	}
	source, ok := provider.source.(TraceDetailSource)
	if !ok || source == nil {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, nil)
	}
	detail, err := source.IdentityTraceDetail(ctx, request, principal)
	if err != nil {
		return monitoringcontract.TraceDetail{}, err
	}
	if err := detail.ValidateFor(request); err != nil {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, err)
	}
	return detail, nil
}

func (provider *Provider) Observe(ctx context.Context) (monitoringcontract.OwnerObservation, error) {
	if provider == nil || provider.source == nil || provider.now == nil {
		return monitoringcontract.OwnerObservation{}, errors.New("Identity monitoring provider is unavailable")
	}
	observedAt := provider.now().UTC()
	authSnapshot, authErr := provider.source.MonitoringAuthSnapshot(ctx, observedAt)
	publication := provider.source.MonitoringPermissionPublicationSnapshot(observedAt)
	capacities := provider.capacities(observedAt, authSnapshot, authErr)
	queue := permissionPublicationQueue(observedAt, publication)
	dependencies := provider.dependencies(observedAt, authErr, publication)
	observation := monitoringcontract.OwnerObservation{
		Descriptor: provider.descriptor, ObservedAt: observedAt,
		Status:     identityStatus(capacities, queue, dependencies),
		Capacities: capacities, Queues: []monitoringcontract.QueueObservation{queue}, Dependencies: dependencies,
		SLOInputs: []monitoringcontract.SLOInput{}, Controls: []monitoringcontract.ControlDescriptor{},
	}
	return observation.Normalize(), nil
}

func (provider *Provider) capacities(observedAt time.Time, auth authpersistence.MonitoringSnapshot, authErr error) []monitoringcontract.CapacityObservation {
	httpSnapshot, httpAvailable := provider.source.MonitoringSnapshot(observedAt)
	publicRate := unknownCapacity(capacityHTTPPublicRate, "rate", "requests_per_minute", "identity.http_rate", "identity_http_snapshot_unavailable")
	managementRate := unknownCapacity(capacityHTTPMgmtRate, "rate", "requests_per_minute", "identity.http_rate", "identity_http_snapshot_unavailable")
	operationsRate := unknownCapacity(capacityHTTPOpsRate, "rate", "requests_per_minute", "identity.http_rate", "identity_http_snapshot_unavailable")
	applicationRate := unknownCapacity(capacityApplicationRate, "rate", "requests_per_minute", "identity.application_rate", "identity_application_rate_snapshot_unavailable")
	if httpAvailable && httpSnapshot.HTTP.Available {
		publicRate = rateCapacity(capacityHTTPPublicRate, "identity_http_public", observedAt, httpSnapshot.HTTP.Public)
		managementRate = rateCapacity(capacityHTTPMgmtRate, "identity_http_management", observedAt, httpSnapshot.HTTP.Management)
		operationsRate = rateCapacity(capacityHTTPOpsRate, "identity_http_operations", observedAt, httpSnapshot.HTTP.Operations)
	}
	if httpAvailable {
		applicationRate = applicationRateCapacity(observedAt, httpSnapshot.ApplicationRate)
	}

	authLockouts := unknownCapacity(capacityAuthLockouts, "accounts", "accounts", "identity.auth_lockouts", "identity_auth_snapshot_unavailable")
	sessions := unknownCapacity(capacitySessions, "sessions", "sessions", "identity.sessions", "identity_auth_snapshot_unavailable")
	if authErr == nil && auth.ActiveSessions >= 0 && auth.LockedCredentials >= 0 && auth.CredentialCount >= auth.LockedCredentials {
		sessions = currentOnlyCapacity(capacitySessions, "sessions", "identity_auth_store", "sessions", "identity.sessions", observedAt, float64(auth.ActiveSessions), monitoringcontract.CapacityStateNormal)
		lockoutState := monitoringcontract.CapacityStateNormal
		if auth.LockedCredentials > 0 {
			lockoutState = monitoringcontract.CapacityStateWarning
			if auth.CredentialCount > 0 && float64(auth.LockedCredentials)/float64(auth.CredentialCount) >= .10 {
				lockoutState = monitoringcontract.CapacityStateCritical
			}
		}
		authLockouts = currentOnlyCapacity(capacityAuthLockouts, "accounts", "identity_auth_store", "accounts", "identity.auth_lockouts", observedAt, float64(auth.LockedCredentials), lockoutState)
	}

	databasePool := unknownCapacity(capacityDatabasePool, "connections", "connections", "identity.db_pool", "identity_database_snapshot_unavailable")
	if snapshot, available := provider.source.MonitoringDatabaseSnapshot(); available && snapshot.MaxOpenConnections > 0 && snapshot.InUse >= 0 {
		databasePool = boundedCapacity(capacityDatabasePool, "connections", "identity_database", "connections", "identity.db_pool", observedAt, float64(snapshot.InUse), float64(snapshot.MaxOpenConnections), .70, .85)
		if snapshot.PoolDegraded && databasePool.State != monitoringcontract.CapacityStateExhausted {
			databasePool.State = monitoringcontract.CapacityStateCritical
		}
	}
	return []monitoringcontract.CapacityObservation{
		applicationRate, authLockouts, databasePool, managementRate, operationsRate, publicRate, sessions,
	}
}

func (provider *Provider) dependencies(observedAt time.Time, authErr error, publication identityapplication.PermissionPublicationMonitoringSnapshot) []monitoringcontract.DependencyObservation {
	databaseState := monitoringcontract.DependencyUnknown
	if snapshot, available := provider.source.MonitoringDatabaseSnapshot(); available {
		databaseState = monitoringcontract.DependencyAvailable
		if !snapshot.Ready || !snapshot.ReadReady || !snapshot.WriteReady || !snapshot.MigrationCompatible {
			databaseState = monitoringcontract.DependencyUnavailable
		} else if snapshot.PoolDegraded {
			databaseState = monitoringcontract.DependencyDegraded
		}
	}
	databaseDependency := unknownDependency(dependencyDatabase, "database", true, "identity_database", "identity_database_snapshot_unavailable")
	if databaseState != monitoringcontract.DependencyUnknown {
		databaseDependency = knownDependency(dependencyDatabase, "database", true, observedAt, "identity_database", databaseState)
	}
	authState := monitoringcontract.DependencyAvailable
	if authErr != nil {
		authState = monitoringcontract.DependencyUnavailable
	}
	publicationDependency := permissionPublicationDependency(observedAt, publication)
	assembled := provider.source.MonitoringDependenciesSnapshot()
	auditState := monitoringcontract.DependencyUnavailable
	if assembled.AuditAvailable {
		auditState = monitoringcontract.DependencyAvailable
	}
	metadataState := monitoringcontract.DependencyUnavailable
	if assembled.MetadataAvailable {
		metadataState = monitoringcontract.DependencyAvailable
	}
	runtimeUsage := notConfiguredDependency(dependencyRuntimeActionUsage, "service", false, "identity_runtime_action_usage")
	if assembled.RuntimeActionUsageConfigured {
		runtimeUsage = unknownDependency(dependencyRuntimeActionUsage, "service", false, "identity_runtime_action_usage", "identity_runtime_action_usage_health_unavailable")
	}
	return []monitoringcontract.DependencyObservation{
		knownDependency(dependencyAudit, "audit", true, observedAt, "identity_audit", auditState),
		knownDependency(dependencyAuthStore, "auth_store", true, observedAt, "identity_auth_store", authState),
		databaseDependency,
		knownDependency(dependencyMetadata, "metadata", true, observedAt, "identity_metadata", metadataState),
		publicationDependency,
		runtimeUsage,
	}
}

func permissionPublicationQueue(observedAt time.Time, snapshot identityapplication.PermissionPublicationMonitoringSnapshot) monitoringcontract.QueueObservation {
	state := monitoringcontract.QueueStateStable
	if snapshot.InFlight > 0 {
		state = monitoringcontract.QueueStateConverging
	}
	if snapshot.OldestAge >= 30*time.Second {
		state = monitoringcontract.QueueStateNotConverging
	}
	return monitoringcontract.QueueObservation{
		Key: queuePermissionPublication, Owner: ownerIdentity,
		Meta:  monitoringcontract.AvailableMeta(observedAt, "identity_permission_catalog", "publications", 0),
		Depth: monitoringcontract.Number(float64(snapshot.InFlight)), OldestAgeSeconds: monitoringcontract.Number(snapshot.OldestAge.Seconds()), State: state,
	}
}

func permissionPublicationDependency(observedAt time.Time, snapshot identityapplication.PermissionPublicationMonitoringSnapshot) monitoringcontract.DependencyObservation {
	if snapshot.Total == 0 && snapshot.InFlight == 0 {
		return unknownDependency(dependencyPermissionPublication, "publication", true, "identity_permission_catalog", "identity_permission_publication_not_observed")
	}
	state := monitoringcontract.DependencyAvailable
	if snapshot.LastFailedAt.After(snapshot.LastSucceededAt) {
		state = monitoringcontract.DependencyDegraded
	}
	return knownDependency(dependencyPermissionPublication, "publication", true, observedAt, "identity_permission_catalog", state)
}

func rateCapacity(key, source string, observedAt time.Time, snapshot httpserver.RateLimitMonitoringSnapshot) monitoringcontract.CapacityObservation {
	if snapshot.Limit <= 0 || snapshot.Used < 0 {
		return unknownCapacity(key, "rate", "requests_per_minute", "identity.http_rate", "identity_http_rate_contract_invalid")
	}
	return boundedCapacity(key, "rate", source, "requests_per_minute", "identity.http_rate", observedAt, float64(snapshot.Used), float64(snapshot.Limit), .70, .85)
}

func applicationRateCapacity(observedAt time.Time, snapshot remotesdkhttp.ApplicationRateMonitoringSnapshot) monitoringcontract.CapacityObservation {
	if !snapshot.Configured {
		return notConfiguredCapacity(capacityApplicationRate, "rate", "requests_per_minute", "identity.application_rate")
	}
	if snapshot.PerScopeLimit <= 0 || snapshot.PeakUsed < 0 {
		return unknownCapacity(capacityApplicationRate, "rate", "requests_per_minute", "identity.application_rate", "identity_application_rate_contract_invalid")
	}
	return boundedCapacity(capacityApplicationRate, "rate", "identity_application_credentials", "requests_per_minute", "identity.application_rate", observedAt, float64(snapshot.PeakUsed), float64(snapshot.PerScopeLimit), .70, .85)
}

func boundedCapacity(key, kind, source, unit, profile string, observedAt time.Time, current, limit, warningRatio, criticalRatio float64) monitoringcontract.CapacityObservation {
	if current < 0 || limit <= 0 {
		return unknownCapacity(key, kind, unit, profile, "identity_capacity_contract_invalid")
	}
	state := monitoringcontract.CapacityStateNormal
	ratio := current / limit
	switch {
	case current >= limit:
		state = monitoringcontract.CapacityStateExhausted
	case ratio >= criticalRatio:
		state = monitoringcontract.CapacityStateCritical
	case ratio >= warningRatio:
		state = monitoringcontract.CapacityStateWarning
	}
	return monitoringcontract.CapacityObservation{
		Key: key, Owner: ownerIdentity, ResourceKind: kind,
		Meta:    monitoringcontract.AvailableMeta(observedAt, source, unit, 60),
		Current: monitoringcontract.Number(current), ConfiguredLimit: monitoringcontract.Number(limit),
		State: state, ThresholdProfile: profile,
	}.Normalize()
}

func currentOnlyCapacity(key, kind, source, unit, profile string, observedAt time.Time, current float64, state monitoringcontract.CapacityState) monitoringcontract.CapacityObservation {
	return monitoringcontract.CapacityObservation{
		Key: key, Owner: ownerIdentity, ResourceKind: kind,
		Meta: monitoringcontract.AvailableMeta(observedAt, source, unit, 0), Current: monitoringcontract.Number(current),
		State: state, ThresholdProfile: profile,
	}
}

func unknownCapacity(key, kind, unit, profile, code string) monitoringcontract.CapacityObservation {
	return monitoringcontract.CapacityObservation{
		Key: key, Owner: ownerIdentity, ResourceKind: kind,
		Meta:  monitoringcontract.UnknownMeta("identity_snapshot", unit, code),
		State: monitoringcontract.CapacityStateUnknown, ThresholdProfile: profile,
	}
}

func notConfiguredCapacity(key, kind, unit, profile string) monitoringcontract.CapacityObservation {
	return monitoringcontract.CapacityObservation{
		Key: key, Owner: ownerIdentity, ResourceKind: kind,
		Meta:  monitoringcontract.NotConfiguredMeta("identity_snapshot", unit),
		State: monitoringcontract.CapacityStateUnknown, ThresholdProfile: profile,
	}
}

func knownDependency(key, kind string, required bool, observedAt time.Time, source string, state monitoringcontract.DependencyState) monitoringcontract.DependencyObservation {
	return monitoringcontract.DependencyObservation{
		Key: key, Owner: ownerIdentity, Kind: kind, Required: required,
		Meta: monitoringcontract.AvailableMeta(observedAt, source, "status", 0), State: state,
	}
}

func unknownDependency(key, kind string, required bool, source, code string) monitoringcontract.DependencyObservation {
	return monitoringcontract.DependencyObservation{
		Key: key, Owner: ownerIdentity, Kind: kind, Required: required,
		Meta: monitoringcontract.UnknownMeta(source, "status", code), State: monitoringcontract.DependencyUnknown,
	}
}

func notConfiguredDependency(key, kind string, required bool, source string) monitoringcontract.DependencyObservation {
	return monitoringcontract.DependencyObservation{
		Key: key, Owner: ownerIdentity, Kind: kind, Required: required,
		Meta: monitoringcontract.NotConfiguredMeta(source, "status"), State: monitoringcontract.DependencyNotConfigured,
	}
}

func identityStatus(capacities []monitoringcontract.CapacityObservation, queue monitoringcontract.QueueObservation, dependencies []monitoringcontract.DependencyObservation) monitoringcontract.OwnerStatus {
	status := monitoringcontract.OwnerStatusHealthy
	for _, dependency := range dependencies {
		if !dependency.Required {
			continue
		}
		if dependency.State == monitoringcontract.DependencyUnavailable {
			return monitoringcontract.OwnerStatusUnavailable
		}
		if dependency.State != monitoringcontract.DependencyAvailable {
			status = monitoringcontract.OwnerStatusDegraded
		}
	}
	for _, capacity := range capacities {
		if capacity.Meta.Availability == monitoringcontract.AvailabilityUnknown || capacity.State == monitoringcontract.CapacityStateWarning || capacity.State == monitoringcontract.CapacityStateCritical || capacity.State == monitoringcontract.CapacityStateExhausted {
			status = monitoringcontract.OwnerStatusDegraded
		}
	}
	if queue.State == monitoringcontract.QueueStateNotConverging || queue.State == monitoringcontract.QueueStateGrowing {
		status = monitoringcontract.OwnerStatusDegraded
	}
	return status
}

// WritePrometheus lets standalone Identity register this provider once behind
// processhost's ops-only /metrics route. Embedded mode is collected through
// Runtime's provider registry and does not open another listener.
func (provider *Provider) WritePrometheus(ctx context.Context, writer io.Writer) error {
	observation, err := provider.Observe(ctx)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(writer, "# HELP domainry_identity_owner_status Identity owner status (healthy=0, degraded=1, unavailable=2, unknown=3).\n# TYPE domainry_identity_owner_status gauge"); err != nil {
		return err
	}
	status := map[monitoringcontract.OwnerStatus]int{
		monitoringcontract.OwnerStatusHealthy: 0, monitoringcontract.OwnerStatusDegraded: 1,
		monitoringcontract.OwnerStatusUnavailable: 2, monitoringcontract.OwnerStatusUnknown: 3,
	}[observation.Status]
	if _, err := fmt.Fprintf(writer, "domainry_identity_owner_status %d\n", status); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(writer, "# HELP domainry_identity_capacity_current Current Identity capacity usage.\n# TYPE domainry_identity_capacity_current gauge"); err != nil {
		return err
	}
	for _, capacity := range observation.Capacities {
		dimension := strings.TrimPrefix(capacity.Key, "identity.")
		if capacity.Current != nil {
			if _, err := fmt.Fprintf(writer, "domainry_identity_capacity_current{dimension=%q} %g\n", dimension, *capacity.Current); err != nil {
				return err
			}
		}
		if capacity.ConfiguredLimit != nil {
			if _, err := fmt.Fprintf(writer, "domainry_identity_capacity_limit{dimension=%q} %g\n", dimension, *capacity.ConfiguredLimit); err != nil {
				return err
			}
		}
		if capacity.Headroom != nil {
			if _, err := fmt.Fprintf(writer, "domainry_identity_capacity_headroom{dimension=%q} %g\n", dimension, *capacity.Headroom); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintln(writer, "# HELP domainry_identity_permission_publication_depth Synchronous permission publications currently in flight.\n# TYPE domainry_identity_permission_publication_depth gauge"); err != nil {
		return err
	}
	if len(observation.Queues) == 1 {
		queue := observation.Queues[0]
		if queue.Depth != nil {
			if _, err := fmt.Fprintf(writer, "domainry_identity_permission_publication_depth %g\n", *queue.Depth); err != nil {
				return err
			}
		}
		if queue.OldestAgeSeconds != nil {
			if _, err := fmt.Fprintf(writer, "domainry_identity_permission_publication_oldest_age_seconds %g\n", *queue.OldestAgeSeconds); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintln(writer, "# HELP domainry_identity_dependency_status Identity dependency state (available=0, degraded=1, unavailable=2, unknown=3, not_configured=4).\n# TYPE domainry_identity_dependency_status gauge"); err != nil {
		return err
	}
	dependencyValues := map[monitoringcontract.DependencyState]int{
		monitoringcontract.DependencyAvailable: 0, monitoringcontract.DependencyDegraded: 1,
		monitoringcontract.DependencyUnavailable: 2, monitoringcontract.DependencyUnknown: 3,
		monitoringcontract.DependencyNotConfigured: 4,
	}
	for _, dependency := range observation.Dependencies {
		name := strings.TrimPrefix(dependency.Key, "identity.")
		if _, err := fmt.Fprintf(writer, "domainry_identity_dependency_status{dependency=%q} %d\n", name, dependencyValues[dependency.State]); err != nil {
			return err
		}
	}
	return nil
}

var _ modulehost.Provider = (*Provider)(nil)
var _ modulehost.TraceDetailResolver = (*Provider)(nil)
