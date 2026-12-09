package httpserver

import (
	"fmt"
	"net/http"

	actioncontract "github.com/domainry/domainry-foundation/action"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type standaloneProtocolActionSpec struct {
	key, owner, sourceKind              string
	capabilityKey, capabilityLabel      string
	operationKey, operationLabel, label string
	method, route                       string
	exposure                            actioncontract.Exposure
	authorization                       actioncontract.Authorization
	risk                                actioncontract.RiskLevel
	effect                              actioncontract.EffectClass
}

func standaloneProtocolAuthorizationActions() ([]identitymodel.IdentityActionDefinition, error) {
	anonymous := actioncontract.Authorization{Strategy: actioncontract.AuthorizationAnonymous}
	service := func(policy string) actioncontract.Authorization {
		// The credential registry resolves the exact tenant/application scope
		// named by the request. This audience names that source-owned credential
		// class; it is not a RoleSchema grant or a wildcard permission.
		return actioncontract.Authorization{Strategy: actioncontract.AuthorizationSigned, PolicyKey: policy, Audiences: []string{"registered_identity_application"}}
	}
	operations := func(policy string) actioncontract.Authorization {
		return actioncontract.Authorization{Strategy: actioncontract.AuthorizationSigned, PolicyKey: policy}
	}
	specs := []standaloneProtocolActionSpec{
		{key: "identity.health.live", owner: "identity:standalone", sourceKind: "health_probe", capabilityKey: "identity.health", capabilityLabel: "Identity health", operationKey: "live", operationLabel: "Liveness", label: "Read Identity liveness", method: http.MethodGet, route: "/live", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskLow},
		{key: "identity.health.ready", owner: "identity:standalone", sourceKind: "health_probe", capabilityKey: "identity.health", capabilityLabel: "Identity health", operationKey: "ready", operationLabel: "Readiness", label: "Read Identity readiness", method: http.MethodGet, route: "/ready", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskLow},
		{key: "identity.health.get", owner: "identity:standalone", sourceKind: "health_probe", capabilityKey: "identity.health", capabilityLabel: "Identity health", operationKey: "get", operationLabel: "Health", label: "Read Identity health", method: http.MethodGet, route: "/health", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskLow},

		{key: "identity.portability.write_fences.freeze", owner: "identity:portability", sourceKind: "operations_http", capabilityKey: "identity.portability.write_fences", capabilityLabel: "Identity portability write fences", operationKey: "freeze", operationLabel: "Freeze", label: "Freeze tenant writes for portability", method: http.MethodPost, route: "/identity/portability/write-fences", exposure: actioncontract.ExposureOps, authorization: operations("identity.portability.operations_token"), risk: actioncontract.RiskCritical},
		{key: "identity.portability.write_fences.release", owner: "identity:portability", sourceKind: "operations_http", capabilityKey: "identity.portability.write_fences", capabilityLabel: "Identity portability write fences", operationKey: "release", operationLabel: "Release", label: "Release a tenant portability write fence", method: http.MethodPost, route: "/identity/portability/write-fences/{tenantID}/release", exposure: actioncontract.ExposureOps, authorization: operations("identity.portability.operations_token"), risk: actioncontract.RiskCritical},

		{key: "identity.remote.discovery.get", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.discovery", capabilityLabel: "Identity Remote SDK discovery", operationKey: "get", operationLabel: "Discover", label: "Read the Identity Remote SDK descriptor", method: http.MethodGet, route: "/identity/discovery", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskLow},
		{key: "identity.remote.browser.login", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.browser", capabilityLabel: "SaaS browser sessions", operationKey: "login", operationLabel: "Login", label: "Create an application-scoped SaaS browser session", method: http.MethodPost, route: "/identity/browser/login", exposure: actioncontract.ExposurePublic, authorization: service("identity.browser_application.static_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.browser.providers", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.browser", capabilityLabel: "SaaS browser sessions", operationKey: "providers", operationLabel: "List providers", label: "List providers for an application-scoped SaaS browser session", method: http.MethodGet, route: "/identity/browser/providers", exposure: actioncontract.ExposurePublic, authorization: service("identity.browser_application.static_credential"), risk: actioncontract.RiskLow},
		{key: "identity.remote.browser.refresh", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.browser", capabilityLabel: "SaaS browser sessions", operationKey: "refresh", operationLabel: "Refresh", label: "Rotate an application-scoped SaaS browser session", method: http.MethodPost, route: "/identity/browser/refresh", exposure: actioncontract.ExposurePublic, authorization: service("identity.browser_application.static_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.browser.logout", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.browser", capabilityLabel: "SaaS browser sessions", operationKey: "logout", operationLabel: "Logout", label: "Revoke an application-scoped SaaS browser session", method: http.MethodPost, route: "/identity/browser/logout", exposure: actioncontract.ExposurePublic, authorization: service("identity.browser_application.static_credential"), risk: actioncontract.RiskMedium},
		{key: "identity.remote.browser.authorize", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.browser", capabilityLabel: "SaaS browser sessions", operationKey: "authorize", operationLabel: "Authorize application", label: "Issue a one-time PKCE code for an exact target application", method: http.MethodPost, route: "/identity/browser/authorize", exposure: actioncontract.ExposurePublic, authorization: service("identity.browser_application.static_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.application_service.token", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.application_service", capabilityLabel: "Identity application service", operationKey: "token", operationLabel: "Issue token", label: "Issue an application service token", method: http.MethodPost, route: "/identity/application-service/token", exposure: actioncontract.ExposurePublic, authorization: service("identity.application_service.static_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.application_service.verify", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.application_service", capabilityLabel: "Identity application service", operationKey: "verify", operationLabel: "Verify token", label: "Verify an application service token", method: http.MethodPost, route: "/identity/application-service/verify", exposure: actioncontract.ExposurePublic, authorization: service("identity.application_service.verifier_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.workflow_workloads.apply", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.workflow_workloads", capabilityLabel: "Workflow workload identity", operationKey: "apply", operationLabel: "Apply release", label: "Atomically apply Workflow workload bindings", method: http.MethodPut, route: "/identity/workflow-workloads", exposure: actioncontract.ExposurePublic, authorization: service("identity.workflow_workload.application_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.workflow_workloads.resolve", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.workflow_workloads", capabilityLabel: "Workflow workload identity", operationKey: "resolve", operationLabel: "Resolve binding", label: "Resolve a Workflow workload binding", method: http.MethodPost, route: "/identity/workflow-workloads/resolve", exposure: actioncontract.ExposurePublic, authorization: service("identity.workflow_workload.application_credential"), risk: actioncontract.RiskMedium},
		// These are bearer-validation boundaries. Their handlers require and
		// validate the application-scoped token themselves; an authenticated
		// outer action would first force the host application's audience and
		// reject otherwise valid tokens issued to registered Runtime clients.
		{key: "identity.remote.access_bundle.resolve", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.authorization", capabilityLabel: "Identity Remote SDK authorization", operationKey: "access_bundle", operationLabel: "Resolve access", label: "Validate a bearer and resolve its access bundle", method: http.MethodPost, route: "/identity/access-bundle", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskMedium},
		{key: "identity.remote.authorization.reauthorize", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.authorization", capabilityLabel: "Identity Remote SDK authorization", operationKey: "reauthorize", operationLabel: "Reauthorize", label: "Validate a bearer and reauthorize its subject", method: http.MethodPost, route: "/identity/reauthorize", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskMedium},
		{key: "identity.remote.action_assurance.begin", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.action_assurance", capabilityLabel: "Identity Action assurance", operationKey: "begin", operationLabel: "Begin", label: "Validate a bearer and begin an Action assurance challenge", method: http.MethodPost, route: "/auth/action-assurance/challenges", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskHigh},
		{key: "identity.remote.action_assurance.verify", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.action_assurance", capabilityLabel: "Identity Action assurance", operationKey: "verify", operationLabel: "Verify", label: "Validate a bearer and verify an Action assurance challenge", method: http.MethodPost, route: "/auth/action-assurance/challenges/verify", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskHigh},
		{key: "identity.remote.action_assurance.receipt_validate", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.action_assurance", capabilityLabel: "Identity Action assurance", operationKey: "receipt_validate", operationLabel: "Validate receipt", label: "Validate a bearer and an Identity-signed Action assurance receipt", method: http.MethodPost, route: "/auth/action-assurance/receipts/validate", exposure: actioncontract.ExposurePublic, authorization: anonymous, risk: actioncontract.RiskHigh},
		{key: "identity.remote.applications.register", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.applications", capabilityLabel: "Identity application registry", operationKey: "register", operationLabel: "Register", label: "Register the calling application", method: http.MethodPut, route: "/identity/applications/current", exposure: actioncontract.ExposurePublic, authorization: service("identity.applications.application_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.permissions.reconcile", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.permissions", capabilityLabel: "Identity PermissionDefinition reconcile", operationKey: "reconcile", operationLabel: "Reconcile", label: "Reconcile source-owned PermissionDefinitions", method: http.MethodPut, route: "/identity/permissions/reconcile", exposure: actioncontract.ExposurePublic, authorization: service("identity.permissions.application_credential"), risk: actioncontract.RiskHigh},
		{key: "identity.remote.permissions.source_snapshot", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.permissions", capabilityLabel: "Identity PermissionDefinition reconcile", operationKey: "source_snapshot", operationLabel: "Read source snapshot", label: "Read the current source-owned PermissionDefinition snapshot hash", method: http.MethodPost, route: "/identity/permissions/source-snapshot", exposure: actioncontract.ExposurePublic, authorization: service("identity.permissions.application_credential"), risk: actioncontract.RiskLow, effect: actioncontract.EffectRead},
		{key: "identity.remote.project_roles.reconcile", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.project_roles", capabilityLabel: "Identity global role catalog", operationKey: "reconcile", operationLabel: "Reconcile", label: "Reconcile source-owned global roles", method: http.MethodPut, route: "/identity/project-roles/reconcile", exposure: actioncontract.ExposurePublic, authorization: service("identity.project_roles.application_credential"), risk: actioncontract.RiskHigh},

		{key: "identity.remote.projection.user.get", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.projection", capabilityLabel: "Identity projection projection", operationKey: "user_get", operationLabel: "Get user", label: "Read one user projection", method: http.MethodPost, route: "/identity/users/lookup", exposure: actioncontract.ExposurePublic, authorization: service("identity.projection.application_credential"), risk: actioncontract.RiskLow},
		{key: "identity.remote.projection.organization_unit.get", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.projection", capabilityLabel: "Identity projection projection", operationKey: "organization_unit_get", operationLabel: "Get organization unit", label: "Read one organization unit projection", method: http.MethodPost, route: "/identity/organization-units/lookup", exposure: actioncontract.ExposurePublic, authorization: service("identity.projection.application_credential"), risk: actioncontract.RiskLow},
		{key: "identity.remote.projection.display_names.resolve", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.projection", capabilityLabel: "Identity projection projection", operationKey: "display_names_resolve", operationLabel: "Resolve display names", label: "Resolve user and organization display names", method: http.MethodPost, route: "/identity/display-names/resolve", exposure: actioncontract.ExposurePublic, authorization: service("identity.projection.application_credential"), risk: actioncontract.RiskLow},
		{key: "identity.remote.projection.users.list", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.projection", capabilityLabel: "Identity projection projection", operationKey: "users_list", operationLabel: "List users", label: "List user projections", method: http.MethodPost, route: "/identity/users/query", exposure: actioncontract.ExposurePublic, authorization: service("identity.projection.application_credential"), risk: actioncontract.RiskLow},
		{key: "identity.remote.projection.roles.list", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.projection", capabilityLabel: "Identity projection projection", operationKey: "roles_list", operationLabel: "List roles", label: "List role projections", method: http.MethodPost, route: "/identity/roles/query", exposure: actioncontract.ExposurePublic, authorization: service("identity.projection.application_credential"), risk: actioncontract.RiskLow},
		{key: "identity.remote.projection.role_assignments.list", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.projection", capabilityLabel: "Identity projection projection", operationKey: "role_assignments_list", operationLabel: "List role assignments", label: "List user-role assignment projections", method: http.MethodPost, route: "/identity/user-role-assignments/query", exposure: actioncontract.ExposurePublic, authorization: service("identity.projection.application_credential"), risk: actioncontract.RiskLow},
		{key: "identity.remote.principal.resolve", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.principal", capabilityLabel: "Identity principal projection", operationKey: "resolve", operationLabel: "Resolve", label: "Resolve a principal for a trusted Runtime", method: http.MethodPost, route: "/identity/principal/resolve", exposure: actioncontract.ExposurePublic, authorization: service("identity.principal.application_credential"), risk: actioncontract.RiskMedium},
		{key: "identity.remote.subject.preview", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.subject", capabilityLabel: "Identity subject lifecycle", operationKey: "preview", operationLabel: "preview", label: "preview a subject for a trusted Runtime", method: http.MethodPost, route: "/identity/system/subjects/preview", exposure: actioncontract.ExposurePublic, authorization: service("identity.subject.application_credential"), risk: actioncontract.RiskMedium},
		{key: "identity.remote.subject.export", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.subject", capabilityLabel: "Identity subject lifecycle", operationKey: "export", operationLabel: "export", label: "export a subject for a trusted Runtime", method: http.MethodPost, route: "/identity/system/subjects/export", exposure: actioncontract.ExposurePublic, authorization: service("identity.subject.application_credential"), risk: actioncontract.RiskMedium},
		{key: "identity.remote.subject.erase", owner: "identity:remote-sdk", sourceKind: "remote_sdk_http", capabilityKey: "identity.remote.subject", capabilityLabel: "Identity subject lifecycle", operationKey: "erase", operationLabel: "erase", label: "erase a subject for a trusted Runtime", method: http.MethodPost, route: "/identity/system/subjects/erase", exposure: actioncontract.ExposurePublic, authorization: service("identity.subject.application_credential"), risk: actioncontract.RiskMedium},
	}
	definitions := make([]identitymodel.IdentityActionDefinition, 0, len(specs))
	for _, spec := range specs {
		effect, idempotency := actioncontract.EffectRead, "not_applicable"
		if spec.method != http.MethodGet && spec.method != http.MethodHead {
			effect, idempotency = actioncontract.EffectWrite, "protocol_or_application_receipt"
		}
		if spec.effect != "" {
			effect = spec.effect
			if effect == actioncontract.EffectRead {
				idempotency = "not_applicable"
			}
		}
		definition, err := actioncontract.NormalizeDefinition(actioncontract.ActionDefinition{
			Key: spec.key, Owner: spec.owner, SourceKind: spec.sourceKind,
			CapabilityKey: spec.capabilityKey, CapabilityLabel: spec.capabilityLabel,
			OperationKey: spec.operationKey, OperationLabel: spec.operationLabel, Label: spec.label,
			Exposures: []actioncontract.Exposure{spec.exposure}, Authorization: spec.authorization,
			HTTP:        &actioncontract.HTTPBinding{Method: spec.method, RouteTemplate: spec.route, DisplayRouteTemplate: spec.route},
			EffectClass: effect, RiskLevel: spec.risk, IdempotencyDecision: idempotency,
			AuditClass: "identity_protocol", LifecycleStatus: actioncontract.LifecycleActive,
		})
		if err != nil {
			return nil, fmt.Errorf("standalone protocol action %q: %w", spec.key, err)
		}
		definitions = append(definitions, definition)
	}
	return definitions, nil
}
