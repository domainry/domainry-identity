package httpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	auditsdk "github.com/domainry/domainry-audit-sdk"
	auditcontract "github.com/domainry/domainry-audit-sdk/contract"
	actioncontract "github.com/domainry/domainry-foundation/action"
	"github.com/domainry/domainry-foundation/modulehttp"
	"github.com/domainry/domainry-foundation/requestcontext"
	"github.com/domainry/domainry-foundation/telemetry"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	"github.com/domainry/domainry-identity-sdk/browsergateway"
	auditapplication "github.com/domainry/domainry-identity/internal/application/auditbinding"
	authapplication "github.com/domainry/domainry-identity/internal/application/auth"
	identityauthoring "github.com/domainry/domainry-identity/internal/application/authoring"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	portabilityapplication "github.com/domainry/domainry-identity/internal/application/portability"
	scimapplication "github.com/domainry/domainry-identity/internal/application/scim"
	identitycomposition "github.com/domainry/domainry-identity/internal/composition"
	definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"
	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	metadatamodel "github.com/domainry/domainry-identity/internal/domain/metadata/model"
	identityprovider "github.com/domainry/domainry-identity/internal/infrastructure/identityprovider"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	authpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/auth"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	portabilitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/portability"
	scimpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/scim"
	runtimeactionusage "github.com/domainry/domainry-identity/internal/infrastructure/runtimeactionusage"
	"github.com/domainry/domainry-identity/internal/platform/config"
	authhttp "github.com/domainry/domainry-identity/internal/transport/http/auth"
	identityhttp "github.com/domainry/domainry-identity/internal/transport/http/identity"
	portabilityhttp "github.com/domainry/domainry-identity/internal/transport/http/portability"
	remotesdkhttp "github.com/domainry/domainry-identity/internal/transport/http/remotesdk"
	scimhttp "github.com/domainry/domainry-identity/internal/transport/http/scim"
	metadatasdk "github.com/domainry/domainry-metadata-sdk"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
)

type Server struct {
	core                         *identitycomposition.Core
	routes                       http.Handler
	controls                     *httpListenerControls
	applicationCredentials       *remotesdkhttp.ApplicationCredentialRegistry
	runtimeActionUsageConfigured bool
	actions                      *identityapplication.IdentityActionRegistry
	exposures                    *routeExposureResolver
	routeInventory               []string
	identityManagementRoutes     []string
	embeddedPublicAuthRoutes     []string
	embeddedManagementAuthRoutes []string
	remoteSDKRoutes              []string
	embeddedSCIMRoutes           []string
}

type recordingRouteRegistrar struct {
	mux      *http.ServeMux
	actions  *identityapplication.IdentityActionRegistry
	patterns []string
	err      error
}

func (registrar *recordingRouteRegistrar) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	if !registrar.validate(pattern) {
		return
	}
	registrar.patterns = append(registrar.patterns, pattern)
	registrar.mux.Handle(pattern, telemetry.HTTPRoute(pattern, http.HandlerFunc(handler)))
}

func (registrar *recordingRouteRegistrar) Handle(pattern string, handler http.Handler) {
	if !registrar.validate(pattern) {
		return
	}
	registrar.patterns = append(registrar.patterns, pattern)
	registrar.mux.Handle(pattern, telemetry.HTTPRoute(pattern, handler))
}

func (registrar *recordingRouteRegistrar) validate(pattern string) bool {
	if registrar == nil || registrar.mux == nil {
		return false
	}
	if registrar.err != nil {
		return false
	}
	method, routeTemplate, ok := strings.Cut(strings.TrimSpace(pattern), " ")
	if !ok || strings.TrimSpace(method) == "" || strings.TrimSpace(routeTemplate) == "" {
		registrar.err = fmt.Errorf("HTTP route pattern %q must contain method and route template", pattern)
		return false
	}
	if registrar.actions == nil {
		return true
	}
	if _, found := registrar.actions.ResolveHTTP(method, routeTemplate); !found {
		registrar.err = fmt.Errorf("HTTP route %q has no ActionDefinition in the frozen standalone registry", pattern)
		return false
	}
	return true
}

func newRecordingRouteRegistrar(mux *http.ServeMux, actions *identityapplication.IdentityActionRegistry) *recordingRouteRegistrar {
	return &recordingRouteRegistrar{mux: mux, actions: actions}
}

type ServerAssemblyOptions struct {
	Clock           identitysdk.Clock
	AuditFactory    auditsdk.Factory
	MetadataFactory metadatasdk.Factory
	ModuleProviders []actioncontract.Provider
}

func New(ctx context.Context, cfg config.Config, options ServerAssemblyOptions) (*Server, error) {
	store, err := database.OpenContext(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open Identity database: %w", err)
	}
	return NewWithStore(ctx, cfg, store, options)
}

func NewWithStore(ctx context.Context, cfg config.Config, store *database.IdentityStore, options ServerAssemblyOptions) (*Server, error) {
	if store == nil {
		return nil, fmt.Errorf("Identity persistence store is required")
	}
	if err := store.EnsureSchema(ctx); err != nil {
		_ = store.CloseContext(context.Background())
		return nil, fmt.Errorf("prepare Identity schema: %w", err)
	}
	core, err := identitycomposition.New(ctx, cfg, store, identitycomposition.Options{
		Clock: options.Clock, TenantID: cfg.IdentityTenantID,
		AuditFactory: options.AuditFactory, MetadataFactory: options.MetadataFactory,
		ModuleProviders: append([]actioncontract.Provider(nil), options.ModuleProviders...),
	})
	if err != nil {
		return nil, err
	}
	operationsBinder, ok := core.Binding.(identitysdk.OperationsPersistenceBinding)
	if !ok {
		_ = core.CloseContext(context.Background())
		return nil, fmt.Errorf("Identity SaaS binding does not expose shared Operations persistence")
	}
	if err := operationsBinder.BindOperationsPersistence(); err != nil {
		_ = core.CloseContext(context.Background())
		return nil, fmt.Errorf("bind Identity SaaS shared Operations persistence: %w", err)
	}
	subjectLifecycleBinder, ok := core.Binding.(identitysdk.SubjectLifecyclePersistenceBinding)
	if !ok {
		_ = core.CloseContext(context.Background())
		return nil, fmt.Errorf("Identity SaaS binding does not expose shared Subject Lifecycle persistence")
	}
	if err := subjectLifecycleBinder.BindSubjectLifecyclePersistence(); err != nil {
		_ = core.CloseContext(context.Background())
		return nil, fmt.Errorf("bind Identity SaaS shared Subject Lifecycle persistence: %w", err)
	}
	if runtimeURL := strings.TrimSpace(cfg.IdentityActionUsageRuntimeURL); runtimeURL != "" {
		credentialID, credentialErr := runtimeActionUsageCredentialID(cfg)
		if credentialErr != nil {
			_ = core.CloseContext(context.Background())
			return nil, credentialErr
		}
		usageApplication := identitysdk.ApplicationRef{
			TenantID:       identitysdk.TenantID(cfg.IdentityTenantID),
			ApplicationKey: identitysdk.ApplicationKey(strings.TrimSpace(cfg.IdentityActionUsageApplicationKey)),
		}
		if _, registerErr := core.Binding.Applications().Register(ctx, identitysdk.ApplicationRegistration{Application: usageApplication}); registerErr != nil {
			_ = core.CloseContext(context.Background())
			return nil, fmt.Errorf("register Identity Action usage service application: %w", registerErr)
		}
		issuer, available := core.Binding.(runtimeactionusage.ApplicationServiceTokenIssuer)
		if !available {
			_ = core.CloseContext(context.Background())
			return nil, fmt.Errorf("Identity Action usage service token issuer is unavailable")
		}
		tokenSource, tokenErr := runtimeactionusage.NewApplicationServiceTokenSource(issuer, runtimeactionusage.ServiceTokenOptions{
			Application: usageApplication, Audience: identitysdk.ApplicationKey(strings.TrimSpace(cfg.IdentityActionUsageRuntimeAudience)),
			Grant:        identitysdk.ApplicationServiceGrant{Resource: "runtime.action.permission_usages", Action: "query"},
			CredentialID: credentialID,
		})
		if tokenErr != nil {
			_ = core.CloseContext(context.Background())
			return nil, fmt.Errorf("configure Runtime Action usage service identity: %w", tokenErr)
		}
		provider, providerErr := runtimeactionusage.New(runtimeactionusage.Options{
			RuntimeURL: runtimeURL, RequestTimeout: cfg.IdentityActionUsageRequestTimeout, TokenSource: tokenSource,
		})
		if providerErr != nil {
			_ = core.CloseContext(context.Background())
			return nil, fmt.Errorf("configure Runtime Action usage query: %w", providerErr)
		}
		if providerErr = core.PermissionCatalog.UseActionUsageProvider(provider); providerErr != nil {
			_ = core.CloseContext(context.Background())
			return nil, fmt.Errorf("bind Runtime Action usage query: %w", providerErr)
		}
	}
	server, err := newHTTPServer(ctx, cfg, core)
	if err != nil {
		_ = core.CloseContext(context.Background())
		return nil, err
	}
	return server, nil
}

func runtimeActionUsageCredentialID(cfg config.Config) (string, error) {
	tenantID := strings.TrimSpace(cfg.IdentityTenantID)
	applicationKey := strings.TrimSpace(cfg.IdentityActionUsageApplicationKey)
	credentialID := strings.TrimSpace(cfg.IdentityActionUsageCredentialID)
	credentialScope := url.PathEscape(tenantID) + "/" + url.PathEscape(applicationKey) + "#" + url.PathEscape(credentialID)
	if strings.TrimSpace(cfg.IdentityApplicationServiceCredentials[credentialScope]) == "" {
		return "", fmt.Errorf("Runtime Action usage service credential scope %q is unavailable", credentialScope)
	}
	return credentialID, nil
}

func newHTTPServer(ctx context.Context, cfg config.Config, core *identitycomposition.Core) (*Server, error) {
	if core == nil || core.IdentityActions == nil {
		return nil, fmt.Errorf("Identity core and Action registry are required")
	}
	applicationCredentials, err := remotesdkhttp.NewApplicationCredentialRegistry(cfg.IdentityApplicationServiceCredentials, cfg.IdentityApplicationPermissionOwners, cfg.IdentityApplicationRateLimitPerMinute, cfg.IdentityApplicationServicePolicies)
	if err != nil {
		return nil, fmt.Errorf("configure Identity application service credentials: %w", err)
	}
	if err = applicationCredentials.ConfigureGlobalApplicationServices(cfg.IdentityGlobalApplicationServiceCredentials, cfg.IdentityGlobalApplicationServicePolicies); err != nil {
		return nil, fmt.Errorf("configure Identity global application service credentials: %w", err)
	}
	if core.ServiceCredentials != nil {
		applicationCredentials.BindManagedCredentials(
			func(ctx context.Context, authorization string, request identitysdk.ExchangeApplicationServiceTokenRequest) (remotesdkhttp.ApplicationCredentialDecision, error) {
				decision, authorizeErr := core.ServiceCredentials.AuthorizeApplicationServiceRequest(ctx, authorization, request)
				return remotesdkhttp.ApplicationCredentialDecision{
					Authenticated: decision.Authenticated, ServicePolicyAllowed: decision.ServicePolicyAllowed,
					CredentialID: decision.CredentialID, TenantID: decision.TenantID, ApplicationKey: decision.ApplicationKey,
				}, authorizeErr
			},
			core.ServiceCredentials.Active,
		)
	}
	authoringProjection, err := core.IdentityActions.ProjectAuthoringDomain(identitycontract.IdentityAuthoringDomain())
	if err != nil {
		return nil, fmt.Errorf("resolve Identity authoring Actions: %w", err)
	}
	capabilityCatalog, err := identityauthoring.NewAuthoringCatalog(authoringProjection.Domain())
	if err != nil {
		return nil, fmt.Errorf("project Identity authoring catalog: %w", err)
	}
	httpSupport := newHTTPSupport(core.Auth, cfg.CORSAllowedOrigins, httpControlConfig{
		PublicMaxJSONBodyBytes:       int64(cfg.HTTPPublicMaxJSONBodyBytes),
		ManagementMaxJSONBodyBytes:   int64(cfg.HTTPManagementMaxJSONBodyBytes),
		OperationsMaxJSONBodyBytes:   int64(cfg.HTTPOpsMaxJSONBodyBytes),
		PublicRequestTimeout:         cfg.HTTPPublicRequestTimeout,
		ManagementRequestTimeout:     cfg.HTTPManagementRequestTimeout,
		OperationsRequestTimeout:     cfg.HTTPOpsRequestTimeout,
		PublicRateLimitPerMinute:     cfg.HTTPPublicRateLimitPerMinute,
		ManagementRateLimitPerMinute: cfg.HTTPManagementRateLimitPerMinute,
		OperationsRateLimitPerMinute: cfg.HTTPOpsRateLimitPerMinute,
	})
	httpSupport.initializedTenantID = cfg.IdentityTenantID
	if core.TenantResolver != nil {
		httpSupport.hostTokenVerifier = core.Binding.Tokens()
	}
	httpSupport.writesFrozen = core.Store.IdentityWritesFrozen
	actionDefinitions := core.IdentityActions.Definitions()
	browserActionDefinitions, err := browsergateway.ActionDefinitions("/browser")
	if err != nil {
		return nil, fmt.Errorf("resolve standalone browser authentication Actions: %w", err)
	}
	actionDefinitions = append(actionDefinitions, browserActionDefinitions...)
	protocolActionDefinitions, err := standaloneProtocolAuthorizationActions()
	if err != nil {
		return nil, fmt.Errorf("resolve standalone protocol Actions: %w", err)
	}
	actionDefinitions = append(actionDefinitions, protocolActionDefinitions...)
	standaloneActions, err := identityapplication.NewIdentityActionRegistry(actionDefinitions)
	if err != nil {
		return nil, fmt.Errorf("freeze standalone HTTP Action registry: %w", err)
	}
	mux := http.NewServeMux()
	httpSupport.exposures = newRouteExposureResolver(mux, standaloneActions)
	healthRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	registerHealthRoutes(healthRoutes, httpSupport)
	portabilityRepository, err := portabilitypersistence.NewSQLRepository(core.Store)
	if err != nil {
		return nil, err
	}
	portabilityService, err := portabilityapplication.NewService(portabilityRepository, portabilityapplication.Options{
		Clock:         func() time.Time { return time.Now().UTC() },
		SchemaVersion: database.CurrentIdentitySchemaVersion,
	})
	if err != nil {
		return nil, err
	}
	portabilityRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	portabilityhttp.NewHandler(portabilityhttp.Dependencies{
		Service: portabilityService, AccessToken: cfg.IdentityOperationsAccessToken,
		DecodeJSON: httpSupport.decodeJSON, WriteJSON: httpSupport.writeJSON, WriteError: httpSupport.writeError,
	}).RegisterRoutes(portabilityRoutes)

	actionAuthorization := identityapplication.NewIdentityActionAuthorizationService(standaloneActions, core.PermissionCatalog)
	httpSupport.actionAuthorization = actionAuthorization
	securityAudit := func(r *http.Request, principal identitymodel.Principal, event, summary string, metadata map[string]any) {
		if r == nil {
			return
		}
		if principal.TenantID == "" {
			principal.TenantID = requestcontext.TenantID(r.Context())
		}
		if principal.TenantID == "" {
			principal.TenantID = strings.TrimSpace(cfg.IdentityTenantID)
		}
		if principal.RequestID == "" {
			principal.RequestID = requestcontext.RequestID(r.Context())
		}
		if !principal.Known && principal.UserID == "" {
			principal.UserID = "anonymous"
		}
		idempotencyKey := ""
		if principal.RequestID != "" {
			idempotencyKey = strings.TrimSpace(event) + ":" + principal.RequestID
		}
		core.Audit.AppendAuditTelemetry(r.Context(), auditapplication.AuditAppendRequest{
			IdempotencyKey: idempotencyKey, Family: auditcontract.EventFamilyIdentitySecurity, Event: event, ObjectKey: "identity_security", Principal: principal,
			Summary: summary, Metadata: metadata,
		})
	}
	anonymousSecurityAudit := func(r *http.Request, event, summary string, metadata map[string]any) {
		securityAudit(r, identitymodel.Principal{}, event, summary, metadata)
	}
	principalSecurityAudit := func(r *http.Request, principal identitymodel.Principal, event, summary string, metadata map[string]any) {
		securityAudit(r, principal, event, summary, metadata)
	}
	authHandler := authhttp.NewAuthHandler(authhttp.AuthDependencies{
		FeishuEventPolicy: identityprovider.FeishuEventPolicy{Enabled: cfg.AuthFeishuOffboardingEnabled, AppID: cfg.AuthFeishuOffboardingAppID, TenantKey: cfg.AuthFeishuOffboardingTenantKey, TenantID: cfg.AuthFeishuOffboardingTenantID, VerificationToken: cfg.AuthFeishuEventVerificationToken, EncryptKey: cfg.AuthFeishuEventEncryptKey},
		FeishuOffboarding: authapplication.FeishuOffboardingService{Auth: core.Auth, Identity: core.Identity, TenantID: cfg.AuthFeishuOffboardingTenantID},
		Passwords:         core.Auth, ExternalAccounts: core.Auth, RoleRequests: core.Identity,
		ProviderConfiguration: core.ProviderConfiguration, ProviderFlows: core.ProviderFlows, ProviderCallback: identityprovider.CallbackAdapter{}, ProviderPassword: identityprovider.LDAPPasswordAdapter{},
		Principal: httpSupport.principal, WriteJSON: httpSupport.writeJSON, WriteError: httpSupport.writeError,
		WriteServiceError: httpSupport.writeServiceError, DecodeJSON: httpSupport.decodeJSON,
		ActionAuthorization: actionAuthorization,
		ProviderFailureAudit: func(r *http.Request, provider, stage string) {
			anonymousSecurityAudit(r, "auth_provider_failed", "Authentication provider failed", map[string]any{
				"provider": provider, "reason": stage, "result": "failed", "error_code": "auth.provider_failed",
			})
		},
		SecurityAudit: anonymousSecurityAudit, SecurityAuditForPrincipal: principalSecurityAudit,
		WritesFrozen: core.Store.IdentityWritesFrozen, FederatedLoginTenant: core.AuthStore.FederatedLoginTenant,
		ApplicationRegistered: func(applicationCtx context.Context, tenantID, applicationKey string) (bool, error) {
			if core.TenantResolver == nil {
				if strings.TrimSpace(tenantID) != core.Applications.TenantID() {
					return false, nil
				}
				return core.Applications.Registered(applicationCtx, applicationKey)
			}
			resolved, err := core.TenantResolver.ResolveTenant(applicationCtx, identitysdk.TenantID(tenantID))
			if err != nil || string(resolved) != tenantID || applicationKey != cfg.AuthAudience {
				return false, nil
			}
			applications, err := core.Applications.ForTenant(tenantID)
			if err != nil {
				return false, err
			}
			return applications.Registered(applicationCtx, applicationKey)
		},
	})
	authRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	authHandler.RegisterRoutes(authRoutes)

	scimRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	scimService, scimErr := scimapplication.NewService(core.Identity, core.Auth, scimpersistence.NewStore(core.IdentityStore), core.IdentityStore)
	if scimErr != nil {
		return nil, fmt.Errorf("assemble SCIM application service: %w", scimErr)
	}
	scimHandler, scimErr := scimhttp.NewHandler(scimhttp.Dependencies{
		Service: scimService, AuthorizeBearer: core.ServiceCredentials.AuthorizeSCIMRequest,
		WritesFrozen: core.Store.IdentityWritesFrozen, MaxBodyBytes: int64(cfg.HTTPPublicMaxJSONBodyBytes),
		Audit: func(request *http.Request, event, summary string, metadata map[string]any) {
			anonymousSecurityAudit(request, event, summary, metadata)
		},
	})
	if scimErr != nil {
		return nil, fmt.Errorf("assemble SCIM HTTP adapter: %w", scimErr)
	}
	scimHandler.RegisterRoutes(scimRoutes)

	objects := func() []definitionmodel.ObjectSchema { return core.MetadataRuntime.Schema().Objects }
	governance := identityapplication.NewIdentityGovernanceApplicationServiceWithPermissionSource(core.Identity.Repository(), core.Identity.PermissionDefinitions, func() map[string]definitionmodel.ObjectSchema {
		result := make(map[string]definitionmodel.ObjectSchema, len(objects()))
		for _, object := range objects() {
			result[object.Key] = object
		}
		return result
	})
	roleDefinitionPublication := identityapplication.NewIdentityRoleDefinitionPublicationService(core.Identity, core.PermissionCatalog, core.Metadata)
	accessReviews := identityapplication.NewIdentityAccessReviewApplicationService(identityapplication.IdentityAccessReviewDependencies{
		Identity: core.Identity,
		Audit: func(ctx context.Context, event, recordID string, principal identitymodel.Principal, metadata map[string]any) {
			core.Audit.AppendWithMetadata(ctx, auditcontract.EventFamilyIdentityGovernance, event, "identity_access_review", recordID, principal, event, nil, nil, metadata)
		},
	})
	identityHandler := identityhttp.NewIdentityHandler(identityhttp.IdentityDependencies{
		Users: core.Identity, Roles: core.Identity, Policies: core.Identity, Menus: core.Identity, Authorization: core.Identity,
		EffectiveAccess: core.EffectiveAccess, AccessReviews: accessReviews, Governance: governance,
		Localization: core.Metadata, UserSecurity: core.Auth, Audit: core.Audit, ProfileBindings: core.ProfileBindings, ServiceCredentials: core.ServiceCredentials,
		LoginPolicies: core.Auth, EnterpriseDomains: core.Auth,
		Principal: httpSupport.principal, WriteJSON: httpSupport.writeJSON, WriteError: httpSupport.writeError,
		WriteServiceError: httpSupport.writeServiceError, DecodeJSON: httpSupport.decodeJSON,
		SecurityAudit: anonymousSecurityAudit, SecurityPrincipal: principalSecurityAudit,
		Authoring: identityauthoring.NewService(identitypersistence.NewIdentityAuthoringRepository(core.IdentityStore), core.IdentityStore.WithinIdentityTransaction, nil, nil),
		Actions:   standaloneActions, PermissionCatalog: core.PermissionCatalog, ActionAuthorization: actionAuthorization, RoleDefinitions: roleDefinitionPublication,
	})
	identityRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	identityHandler.RegisterRoutes(identityRoutes)

	moduleRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	if err := registerModuleRoutes(moduleRoutes, core.ModuleHTTPProviders, httpSupport); err != nil {
		return nil, err
	}

	directRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	directRoutes.HandleFunc("GET /identity/permissions/effective", httpSupport.action("identity.permissions.effective", func(w http.ResponseWriter, r *http.Request) {
		snapshot, err := core.MetadataSchema.FeaturePermissions(r.Context(), httpSupport.principal(r))
		if err != nil {
			httpSupport.writeServiceError(w, r, err)
			return
		}
		httpSupport.writeJSON(w, http.StatusOK, snapshot)
	}))
	directRoutes.HandleFunc("GET /identity/schema", httpSupport.action("identity.runtime_schema.get", func(w http.ResponseWriter, r *http.Request) {
		httpSupport.writeJSON(w, http.StatusOK, core.MetadataSchema.ForPrincipalLocale(r.Context(), httpSupport.principal(r), r.URL.Query().Get("locale")))
	}))
	directRoutes.HandleFunc("GET /identity/platform-capabilities", httpSupport.action("identity.platform_capabilities.get", func(w http.ResponseWriter, r *http.Request) {
		snapshot := core.MetadataRuntime.SchemaForPrincipal(r.Context(), httpSupport.principal(r))
		httpSupport.writeJSON(w, http.StatusOK, capabilityCatalog.Contract(identityCapabilityInstance(snapshot, core.Identity.PermissionDefinitions())))
	}))

	remoteSDKRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	browserApplications, err := remotesdkhttp.NewBrowserApplicationRegistry(cfg.IdentityGlobalBrowserApplications, cfg.IdentityGlobalBrowserCredentials, cfg.IdentityGlobalCatalogSourceOwners)
	if err != nil {
		return nil, fmt.Errorf("configure Identity global browser applications: %w", err)
	}
	remotesdkhttp.RegisterRoutes(remoteSDKRoutes, core.Binding, remotesdkhttp.Support{
		DecodeJSON: httpSupport.decodeJSON, WriteJSON: httpSupport.writeJSON, WriteError: httpSupport.writeError,
		WriteServiceError: httpSupport.writeServiceError,
	}, applicationCredentials, browserApplications)
	if _, err := core.Binding.Applications().Register(ctx, identitysdk.ApplicationRegistration{
		Application:  identitysdk.ApplicationRef{TenantID: identitysdk.TenantID(cfg.IdentityTenantID), ApplicationKey: identitysdk.ApplicationKey(cfg.IdentityBrowserApplicationKey)},
		RedirectURLs: append([]string(nil), cfg.IdentityBrowserReturnURLs...),
	}); err != nil {
		return nil, fmt.Errorf("register Identity browser application: %w", err)
	}
	browserGateway, err := browsergateway.New(core.Binding, browsergateway.Config{
		ApplicationKey:  identitysdk.ApplicationKey(cfg.IdentityBrowserApplicationKey),
		DefaultTenantID: identitysdk.TenantID(cfg.IdentityTenantID), MaxRequestBodySize: int64(cfg.HTTPPublicMaxJSONBodyBytes),
		Cookie: browsergateway.CookieConfig{Path: "/browser/auth", Secure: cfg.IsProduction(), SameSite: http.SameSiteLaxMode, MaxAge: cfg.AuthRefreshTTL},
	})
	if err != nil {
		return nil, fmt.Errorf("assemble Identity browser gateway: %w", err)
	}
	browserMux := http.NewServeMux()
	if err := browserGateway.RegisterRoutes(browserMux, "/browser"); err != nil {
		return nil, fmt.Errorf("register Identity browser gateway: %w", err)
	}
	browserRoutes := newRecordingRouteRegistrar(mux, standaloneActions)
	for _, definition := range browserActionDefinitions {
		if definition.HTTP == nil {
			return nil, fmt.Errorf("standalone browser Action %q has no HTTP binding", definition.Key)
		}
		browserRoutes.Handle(definition.HTTP.Method+" "+definition.HTTP.RouteTemplate, browserMux)
	}
	// The standalone server also publishes the canonical root authorization
	// endpoint declared by auth.authorize. The /browser-prefixed gateway is the
	// deployment-specific browser surface; registered applications use the
	// stable /auth protocol routes and must reach the same handlers.
	browserRoutes.HandleFunc("GET /auth/authorize", browserGateway.AuthorizeBrowserApplication)
	browserRoutes.HandleFunc("POST /auth/providers/discover", browserGateway.DiscoverEnterpriseProviders)
	browserRoutes.HandleFunc("POST /auth/code/exchange", browserGateway.ExchangeAuthorizationCode)
	standaloneBrowserRoutes := browserRoutes.patterns
	embeddedBrowserRoutes, err := browsergateway.RoutePatterns("")
	if err != nil {
		return nil, fmt.Errorf("resolve embedded browser authentication routes: %w", err)
	}
	embeddedPublicAuthRoutes, embeddedManagementAuthRoutes := embeddedAuthRouteInventory(httpSupport.exposures, authRoutes.patterns, embeddedBrowserRoutes)
	for _, registrar := range []*recordingRouteRegistrar{healthRoutes, portabilityRoutes, authRoutes, scimRoutes, identityRoutes, moduleRoutes, directRoutes, remoteSDKRoutes, browserRoutes} {
		if registrar.err != nil {
			return nil, registrar.err
		}
	}
	managementRoutes := append([]string(nil), identityRoutes.patterns...)
	routeInventory := mergeRoutePatterns(
		healthRoutes.patterns,
		portabilityRoutes.patterns,
		authRoutes.patterns,
		scimRoutes.patterns,
		identityRoutes.patterns,
		moduleRoutes.patterns,
		directRoutes.patterns,
		remoteSDKRoutes.patterns,
		standaloneBrowserRoutes,
	)
	return &Server{
		core: core, routes: httpSupport.middleware(mux), controls: httpSupport.controls, applicationCredentials: applicationCredentials,
		runtimeActionUsageConfigured: strings.TrimSpace(cfg.IdentityActionUsageRuntimeURL) != "",
		actions:                      standaloneActions, exposures: httpSupport.exposures,
		routeInventory:               routeInventory,
		identityManagementRoutes:     managementRoutes,
		embeddedPublicAuthRoutes:     embeddedPublicAuthRoutes,
		embeddedManagementAuthRoutes: embeddedManagementAuthRoutes,
		remoteSDKRoutes:              append([]string(nil), remoteSDKRoutes.patterns...),
		embeddedSCIMRoutes:           append([]string(nil), scimRoutes.patterns...),
	}, nil
}

// MonitoringSnapshot is the low-cardinality HTTP admission view exported to
// Identity's source-owned Monitoring Provider.
type MonitoringSnapshot struct {
	HTTP            HTTPRateMonitoringSnapshot
	ApplicationRate remotesdkhttp.ApplicationRateMonitoringSnapshot
}

func (s *Server) MonitoringSnapshot(now time.Time) (MonitoringSnapshot, bool) {
	if s == nil || s.controls == nil || s.applicationCredentials == nil {
		return MonitoringSnapshot{}, false
	}
	return MonitoringSnapshot{
		HTTP:            s.controls.monitoringSnapshot(now),
		ApplicationRate: s.applicationCredentials.MonitoringSnapshot(now),
	}, true
}

func (s *Server) MonitoringDatabaseSnapshot() (database.DatabaseMonitoringSnapshot, bool) {
	if s == nil || s.core == nil || s.core.Store == nil {
		return database.DatabaseMonitoringSnapshot{}, false
	}
	return s.core.Store.MonitoringDatabaseSnapshot()
}

func (s *Server) MonitoringAuthSnapshot(ctx context.Context, now time.Time) (authpersistence.MonitoringSnapshot, error) {
	if s == nil || s.core == nil {
		return authpersistence.MonitoringSnapshot{}, errors.New("Identity Auth monitoring source is unavailable")
	}
	return s.core.AuthStore.MonitoringSnapshot(ctx, now)
}

func (s *Server) MonitoringPermissionPublicationSnapshot(now time.Time) identityapplication.PermissionPublicationMonitoringSnapshot {
	if s == nil || s.core == nil || s.core.PermissionCatalog == nil {
		return identityapplication.PermissionPublicationMonitoringSnapshot{}
	}
	return s.core.PermissionCatalog.PermissionPublicationMonitoringSnapshot(now)
}

type DependencyMonitoringSnapshot struct {
	AuditAvailable               bool
	MetadataAvailable            bool
	RuntimeActionUsageConfigured bool
}

func (s *Server) MonitoringDependenciesSnapshot() DependencyMonitoringSnapshot {
	if s == nil || s.core == nil {
		return DependencyMonitoringSnapshot{}
	}
	return DependencyMonitoringSnapshot{
		AuditAvailable:               s.core.AuditBinding != nil && s.core.Audit != nil,
		MetadataAvailable:            s.core.MetadataBinding != nil && s.core.Metadata != nil,
		RuntimeActionUsageConfigured: s.runtimeActionUsageConfigured,
	}
}

func (s *Server) IdentityTraceDetail(ctx context.Context, request monitoringcontract.TraceDetailRequest, principal monitoringcontract.TraceDetailPrincipal) (monitoringcontract.TraceDetail, error) {
	if s == nil || s.core == nil || s.core.IdentityStore == nil {
		return monitoringcontract.TraceDetail{}, monitoringcontract.NewTraceDetailError(monitoringcontract.TraceDetailErrorUnavailable, nil)
	}
	return s.core.IdentityStore.IdentityTraceDetail(ctx, request, principal)
}

func mergeRoutePatterns(groups ...[]string) []string {
	unique := map[string]struct{}{}
	for _, group := range groups {
		for _, pattern := range group {
			pattern = strings.TrimSpace(pattern)
			if pattern != "" {
				unique[pattern] = struct{}{}
			}
		}
	}
	patterns := make([]string, 0, len(unique))
	for pattern := range unique {
		patterns = append(patterns, pattern)
	}
	sort.Strings(patterns)
	return patterns
}

// embeddedAuthRouteInventory splits AuthHandler routes for embedded mounting.
// Routes whose Action declares an Identity Permission are administration
// semantics and stay owned by AuthHandler even when the SDK browser gateway
// exposes a route at the same path (reset-password accepts Identity's user_id
// contract while the browser SDK contract uses subject_id). Remaining routes
// already served by the browser gateway are not mounted twice.
func embeddedAuthRouteInventory(resolver *routeExposureResolver, authRoutes, browserRoutes []string) ([]string, []string) {
	browserOwned := make(map[string]struct{}, len(browserRoutes))
	for _, pattern := range browserRoutes {
		browserOwned[pattern] = struct{}{}
	}
	publicRoutes := []string{}
	managementRoutes := []string{}
	for _, pattern := range authRoutes {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			continue
		}
		if controlClassOf(resolver.listenerClassesForPattern(method, path)) == listenerClassManagement {
			managementRoutes = append(managementRoutes, pattern)
			continue
		}
		if _, duplicate := browserOwned[pattern]; duplicate {
			continue
		}
		publicRoutes = append(publicRoutes, pattern)
	}
	return publicRoutes, managementRoutes
}

// NewWithCore assembles the HTTP classes over an already-opened embedded
// Identity core. The caller remains the sole lifecycle owner of core.
func NewWithCore(ctx context.Context, cfg config.Config, core *identitycomposition.Core) (*Server, error) {
	if core == nil {
		return nil, errors.New("Identity HTTP server requires a core")
	}
	return newHTTPServer(ctx, cfg, core)
}

func identityCapabilityInstance(snapshot metadatamodel.MetadataSchemaSnapshot, permissions map[string]identitymodel.IdentityPermissionDefinition) identityauthoring.Instance {
	instance := identityauthoring.Instance{SchemaHash: snapshot.SchemaHash, ObjectKeys: []string{}, FieldKeys: []identityauthoring.ScopedValues{}, ActionKeys: []string{}, RoleKeys: []string{}, PermissionKeys: []string{}}
	for _, object := range snapshot.Objects {
		instance.ObjectKeys = append(instance.ObjectKeys, object.Key)
		fields := make([]string, 0, len(object.Fields))
		for _, field := range object.Fields {
			fields = append(fields, field.Key)
		}
		sort.Strings(fields)
		instance.FieldKeys = append(instance.FieldKeys, identityauthoring.ScopedValues{Scope: object.Key, Values: fields})
	}
	for _, action := range snapshot.Actions {
		instance.ActionKeys = append(instance.ActionKeys, action.Key)
	}
	for _, role := range snapshot.Roles {
		instance.RoleKeys = append(instance.RoleKeys, role.Key)
	}
	for _, permission := range permissions {
		instance.PermissionKeys = append(instance.PermissionKeys, permission.Key)
	}
	return instance
}

func (s *Server) Routes() http.Handler {
	if s == nil {
		return nil
	}
	return s.routes
}

// RouteInventory returns every route pattern assembled by the standalone
// Identity server, including auth/browser, management, Remote SDK, Audit,
// portability operations, health probes and direct management routes.
func (s *Server) RouteInventory() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.routeInventory...)
}

// PublicRoutes exposes only browser authentication, protocol discovery,
// JWKS, health, and Remote SDK endpoints. Management and operations paths are
// deliberately indistinguishable from missing routes on this listener.
func (s *Server) PublicRoutes() http.Handler {
	if s == nil || s.routes == nil {
		return nil
	}
	return listenerOnly(listenerClassPublic, s.exposures, s.routes)
}

// ManagementRoutes exposes only Identity administration and governance APIs.
func (s *Server) ManagementRoutes() http.Handler {
	if s == nil || s.routes == nil {
		return nil
	}
	return listenerOnly(listenerClassManagement, s.exposures, s.routes)
}

// OperationsRoutes exposes only authenticated migration/cutover operations.
func (s *Server) OperationsRoutes() http.Handler {
	if s == nil || s.routes == nil {
		return nil
	}
	return listenerOnly(listenerClassOperations, s.exposures, s.routes)
}

// IdentityManagementRoutes returns the exact method/path patterns owned by
// the embedded Identity management API. Other routes assembled by the
// standalone server (browser auth, Remote SDK and health) are intentionally
// excluded.
func (s *Server) IdentityManagementRoutes() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.identityManagementRoutes...)
}

// EmbeddedPublicAuthRoutes returns AuthHandler routes that are required by an
// embedded application but are not owned by the SDK browser gateway.
func (s *Server) EmbeddedPublicAuthRoutes() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.embeddedPublicAuthRoutes...)
}

// EmbeddedManagementAuthRoutes returns provider configuration routes owned by
// the Identity management API.
func (s *Server) EmbeddedManagementAuthRoutes() []string {
	if s == nil {
		return nil
	}
	return append([]string(nil), s.embeddedManagementAuthRoutes...)
}

// EmbeddedRemoteSDKRoutes returns the canonical Remote SDK routes already
// assembled over the embedded Identity core. The module host can mount these
// routes without creating a second Identity service or reimplementing service
// credential authentication.
func (s *Server) EmbeddedRemoteSDKRoutes() ([]modulehttp.Route, error) {
	if s == nil {
		return nil, nil
	}
	routes := make([]modulehttp.Route, 0, len(s.remoteSDKRoutes))
	for _, pattern := range s.remoteSDKRoutes {
		method, routeTemplate, ok := strings.Cut(strings.TrimSpace(pattern), " ")
		if !ok {
			return nil, fmt.Errorf("Identity Remote SDK route pattern %q is invalid", pattern)
		}
		definition, found := s.actions.ResolveHTTP(method, routeTemplate)
		if !found {
			return nil, fmt.Errorf("Identity Remote SDK route %q has no canonical Action", pattern)
		}
		if definition.Authorization.Strategy == actioncontract.AuthorizationSigned {
			// The Remote SDK handler authenticates the exact Tenant/application
			// static credential through ApplicationCredentialRegistry. An embedded
			// Runtime must not interpret the standalone descriptor audience marker
			// as a Runtime-issued application-service token audience and wrap the
			// route with a second, incompatible verifier.
			definition.Authorization.Audiences = nil
		}
		route, err := modulehttp.RouteFromAction(definition)
		if err != nil {
			return nil, fmt.Errorf("project Identity Remote SDK route %q: %w", pattern, err)
		}
		routes = append(routes, route)
	}
	return routes, nil
}

// EmbeddedSCIMRoutes returns the SCIM protocol routes enabled for the module.
// Each handler authenticates its own tenant-scoped provisioning bearer;
// the embedding Runtime must therefore mount these anonymous outer Actions
// without substituting a human session or application-service verifier.
func (s *Server) EmbeddedSCIMRoutes() ([]modulehttp.Route, error) {
	if s == nil {
		return nil, nil
	}
	routes := make([]modulehttp.Route, 0, len(s.embeddedSCIMRoutes))
	for _, pattern := range s.embeddedSCIMRoutes {
		method, routeTemplate, ok := strings.Cut(strings.TrimSpace(pattern), " ")
		if !ok {
			return nil, fmt.Errorf("Identity SCIM route pattern %q is invalid", pattern)
		}
		definition, found := s.actions.ResolveHTTP(method, routeTemplate)
		if !found {
			return nil, fmt.Errorf("Identity SCIM route %q has no canonical Action", pattern)
		}
		route, err := modulehttp.RouteFromAction(definition)
		if err != nil {
			return nil, fmt.Errorf("project Identity SCIM route %q: %w", pattern, err)
		}
		routes = append(routes, route)
	}
	return routes, nil
}

func (s *Server) SDKBinding() identitysdk.Binding {
	if s == nil || s.core == nil {
		return nil
	}
	return s.core.Binding
}
func (s *Server) CloseContext(ctx context.Context) error {
	if s == nil || s.core == nil {
		return nil
	}
	return s.core.CloseContext(ctx)
}

func registerHealthRoutes(registrar interface {
	HandleFunc(string, func(http.ResponseWriter, *http.Request))
}, support *httpSupport) {
	ready := func(w http.ResponseWriter, _ *http.Request) {
		support.writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "domainry-identity"})
	}
	registrar.HandleFunc("GET /live", ready)
	registrar.HandleFunc("GET /ready", ready)
	registrar.HandleFunc("GET /health", ready)
}
