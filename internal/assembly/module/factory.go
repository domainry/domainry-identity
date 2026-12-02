package moduleassembly

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"sync"

	auditcontract "github.com/domainry/domainry-audit-sdk/contract"
	dataexchangemodulehost "github.com/domainry/domainry-data-exchange-sdk/modulehost"
	actioncontract "github.com/domainry/domainry-foundation/action"
	"github.com/domainry/domainry-foundation/modulehttp"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityapplication "github.com/domainry/domainry-identity-sdk/application"
	"github.com/domainry/domainry-identity-sdk/browsergateway"
	identityhttpapi "github.com/domainry/domainry-identity-sdk/httpapi"
	auditapplication "github.com/domainry/domainry-identity/internal/application/auditbinding"
	identityapplicationinternal "github.com/domainry/domainry-identity/internal/application/identity"
	portabilityapplication "github.com/domainry/domainry-identity/internal/application/portability"
	identitycomposition "github.com/domainry/domainry-identity/internal/composition"
	authpolicy "github.com/domainry/domainry-identity/internal/domain/auth/policy"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identityservice "github.com/domainry/domainry-identity/internal/domain/identity/service"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	authpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/auth"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	portabilitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/portability"
	identitymonitoring "github.com/domainry/domainry-identity/internal/monitoring"
	modulehttptransport "github.com/domainry/domainry-identity/internal/transport/http/module"
	httpserver "github.com/domainry/domainry-identity/internal/transport/http/server"
	monitoringmodulehost "github.com/domainry/domainry-monitoring-sdk/modulehost"
)

// Factory opens Identity as a true in-process SDK module. The Runtime talks to
// the returned Binding directly; no loopback HTTP server is created.
type Factory struct {
	Options Options
}

func NewFactory(options Options) *Factory {
	return &Factory{Options: options}
}

func (factory *Factory) Open(ctx context.Context, application identitysdk.ApplicationRef) (identitysdk.Binding, error) {
	return factory.open(ctx, application, nil)
}

func (factory *Factory) OpenWithDatabase(ctx context.Context, application identitysdk.ApplicationRef, handle identitysdk.DatabaseHandle) (identitysdk.Binding, error) {
	return factory.open(ctx, application, &handle)
}

// OpenBootstrapWithDatabase opens only the atomic workspace provisioner. It
// creates no compatibility Workspace, user, role, credential, browser route,
// or ordinary Identity Binding before the host commits the first Workspace.
func (factory *Factory) OpenBootstrapWithDatabase(ctx context.Context, applicationKey identitysdk.ApplicationKey, handle identitysdk.DatabaseHandle) (identitysdk.BootstrapBinding, error) {
	if ctx == nil {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.context_required"}
	}
	if err := ctx.Err(); err != nil {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.context_unavailable", Cause: err}
	}
	if !applicationKey.Valid() {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.module_application_scope_required"}
	}
	if handle.Migrations == nil {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.module_migration_registrar_required"}
	}
	db, valid := handle.Pool.(*sql.DB)
	if !valid || db == nil {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.module_database_required"}
	}
	cfg, _, err := loadModuleConfig(factory.Options)
	if err != nil {
		return nil, err
	}
	cfg.AuthAudience = string(applicationKey)
	cfg.DatabaseDriver = handle.Driver
	cfg.DatabaseSchema = handle.Schema
	cfg.DBPath = handle.FilePath
	cfg.DatabaseDSN = ""
	cfg.DatabaseMigrationDSN = ""
	store, err := database.OpenBorrowedContext(ctx, cfg, db)
	if err != nil {
		return nil, fmt.Errorf("open Identity bootstrap database: %w", err)
	}
	fail := func(err error) (identitysdk.BootstrapBinding, error) {
		_ = store.CloseContext(context.Background())
		return nil, err
	}
	if handle.ModuleMigrations != nil {
		if err := store.UseHostModuleMigrationRegistrar(handle.ModuleMigrations); err != nil {
			return fail(err)
		}
	}
	err = handle.Migrations.ApplyOwnedMigration(ctx, "identity", database.EmbeddedIdentitySchemaMigrationVersion, database.EmbeddedIdentitySchemaMigrationName, database.EmbeddedSchemaChecksum(), store.EnsureEmbeddedSchema)
	if err != nil {
		return fail(fmt.Errorf("prepare Identity bootstrap schema: %w", err))
	}
	if err := store.EnsureOperationsSchema(ctx); err != nil {
		return fail(fmt.Errorf("open Identity bootstrap Operations persistence: %w", err))
	}
	manifest, err := loadModuleManifest()
	if err != nil {
		return fail(err)
	}
	manifest.Roles = identityapplicationinternal.WithStandaloneIdentityRoleDefinitions(manifest.Roles)
	identityStore, err := identitypersistence.NewSQLIdentityStoreWithSchema(ctx, store.DB(), store.SchemaDB(), store.PersistenceEngine(), store.DatabaseSchema(), store.RelationPrefix())
	if err != nil {
		return fail(fmt.Errorf("open Identity bootstrap repository: %w", err))
	}
	identityApp := identityapplicationinternal.NewIdentityApplicationService(identityStore, nil)
	identityApp.ReplaceRoleDefinitions(manifest.Roles)
	identityActions, err := identityapplicationinternal.NewStandaloneIdentityAuthorizationSliceRegistry()
	if err != nil {
		return fail(fmt.Errorf("assemble Identity bootstrap authorization Action registry: %w", err))
	}
	authStore := authpersistence.NewAuthStoreWithKeyProvider(identityStore, store.SecretKeyProvider(), store.IdempotencyMetrics(ctx))
	inner := &moduleBinding{
		runtime:                   &identitycomposition.Core{Store: store, Manifest: manifest, IdentityStore: identityStore, Identity: identityApp, IdentityActions: identityActions, AuthStore: authStore},
		application:               identitysdk.ApplicationRef{ApplicationKey: applicationKey},
		initialCredentialRotation: initialCredentialRotationPolicyFromConfig(cfg.AuthInitialCredentialRotationRequired),
	}
	return newBootstrapBinding(inner), nil
}

func (factory *Factory) open(ctx context.Context, application identitysdk.ApplicationRef, handle *identitysdk.DatabaseHandle) (identitysdk.Binding, error) {
	if ctx == nil {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.context_required"}
	}
	if err := ctx.Err(); err != nil {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.context_unavailable", Cause: err}
	}
	if !application.WorkspaceID.Valid() || !application.ApplicationKey.Valid() {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.module_application_scope_required"}
	}
	cfg, _, err := loadModuleConfig(factory.Options)
	if err != nil {
		return nil, err
	}
	// The embedding Runtime owns the application identity. It is the
	// authoritative token audience, avoiding a split trust scope between
	// Runtime IDENTITY_AUDIENCE and module-local environment configuration.
	cfg.AuthAudience = string(application.ApplicationKey)
	cfg.IdentityWorkspaceID = string(application.WorkspaceID)
	var store *database.IdentityStore
	if handle == nil {
		store, err = database.OpenContext(ctx, cfg)
	} else {
		if handle.Migrations == nil {
			return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.module_migration_registrar_required"}
		}
		db, valid := handle.Pool.(*sql.DB)
		if !valid || db == nil {
			return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.module_database_required"}
		}
		cfg.DatabaseDriver = handle.Driver
		cfg.DatabaseSchema = handle.Schema
		cfg.DBPath = handle.FilePath
		cfg.DatabaseDSN = ""
		cfg.DatabaseMigrationDSN = ""
		store, err = database.OpenBorrowedContext(ctx, cfg, db)
	}
	if err != nil {
		return nil, fmt.Errorf("open Identity module database: %w", err)
	}
	if handle != nil {
		if handle.ModuleMigrations != nil {
			if err := store.UseHostModuleMigrationRegistrar(handle.ModuleMigrations); err != nil {
				_ = store.CloseContext(context.Background())
				return nil, err
			}
		}
		err = handle.Migrations.ApplyOwnedMigration(ctx, "identity", database.EmbeddedIdentitySchemaMigrationVersion, database.EmbeddedIdentitySchemaMigrationName, database.EmbeddedSchemaChecksum(), store.EnsureEmbeddedSchema)
	} else {
		err = store.EnsureSchema(ctx)
	}
	if err != nil {
		_ = store.CloseContext(context.Background())
		return nil, fmt.Errorf("prepare Identity module schema: %w", err)
	}
	if handle != nil {
		if err := store.EnsureDefinitionsSchema(ctx); err != nil {
			_ = store.CloseContext(context.Background())
			return nil, fmt.Errorf("open Identity Module Definitions persistence: %w", err)
		}
		if err := store.EnsureOperationsSchema(ctx); err != nil {
			_ = store.CloseContext(context.Background())
			return nil, fmt.Errorf("open Identity Module Operations persistence: %w", err)
		}
		if err := store.EnsureSubjectLifecycleSchema(ctx); err != nil {
			_ = store.CloseContext(context.Background())
			return nil, fmt.Errorf("open Identity Module Subject Lifecycle persistence: %w", err)
		}
	}
	manifest, err := loadModuleManifest()
	if err != nil {
		_ = store.CloseContext(context.Background())
		return nil, err
	}
	var workspaceResolver identitysdk.WorkspaceResolver
	if handle != nil {
		workspaceResolver = handle.WorkspaceResolver
		if workspaceResolver != nil {
			cfg.IdentityBrowserApplicationKey = string(application.ApplicationKey)
		}
	}
	identityRuntime, err := identitycomposition.NewWithManifest(ctx, cfg, store, manifest, identitycomposition.Options{
		WorkspaceResolver:          workspaceResolver,
		Clock:                      factory.Options.Clock,
		CredentialEmail:            factory.Options.CredentialEmail,
		CredentialSetupURL:         factory.Options.CredentialSetupURL,
		AuthProviderConfigurations: factory.Options.AuthProviderConfigurations,
		WorkspaceID:                string(application.WorkspaceID),
		AuditFactory:               factory.Options.AuditFactory,
		MetadataFactory:            factory.Options.MetadataFactory,
	})
	if err != nil {
		_ = store.CloseContext(context.Background())
		return nil, err
	}
	if handle != nil && handle.BusinessProfileResolver != nil {
		identityRuntime.Identity.UseBusinessProfileResolver(moduleBusinessProfileResolver{resolve: handle.BusinessProfileResolver})
	}
	var workspaceUsage *identityapplicationinternal.IdentityWorkspaceUsageApplicationService
	if handle != nil && handle.WorkspaceIdentityUsageAuthority != nil {
		if len(handle.WorkspaceIdentityUsageCursorKey) != 32 {
			_ = identityRuntime.CloseContext(ctx)
			return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.workspace_usage_cursor_key_required"}
		}
		workspaceUsage = identityapplicationinternal.NewIdentityWorkspaceUsageApplicationService(identityapplicationinternal.IdentityWorkspaceUsageDependencies{
			ApplicationKey: string(application.ApplicationKey),
			Authority:      moduleWorkspaceIdentityUsageAuthority{authority: handle.WorkspaceIdentityUsageAuthority},
			Repository:     identityRuntime.IdentityStore,
			Audit:          identityRuntime.Audit,
			CursorKey:      append([]byte(nil), handle.WorkspaceIdentityUsageCursorKey...),
		})
	}
	binding := identityRuntime.Binding
	if binding == nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.module_binding_unavailable"}
	}
	var scopedBinding identitysdk.Binding
	if workspaceResolver != nil {
		scopedBinding, err = identityapplication.BindWithWorkspaceResolver(binding, application, workspaceResolver)
	} else {
		scopedBinding, err = identityapplication.Bind(binding, application)
	}
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, err
	}
	managementServer, err := httpserver.NewWithCore(ctx, cfg, identityRuntime)
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("assemble Identity module management adapter: %w", err)
	}
	monitoringProvider, err := identitymonitoring.NewProvider(managementServer, "module")
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("assemble Identity monitoring provider: %w", err)
	}
	actionRoutes, err := identityModuleActionRoutes()
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, err
	}
	managementPatterns := append([]string(nil), managementServer.IdentityManagementRoutes()...)
	managementPatterns = append(managementPatterns, managementServer.EmbeddedManagementAuthRoutes()...)
	managementPatterns = append(managementPatterns, managementServer.EmbeddedPublicAuthRoutes()...)
	managementRoutes, err := selectIdentityModuleRoutes(actionRoutes, managementPatterns)
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, err
	}
	auditRecorder := moduleAuditRecorder{append: identityRuntime.Audit.AppendAudit}
	managementAdapter := modulehttptransport.NewAdapter("identity_management", managementServer.Routes(), managementRoutes, auditRecorder)
	browserBinding := scopedBinding
	if workspaceResolver != nil {
		// Browser authentication derives Workspace from credentials and provider
		// identities. The application-scoped wrapper expects a caller-supplied
		// Workspace, so the internal gateway uses the source binding instead.
		browserBinding = binding
	}
	browserGateway, err := browsergateway.New(browserBinding, browsergateway.Config{
		ApplicationKey:           application.ApplicationKey,
		DefaultWorkspaceID:       application.WorkspaceID,
		RequireExplicitWorkspace: false,
		ResolvePasswordLoginWorkspace: func(ctx context.Context, login string) (identitysdk.WorkspaceID, bool, error) {
			workspaceID, found, err := identityRuntime.IdentityStore.GlobalLoginWorkspace(ctx, login)
			return identitysdk.WorkspaceID(workspaceID), found, err
		},
		ResolveRefreshSessionWorkspace: func(ctx context.Context, refreshToken string) (identitysdk.WorkspaceID, bool, error) {
			workspaceID, found, err := identityRuntime.AuthStore.GlobalRefreshTokenWorkspace(ctx, authpolicy.AuthHashRefreshToken(refreshToken))
			return identitysdk.WorkspaceID(workspaceID), found, err
		},
		MaxRequestBodySize: int64(cfg.HTTPPublicMaxJSONBodyBytes),
		Cookie: browsergateway.CookieConfig{
			Path: "/auth", Secure: cfg.IsProduction(), SameSite: http.SameSiteLaxMode, MaxAge: cfg.AuthRefreshTTL,
		},
	})
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("assemble Identity module browser authentication adapter: %w", err)
	}
	browserMux := http.NewServeMux()
	if err := browserGateway.RegisterRoutes(browserMux, ""); err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("register Identity module browser authentication adapter: %w", err)
	}
	browserPatterns, err := browsergateway.RoutePatterns("")
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("resolve Identity module browser authentication routes: %w", err)
	}
	browserRoutes := make([]identityhttpapi.Route, 0, len(browserPatterns))
	managementOwned := make(map[string]struct{}, len(managementRoutes))
	for _, route := range managementRoutes {
		managementOwned[route.Pattern()] = struct{}{}
	}
	var browserOnlyPatterns []string
	for _, pattern := range browserPatterns {
		if _, owned := managementOwned[pattern]; owned {
			continue
		}
		browserOnlyPatterns = append(browserOnlyPatterns, pattern)
	}
	browserRoutes, err = selectIdentityModuleRoutes(actionRoutes, browserOnlyPatterns)
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, err
	}
	browserAdapter := modulehttptransport.NewAdapter("browser_authentication", browserMux, browserRoutes, auditRecorder)
	remoteRoutes, err := managementServer.EmbeddedRemoteSDKRoutes()
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("assemble Identity module Remote SDK adapter: %w", err)
	}
	ownedPatterns := make(map[string]struct{}, len(managementRoutes)+len(browserRoutes))
	for _, route := range managementRoutes {
		ownedPatterns[route.Pattern()] = struct{}{}
	}
	for _, route := range browserRoutes {
		ownedPatterns[route.Pattern()] = struct{}{}
	}
	remoteOnlyRoutes := make([]identityhttpapi.Route, 0, len(remoteRoutes))
	for _, route := range remoteRoutes {
		if _, owned := ownedPatterns[route.Pattern()]; owned {
			continue
		}
		remoteOnlyRoutes = append(remoteOnlyRoutes, route)
	}
	remoteAdapter := modulehttptransport.NewAdapter("identity_remote_sdk", managementServer.Routes(), remoteOnlyRoutes, auditRecorder)
	scimRoutes, err := managementServer.EmbeddedSCIMRoutes()
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("assemble Identity SCIM adapter: %w", err)
	}
	adapters := []identityhttpapi.Adapter{browserAdapter, managementAdapter, remoteAdapter}
	if len(scimRoutes) != 0 {
		adapters = append(adapters, modulehttptransport.NewAdapter("identity_scim", managementServer.Routes(), scimRoutes, auditRecorder))
	}
	portabilityRepository, err := portabilitypersistence.NewSQLRepository(store)
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("assemble Identity portability Data Exchange provider: %w", err)
	}
	portabilityService, err := portabilityapplication.NewService(portabilityRepository, portabilityapplication.Options{SchemaVersion: database.CurrentIdentitySchemaVersion})
	if err != nil {
		_ = identityRuntime.CloseContext(ctx)
		return nil, fmt.Errorf("assemble Identity portability service: %w", err)
	}
	var workflowWorkloads identitysdk.WorkflowWorkloadIdentity
	if workloadBinding, ok := scopedBinding.(identitysdk.WorkflowWorkloadIdentityBinding); ok {
		workflowWorkloads = workloadBinding.WorkflowWorkloads()
	}
	return &moduleBinding{
		Binding: scopedBinding, runtime: identityRuntime, application: application, adapters: adapters,
		portability: &identityPortabilityDataExchangeProvider{service: portabilityService}, workspaceUsage: workspaceUsage,
		workflowWorkloads: workflowWorkloads, monitoring: monitoringProvider,
		initialCredentialRotation: initialCredentialRotationPolicyFromConfig(cfg.AuthInitialCredentialRotationRequired),
	}, nil
}

type moduleAuditRecorder struct {
	append func(context.Context, auditapplication.AuditAppendRequest) error
}

func (recorder moduleAuditRecorder) Record(ctx context.Context, event modulehttp.AuditEvent) error {
	metadata := make(map[string]any, len(event.Metadata))
	for key, value := range event.Metadata {
		metadata[key] = value
	}
	principal := identitymodel.Principal{
		Known: true, WorkspaceID: event.WorkspaceID, UserID: event.ActorID,
		Role: identitymodel.RoleSchema{Key: event.RoleKey},
	}
	if value, ok := metadata["request_id"].(string); ok {
		principal.RequestID = value
	}
	idempotencyKey := ""
	if principal.RequestID != "" {
		idempotencyKey = event.Event + ":" + principal.RequestID
	}
	if recorder.append == nil {
		return fmt.Errorf("identity module audit appender is unavailable")
	}
	return recorder.append(ctx, auditapplication.AuditAppendRequest{
		IdempotencyKey: idempotencyKey, Family: auditcontract.EventFamilyIdentitySecurity, Event: event.Event, ObjectKey: event.ObjectKey, RecordID: event.RecordID,
		Principal: principal, Summary: event.Summary, Metadata: metadata,
	})
}

func identityModuleActionRoutes() (map[string]identityhttpapi.Route, error) {
	routes := make(map[string]identityhttpapi.Route)
	for _, definition := range identityapplicationinternal.IdentityBuiltinAuthorizationActions() {
		if definition.HTTP == nil {
			continue
		}
		route, err := modulehttp.RouteFromAction(definition)
		if err != nil {
			return nil, fmt.Errorf("project Identity module action %q: %w", definition.Key, err)
		}
		pattern := route.Pattern()
		if previous, duplicate := routes[pattern]; duplicate {
			return nil, fmt.Errorf("Identity module actions %q and %q repeat route %q", previous.Action.Key, route.Action.Key, pattern)
		}
		routes[pattern] = route
	}
	return routes, nil
}

func selectIdentityModuleRoutes(index map[string]identityhttpapi.Route, patterns []string) ([]identityhttpapi.Route, error) {
	routes := make([]identityhttpapi.Route, 0, len(patterns))
	for _, pattern := range patterns {
		route, found := index[pattern]
		if !found {
			return nil, fmt.Errorf("Identity module route %q has no canonical Action", pattern)
		}
		routes = append(routes, route)
	}
	return routes, nil
}

type moduleBusinessProfileResolver struct {
	resolve identitysdk.BusinessProfileResolver
}

func (resolver moduleBusinessProfileResolver) ResolveIdentityBusinessProfiles(ctx context.Context, workspaceID, userID string) ([]identityservice.IdentityBusinessProfile, error) {
	profiles, err := resolver.resolve(ctx, workspaceID, userID)
	if err != nil {
		return nil, err
	}
	out := make([]identityservice.IdentityBusinessProfile, 0, len(profiles))
	for _, profile := range profiles {
		out = append(out, identityservice.IdentityBusinessProfile{BindingKey: profile.BindingKey, ProfileID: profile.ProfileID})
	}
	return out, nil
}

type moduleBinding struct {
	identitysdk.Binding
	runtime                   *identitycomposition.Core
	application               identitysdk.ApplicationRef
	adapters                  []identityhttpapi.Adapter
	portability               *identityPortabilityDataExchangeProvider
	workspaceUsage            *identityapplicationinternal.IdentityWorkspaceUsageApplicationService
	workflowWorkloads         identitysdk.WorkflowWorkloadIdentity
	monitoring                monitoringmodulehost.Provider
	bootstrapMu               sync.Mutex
	bootstrapCredentials      map[string]*workspaceBootstrapPendingCredential
	bootstrapRoleCatalog      workspaceBootstrapRoleCatalog
	initialCredentialRotation initialCredentialRotationPolicy
}

func (binding *moduleBinding) MonitoringProvider() monitoringmodulehost.Provider {
	if binding == nil {
		return nil
	}
	return binding.monitoring
}

func (binding *moduleBinding) IdentityDataExchangeProviders() (string, dataexchangemodulehost.ImportProvider, dataexchangemodulehost.ExportProvider) {
	if binding == nil || binding.portability == nil {
		return "", nil, nil
	}
	return IdentityPortabilityProviderKey, binding.portability, binding.portability
}

func (binding *moduleBinding) HTTPAdapters() []identityhttpapi.Adapter {
	if binding == nil {
		return nil
	}
	return append([]identityhttpapi.Adapter(nil), binding.adapters...)
}

// AuthorizationActions exposes Identity's complete canonical Action manifest
// to an embedding Runtime. HTTPAdapters contains browser, management and
// Remote SDK routes; Identity also owns non-HTTP metadata use cases whose
// Permission definitions must participate in the host registry.
func (*moduleBinding) AuthorizationActions() ([]actioncontract.ActionDefinition, error) {
	return identityapplicationinternal.IdentityBuiltinAuthorizationActions(), nil
}

func (binding *moduleBinding) BindPermissionUsageProvider(provider actioncontract.PermissionUsageProvider) error {
	if binding == nil || binding.runtime == nil || binding.runtime.PermissionCatalog == nil {
		return fmt.Errorf("Identity module Permission catalog is unavailable")
	}
	return binding.runtime.PermissionCatalog.UseActionUsageProvider(provider)
}

func (binding *moduleBinding) BindSubjectLifecyclePersistence() error {
	if binding == nil || binding.Binding == nil {
		return fmt.Errorf("Identity shared subject lifecycle persistence unavailable")
	}
	binder, ok := binding.Binding.(identitysdk.SubjectLifecyclePersistenceBinding)
	if !ok {
		return fmt.Errorf("Identity shared subject lifecycle persistence unavailable")
	}
	return binder.BindSubjectLifecyclePersistence()
}

func (binding *moduleBinding) BindOperationsPersistence() error {
	if binding == nil || binding.runtime == nil || binding.runtime.Store == nil || binding.runtime.IdentityStore == nil {
		return fmt.Errorf("Identity shared Operations persistence unavailable")
	}
	binding.runtime.Store.BindOperationsPersistence()
	binding.runtime.IdentityStore.BindOperationsPersistence()
	return nil
}

func (binding *moduleBinding) ApplicationServiceVerifier() identitysdk.ApplicationServiceTokenVerifier {
	if binding == nil || binding.Binding == nil {
		return nil
	}
	services, ok := binding.Binding.(identitysdk.ApplicationServiceVerificationBinding)
	if !ok {
		return nil
	}
	return services.ApplicationServiceVerifier()
}

func (binding *moduleBinding) ActionAssurance() identitysdk.ActionAssurance {
	if binding == nil || binding.Binding == nil {
		return nil
	}
	assurance, ok := binding.Binding.(identitysdk.ActionAssuranceBinding)
	if !ok {
		return nil
	}
	return assurance.ActionAssurance()
}

func (binding *moduleBinding) ChallengeAuthentication() identitysdk.ChallengeAuthentication {
	if binding == nil || binding.Binding == nil {
		return nil
	}
	challenge, ok := binding.Binding.(identitysdk.ChallengeAuthenticationBinding)
	if !ok {
		return nil
	}
	return challenge.ChallengeAuthentication()
}

func (binding *moduleBinding) ExternalAccounts() identitysdk.ExternalAccountManager {
	if binding == nil || binding.Binding == nil {
		return nil
	}
	externalAccounts, ok := binding.Binding.(identitysdk.ExternalAccountBinding)
	if !ok {
		return nil
	}
	return externalAccounts.ExternalAccounts()
}

func (binding *moduleBinding) WorkflowWorkloads() identitysdk.WorkflowWorkloadIdentity {
	if binding == nil {
		return nil
	}
	return binding.workflowWorkloads
}

func (binding *moduleBinding) Close(ctx context.Context) error {
	if binding == nil || binding.runtime == nil {
		return nil
	}
	binding.bootstrapMu.Lock()
	for receiptID, credential := range binding.bootstrapCredentials {
		credential.timer.Stop()
		clear(credential.password)
		delete(binding.bootstrapCredentials, receiptID)
	}
	binding.bootstrapCredentials = nil
	binding.bootstrapRoleCatalog = workspaceBootstrapRoleCatalog{}
	binding.bootstrapMu.Unlock()
	return binding.runtime.CloseContext(ctx)
}

var _ identitysdk.Factory = (*Factory)(nil)
var _ identitysdk.DatabaseFactory = (*Factory)(nil)
var _ identitysdk.BootstrapDatabaseFactory = (*Factory)(nil)
var _ identitysdk.Binding = (*moduleBinding)(nil)
var _ identitysdk.PermissionUsageProviderBinder = (*moduleBinding)(nil)
var _ identitysdk.SubjectLifecyclePersistenceBinding = (*moduleBinding)(nil)
var _ identitysdk.OperationsPersistenceBinding = (*moduleBinding)(nil)
var _ identitysdk.SecurityChallengeDeliveryBinder = (*moduleBinding)(nil)
var _ identitysdk.ApplicationServiceVerificationBinding = (*moduleBinding)(nil)
var _ identitysdk.ChallengeAuthenticationBinding = (*moduleBinding)(nil)
var _ identitysdk.ActionAssuranceBinding = (*moduleBinding)(nil)
var _ identitysdk.WorkflowWorkloadIdentityBinding = (*moduleBinding)(nil)
var _ identitysdk.ProjectRoleCatalogPublisher = (*moduleBinding)(nil)
var _ identitysdk.EmbeddedWorkspaceIdentityUsageBinding = (*moduleBinding)(nil)
var _ identityhttpapi.Provider = (*moduleBinding)(nil)
var _ actioncontract.Provider = (*moduleBinding)(nil)

func (binding *moduleBinding) SystemSubjects() identitysdk.SystemSubjects {
	subjects, ok := binding.Binding.(identitysdk.SystemSubjectBinding)
	if !ok {
		return nil
	}
	return subjects.SystemSubjects()
}
