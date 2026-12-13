package composition

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"

	auditsdk "github.com/domainry/domainry-audit-sdk"
	auditcontract "github.com/domainry/domainry-audit-sdk/contract"
	actioncontract "github.com/domainry/domainry-foundation/action"
	"github.com/domainry/domainry-foundation/modulehttp"
	"github.com/domainry/domainry-foundation/requestcontext"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	identitysdkadapter "github.com/domainry/domainry-identity/internal/adapter/identitysdk"
	auditapplication "github.com/domainry/domainry-identity/internal/application/auditbinding"
	auditrepository "github.com/domainry/domainry-identity/internal/application/auditbinding"
	authapplication "github.com/domainry/domainry-identity/internal/application/auth"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	metadataapplication "github.com/domainry/domainry-identity/internal/application/metadata"
	"github.com/domainry/domainry-identity/internal/domain/auth/contract/credentialemail"
	authpolicy "github.com/domainry/domainry-identity/internal/domain/auth/policy"
	definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	manifestmodel "github.com/domainry/domainry-identity/internal/domain/manifest/model"
	metadatacontract "github.com/domainry/domainry-identity/internal/domain/metadata/contract"
	metadatamodel "github.com/domainry/domainry-identity/internal/domain/metadata/model"
	metadataservice "github.com/domainry/domainry-identity/internal/domain/metadata/service"
	identityauditmodule "github.com/domainry/domainry-identity/internal/infrastructure/auditmodule"
	identityprovider "github.com/domainry/domainry-identity/internal/infrastructure/identityprovider"
	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"
	authpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/auth"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	metadatapersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/metadata"
	"github.com/domainry/domainry-identity/internal/platform/config"
	metadatasdk "github.com/domainry/domainry-metadata-sdk"
)

type Options struct {
	TenantResolver             identitysdk.TenantResolver
	Clock                      identitysdk.Clock
	TenantID                   string
	AuditFactory               auditsdk.Factory
	MetadataFactory            metadatasdk.Factory
	ModuleProviders            []actioncontract.Provider
	CredentialEmail            credentialemail.Delivery
	CredentialSetupURL         string
	AuthProviderConfigurations []map[string]any
}

// Core is the deployment-neutral Identity application graph shared by the
// in-process module and the standalone HTTP service.
type Core struct {
	TenantResolver        identitysdk.TenantResolver
	Store                 *database.IdentityStore
	Manifest              manifestmodel.ManifestSchema
	MetadataStore         metadatapersistence.MetadataStore
	IdentityStore         *identitypersistence.SQLIdentityStore
	AuditBinding          auditsdk.Binding
	MetadataBinding       metadatasdk.Binding
	ModuleHTTPProviders   []modulehttp.Provider
	AuditStore            auditrepository.AuditRepository
	AuthStore             authpersistence.AuthStore
	Identity              *identityapplication.IdentityApplicationService
	Audit                 *auditapplication.AuditApplicationService
	Auth                  *authapplication.AuthApplicationService
	Applications          *authapplication.AuthApplicationRegistrationService
	MetadataRuntime       *MetadataRuntime
	Metadata              *metadataapplication.MetadataApplicationService
	MetadataSchema        *metadataapplication.MetadataSchemaApplicationService
	ProviderConfiguration *authapplication.AuthProviderApplicationService
	ProviderFlows         *authapplication.AuthProviderFlowApplicationService
	EffectiveAccess       *identityapplication.IdentityEffectiveAccessApplicationService
	IdentityActions       *identityapplication.IdentityActionRegistry
	PermissionCatalog     *identityapplication.IdentityPermissionCatalogApplicationService
	ProfileBindings       *identityapplication.IdentityProfileBindingApplicationService
	ServiceCredentials    *identityapplication.IdentityServiceCredentialApplicationService
	HandlerDelivery       *identityapplication.IdentityHandlerDeliveryApplicationService
	OrganizationUnits     *identityapplication.IdentityOrganizationUnitDeliveryApplicationService
	Binding               identitysdk.Binding
}

func New(ctx context.Context, cfg config.Config, store *database.IdentityStore, options Options) (*Core, error) {
	if store == nil {
		return nil, fmt.Errorf("Identity persistence store is required")
	}
	manifest, err := loadManifest(cfg.ManifestPath)
	if err != nil {
		_ = store.CloseContext(context.Background())
		return nil, err
	}
	return NewWithManifest(ctx, cfg, store, manifest, options)
}

// NewWithManifest assembles Identity from an implementation-owned manifest.
// The in-process module uses this entrypoint so it never borrows the embedding
// application's TEMPLATE_MANIFEST or filesystem layout.
func NewWithManifest(ctx context.Context, cfg config.Config, store *database.IdentityStore, manifest manifestmodel.ManifestSchema, options Options) (*Core, error) {
	if store == nil {
		return nil, fmt.Errorf("Identity persistence store is required")
	}
	var auditBinding auditsdk.Binding
	var metadataBinding metadatasdk.Binding
	fail := func(err error) (*Core, error) {
		if auditBinding != nil {
			_ = auditBinding.Close(context.Background())
		}
		if metadataBinding != nil {
			_ = metadataBinding.Close(context.Background())
		}
		_ = store.CloseContext(context.Background())
		return nil, err
	}
	if options.MetadataFactory == nil {
		return fail(fmt.Errorf("Metadata module factory is required"))
	}
	if options.AuditFactory == nil {
		return fail(fmt.Errorf("Audit module factory is required"))
	}
	manifest.Roles = identityapplication.WithStandaloneIdentityRoleDefinitions(manifest.Roles)
	installationID := defaultString(manifest.TemplateID, "domainry-identity")
	var err error
	metadataBinding, err = store.OpenMetadataModule(ctx, options.MetadataFactory, metadatasdk.ApplicationRef{InstallationID: installationID})
	if err != nil {
		return fail(fmt.Errorf("open Metadata module: %w", err))
	}
	if err := metadataBinding.Descriptor().Validate(); err != nil {
		return fail(fmt.Errorf("validate Metadata module descriptor: %w", err))
	}
	auditBinding, err = options.AuditFactory.OpenModule(ctx,
		auditsdk.ApplicationRef{InstallationID: installationID}, identityauditmodule.NewHost(store))
	if err != nil {
		return fail(fmt.Errorf("open Audit module: %w", err))
	}
	if err := store.BindAudit(auditBinding); err != nil {
		return fail(err)
	}
	if err := auditBinding.Descriptor().Validate(); err != nil {
		return fail(fmt.Errorf("validate Audit module descriptor: %w", err))
	}
	if !auditBinding.Descriptor().Capabilities.HTTPAdapter {
		return fail(fmt.Errorf("Audit Binding does not declare its product HTTP adapter capability"))
	}
	auditHostBinder, ok := auditBinding.(auditsdk.ApplicationHostBinder)
	if !ok {
		return fail(fmt.Errorf("Audit Binding does not accept application host capabilities"))
	}
	if err := auditHostBinder.BindApplicationHost(identityauditmodule.NewApplicationHost(cfg.AuthJWTSecret)); err != nil {
		return fail(fmt.Errorf("bind Audit application host: %w", err))
	}
	auditProvider, ok := auditBinding.(actioncontract.Provider)
	if !ok {
		return fail(fmt.Errorf("Audit Binding does not provide its authorization Action manifest"))
	}
	metadataStore := metadatapersistence.NewMetadataStore(store, options.TenantID)
	if err := metadataStore.EnsureManifestMetadata(ctx, manifest); err != nil {
		return fail(fmt.Errorf("install metadata manifest: %w", err))
	}
	identityStore, err := identitypersistence.NewSQLIdentityStoreWithSchema(ctx, store.DB(), store.SchemaDB(), store.PersistenceEngine(), store.DatabaseSchema(), store.RelationPrefix())
	if err != nil {
		return fail(fmt.Errorf("open Identity repository: %w", err))
	}
	if err := identityStore.BindAudit(auditBinding); err != nil {
		return fail(err)
	}
	tenantIDInput := strings.TrimSpace(options.TenantID)
	if tenantIDInput == "" {
		tenantIDInput = strings.TrimSpace(cfg.IdentityTenantID)
	}
	tenant, err := identitymodel.NewTenantID(tenantIDInput)
	if err != nil {
		return fail(fmt.Errorf("initialized Identity tenant is required: %w", err))
	}
	tenantID := tenant.String()
	tenantCtx := requestcontext.WithTenantID(ctx, tenantID)
	seed := identityapplication.FromManifest(manifest)
	seed, err = identityapplication.SyncIdentitySeeds(tenantCtx, metadataStore, identityStore, manifest, seed, identitymodel.NewSystemScope(identitymodel.SystemScopeInstallation, "bootstrap Identity admin data"))
	if err != nil {
		return fail(fmt.Errorf("synchronize Identity bootstrap: %w", err))
	}

	moduleProviders := append([]actioncontract.Provider{auditProvider}, options.ModuleProviders...)
	actionDefinitions, moduleHTTPProviders, err := identityActionDefinitionsWithModuleProviders(identityapplication.IdentityBuiltinAuthorizationActions(), moduleProviders...)
	if err != nil {
		return fail(err)
	}
	identityActions, err := identityapplication.NewIdentityActionRegistry(actionDefinitions)
	if err != nil {
		return fail(fmt.Errorf("assemble Identity authorization Action registry: %w", err))
	}
	permissionCatalog, err := identityapplication.NewIdentityPermissionCatalogApplicationService(identityStore, identityActions, tenantID)
	if err != nil {
		return fail(fmt.Errorf("assemble Identity permission catalog: %w", err))
	}
	for _, owner := range identityActions.PermissionOwners() {
		if _, err := permissionCatalog.ReconcileOwner(tenantCtx, owner); err != nil {
			return fail(fmt.Errorf("reconcile permissions for %s: %w", owner, err))
		}
	}
	if options.TenantResolver != nil {
		permissionCatalog.EnableHostTenantScopes()
	}
	identityApp := identityapplication.NewIdentityApplicationServiceWithPermissionSource(identityStore, permissionCatalog, identityActions)
	identityApp.ReplaceRoleDefinitions(manifest.Roles)
	identityApp.ReplaceAuthorizationPolicies(manifest.PermissionSets, manifest.PermissionSetGroups, manifest.Guardrails)
	metadataRuntime := NewMetadataRuntime(metadataservice.SchemaSnapshotState{
		TemplateID: defaultString(manifest.TemplateID, "domainry-identity"), TemplateVersion: manifest.Version, Name: manifest.Name,
		Objects: manifest.Objects, Actions: manifest.Actions,
		Roles: manifest.Roles, PermissionSets: manifest.PermissionSets, PermissionSetGroups: manifest.PermissionSetGroups,
		Guardrails: manifest.Guardrails, IdentityProfileExtensions: manifest.IdentityProfileExtensions,
	})
	persistedProjectCatalogs, err := identityStore.ListIdentityProjectRoleCatalogs(tenantCtx)
	if err != nil {
		return fail(fmt.Errorf("load Identity project role catalogs: %w", err))
	}
	for _, catalog := range persistedProjectCatalogs {
		if err := metadataRuntime.ReplaceProjectObjectsForOwner(catalog.SourceOwner, catalog.Objects); err != nil {
			return fail(fmt.Errorf("load Identity project role catalog %s: %w", catalog.SourceOwner, err))
		}
	}
	serviceCredentials := identityapplication.NewIdentityServiceCredentialApplicationService(identityStore, identityApp)
	globalRoleCatalog, err := identityapplication.NewIdentityGlobalRoleCatalogApplicationService(identityStore, identityStore, identityApp, metadataRuntime, tenantID)
	if err != nil {
		return fail(fmt.Errorf("assemble Identity global role catalog: %w", err))
	}

	auditStore := identityauditmodule.NewAuditStore(auditBinding)
	auditApp := auditapplication.NewAuditApplicationService(auditStore)
	authStore := authpersistence.NewAuthStoreWithKeyProvider(identityStore, store.SecretKeyProvider(), store.IdempotencyMetrics(ctx))
	applicationRegistrations, err := authapplication.NewAuthApplicationRegistrationService(authStore, tenantID)
	if err != nil {
		return fail(fmt.Errorf("assemble authentication application registry: %w", err))
	}
	authApp := authapplication.NewAuthApplicationService(
		tenantAuthIdentity{identity: identityApp}, authStore,
		cfg.AuthJWTSecret, cfg.AuthDefaultPassword, cfg.AuthAccessTTL, cfg.AuthRefreshTTL,
		cfg.AuthMaxLoginFailures, cfg.AuthLoginLockDuration, cfg.AuthOTPResendCooldown, cfg.AuthOTPMaxAttempts,
		authpolicy.AuthPasswordPolicy{MinLength: cfg.AuthPasswordMinLength, RequireUpper: cfg.AuthPasswordRequireUpper, RequireLower: cfg.AuthPasswordRequireLower, RequireNumber: cfg.AuthPasswordRequireNumber, RequireSymbol: cfg.AuthPasswordRequireSymbol},
		func(ctx context.Context, event, objectKey, recordID string, principal identitymodel.Principal, summary string, before, after, metadata map[string]any) {
			auditApp.AppendWithMetadata(ctx, auditcontract.EventFamilyIdentitySecurity, event, objectKey, recordID, principal, summary, before, after, metadata)
		},
	)
	authApp.ConfigureInitialCredentialRotation(cfg.AuthInitialCredentialRotationRequired)
	authApp.ConfigureGlobalBrowserRedirects(cfg.IdentityGlobalBrowserApplications)
	authApp.ConfigureEnterpriseDomainResolver(net.DefaultResolver)
	if err := authApp.ConfigureCredentialEmail(options.CredentialEmail, options.CredentialSetupURL); err != nil {
		return fail(fmt.Errorf("configure Identity credential emails: %w", err))
	}
	if err := authApp.ConfigureSigningKeys(defaultString(cfg.AuthJWTActiveKID, "dev-v1"), defaultString(cfg.AuthJWTSecret, config.DevJWTSecret), cfg.AuthJWTVerificationKeys); err != nil {
		return fail(fmt.Errorf("configure signing keys: %w", err))
	}
	if err := authApp.ConfigureTokenMetadata(defaultString(cfg.AuthIssuer, "http://localhost:8081"), defaultString(cfg.AuthAudience, "domainry-runtime")); err != nil {
		return fail(fmt.Errorf("configure token metadata: %w", err))
	}
	if err := authApp.EnsureBootstrapCredential(tenantCtx, tenantID); err != nil {
		return fail(fmt.Errorf("ensure bootstrap credential: %w", err))
	}
	if err := authApp.EnsureCredentialsForUsers(tenantCtx, tenantID, seed.Users); err != nil {
		return fail(fmt.Errorf("ensure user credentials: %w", err))
	}

	metadataApp := metadataapplication.NewMetadataApplicationService(metadataapplication.MetadataApplicationDependencies{
		Repository: metadataStore, Permissions: permissionCatalog, Runtime: metadataRuntime, Audit: auditApp,
		AuditAppender: func(ctx context.Context, event, objectKey, recordID string, principal identitymodel.Principal, summary string, before, after, metadata map[string]any) {
			auditApp.AppendWithMetadata(ctx, auditcontract.EventFamilyIdentityGovernance, event, objectKey, recordID, principal, summary, before, after, metadata)
		}, TemplateID: metadataRuntime.Schema().TemplateID,
		Version: metadataRuntime.Schema().TemplateVersion, Name: metadataRuntime.Schema().Name,
	})
	metadataSchemaApp := metadataapplication.NewMetadataSchemaApplicationService(metadataRuntime, metadataStore)
	prepareIdentityCatalogRefresh := func(_ context.Context, snapshot metadatamodel.MetadataSchemaSnapshot) (metadataapplication.MetadataReloadCommit, error) {
		roles := metadataRuntime.EffectiveRoleDefinitions(snapshot.Roles)
		permissionSets := append([]identitymodel.IdentityPermissionSet(nil), snapshot.PermissionSets...)
		permissionSetGroups := append([]identitymodel.IdentityPermissionSetGroup(nil), snapshot.PermissionSetGroups...)
		guardrails := append([]identitymodel.IdentityGuardrailPolicy(nil), snapshot.Guardrails...)
		return func() {
			identityApp.ReplaceRoleDefinitions(roles)
			identityApp.ReplaceAuthorizationPolicies(permissionSets, permissionSetGroups, guardrails)
		}, nil
	}
	metadataApp.AddReloadObserver(prepareIdentityCatalogRefresh)
	bootstrapPrincipal := identitymodel.Principal{
		Known: true, TenantID: tenantID, UserID: "system",
		Role: identitymodel.RoleSchema{Key: "system_administrator", Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, metadatacontract.MetadataActionReload)},
	}
	if _, err := metadataApp.ReloadMetadata(tenantCtx, bootstrapPrincipal); err != nil {
		return fail(fmt.Errorf("load persisted Identity metadata: %w", err))
	}

	providerConfigurations := appendAuthProviderConfigurations(cfg.AuthProviders(), options.AuthProviderConfigurations)
	providerConfiguration := authapplication.NewAuthProviderApplicationService(providerConfigurations, cfg.AuthExternalAutoCreateUsers, authStore)
	providerFlows := authapplication.NewAuthProviderFlowApplicationService(authApp, providerConfiguration)
	providerFlows.ConfigureAuthenticationAudit(func(ctx context.Context, request authapplication.AuthenticationAuditRequest) error {
		return auditApp.AppendAudit(ctx, auditapplication.AuditAppendRequest{
			IdempotencyKey: request.IdempotencyKey, Family: auditcontract.EventFamilyIdentitySecurity, Event: request.Event, ObjectKey: request.ObjectKey, RecordID: request.RecordID,
			Principal: request.Principal, Summary: request.Summary, Metadata: request.Metadata,
		})
	})
	objects := metadataRuntime.EffectiveAccessObjects
	actions := func() []definitionmodel.ActionSchema { return metadataRuntime.Schema().Actions }
	effectiveAccess := identityapplication.NewIdentityEffectiveAccessApplicationService(identityapplication.IdentityEffectiveAccessDependencies{
		Identity: identityApp, Objects: objects, Actions: actions,
	})
	profileBindings := identityapplication.NewIdentityProfileBindingApplicationService(identityapplication.IdentityProfileBindingDependencies{
		Repository: identitypersistence.NewIdentityProfileBindingStore(identityStore), Records: identityStore, Identity: identityApp,
		ExternalClaims: identityProfileExternalClaimVerifier{store: authStore}, SessionRevoker: identityProfileSessionRevoker{auth: authApp},
		SystemRoles: identityProfileSystemRoleResolver{identity: identityApp}, Objects: metadataRuntime.EffectiveAccessObjects,
		Extensions: func() []identitymodel.IdentityProfileExtension {
			return metadataRuntime.Schema().IdentityProfileExtensions
		},
	})
	handlerDelivery := identityapplication.NewIdentityHandlerDeliveryApplicationService(identityapplication.IdentityHandlerDeliveryDependencies{
		TenantID: tenantID, Authentication: authApp, Applications: applicationRegistrations, Identity: identityApp,
		ProfileBindings: profileBindings, Transactions: identityStore, Repository: identityStore, Audit: auditApp,
	})
	organizationUnits := identityapplication.NewIdentityOrganizationUnitDeliveryApplicationService(identityapplication.IdentityOrganizationUnitDeliveryDependencies{
		TenantID: tenantID, Authentication: authApp, Applications: applicationRegistrations, Identity: identityApp,
		Transactions: identityStore, Repository: identityStore, Audit: auditApp,
	})
	binding, err := identitysdkadapter.NewBinding(identitysdkadapter.BindingDependencies{
		Subjects:       identitypersistence.NewIdentitySubjectLifecycleStore(identityStore, authStore.EraseSubjectLoginArtifacts),
		TenantResolver: options.TenantResolver, Config: cfg, Authentication: authApp, ProviderConfiguration: providerConfiguration,
		ProviderFlows: providerFlows, ProviderCallback: identityprovider.CallbackAdapter{}, ProviderPassword: identityprovider.LDAPPasswordAdapter{},
		EffectiveAccess: effectiveAccess, Identity: identityApp,
		Applications: applicationRegistrations, Permissions: permissionCatalog, RoleCatalog: globalRoleCatalog, HandlerDelivery: handlerDelivery, OrganizationUnits: organizationUnits,
		Clock: options.Clock, MutationFence: store, OperationsPersistence: identityStore, LoginTransactions: authStore,
		ResolveEnterpriseDomainTenant: authStore.VerifiedEnterpriseDomainTenant,
		ResolveLoginTenant: func(ctx context.Context, login string) (identitysdk.TenantID, bool, error) {
			subject, found, err := identityStore.FindIdentitySubjectByLogin(ctx, login)
			if err != nil || !found {
				return "", false, err
			}
			if subject.Status != identitymodel.IdentityStatusActive {
				return "", false, nil
			}
			memberships, err := identityStore.ListActiveIdentityTenantMemberships(ctx, subject.SubjectID)
			if err != nil || len(memberships) == 0 {
				return "", false, err
			}
			// The first membership anchors password and MFA verification. The
			// authentication flow still filters selectable memberships by policy.
			return identitysdk.TenantID(memberships[0].TenantID), true, nil
		},
		ResolveRefreshTenant: func(ctx context.Context, refreshToken string) (identitysdk.TenantID, bool, error) {
			tenantID, found, err := authStore.GlobalRefreshTokenTenant(ctx, authpolicy.AuthHashRefreshToken(refreshToken))
			return identitysdk.TenantID(tenantID), found, err
		},
	})
	if err != nil {
		return fail(fmt.Errorf("assemble Identity SDK binding: %w", err))
	}
	return &Core{
		TenantResolver: options.TenantResolver,
		Store:          store, Manifest: manifest, MetadataStore: metadataStore, IdentityStore: identityStore,
		AuditBinding: auditBinding, MetadataBinding: metadataBinding, ModuleHTTPProviders: append([]modulehttp.Provider(nil), moduleHTTPProviders...), AuditStore: auditStore, AuthStore: authStore, Identity: identityApp, Audit: auditApp, Auth: authApp,
		Applications:    applicationRegistrations,
		MetadataRuntime: metadataRuntime, Metadata: metadataApp, MetadataSchema: metadataSchemaApp,
		ProviderConfiguration: providerConfiguration, ProviderFlows: providerFlows,
		EffectiveAccess: effectiveAccess, IdentityActions: identityActions, PermissionCatalog: permissionCatalog,
		ProfileBindings: profileBindings, ServiceCredentials: serviceCredentials, HandlerDelivery: handlerDelivery, OrganizationUnits: organizationUnits, Binding: binding,
	}, nil
}

func identityActionDefinitionsWithModuleProviders(base []identitymodel.IdentityActionDefinition, providers ...actioncontract.Provider) ([]identitymodel.IdentityActionDefinition, []modulehttp.Provider, error) {
	definitions := append([]identitymodel.IdentityActionDefinition(nil), base...)
	httpProviders := make([]modulehttp.Provider, 0, len(providers))
	for _, provider := range providers {
		if provider == nil {
			return nil, nil, fmt.Errorf("module Action provider is required")
		}
		provided, err := provider.AuthorizationActions()
		if err != nil {
			return nil, nil, fmt.Errorf("load module authorization Actions: %w", err)
		}
		if len(provided) == 0 {
			return nil, nil, fmt.Errorf("module Action provider returned an empty manifest")
		}
		normalized := make([]identitymodel.IdentityActionDefinition, 0, len(provided))
		for index := range provided {
			definition, normalizeErr := actioncontract.NormalizeDefinition(provided[index])
			if normalizeErr != nil {
				return nil, nil, fmt.Errorf("validate module authorization Action %d: %w", index, normalizeErr)
			}
			normalized = append(normalized, definition)
		}
		httpProvider, exposesHTTP := provider.(modulehttp.Provider)
		if exposesHTTP {
			if err := modulehttp.ValidateSourceOwners(httpProvider); err != nil {
				return nil, nil, fmt.Errorf("validate module authorization owner: %w", err)
			}
		}
		if err := modulehttp.ValidateAuthorizationProjection(normalized, httpProvider); err != nil {
			return nil, nil, fmt.Errorf("validate module authorization projection: %w", err)
		}
		definitions = append(definitions, normalized...)
		if exposesHTTP {
			httpProviders = append(httpProviders, httpProvider)
		}
	}
	return definitions, httpProviders, nil
}

func (core *Core) CloseContext(ctx context.Context) error {
	if core == nil || core.Store == nil {
		return nil
	}
	var closeErr error
	if core.AuditBinding != nil {
		closeErr = core.AuditBinding.Close(ctx)
	}
	if core.MetadataBinding != nil {
		if err := core.MetadataBinding.Close(ctx); closeErr == nil {
			closeErr = err
		}
	}
	if err := core.Store.CloseContext(ctx); closeErr == nil {
		closeErr = err
	}
	return closeErr
}

func loadManifest(path string) (manifestmodel.ManifestSchema, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return manifestmodel.ManifestSchema{}, fmt.Errorf("read Identity manifest %q: %w", path, err)
	}
	manifest, err := manifestmodel.DecodeManifest(raw)
	if err != nil {
		return manifestmodel.ManifestSchema{}, fmt.Errorf("decode Identity manifest: %w", err)
	}
	return manifest, nil
}

func defaultString(value, fallback string) string {
	if value = strings.TrimSpace(value); value != "" {
		return value
	}
	return strings.TrimSpace(fallback)
}
