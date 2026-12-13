package identitysdkadapter

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/requestcontext"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityevaluator "github.com/domainry/domainry-identity-sdk/authorization/evaluator"
	authapplication "github.com/domainry/domainry-identity/internal/application/auth"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	authcontract "github.com/domainry/domainry-identity/internal/domain/auth/contract"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authprojection "github.com/domainry/domainry-identity/internal/domain/auth/projection"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

type BindingDependencies struct {
	Subjects                      SubjectLifecycle
	TenantResolver                identitysdk.TenantResolver
	Config                        config.Config
	Authentication                *authapplication.AuthApplicationService
	ProviderConfiguration         *authapplication.AuthProviderApplicationService
	ProviderFlows                 *authapplication.AuthProviderFlowApplicationService
	ProviderCallback              authcontract.AuthProviderCallbackAdapter
	ProviderPassword              authcontract.AuthProviderPasswordAdapter
	EffectiveAccess               *identityapplication.IdentityEffectiveAccessApplicationService
	Identity                      *identityapplication.IdentityApplicationService
	Applications                  *authapplication.AuthApplicationRegistrationService
	Permissions                   *identityapplication.IdentityPermissionCatalogApplicationService
	RoleCatalog                   *identityapplication.IdentityGlobalRoleCatalogApplicationService
	HandlerDelivery               *identityapplication.IdentityHandlerDeliveryApplicationService
	OrganizationUnits             *identityapplication.IdentityOrganizationUnitDeliveryApplicationService
	Clock                         identitysdk.Clock
	MutationFence                 IdentityMutationFence
	OperationsPersistence         OperationsPersistence
	LoginTransactions             FederatedLoginTransactionReader
	ResolveLoginTenant            func(context.Context, string) (identitysdk.TenantID, bool, error)
	ResolveRefreshTenant          func(context.Context, string) (identitysdk.TenantID, bool, error)
	ResolveEnterpriseDomainTenant func(context.Context, string, time.Time) (string, bool, error)
}

type sdkBinding struct {
	subjects                      SubjectLifecycle
	tenantResolver                identitysdk.TenantResolver
	descriptor                    identitysdk.Descriptor
	auth                          *authapplication.AuthApplicationService
	providers                     *authapplication.AuthProviderApplicationService
	flows                         *authapplication.AuthProviderFlowApplicationService
	providerCallback              authcontract.AuthProviderCallbackAdapter
	providerPassword              authcontract.AuthProviderPasswordAdapter
	access                        *identityapplication.IdentityEffectiveAccessApplicationService
	identity                      *identityapplication.IdentityApplicationService
	applications                  *authapplication.AuthApplicationRegistrationService
	permissions                   *identityapplication.IdentityPermissionCatalogApplicationService
	roleCatalog                   *identityapplication.IdentityGlobalRoleCatalogApplicationService
	handlerDelivery               *identityapplication.IdentityHandlerDeliveryApplicationService
	organizationUnits             *identityapplication.IdentityOrganizationUnitDeliveryApplicationService
	clock                         identitysdk.Clock
	mutationFence                 IdentityMutationFence
	operationsPersistence         OperationsPersistence
	loginTransactions             FederatedLoginTransactionReader
	loginApplicationTenantID      identitysdk.TenantID
	globalBrowserApplications     map[string][]string
	resolveLoginTenant            func(context.Context, string) (identitysdk.TenantID, bool, error)
	resolveRefreshTenant          func(context.Context, string) (identitysdk.TenantID, bool, error)
	resolveEnterpriseDomainTenant func(context.Context, string, time.Time) (string, bool, error)
}

func NewBinding(dependencies BindingDependencies) (identitysdk.Binding, error) {
	if dependencies.Authentication == nil || dependencies.ProviderConfiguration == nil || dependencies.ProviderFlows == nil ||
		dependencies.ProviderCallback == nil || dependencies.ProviderPassword == nil || dependencies.EffectiveAccess == nil || dependencies.Identity == nil ||
		dependencies.Applications == nil || dependencies.Permissions == nil || dependencies.RoleCatalog == nil || dependencies.HandlerDelivery == nil || dependencies.OrganizationUnits == nil || dependencies.MutationFence == nil || dependencies.OperationsPersistence == nil || dependencies.LoginTransactions == nil {
		return nil, errors.New("complete Identity SDK Binding dependencies are required")
	}
	if dependencies.Clock == nil {
		dependencies.Clock = sdkSystemClock{}
	}
	binding := &sdkBinding{descriptor: identitysdk.Descriptor{
		ProtocolVersion: identitysdk.CurrentProtocolVersion, BundleVersion: identitysdk.CurrentPolicyBundleVersion, AuthorizationVersion: identitysdk.CurrentAuthorizationContractVersion,
		Mode: identitysdk.DeploymentModeModule, Issuer: defaultString(dependencies.Config.AuthIssuer, "http://localhost:8081"), Audience: defaultString(dependencies.Config.AuthAudience, "domainry-runtime"),
		Capabilities: []string{"authentication", "provider_password_authentication", "challenge_authentication", "session_tenant_authentication", "external_accounts", "action_assurance", "token_verification", "authorization", "principal_resolution", "workflow_workload_identity", "identity_projection", "handler_delivery", "organization_unit_delivery", "application_registration", "permission_reconciliation", "project_role_catalog", "credentials", "oidc", "saml"},
	}, auth: dependencies.Authentication, providers: dependencies.ProviderConfiguration, flows: dependencies.ProviderFlows,
		providerCallback: dependencies.ProviderCallback, providerPassword: dependencies.ProviderPassword, access: dependencies.EffectiveAccess, identity: dependencies.Identity,
		tenantResolver: dependencies.TenantResolver, applications: dependencies.Applications, permissions: dependencies.Permissions, roleCatalog: dependencies.RoleCatalog, handlerDelivery: dependencies.HandlerDelivery, organizationUnits: dependencies.OrganizationUnits, clock: dependencies.Clock,
		subjects: dependencies.Subjects, mutationFence: dependencies.MutationFence, operationsPersistence: dependencies.OperationsPersistence, loginTransactions: dependencies.LoginTransactions,
		loginApplicationTenantID:  identitysdk.TenantID(strings.TrimSpace(dependencies.Config.IdentityTenantID)),
		globalBrowserApplications: cloneGlobalBrowserApplications(dependencies.Config.IdentityGlobalBrowserApplications),
		resolveLoginTenant:        dependencies.ResolveLoginTenant, resolveRefreshTenant: dependencies.ResolveRefreshTenant,
		resolveEnterpriseDomainTenant: dependencies.ResolveEnterpriseDomainTenant}
	return binding, nil
}

func (binding *sdkBinding) Descriptor() identitysdk.Descriptor { return binding.descriptor }
func (binding *sdkBinding) BindSubjectLifecyclePersistence() error {
	if binding == nil || binding.subjects == nil {
		return errors.New("Identity shared subject lifecycle persistence unavailable")
	}
	binding.subjects.BindSubjectLifecyclePersistence()
	return nil
}
func (binding *sdkBinding) BindOperationsPersistence() error {
	if binding == nil || binding.mutationFence == nil || binding.operationsPersistence == nil {
		return errors.New("Identity shared Operations persistence unavailable")
	}
	binding.mutationFence.BindOperationsPersistence()
	binding.operationsPersistence.BindOperationsPersistence()
	return nil
}
func (binding *sdkBinding) Authentication() identitysdk.Authentication {
	return sdkAuthentication{binding}
}
func (binding *sdkBinding) AuthorizeBrowserApplication(ctx context.Context, request identitysdk.BrowserAuthorizationRequest) (identitysdk.BrowserAuthorizationResult, error) {
	if !request.SourceApplicationKey.Valid() || !request.TargetApplicationKey.Valid() || strings.TrimSpace(request.RefreshToken) == "" || strings.TrimSpace(request.State) == "" {
		return identitysdk.BrowserAuthorizationResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "auth.authorization_code_request_invalid"}
	}
	if binding.resolveRefreshTenant == nil {
		return identitysdk.BrowserAuthorizationResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.browser_sso_unavailable"}
	}
	tenantID, found, err := binding.resolveRefreshTenant(ctx, strings.TrimSpace(request.RefreshToken))
	if err != nil {
		return identitysdk.BrowserAuthorizationResult{}, sdkBoundaryError(err)
	}
	if !found || !tenantID.Valid() {
		return identitysdk.BrowserAuthorizationResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.session_expired"}
	}
	ctx = requestcontext.WithTenantID(ctx, string(tenantID))
	if err := binding.requireMutableTenant(ctx, tenantID); err != nil {
		return identitysdk.BrowserAuthorizationResult{}, err
	}
	for _, applicationKey := range []identitysdk.ApplicationKey{request.SourceApplicationKey, request.TargetApplicationKey} {
		registered, err := binding.applicationRegistered(ctx, identitysdk.ApplicationRef{TenantID: tenantID, ApplicationKey: applicationKey})
		if err != nil {
			return identitysdk.BrowserAuthorizationResult{}, sdkBoundaryError(err)
		}
		if !registered {
			return identitysdk.BrowserAuthorizationResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
		}
	}
	if err := binding.validateApplicationRedirect(ctx, identitysdk.ApplicationRef{TenantID: tenantID, ApplicationKey: request.TargetApplicationKey}, request.ReturnURL); err != nil {
		return identitysdk.BrowserAuthorizationResult{}, sdkBoundaryError(err)
	}
	code, err := binding.auth.IssueBrowserAuthorizationCode(ctx, string(tenantID), request.RefreshToken, string(request.SourceApplicationKey), string(request.TargetApplicationKey), request.ReturnURL, request.CodeChallenge, request.CodeChallengeMethod)
	if err != nil {
		return identitysdk.BrowserAuthorizationResult{}, sdkBoundaryError(err)
	}
	return identitysdk.BrowserAuthorizationResult{AuthorizationCode: code, ReturnURL: request.ReturnURL, State: request.State}, nil
}
func (binding *sdkBinding) ChallengeAuthentication() identitysdk.ChallengeAuthentication {
	return sdkAuthentication{binding}
}
func (binding *sdkBinding) ExternalAccounts() identitysdk.ExternalAccountManager {
	return sdkExternalAccounts{binding: binding}
}
func (binding *sdkBinding) ActionAssurance() identitysdk.ActionAssurance {
	return sdkActionAssurance{binding: binding}
}
func (binding *sdkBinding) Tokens() identitysdk.TokenVerifier { return sdkTokenVerifier{binding} }
func (binding *sdkBinding) Authorization() identitysdk.Authorization {
	return sdkAuthorization{binding}
}
func (binding *sdkBinding) Principals() identitysdk.PrincipalResolver {
	return sdkPrincipalResolver{binding: binding}
}
func (binding *sdkBinding) WorkflowWorkloads() identitysdk.WorkflowWorkloadIdentity {
	return sdkWorkflowWorkloads{binding: binding}
}
func (binding *sdkBinding) Projection() identitysdk.Projection {
	return sdkProjection{binding: binding}
}
func (binding *sdkBinding) Applications() identitysdk.ApplicationRegistry {
	return sdkApplications{binding: binding}
}
func (binding *sdkBinding) Permissions() identitysdk.PermissionRegistry {
	return sdkPermissions{binding: binding}
}
func (binding *sdkBinding) PublishProjectRoles(ctx context.Context, catalog identitysdk.ProjectRoleCatalog) (identitysdk.ProjectRoleCatalogReceipt, error) {
	if binding == nil || binding.roleCatalog == nil {
		return identitysdk.ProjectRoleCatalogReceipt{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.project_role_catalog_unavailable"}
	}
	receipt, err := binding.roleCatalog.Reconcile(ctx, catalog)
	return receipt, sdkBoundaryError(err)
}
func (binding *sdkBinding) Credentials() identitysdk.CredentialManager {
	return sdkCredentials{binding}
}

func (binding *sdkBinding) ApplicationServiceVerifier() identitysdk.ApplicationServiceTokenVerifier {
	return sdkApplicationServiceVerifier{binding: binding}
}

func (binding *sdkBinding) Close(context.Context) error { return nil }

var _ identitysdk.WorkflowWorkloadIdentityBinding = (*sdkBinding)(nil)
var _ identitysdk.SubjectLifecyclePersistenceBinding = (*sdkBinding)(nil)
var _ identitysdk.OperationsPersistenceBinding = (*sdkBinding)(nil)
var _ identitysdk.ProjectRoleCatalogPublisher = (*sdkBinding)(nil)

type sdkAuthentication struct{ binding *sdkBinding }

type sdkActionAssurance struct{ binding *sdkBinding }

func (adapter sdkActionAssurance) BeginActionAssurance(ctx context.Context, request identitysdk.BeginActionAssuranceRequest) (identitysdk.ProviderChallenge, error) {
	claims, err := adapter.userClaims(ctx, request.TenantID, request.AccessToken)
	if err != nil {
		return identitysdk.ProviderChallenge{}, err
	}
	result, err := adapter.binding.flows.BeginActionAssurance(requestcontext.WithTenantID(ctx, claims.TenantID), claims.TenantID, claims.Subject)
	if err != nil {
		return identitysdk.ProviderChallenge{}, sdkBoundaryError(err)
	}
	return sdkProviderChallenge(result), nil
}

func (adapter sdkActionAssurance) VerifyActionAssurance(ctx context.Context, request identitysdk.VerifyActionAssuranceRequest) (identitysdk.ActionAssuranceReceipt, error) {
	claims, err := adapter.userClaims(ctx, request.TenantID, request.AccessToken)
	if err != nil {
		return identitysdk.ActionAssuranceReceipt{}, err
	}
	receipt, err := adapter.binding.flows.VerifyActionAssurance(requestcontext.WithTenantID(ctx, claims.TenantID), claims.TenantID, claims.Subject, request.Provider, request.State, request.Code)
	if err != nil {
		return identitysdk.ActionAssuranceReceipt{}, sdkBoundaryError(err)
	}
	return sdkActionAssuranceReceipt(receipt), nil
}

func (adapter sdkActionAssurance) ValidateActionAssuranceReceipt(ctx context.Context, request identitysdk.ValidateActionAssuranceReceiptRequest) (identitysdk.ActionAssuranceReceipt, error) {
	claims, err := adapter.userClaims(ctx, request.TenantID, request.AccessToken)
	if err != nil {
		return identitysdk.ActionAssuranceReceipt{}, err
	}
	if claims.Subject != string(request.SubjectID) {
		return identitysdk.ActionAssuranceReceipt{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.action_assurance_receipt_invalid"}
	}
	receipt, err := adapter.binding.auth.ValidateActionAssuranceReceipt(ctx, request.Token, string(request.TenantID), string(request.SubjectID))
	if err != nil {
		return identitysdk.ActionAssuranceReceipt{}, sdkBoundaryError(err)
	}
	return sdkActionAssuranceReceipt(receipt), nil
}

func (adapter sdkActionAssurance) userClaims(ctx context.Context, tenantID identitysdk.TenantID, accessToken string) (authmodel.AuthClaims, error) {
	if !tenantID.Valid() || strings.TrimSpace(accessToken) == "" {
		return authmodel.AuthClaims{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.token_required"}
	}
	claims, err := adapter.binding.auth.VerifyAccessToken(requestcontext.WithTenantID(ctx, string(tenantID)), accessToken)
	if err != nil {
		return authmodel.AuthClaims{}, sdkBoundaryError(err)
	}
	if claims.TenantID != string(tenantID) {
		return authmodel.AuthClaims{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.tenant_mismatch"}
	}
	return claims, nil
}

func sdkActionAssuranceReceipt(receipt authmodel.AuthActionAssuranceReceipt) identitysdk.ActionAssuranceReceipt {
	return identitysdk.ActionAssuranceReceipt{Token: receipt.Token, TenantID: identitysdk.TenantID(receipt.TenantID), SubjectID: identitysdk.SubjectID(receipt.UserID), Methods: append([]string(nil), receipt.Methods...), ExpiresAt: receipt.ExpiresAt}
}

var _ identitysdk.ActionAssurance = sdkActionAssurance{}

func (adapter sdkAuthentication) Providers(ctx context.Context, query identitysdk.ProviderQuery) ([]identitysdk.Provider, error) {
	enterprise := query.EnterpriseDomain != ""
	if enterprise {
		if query.TenantID != "" {
			return nil, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.enterprise_login_request_invalid"}
		}
		tenant, err := adapter.binding.enterpriseLoginTenant(ctx, query.EnterpriseDomain)
		if err != nil || tenant == "" {
			return []identitysdk.Provider{}, err
		}
		query.TenantID = tenant
	}
	if !query.TenantID.Valid() {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "backend.tenant_scope_required"}
	}
	tenantContext := requestcontext.WithTenantID(ctx, string(query.TenantID))
	listPublic := adapter.binding.providers.ListPublic
	if enterprise {
		listPublic = adapter.binding.providers.ListPublicEnterprise
	}
	values, err := listPublic(tenantContext)
	if err != nil {
		return nil, sdkBoundaryError(err)
	}
	providers := make([]identitysdk.Provider, 0, len(values))
	for _, value := range values {
		provider := identitysdk.Provider{Key: sdkMapString(value, "key"), Label: sdkMapString(value, "label"), Type: sdkMapString(value, "type"), Enabled: sdkMapBool(value, "enabled"), Priority: sdkMapString(value, "priority"), Market: sdkMapString(value, "market"), Issuer: sdkMapString(value, "issuer"), AuthURL: sdkMapString(value, "auth_url"), RedirectURL: sdkMapString(value, "redirect_url"), Scope: sdkMapString(value, "scope")}
		if enterprise {
			providers = append(providers, identitysdk.Provider{Key: provider.Key, Label: provider.Label, Type: provider.Type, Enabled: true})
			continue
		}
		provider.Markets, provider.Channels = sdkMapStrings(value, "markets"), sdkMapStrings(value, "channels")
		providers = append(providers, provider)
	}
	return providers, nil
}

func (adapter sdkAuthentication) LoginWithPassword(ctx context.Context, request identitysdk.PasswordLoginRequest) (identitysdk.AuthSession, error) {
	outcome, err := adapter.LoginWithPasswordOutcome(ctx, request)
	return sdkAuthenticatedSession(outcome, err)
}

func (adapter sdkAuthentication) LoginWithProviderPassword(ctx context.Context, request identitysdk.ProviderPasswordLoginRequest) (identitysdk.AuthSession, error) {
	if !request.TenantID.Valid() {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "backend.tenant_scope_required"}
	}
	if err := adapter.binding.requireMutableTenant(ctx, request.TenantID); err != nil {
		return identitysdk.AuthSession{}, err
	}
	application := identitysdk.ApplicationRef{TenantID: request.TenantID, ApplicationKey: request.ApplicationKey}
	if found, err := adapter.binding.applicationRegistered(ctx, application); err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	} else if !found {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
	}
	session, err := adapter.binding.flows.LoginWithProviderPassword(
		requestcontext.WithTenantID(ctx, string(request.TenantID)),
		string(request.TenantID), request.Provider, request.Login, request.Password,
		string(request.ApplicationKey), adapter.binding.providerPassword,
	)
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	return adapter.sessionWithTenantMemberships(ctx, session, string(request.ApplicationKey))
}

func (adapter sdkAuthentication) LoginWithPasswordOutcome(ctx context.Context, request identitysdk.PasswordLoginRequest) (identitysdk.AuthenticationOutcome, error) {
	if !request.TenantID.Valid() && adapter.binding.resolveLoginTenant != nil {
		_, global := adapter.binding.globalBrowserApplications[string(request.ApplicationKey)]
		if !global {
			return identitysdk.AuthenticationOutcome{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
		}
		tenantID, found, err := adapter.binding.resolveLoginTenant(ctx, strings.TrimSpace(request.Login))
		if err != nil {
			return identitysdk.AuthenticationOutcome{}, sdkBoundaryError(err)
		}
		if found {
			request.TenantID = tenantID
		} else {
			return identitysdk.AuthenticationOutcome{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.invalid_credentials"}
		}
	}
	if !request.TenantID.Valid() {
		return identitysdk.AuthenticationOutcome{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "backend.tenant_scope_required"}
	}
	if err := adapter.binding.requireMutableTenant(ctx, request.TenantID); err != nil {
		return identitysdk.AuthenticationOutcome{}, err
	}
	application := identitysdk.ApplicationRef{TenantID: request.TenantID, ApplicationKey: request.ApplicationKey}
	if found, err := adapter.binding.applicationRegistered(ctx, application); err != nil {
		return identitysdk.AuthenticationOutcome{}, sdkBoundaryError(err)
	} else if !found {
		return identitysdk.AuthenticationOutcome{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
	}
	outcome, err := adapter.binding.flows.LoginWithPasswordOutcome(requestcontext.WithTenantID(ctx, string(request.TenantID)), string(request.TenantID), request.Login, request.Password, string(request.ApplicationKey))
	return adapter.authenticationOutcome(ctx, outcome, string(request.ApplicationKey), err)
}

func (adapter sdkAuthentication) BeginFederatedLogin(ctx context.Context, request identitysdk.BeginFederatedLoginRequest) (identitysdk.ProviderChallenge, error) {
	application := identitysdk.ApplicationRef{TenantID: adapter.binding.loginApplicationTenantID, ApplicationKey: request.ApplicationKey}
	if request.EnterpriseDomain != "" {
		if request.TenantID != "" {
			return identitysdk.ProviderChallenge{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.enterprise_login_request_invalid"}
		}
		tenant, err := adapter.binding.enterpriseLoginTenant(ctx, request.EnterpriseDomain)
		if err != nil {
			return identitysdk.ProviderChallenge{}, err
		}
		if tenant == "" {
			return identitysdk.ProviderChallenge{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.provider_not_configured"}
		}
		application.TenantID = tenant
	}
	if !application.TenantID.Valid() || !application.ApplicationKey.Valid() {
		return identitysdk.ProviderChallenge{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.application_scope_invalid"}
	}
	if request.TenantID != "" && request.TenantID != application.TenantID {
		return identitysdk.ProviderChallenge{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.tenant_mismatch"}
	}
	if err := adapter.binding.requireMutableTenant(ctx, application.TenantID); err != nil {
		return identitysdk.ProviderChallenge{}, err
	}
	if err := adapter.binding.validateApplicationRedirect(ctx, application, request.ReturnURL); err != nil {
		return identitysdk.ProviderChallenge{}, sdkBoundaryError(err)
	}
	tenantContext := requestcontext.WithTenantID(ctx, string(application.TenantID))
	if _, global := adapter.binding.globalBrowserApplications[string(application.ApplicationKey)]; global || request.EnterpriseDomain != "" {
		tenantManaged, err := adapter.binding.providers.TenantFederationEnabled(tenantContext, request.Provider)
		if err != nil {
			return identitysdk.ProviderChallenge{}, sdkBoundaryError(err)
		}
		if tenantManaged != (request.EnterpriseDomain != "") {
			return identitysdk.ProviderChallenge{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.provider_not_configured"}
		}
	}
	result, err := adapter.binding.flows.StartForApplication(tenantContext, string(application.TenantID), request.Provider, "POST", request.Phone, string(application.ApplicationKey), request.ReturnURL)
	if err != nil {
		return identitysdk.ProviderChallenge{}, sdkBoundaryError(err)
	}
	return sdkProviderChallenge(result), nil
}

func (binding *sdkBinding) enterpriseLoginTenant(ctx context.Context, domain string) (identitysdk.TenantID, error) {
	normalized, err := authmodel.NormalizeAuthEnterpriseDomain(domain)
	if err != nil {
		return "", &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.enterprise_login_request_invalid"}
	}
	if binding.resolveEnterpriseDomainTenant == nil {
		return "", &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.enterprise_login_unavailable"}
	}
	rawTenant, found, err := binding.resolveEnterpriseDomainTenant(ctx, normalized, binding.clock.Now())
	if err != nil {
		return "", &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.enterprise_login_unavailable", Cause: err}
	}
	tenantID := identitysdk.TenantID(rawTenant)
	if !found || !tenantID.Valid() {
		return "", nil
	}
	if err := binding.requireMutableTenant(ctx, tenantID); err != nil {
		if classified, ok := err.(*identitysdk.Error); ok && (classified.Class == identitysdk.ErrorClassForbidden || classified.Class == identitysdk.ErrorClassConflict) {
			return "", nil
		}
		return "", err
	}
	return tenantID, nil
}

func (adapter sdkAuthentication) ExchangeAuthorizationCode(ctx context.Context, request identitysdk.ExchangeAuthorizationCodeRequest) (identitysdk.AuthSession, error) {
	if !request.ApplicationKey.Valid() {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.application_scope_invalid"}
	}
	session, err := adapter.binding.auth.ExchangeAuthorizationCode(ctx, request.Code, string(request.ApplicationKey), request.ReturnURL, request.CodeVerifier)
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	tenantID := identitysdk.TenantID(strings.TrimSpace(session.TenantID))
	if err := adapter.binding.requireMutableTenant(ctx, tenantID); err != nil {
		return identitysdk.AuthSession{}, err
	}
	if err := adapter.binding.validateApplicationRedirect(requestcontext.WithTenantID(ctx, string(tenantID)), identitysdk.ApplicationRef{TenantID: tenantID, ApplicationKey: request.ApplicationKey}, request.ReturnURL); err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	return adapter.sessionWithTenantMemberships(ctx, session, string(request.ApplicationKey))
}

func (adapter sdkAuthentication) CompleteFederatedLogin(ctx context.Context, request identitysdk.CompleteFederatedLoginRequest) (identitysdk.FederatedLoginCompletion, error) {
	if adapter.binding.providerCallback == nil {
		return identitysdk.FederatedLoginCompletion{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "auth.provider_callback_unavailable"}
	}
	state := strings.TrimSpace(request.Values["state"])
	if state == "" {
		state = strings.TrimSpace(request.Values["RelayState"])
	}
	ctx, tenantID, err := adapter.binding.federatedLoginContext(ctx, request.Provider, state)
	if err != nil {
		return identitysdk.FederatedLoginCompletion{}, err
	}
	if err := adapter.binding.requireMutableTenant(ctx, tenantID); err != nil {
		return identitysdk.FederatedLoginCompletion{}, err
	}
	session, challenge, err := adapter.binding.flows.ExchangeAndCompleteCallbackWithChallenge(ctx, string(tenantID), request.Provider, state, authmodel.AuthProviderCallbackInput{Values: request.Values}, adapter.binding.providerCallback)
	if err != nil {
		return identitysdk.FederatedLoginCompletion{}, sdkBoundaryError(err)
	}
	resolvedTenantID := identitysdk.TenantID(strings.TrimSpace(session.TenantID))
	resolvedContext := requestcontext.WithTenantID(ctx, string(resolvedTenantID))
	if err := adapter.binding.requireMutableTenant(resolvedContext, resolvedTenantID); err != nil {
		adapter.binding.auth.Logout(resolvedContext, string(resolvedTenantID), session.RefreshToken)
		return identitysdk.FederatedLoginCompletion{}, err
	}
	if strings.TrimSpace(challenge.ApplicationKey) == "" || strings.TrimSpace(challenge.ReturnURL) == "" {
		return identitysdk.FederatedLoginCompletion{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "auth.authorization_code_request_invalid"}
	}
	code, err := adapter.binding.auth.IssueAuthorizationCode(resolvedContext, challenge.ApplicationKey, challenge.ReturnURL, session)
	if err != nil {
		return identitysdk.FederatedLoginCompletion{}, sdkBoundaryError(err)
	}
	return identitysdk.FederatedLoginCompletion{AuthorizationCode: code, ReturnURL: challenge.ReturnURL, State: challenge.State}, nil
}

func (adapter sdkAuthentication) VerifyOTP(ctx context.Context, request identitysdk.VerifyOTPRequest) (identitysdk.AuthSession, error) {
	outcome, err := adapter.VerifyOTPOutcome(ctx, request)
	return sdkAuthenticatedSession(outcome, err)
}

func (adapter sdkAuthentication) VerifyOTPOutcome(ctx context.Context, request identitysdk.VerifyOTPRequest) (identitysdk.AuthenticationOutcome, error) {
	if err := adapter.binding.requireMutableTenant(ctx, request.TenantID); err != nil {
		return identitysdk.AuthenticationOutcome{}, err
	}
	outcome, err := adapter.binding.flows.VerifyOTPOutcome(requestcontext.WithTenantID(ctx, string(request.TenantID)), string(request.TenantID), request.Provider, request.State, request.Code)
	return adapter.authenticationOutcome(ctx, outcome, "", err)
}

func (binding *sdkBinding) VerifyBrowserOTP(ctx context.Context, application identitysdk.ApplicationKey, provider, state, code string) (identitysdk.AuthenticationOutcome, error) {
	tenant, err := binding.federatedLoginTenant(ctx, provider, state)
	if err != nil {
		return identitysdk.AuthenticationOutcome{}, err
	}
	if err := binding.requireMutableTenant(ctx, tenant); err != nil {
		return identitysdk.AuthenticationOutcome{}, err
	}
	reader, ok := binding.loginTransactions.(browserOTPTransactionReader)
	if !ok {
		return identitysdk.AuthenticationOutcome{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.login_transaction_unavailable"}
	}
	owner, err := reader.BrowserOTPApplication(ctx, string(tenant), provider, state, binding.clock.Now().UTC())
	if err != nil {
		return identitysdk.AuthenticationOutcome{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.login_transaction_unavailable", Cause: err}
	}
	if !application.Valid() || owner != string(application) {
		return identitysdk.AuthenticationOutcome{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.provider_state_invalid"}
	}
	return (sdkAuthentication{binding: binding}).VerifyOTPOutcome(ctx, identitysdk.VerifyOTPRequest{
		TenantID: tenant, Provider: provider, State: state, Code: code,
	})
}

func (adapter sdkAuthentication) RefreshSession(ctx context.Context, request identitysdk.RefreshRequest) (identitysdk.AuthSession, error) {
	if !request.TenantID.Valid() && adapter.binding.resolveRefreshTenant != nil {
		tenantID, found, err := adapter.binding.resolveRefreshTenant(ctx, strings.TrimSpace(request.RefreshToken))
		if err != nil {
			return identitysdk.AuthSession{}, sdkBoundaryError(err)
		}
		if found {
			request.TenantID = tenantID
		}
	}
	if err := adapter.binding.requireMutableTenant(ctx, request.TenantID); err != nil {
		return identitysdk.AuthSession{}, err
	}
	if found, err := adapter.binding.applicationRegistered(ctx, identitysdk.ApplicationRef{TenantID: request.TenantID, ApplicationKey: request.ApplicationKey}); err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	} else if !found {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
	}
	session, err := adapter.binding.auth.RefreshForApplication(requestcontext.WithTenantID(ctx, string(request.TenantID)), string(request.TenantID), request.RefreshToken, string(request.ApplicationKey))
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	return adapter.sessionWithTenantMemberships(ctx, session, string(request.ApplicationKey))
}

func (adapter sdkAuthentication) CompleteTenantSelection(ctx context.Context, request identitysdk.CompleteTenantSelectionRequest) (identitysdk.AuthSession, error) {
	if !request.TenantID.Valid() || !request.ApplicationKey.Valid() || strings.TrimSpace(request.SelectionCredential) == "" {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.session_tenant_switch_invalid"}
	}
	if err := adapter.binding.requireMutableTenant(ctx, request.TenantID); err != nil {
		return identitysdk.AuthSession{}, err
	}
	application := identitysdk.ApplicationRef{TenantID: request.TenantID, ApplicationKey: request.ApplicationKey}
	if found, err := adapter.binding.applicationRegistered(ctx, application); err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	} else if !found {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
	}
	session, err := adapter.binding.auth.CompleteTenantSelectionForApplication(ctx, string(request.TenantID), request.SelectionCredential, string(request.ApplicationKey))
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	return adapter.sessionWithTenantMemberships(ctx, session, string(request.ApplicationKey))
}

func (adapter sdkAuthentication) SwitchSessionTenant(ctx context.Context, request identitysdk.SwitchTenantRequest) (identitysdk.AuthSession, error) {
	if !request.TenantID.Valid() || !request.ApplicationKey.Valid() || strings.TrimSpace(request.AccessToken) == "" || strings.TrimSpace(request.RefreshToken) == "" {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.session_tenant_switch_invalid"}
	}
	claims, err := adapter.binding.auth.VerifyAccessToken(ctx, request.AccessToken)
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	currentTenantID := identitysdk.TenantID(claims.TenantID)
	if !currentTenantID.Valid() || claims.Audience != string(request.ApplicationKey) {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_mismatch"}
	}
	if err := adapter.binding.requireMutableTenant(ctx, currentTenantID); err != nil {
		return identitysdk.AuthSession{}, err
	}
	if err := adapter.binding.requireMutableTenant(ctx, request.TenantID); err != nil {
		return identitysdk.AuthSession{}, err
	}
	application := identitysdk.ApplicationRef{TenantID: request.TenantID, ApplicationKey: request.ApplicationKey}
	if found, err := adapter.binding.applicationRegistered(ctx, application); err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	} else if !found {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
	}
	session, err := adapter.binding.auth.SwitchSessionTenantForApplication(
		requestcontext.WithTenantID(ctx, claims.TenantID), claims.TenantID, string(request.TenantID),
		request.AccessToken, request.RefreshToken, string(request.ApplicationKey),
	)
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	return adapter.sessionWithTenantMemberships(ctx, session, string(request.ApplicationKey))
}

func (adapter sdkAuthentication) LogoutSession(ctx context.Context, request identitysdk.LogoutRequest) error {
	if !request.TenantID.Valid() && adapter.binding.resolveRefreshTenant != nil {
		tenantID, found, err := adapter.binding.resolveRefreshTenant(ctx, strings.TrimSpace(request.RefreshToken))
		if err != nil {
			return sdkBoundaryError(err)
		}
		if found {
			request.TenantID = tenantID
		}
	}
	if err := adapter.binding.requireMutableTenant(ctx, request.TenantID); err != nil {
		return err
	}
	return sdkBoundaryError(adapter.binding.auth.LogoutForApplication(requestcontext.WithTenantID(ctx, string(request.TenantID)), string(request.TenantID), request.RefreshToken, string(request.ApplicationKey)))
}

func (adapter sdkAuthentication) CurrentSession(ctx context.Context, request identitysdk.CurrentSessionRequest) (identitysdk.SessionView, error) {
	claims, err := adapter.binding.auth.VerifyAccessToken(ctx, request.AccessToken)
	if err != nil {
		return identitysdk.SessionView{}, sdkBoundaryError(err)
	}
	me, err := adapter.binding.auth.Me(requestcontext.WithTenantID(ctx, claims.TenantID), request.AccessToken)
	if err != nil {
		return identitysdk.SessionView{}, sdkBoundaryError(err)
	}
	roles := make([]identitysdk.Role, 0, len(me.Roles))
	for _, role := range me.Roles {
		roles = append(roles, identitysdk.Role{RoleID: role.RoleID, Key: role.Key, Label: role.Label})
	}
	memberships, err := adapter.binding.auth.TenantMembershipsForSession(ctx, claims.TenantID, claims.Subject, claims.Audience, authmodel.AuthenticationContext{
		AuthenticationTime: claims.AuthenticationTime, Methods: claims.AuthenticationMethods, AssuranceLevel: claims.AssuranceLevel,
	})
	if err != nil {
		return identitysdk.SessionView{}, sdkBoundaryError(err)
	}
	return identitysdk.SessionView{SessionID: identitysdk.SessionID(claims.SessionID), TenantID: identitysdk.TenantID(claims.TenantID), SubjectID: identitysdk.SubjectID(claims.Subject), AuthorizationRevision: identitysdk.AuthorizationRevision(me.AuthorizationRevision), ScopeRevision: me.ScopeRevision, User: identitysdk.User{UserID: me.User.UserID, Name: me.User.Name, Email: me.User.Email, Locale: me.User.Locale, Version: me.User.Version, Status: string(me.User.Status)}, Roles: roles, DefaultRole: me.DefaultRole, Permissions: append([]string(nil), me.Permissions...), MustChangePassword: me.MustChangePassword, TenantMemberships: sdkTenantMemberships(memberships)}, nil
}

type sdkTokenVerifier struct{ binding *sdkBinding }

const bearerApplicationLookupTimeout = 2 * time.Second

func (adapter sdkTokenVerifier) Verify(ctx context.Context, request identitysdk.VerifyTokenRequest) (identitysdk.VerifiedToken, error) {
	claims, err := adapter.binding.auth.VerifySignedAccessToken(ctx, request.AccessToken)
	if err != nil {
		return identitysdk.VerifiedToken{}, sdkBoundaryError(err)
	}
	expectedIssuer := strings.TrimSpace(request.Issuer)
	if expectedIssuer == "" {
		expectedIssuer = strings.TrimSpace(adapter.binding.descriptor.Issuer)
	}
	expectedAudience := strings.TrimSpace(string(request.Audience))
	if expectedAudience == "" {
		expectedAudience = strings.TrimSpace(adapter.binding.descriptor.Audience)
	}
	if expectedIssuer == "" || expectedAudience == "" || expectedIssuer != claims.Issuer || expectedAudience != claims.Audience {
		return identitysdk.VerifiedToken{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.token_invalid"}
	}
	if adapter.binding.tenantResolver != nil {
		// Embedded token verification consults the tenant and registration before
		// the session lookup can apply its own deadline.
		lookupContext, cancel := context.WithTimeout(ctx, bearerApplicationLookupTimeout)
		defer cancel()
		registered, err := adapter.binding.applicationRegistered(lookupContext, identitysdk.ApplicationRef{TenantID: identitysdk.TenantID(claims.TenantID), ApplicationKey: identitysdk.ApplicationKey(claims.Audience)})
		if err != nil {
			var typedError *identitysdk.Error
			if !errors.As(err, &typedError) {
				err = &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.application_lookup_unavailable", Cause: err}
			}
			return identitysdk.VerifiedToken{}, err
		}
		if !registered {
			return identitysdk.VerifiedToken{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_not_registered"}
		}
	}
	return identitysdk.VerifiedToken{Issuer: claims.Issuer, Audience: identitysdk.ApplicationKey(claims.Audience), SubjectID: identitysdk.SubjectID(claims.Subject), TenantID: identitysdk.TenantID(claims.TenantID), SessionID: identitysdk.SessionID(claims.SessionID), AuthorizationRevision: identitysdk.AuthorizationRevision(claims.AuthorizationRevision), AuthenticationTime: claims.AuthenticationTime, AuthenticationMethods: append([]string(nil), claims.AuthenticationMethods...), AssuranceLevel: claims.AssuranceLevel, AuthenticatedProvider: claims.AuthenticatedProvider, ProviderSubject: claims.ProviderSubject, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt, TokenID: claims.JTI}, nil
}

type sdkAuthorization struct{ binding *sdkBinding }

func (adapter sdkAuthorization) ResolveAccess(ctx context.Context, request identitysdk.AccessBundleRequest) (identitysdk.AccessBundle, error) {
	principal, err := adapter.binding.auth.PrincipalFromBearer(ctx, "Bearer "+request.Identity.AccessToken, "")
	if err != nil {
		return identitysdk.AccessBundle{}, sdkBoundaryError(err)
	}
	snapshot, err := adapter.binding.access.Snapshot(requestcontext.WithTenantID(ctx, principal.TenantID), principal.UserID, principal)
	if err != nil {
		return identitysdk.AccessBundle{}, sdkBoundaryError(err)
	}
	now := adapter.binding.clock.Now().UTC()
	bundle := sdkAccessBundle(snapshot, principal, now)
	return bundle, sdkBoundaryError(bundle.Validate(now))
}

func (adapter sdkAuthorization) Reauthorize(ctx context.Context, request identitysdk.DecisionRequest) (identitysdk.AccessDecision, error) {
	principal, err := adapter.binding.auth.PrincipalFromBearer(ctx, "Bearer "+request.Identity.AccessToken, "")
	if err != nil {
		return identitysdk.AccessDecision{}, sdkBoundaryError(err)
	}
	request.Identity.Principal = identitysdk.Principal{
		ContractVersion:       identitysdk.PrincipalContextContractVersion,
		Known:                 true,
		TenantID:              principal.TenantID,
		UserID:                principal.UserID,
		AuthorizationRevision: principal.AuthorizationRevision,
		OrgID:                 principal.OrgID, OrgScopeIDs: append([]string(nil), principal.OrgScopeIDs...),
		SupportOrgID: principal.SupportOrgID, SupportOrgScopeIDs: append([]string(nil), principal.SupportOrgScopeIDs...),
		ReportingScopeUserIDs: append([]string(nil), principal.ReportingScopeUserIDs...),
	}
	bundle, err := adapter.ResolveAccess(ctx, identitysdk.AccessBundleRequest{
		Identity:     request.Identity,
		ResourceType: identitysdk.ResourceType(request.Access.ObjectKey),
		Action:       identitysdk.Action(request.Access.Action),
	})
	if err != nil {
		return identitysdk.AccessDecision{}, sdkBoundaryError(err)
	}
	if len(request.Facts) == 0 {
		return identitysdk.AccessDecision{
			UserID: principal.UserID, ObjectKey: request.Access.ObjectKey, Action: request.Access.Action,
			FieldKey: request.Access.FieldKey, RecordID: request.Access.RecordID, Allowed: false,
			AuthorizationRevision: string(bundle.AuthorizationRevision),
			Reason:                identitysdk.AccessReason{Code: "resource_facts_required", Effect: "deny", Layer: "effective_policy"},
		}, nil
	}
	decision, err := identityevaluator.Evaluate(bundle, request.Access, request.Facts, adapter.binding.clock.Now().UTC())
	if err != nil {
		return identitysdk.AccessDecision{}, sdkBoundaryError(err)
	}
	return identitysdk.AccessDecision{
		UserID:                principal.UserID,
		ObjectKey:             request.Access.ObjectKey,
		Action:                request.Access.Action,
		FieldKey:              request.Access.FieldKey,
		RecordID:              request.Access.RecordID,
		Allowed:               decision.Allowed,
		AuthorizationRevision: string(bundle.AuthorizationRevision),
		Reason: identitysdk.AccessReason{
			Code:   decision.Code,
			Effect: sdkDecisionEffect(decision.Allowed),
			Layer:  "effective_policy",
		},
	}, nil
}

func sdkDecisionEffect(allowed bool) string {
	if allowed {
		return "allow"
	}
	return "deny"
}

func (binding *sdkBinding) validateApplicationRedirect(ctx context.Context, application identitysdk.ApplicationRef, returnURL string) error {
	if strings.TrimSpace(returnURL) == "" {
		return nil
	}
	if !application.TenantID.Valid() || !application.ApplicationKey.Valid() {
		return &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.application_scope_invalid"}
	}
	applications, err := binding.scopedApplications(ctx, application)
	if err != nil {
		return err
	}
	if redirectURLs, global := binding.globalBrowserApplications[string(application.ApplicationKey)]; global {
		for _, allowed := range redirectURLs {
			if strings.TrimSpace(allowed) == strings.TrimSpace(returnURL) {
				return nil
			}
		}
		return &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.redirect_url_not_registered"}
	}
	ok, err := applications.RedirectAllowed(ctx, string(application.ApplicationKey), returnURL)
	if err != nil {
		return err
	}
	if !ok {
		return &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.redirect_url_not_registered"}
	}
	return nil
}

func (binding *sdkBinding) scopedApplications(ctx context.Context, application identitysdk.ApplicationRef) (*authapplication.AuthApplicationRegistrationService, error) {
	if binding == nil || binding.applications == nil || !application.TenantID.Valid() || !application.ApplicationKey.Valid() {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.application_scope_invalid"}
	}
	if binding.tenantResolver == nil {
		if string(application.TenantID) != binding.applications.TenantID() {
			return nil, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_scope_mismatch"}
		}
		return binding.applications, nil
	}
	_, global := binding.globalBrowserApplications[string(application.ApplicationKey)]
	if string(application.ApplicationKey) != binding.descriptor.Audience && !global {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.application_scope_mismatch"}
	}
	if err := binding.requireResolvedTenant(ctx, application.TenantID); err != nil {
		return nil, err
	}
	return binding.applications.ForTenant(string(application.TenantID))
}

func (binding *sdkBinding) applicationRegistered(ctx context.Context, application identitysdk.ApplicationRef) (bool, error) {
	applications, err := binding.scopedApplications(ctx, application)
	if err != nil {
		return false, err
	}
	if _, global := binding.globalBrowserApplications[string(application.ApplicationKey)]; global {
		return true, nil
	}
	return applications.Registered(ctx, string(application.ApplicationKey))
}

func cloneGlobalBrowserApplications(source map[string][]string) map[string][]string {
	result := make(map[string][]string, len(source))
	for key, values := range source {
		result[strings.TrimSpace(key)] = append([]string(nil), values...)
	}
	return result
}

type sdkCredentials struct{ binding *sdkBinding }

func (adapter sdkCredentials) ChangePassword(ctx context.Context, request identitysdk.ChangePasswordRequest) (identitysdk.AuthSession, error) {
	claims, err := adapter.binding.auth.VerifyAccessToken(ctx, request.AccessToken)
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	if err := adapter.binding.requireMutableTenant(ctx, identitysdk.TenantID(claims.TenantID)); err != nil {
		return identitysdk.AuthSession{}, err
	}
	principal, err := adapter.binding.auth.PrincipalFromBearer(ctx, "Bearer "+request.AccessToken, "")
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	key := strings.TrimSpace(request.IdempotencyKey)
	session, _, err := adapter.binding.auth.ChangePasswordAndReissueSessionForAudience(ctx, principal, key, request.CurrentPassword, request.NewPassword, claims.Audience)
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	return (sdkAuthentication{binding: adapter.binding}).sessionWithTenantMemberships(ctx, session, claims.Audience)
}
func (adapter sdkCredentials) ResetPassword(ctx context.Context, request identitysdk.ResetPasswordRequest) error {
	principal, err := adapter.binding.auth.PrincipalFromBearer(ctx, "Bearer "+request.AccessToken, "")
	if err != nil {
		return sdkBoundaryError(err)
	}
	if err := adapter.binding.requireMutableTenant(ctx, identitysdk.TenantID(principal.TenantID)); err != nil {
		return err
	}
	key := strings.TrimSpace(request.IdempotencyKey)
	_, err = adapter.binding.auth.ResetPasswordIdempotent(ctx, principal, key, string(request.SubjectID), request.NewPassword, request.MustChangePassword)
	return sdkBoundaryError(err)
}
func (adapter sdkCredentials) RevokeSessions(ctx context.Context, request identitysdk.RevokeSessionsRequest) error {
	principal, err := adapter.binding.auth.PrincipalFromBearer(ctx, "Bearer "+request.AccessToken, "")
	if err != nil {
		return sdkBoundaryError(err)
	}
	if err := adapter.binding.requireMutableTenant(ctx, identitysdk.TenantID(principal.TenantID)); err != nil {
		return err
	}
	targetSubject := strings.TrimSpace(string(request.SubjectID))
	if targetSubject == "" || targetSubject == principal.UserID {
		_, _, err = adapter.binding.auth.RevokeOtherSessionsIdempotent(ctx, principal, request.AccessToken, strings.TrimSpace(request.IdempotencyKey))
		return sdkBoundaryError(err)
	}
	_, _, err = adapter.binding.auth.ForceLogoutUserIdempotent(ctx, principal, strings.TrimSpace(request.IdempotencyKey), targetSubject)
	return sdkBoundaryError(err)
}

func sdkBoundaryError(err error) error {
	if err == nil {
		return nil
	}
	var existing *identitysdk.Error
	if errors.As(err, &existing) {
		if existing.Class != "" {
			return err
		}
		clone := *existing
		clone.Class = identitysdk.ErrorClassBadRequest
		return &clone
	}
	return &identitysdk.Error{
		Class:  apperror.KindOf(err),
		Code:   apperror.CodeOf(err),
		Params: apperror.ParamsOf(err),
		Cause:  err,
	}
}

func sdkAuthSession(session authmodel.AuthSession) identitysdk.AuthSession {
	roles := make([]identitysdk.Role, 0, len(session.Roles))
	for _, role := range session.Roles {
		roles = append(roles, identitysdk.Role{RoleID: role.RoleID, Key: role.Key, Label: role.Label})
	}
	return identitysdk.AuthSession{SessionID: identitysdk.SessionID(session.SessionID), TenantID: session.TenantID, AccessToken: session.AccessToken, RefreshToken: session.RefreshToken, TokenType: session.TokenType, ExpiresAt: session.ExpiresAt, User: identitysdk.User{UserID: session.User.UserID, Name: session.User.Name, Email: session.User.Email, Locale: session.User.Locale, Version: session.User.Version, Status: string(session.User.Status)}, Roles: roles, DefaultRole: session.DefaultRole, Permissions: append([]string(nil), session.Permissions...), MustChangePassword: session.MustChangePassword, AuthenticationTime: session.AuthenticationTime, AuthenticationMethods: append([]string(nil), session.AuthenticationMethods...), AssuranceLevel: session.AssuranceLevel}
}

func (adapter sdkAuthentication) sessionWithTenantMemberships(ctx context.Context, session authmodel.AuthSession, applicationKey string) (identitysdk.AuthSession, error) {
	applicationKey = strings.TrimSpace(applicationKey)
	if applicationKey == "" {
		claims, err := adapter.binding.auth.VerifySignedAccessToken(ctx, session.AccessToken)
		if err != nil {
			return identitysdk.AuthSession{}, sdkBoundaryError(err)
		}
		applicationKey = claims.Audience
	}
	memberships, err := adapter.binding.auth.TenantMembershipsForSession(ctx, session.TenantID, session.User.UserID, applicationKey, authmodel.AuthenticationContext{
		AuthenticationTime: session.AuthenticationTime, Methods: session.AuthenticationMethods, AssuranceLevel: session.AssuranceLevel,
	})
	if err != nil {
		return identitysdk.AuthSession{}, sdkBoundaryError(err)
	}
	result := sdkAuthSession(session)
	result.TenantMemberships = sdkTenantMemberships(memberships)
	return result, nil
}

func (adapter sdkAuthentication) authenticationOutcome(ctx context.Context, outcome authmodel.AuthenticationOutcome, applicationKey string, err error) (identitysdk.AuthenticationOutcome, error) {
	if err != nil {
		return identitysdk.AuthenticationOutcome{}, sdkBoundaryError(err)
	}
	result := sdkAuthenticationOutcome(outcome)
	if outcome.Session == nil {
		return result, nil
	}
	session, sessionErr := adapter.sessionWithTenantMemberships(ctx, *outcome.Session, applicationKey)
	if sessionErr != nil {
		return identitysdk.AuthenticationOutcome{}, sessionErr
	}
	result.Session = &session
	return result, nil
}

func sdkTenantMemberships(memberships []authmodel.TenantMembership) []identitysdk.TenantMembership {
	result := make([]identitysdk.TenantMembership, 0, len(memberships))
	for _, membership := range memberships {
		result = append(result, identitysdk.TenantMembership{
			TenantID: identitysdk.TenantID(membership.TenantID), UserID: membership.UserID, Label: membership.Label,
			DefaultRole: membership.DefaultRole, RoleKeys: append([]string(nil), membership.RoleKeys...),
		})
	}
	return result
}

func sdkAuthenticationOutcome(outcome authmodel.AuthenticationOutcome) identitysdk.AuthenticationOutcome {
	result := identitysdk.AuthenticationOutcome{Status: identitysdk.AuthenticationStatus(outcome.Status)}
	if outcome.Session != nil {
		session := sdkAuthSession(*outcome.Session)
		result.Session = &session
	}
	if outcome.Challenge != nil {
		challenge := identitysdk.ProviderChallenge{Provider: outcome.Challenge.Provider, State: outcome.Challenge.State, Type: outcome.Challenge.Type, Purpose: outcome.Challenge.Purpose, Status: identitysdk.ChallengeStatus(outcome.Challenge.Status), Nonce: outcome.Challenge.Nonce, Code: outcome.Challenge.Code, MaskedDestination: outcome.Challenge.MaskedDestination, RetryAt: outcome.Challenge.RetryAt, ExpiresAt: outcome.Challenge.ExpiresAt}
		result.Challenge = &challenge
	}
	if outcome.TenantSelection != nil {
		selection := identitysdk.TenantSelection{
			Credential: outcome.TenantSelection.Credential, Memberships: sdkTenantMemberships(outcome.TenantSelection.Memberships), ExpiresAt: outcome.TenantSelection.ExpiresAt,
		}
		result.TenantSelection = &selection
	}
	return result
}

func sdkProviderChallenge(result authprojection.AuthProviderStartResponse) identitysdk.ProviderChallenge {
	return identitysdk.ProviderChallenge{Provider: result.Provider, State: result.State, Type: result.Type, Purpose: result.Purpose, Status: identitysdk.ChallengeStatus(result.Status), Nonce: result.Nonce, Code: result.Code, AuthURL: result.AuthURL, MaskedDestination: result.MaskedDestination, RetryAt: result.RetryAt, ExpiresAt: result.ExpiresAt}
}

func sdkAuthenticatedSession(outcome identitysdk.AuthenticationOutcome, err error) (identitysdk.AuthSession, error) {
	if err != nil {
		return identitysdk.AuthSession{}, err
	}
	if outcome.Status == identitysdk.AuthenticationStatusAuthenticated && outcome.Session != nil {
		return *outcome.Session, nil
	}
	if outcome.Status == identitysdk.AuthenticationStatusChallengeRequired && outcome.Challenge != nil {
		return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassConflict, Code: "auth.challenge_required", Params: map[string]string{"provider": outcome.Challenge.Provider, "state": outcome.Challenge.State}}
	}
	return identitysdk.AuthSession{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.authentication_response_invalid"}
}

func sdkAccessBundle(snapshot identitymodel.IdentityEffectiveAccessSnapshot, principal identitymodel.Principal, now time.Time) identitysdk.AccessBundle {
	bundle := identitysdk.AccessBundle{ContractVersion: identitysdk.CurrentPolicyBundleVersion, AuthorizationRevision: identitysdk.AuthorizationRevision(snapshot.AuthorizationRevision), ExpiresAt: now.UTC().Add(5 * time.Minute), Subject: identitysdk.Subject{TenantID: identitysdk.TenantID(principal.TenantID), SubjectID: identitysdk.SubjectID(principal.UserID), OrgID: principal.OrgID, OrgScopeIDs: append([]string(nil), principal.OrgScopeIDs...), SupportOrgID: principal.SupportOrgID, SupportOrgScopeIDs: append([]string(nil), principal.SupportOrgScopeIDs...)}}
	for _, id := range principal.ReportingScopeUserIDs {
		bundle.Subject.ReportingScopeUserIDs = append(bundle.Subject.ReportingScopeUserIDs, identitysdk.SubjectID(id))
	}
	functionGrants := map[[2]string]bool{}
	for _, permission := range snapshot.Permissions {
		if permission.ObjectKey != "" && permission.Action != "" {
			// Effective permissions retain distinct data scopes and audit
			// sources. Function grants carry only the operation, so emitting
			// it once per scoped entry would invalidate a multi-role bundle.
			key := [2]string{permission.ObjectKey, permission.Action}
			if functionGrants[key] {
				continue
			}
			functionGrants[key] = true
			bundle.FunctionGrants = append(bundle.FunctionGrants, identitysdk.FunctionGrant{Resource: identitysdk.ResourceType(permission.ObjectKey), Action: identitysdk.Action(permission.Action), Effect: identitysdk.EffectAllow})
		}
	}
	dataPolicyIndex := 0
	for _, policy := range snapshot.DataAccess {
		if policy.Resource == "" {
			continue
		}
		predicate := sdkEffectiveDataPredicate(policy)
		effect := identitysdk.EffectAllow
		if !policy.Allowed {
			effect = identitysdk.EffectDeny
		}
		dataScopes := make([]identitysdk.DataScope, 0, len(policy.Scopes))
		for _, scope := range policy.Scopes {
			dataScopes = append(dataScopes, identitysdk.DataScope(scope))
		}
		bundle.DataPolicies = append(bundle.DataPolicies, identitysdk.DataPolicy{Key: "data-" + policy.PermissionKey + "-" + strconv.Itoa(dataPolicyIndex), Resource: identitysdk.ResourceType(policy.Resource), Action: identitysdk.Action(policy.Action), Effect: effect, DataScopes: dataScopes, Predicate: predicate, AuditDenial: policy.AuditDenial})
		dataPolicyIndex++
	}
	for _, field := range snapshot.FieldAccess {
		bundle.FieldPolicies = append(bundle.FieldPolicies, identitysdk.FieldPolicy{Resource: identitysdk.ResourceType(field.ObjectKey), Field: field.FieldKey, Read: field.Read, Write: field.Write, Export: field.Export, Masked: field.Masked, Reason: field.Reason, AuditDenial: field.AuditDenial, Rules: sdkFieldRules(field.Policies, principal)})
	}
	for _, reference := range snapshot.ReferencePermissions {
		bundle.ReferencePolicies = append(bundle.ReferencePolicies, identitysdk.ReferencePolicy{SourceResource: identitysdk.ResourceType(reference.SourceObjectKey), Reference: reference.RelationFieldKey, TargetResource: identitysdk.ResourceType(reference.TargetObjectKey), DisplayFields: append([]string(nil), reference.DisplayFields...), Allowed: reference.Mode != "deny", Reason: reference.Reason})
	}
	for _, rule := range snapshot.ExportRules {
		// `all_fields` is the manifest representation of unrestricted export.
		// The SDK contract represents the same state by omitting an export
		// restriction; forwarding `all_fields` as an SDK ExportMode makes the
		// complete access bundle invalid and can break unrelated authenticated
		// requests such as a mandatory password change.
		mode := strings.TrimSpace(rule.Mode)
		if mode == "all_fields" {
			continue
		}
		if mode == "selected_fields" {
			mode = string(identitysdk.ExportModeAllowList)
		}
		bundle.ExportPolicies = append(bundle.ExportPolicies, identitysdk.ExportPolicy{Resource: identitysdk.ResourceType(rule.ObjectKey), Mode: identitysdk.ExportMode(mode), Fields: append([]string(nil), rule.Fields...)})
	}
	guardrailKeys := map[string]bool{}
	for _, key := range snapshot.GuardrailKeys {
		guardrailKeys[key] = true
	}
	for _, guardrail := range adapterGuardrails(principal, guardrailKeys) {
		bundle.Guardrails = append(bundle.Guardrails, guardrail)
	}
	return bundle
}

func sdkEffectiveDataPredicate(policy identitymodel.IdentityEffectiveDataAccess) identitysdk.Predicate {
	if policy.DataPolicy != nil {
		predicate, err := policy.DataPolicy.Predicate()
		if err == nil {
			return predicate
		}
		return identitysdk.Predicate{Fact: "__identity_project_policy_invalid__", Operator: identitysdk.OperatorEqual, Value: true}
	}
	predicates := make([]identitysdk.Predicate, 0, len(policy.Scopes))
	for _, scope := range policy.Scopes {
		if scope == identitymodel.IdentityDataScopeAll {
			// Canonical `all` is carried by DataScopes and intentionally has no
			// executable predicate. SDK consumers therefore cannot turn it into
			// a fake always-true WHERE condition.
			return identitysdk.Predicate{}
		}
		predicates = append(predicates, sdkScopePredicate(scope))
	}
	if len(predicates) == 1 {
		return predicates[0]
	}
	if len(predicates) > 1 {
		return identitysdk.Predicate{Any: predicates}
	}
	return identitysdk.Predicate{Fact: "__identity_scope_unsupported__", Operator: identitysdk.OperatorEqual, Value: true}
}

func adapterGuardrails(principal identitymodel.Principal, enabled map[string]bool) []identitysdk.Guardrail {
	result := []identitysdk.Guardrail{}
	for _, guardrail := range principal.Role.Guardrails {
		if !enabled[guardrail.Key] {
			continue
		}
		for _, permission := range guardrail.DeniedPermissionKeys {
			resource, action := sdkPermissionSubject(permission)
			if resource != "" && action != "" {
				result = append(result, identitysdk.Guardrail{Key: guardrail.Key + ":permission:" + permission, Resource: identitysdk.ResourceType(resource), Action: identitysdk.Action(action), Effect: identitysdk.EffectDeny})
			}
		}
		for _, restriction := range guardrail.DataRestrictions {
			for _, action := range restriction.Actions {
				result = append(result, identitysdk.Guardrail{Key: guardrail.Key + ":data:" + restriction.ObjectKey + ":" + action, Resource: identitysdk.ResourceType(restriction.ObjectKey), Action: identitysdk.Action(action), Effect: identitysdk.EffectDeny, Reason: restriction.Reason})
			}
		}
		for _, restriction := range guardrail.FieldRestrictions {
			for _, action := range restriction.Actions {
				result = append(result, identitysdk.Guardrail{Key: guardrail.Key + ":field:" + restriction.ObjectKey + ":" + restriction.FieldKey + ":" + action, Resource: identitysdk.ResourceType(restriction.ObjectKey), Action: identitysdk.Action(action), Field: restriction.FieldKey, Effect: identitysdk.EffectDeny, Reason: restriction.Reason})
			}
		}
	}
	return result
}

func sdkPermissionSubject(permission string) (string, string) {
	parts := strings.Split(strings.TrimSpace(permission), ".")
	if len(parts) < 2 {
		return "", ""
	}
	return strings.Join(parts[:len(parts)-1], "."), parts[len(parts)-1]
}

func sdkPolicyPredicate(value identitymodel.IdentityPolicyExpression, principal identitymodel.Principal) identitysdk.Predicate {
	switch strings.ToLower(strings.TrimSpace(value.Operator)) {
	case "and":
		result := identitysdk.Predicate{All: make([]identitysdk.Predicate, 0, len(value.Children))}
		for _, child := range value.Children {
			result.All = append(result.All, sdkPolicyPredicate(child, principal))
		}
		return result
	case "or":
		result := identitysdk.Predicate{Any: make([]identitysdk.Predicate, 0, len(value.Children))}
		for _, child := range value.Children {
			result.Any = append(result.Any, sdkPolicyPredicate(child, principal))
		}
		return result
	case "not":
		if len(value.Children) == 1 {
			child := sdkPolicyPredicate(value.Children[0], principal)
			return identitysdk.Predicate{Not: &child}
		}
	}
	fact := strings.TrimSpace(value.FieldKey)
	if fact == "" {
		return identitysdk.Predicate{Fact: "__identity_policy_unsupported__", Operator: identitysdk.OperatorEqual, Value: true}
	}
	operator := identitysdk.OperatorEqual
	if strings.EqualFold(value.Operator, "in") {
		operator = identitysdk.OperatorIn
	}
	var policyValue any = append([]string(nil), value.Values...)
	if operator == identitysdk.OperatorEqual && len(value.Values) == 1 {
		policyValue = value.Values[0]
	}
	if strings.EqualFold(value.ValueSource, "actor_claim") {
		policyValue = sdkActorClaim(value.ClaimKey, principal)
	}
	path := make([]identitysdk.RelationSegment, 0, len(value.Path))
	for _, segment := range value.Path {
		path = append(path, identitysdk.RelationSegment{Direction: identitysdk.RelationDirection(strings.TrimSpace(segment.Direction)), Reference: strings.TrimSpace(segment.RelationFieldKey), TargetResource: identitysdk.ResourceType(strings.TrimSpace(segment.TargetObjectKey))})
	}
	return identitysdk.Predicate{Fact: fact, Path: path, Operator: operator, Value: policyValue}
}

func sdkActorClaim(key string, principal identitymodel.Principal) any {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "user_id", "subject_id", "id":
		return "$subject.id"
	case "org_id":
		return "$subject.org_id"
	case "org_scope_ids":
		return "$subject.org_scope_ids"
	case "reporting_scope_user_ids":
		return "$subject.reporting_scope_user_ids"
	case "support_org_scope_ids":
		// support_org_scope_ids is an Identity-owned authorization fact, not a
		// caller-supplied business claim. Freeze it into the subject-specific
		// bundle so an empty or invalid assignment remains fail-closed.
		return append([]string(nil), principal.SupportOrgScopeIDs...)
	case "business_profile_id":
		return "$context.business_profile_id"
	default:
		return "$context.claims." + strings.TrimSpace(key)
	}
}

func sdkFieldRules(values []identitymodel.ContextualFieldPolicyRule, principal identitymodel.Principal) []identitysdk.FieldRule {
	result := make([]identitysdk.FieldRule, 0, len(values))
	for _, value := range values {
		actions := make([]identitysdk.Action, 0, len(value.Actions))
		for _, action := range value.Actions {
			actions = append(actions, identitysdk.Action(strings.TrimSpace(action)))
		}
		var predicate *identitysdk.Predicate
		if value.Predicate != nil {
			converted := sdkPolicyPredicate(*value.Predicate, principal)
			predicate = &converted
		}
		var strategy *identitysdk.MaskStrategy
		if value.MaskStrategy != nil {
			strategy = &identitysdk.MaskStrategy{Type: identitysdk.MaskType(strings.TrimSpace(value.MaskStrategy.Type)), LastN: value.MaskStrategy.LastN}
		}
		result = append(result, identitysdk.FieldRule{Key: strings.TrimSpace(value.Key), Priority: value.Priority, Actions: actions, Effect: identitysdk.FieldEffect(strings.TrimSpace(value.Effect)), Predicate: predicate, MaskStrategy: strategy, AuditDenial: value.AuditDenial})
	}
	return result
}

func sdkScopePredicate(scope identitymodel.IdentityDataScope) identitysdk.Predicate {
	switch scope {
	case identitymodel.IdentityDataScopeAll:
		return identitysdk.Predicate{}
	case identitymodel.IdentityDataScopeOwner:
		return identitysdk.Predicate{Fact: "owner_user_id", Operator: identitysdk.OperatorEqual, Value: "$subject.id"}
	case identitymodel.IdentityDataScopeOrg:
		return identitysdk.Predicate{Fact: "owner_org_id", Operator: identitysdk.OperatorEqual, Value: "$subject.org_id"}
	case identitymodel.IdentityDataScopeOrgChild:
		return identitysdk.Predicate{Fact: "owner_org_id", Operator: identitysdk.OperatorIn, Value: "$subject.org_scope_ids"}
	case identitymodel.IdentityDataScopeTargetOrg:
		return identitysdk.Predicate{Fact: "owner_org_id", Operator: identitysdk.OperatorIn, Value: "$subject.support_org_scope_ids"}
	default:
		return identitysdk.Predicate{Fact: "__identity_scope_unsupported__", Operator: identitysdk.OperatorEqual, Value: true}
	}
}

func sdkAccessReason(value identitymodel.IdentityAccessReason) identitysdk.AccessReason {
	result := identitysdk.AccessReason{Code: value.Code, Effect: value.Effect, Layer: value.Layer, Subject: value.Subject, Details: value.Details}
	for _, child := range value.Children {
		result.Children = append(result.Children, sdkAccessReason(child))
	}
	for _, source := range value.Sources {
		result.Sources = append(result.Sources, identitysdk.GrantSource{Type: source.Type, Key: source.Key, RoleID: source.RoleID, RoleKey: source.RoleKey, PermissionSetKey: source.PermissionSetKey, PermissionSetGroup: source.PermissionSetGroup, AssignmentSource: source.AssignmentSource, BindingKey: source.BindingKey, ProfileID: source.ProfileID, ValidFrom: source.ValidFrom, ValidUntil: source.ValidUntil, ExpiresAt: source.ExpiresAt})
	}
	return result
}

func sdkMapString(value map[string]any, key string) string {
	text, _ := value[key].(string)
	return strings.TrimSpace(text)
}
func sdkMapBool(value map[string]any, key string) bool { result, _ := value[key].(bool); return result }
func sdkMapStrings(value map[string]any, key string) []string {
	if result, ok := value[key].([]string); ok {
		return append([]string(nil), result...)
	}
	return []string{}
}

var _ identitysdk.Binding = (*sdkBinding)(nil)
var _ identitysdk.Authentication = sdkAuthentication{}
var _ identitysdk.SessionTenantAuthentication = sdkAuthentication{}
var _ identitysdk.TokenVerifier = sdkTokenVerifier{}
var _ identitysdk.Authorization = sdkAuthorization{}
var _ identitysdk.PrincipalResolver = sdkPrincipalResolver{}
var _ identitysdk.Projection = sdkProjection{}
var _ identitysdk.ApplicationRegistry = sdkApplications{}
var _ identitysdk.PermissionRegistry = sdkPermissions{}
var _ identitysdk.CredentialManager = sdkCredentials{}

type sdkSystemClock struct{}

func (sdkSystemClock) Now() time.Time { return time.Now().UTC() }

func defaultString(value, fallback string) string {
	if value = strings.TrimSpace(value); value != "" {
		return value
	}
	return strings.TrimSpace(fallback)
}
