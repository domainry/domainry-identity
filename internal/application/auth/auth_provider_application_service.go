package auth

import (
	"context"
	"regexp"
	"strings"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/idempotency"
	"github.com/domainry/domainry-foundation/requestcontext"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	authdomain "github.com/domainry/domainry-identity/internal/domain/auth/service"
	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

var customAuthProviderKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)

type AuthProviderCredentialWriter interface {
	PublishAuthProviderCredential(context.Context, string, authmodel.AuthProviderCredentialUpsertRequest, identitymodel.Principal) (authmodel.AuthProviderCredential, bool, error)
}

type AuthProviderCredentialReader interface {
	ListAuthProviderCredentials(context.Context, string) ([]authmodel.AuthProviderCredential, error)
}

type AuthProviderApplicationService struct {
	baseResolver      *authdomain.AuthProviderDomainService
	credentials       AuthProviderCredentialWriter
	credentialReader  AuthProviderCredentialReader
	mutations         authrepository.AuthMutationRepository
	baseConfigs       []map[string]any
	defaultAutoCreate bool
}

func NewAuthProviderApplicationService(configs []map[string]any, defaultAutoCreate bool, credentials ...AuthProviderCredentialWriter) *AuthProviderApplicationService {
	baseConfigs := cloneAuthProviderConfigurations(configs)
	service := &AuthProviderApplicationService{
		baseResolver:      authdomain.NewAuthProviderDomainService(baseConfigs, defaultAutoCreate),
		baseConfigs:       baseConfigs,
		defaultAutoCreate: defaultAutoCreate,
	}
	if len(credentials) > 0 {
		service.credentials = credentials[0]
		service.credentialReader, _ = credentials[0].(AuthProviderCredentialReader)
		service.mutations, _ = credentials[0].(authrepository.AuthMutationRepository)
	}
	return service
}

func (s *AuthProviderApplicationService) ListPublic(ctx context.Context) ([]map[string]any, error) {
	return s.listPublic(ctx, false)
}

func (s *AuthProviderApplicationService) ListPublicEnterprise(ctx context.Context) ([]map[string]any, error) {
	return s.listPublic(ctx, true)
}

func (s *AuthProviderApplicationService) listPublic(ctx context.Context, enterprise bool) ([]map[string]any, error) {
	resolver, err := s.scopedResolver(ctx)
	if err != nil {
		return nil, err
	}
	values := resolver.ListSafe(ctx)
	out := make([]map[string]any, 0, len(values))
	for _, value := range values {
		enabled, _ := value["enabled"].(bool)
		providerType, _ := value["type"].(string)
		if !enabled || !publicLoginProviderType(providerType) {
			continue
		}
		if enterprise && !tenantFederationProvider(providerType, value["configured_from"]) {
			continue
		}
		item := map[string]any{
			"key": value["key"], "label": value["label"], "type": providerType, "enabled": true,
		}
		for _, key := range []string{"priority", "market", "markets", "channels"} {
			if projected, ok := value[key]; ok {
				item[key] = projected
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *AuthProviderApplicationService) TenantFederationEnabled(ctx context.Context, key string) (bool, error) {
	provider, found, err := s.ResolveEnabled(ctx, key)
	return found && tenantFederationProvider(provider.Type, provider.ConfiguredFrom), err
}

func tenantFederationProvider(providerType string, configuredFrom any) bool {
	return configuredFrom == "setup" && (providerType == "oidc" || providerType == "saml")
}

func (s *AuthProviderApplicationService) ListManagement(ctx context.Context, principal identitymodel.Principal) ([]map[string]any, error) {
	if err := authorizeAuthProviderManagement(principal, identitycontract.IdentityActionAuthProvidersManageList); err != nil {
		return nil, err
	}
	ctx = requestcontext.WithTenantID(ctx, principal.TenantID)
	resolver, err := s.scopedResolver(ctx)
	if err != nil {
		return nil, err
	}
	return resolver.ListSafe(ctx), nil
}

func (s *AuthProviderApplicationService) ResolveFind(ctx context.Context, key string) (authmodel.AuthProviderConfig, bool, error) {
	resolver, err := s.scopedResolver(ctx)
	if err != nil {
		return authmodel.AuthProviderConfig{}, false, err
	}
	value, found := resolver.Find(ctx, key)
	return value, found, nil
}

func (s *AuthProviderApplicationService) ResolveEnabled(ctx context.Context, key string) (authmodel.AuthProviderConfig, bool, error) {
	resolver, err := s.scopedResolver(ctx)
	if err != nil {
		return authmodel.AuthProviderConfig{}, false, err
	}
	value, found := resolver.Enabled(ctx, key)
	return value, found, nil
}

func (s *AuthProviderApplicationService) ResolveFirstByTypeAndPurpose(ctx context.Context, providerType, purpose string) (authmodel.AuthProviderConfig, bool, error) {
	resolver, err := s.scopedResolver(ctx)
	if err != nil {
		return authmodel.AuthProviderConfig{}, false, err
	}
	value, found := resolver.FirstByTypeAndPurpose(providerType, purpose)
	return value, found, nil
}

func (s *AuthProviderApplicationService) scopedResolver(ctx context.Context) (*authdomain.AuthProviderDomainService, error) {
	if s == nil {
		return nil, authProviderApplicationError(apperror.KindInternal, "auth.provider_configuration_unavailable")
	}
	if s.credentialReader == nil {
		return s.baseResolver, nil
	}
	tenantID := strings.TrimSpace(requestcontext.TenantID(ctx))
	if _, err := identitymodel.NewTenantCommandScope(tenantID); err != nil {
		return nil, &apperror.AppError{Kind: apperror.KindForbidden, Code: "backend.tenant_scope_required", Err: err}
	}
	credentials, err := s.credentialReader.ListAuthProviderCredentials(ctx, tenantID)
	if err != nil {
		return nil, &apperror.AppError{Kind: apperror.KindInternal, Code: "auth.provider_configuration_unavailable", Err: err}
	}
	configs := MergeTypedAuthProviderCredentials(s.baseConfigs, credentials)
	return authdomain.NewAuthProviderDomainService(configs, s.defaultAutoCreate), nil
}

func (s *AuthProviderApplicationService) AuthExternalLoginPolicy(ctx context.Context, config authmodel.AuthProviderConfig) authmodel.AuthExternalLoginPolicy {
	return s.baseResolver.AuthExternalLoginPolicy(ctx, config)
}

func authorizeAuthProviderManagement(principal identitymodel.Principal, permission string) error {
	if !principal.Known {
		return authProviderApplicationError(apperror.KindForbidden, "auth.token_required")
	}
	if _, err := identitymodel.NewTenantCommandScope(principal.TenantID); err != nil {
		return &apperror.AppError{Kind: apperror.KindForbidden, Code: "backend.tenant_scope_required", Err: err}
	}
	if !identitycontract.IdentityRoleHasPermissionKey(principal.Role, permission) {
		return authProviderApplicationError(apperror.KindForbidden, "auth.permission_denied")
	}
	return nil
}

func publicLoginProviderType(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "password", "oidc", "oauth2", "saml", "ldap", "otp", "code_exchange", "wechat_mini_program":
		return true
	default:
		return false
	}
}

func cloneAuthProviderConfigurations(values []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(values))
	for _, value := range values {
		item := make(map[string]any, len(value))
		for key, field := range value {
			item[key] = field
		}
		out = append(out, item)
	}
	return out
}

func (s *AuthProviderApplicationService) SaveSetup(ctx context.Context, provider, idempotencyKey string, request authmodel.AuthProviderCredentialUpsertRequest, principal identitymodel.Principal) (authmodel.AuthProviderConfig, bool, error) {
	if err := authorizeAuthProviderManagement(principal, identitycontract.IdentityActionAuthProvidersSetup); err != nil {
		return authmodel.AuthProviderConfig{}, false, err
	}
	if request.ExpectedRevision < 0 {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindBadRequest, "auth.provider_revision_invalid")
	}
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if idempotencyKey == "" {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindBadRequest, idempotency.ErrorCodeMissingKey)
	}
	if s.credentials == nil {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindInternal, "auth.provider_credential_writer_not_configured")
	}
	if s.mutations == nil {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindInternal, idempotency.ErrorCodeReceiptUnavailable)
	}
	ctx = requestcontext.WithTenantID(ctx, principal.TenantID)
	resolver, err := s.scopedResolver(ctx)
	if err != nil {
		return authmodel.AuthProviderConfig{}, false, err
	}
	config, ok := resolver.Find(ctx, provider)
	newProvider := false
	if !ok {
		provider = strings.ToLower(strings.TrimSpace(provider))
		providerType := strings.ToLower(strings.TrimSpace(request.Type))
		if !customAuthProviderKeyPattern.MatchString(provider) || (providerType != "oidc" && providerType != "oauth2" && providerType != "saml" && providerType != "ldap") {
			return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindNotFound, "auth.provider_unknown")
		}
		label := strings.TrimSpace(request.Label)
		if label == "" {
			label = provider
		}
		config = authmodel.AuthProviderConfig{Key: provider, Label: label, Type: providerType}
		if providerType == "oauth2" {
			config.Adapter = "generic_oauth2"
		}
		newProvider = true
	}
	if strings.TrimSpace(request.Type) == "" {
		request.Type = config.Type
	}
	if !newProvider && !sameAuthProviderType(config.Key, config.Type, request.Type, request.Adapter) {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindBadRequest, "auth.provider_type_change_not_allowed")
	}
	if strings.TrimSpace(request.Adapter) == "" {
		request.Adapter = config.Adapter
	}
	if strings.TrimSpace(request.RedirectURL) == "" {
		request.RedirectURL = config.RedirectURL
	}
	if strings.TrimSpace(request.Issuer) == "" {
		request.Issuer = config.Issuer
	}
	if strings.TrimSpace(request.AuthURL) == "" {
		request.AuthURL = config.AuthURL
	}
	if strings.TrimSpace(request.TokenURL) == "" {
		request.TokenURL = config.TokenURL
	}
	if strings.TrimSpace(request.UserInfoURL) == "" {
		request.UserInfoURL = config.UserInfoURL
	}
	if strings.TrimSpace(request.Scope) == "" {
		request.Scope = config.Scope
	}
	if strings.EqualFold(request.Type, "otp") {
		if request.AllowedPurposes == nil {
			request.AllowedPurposes = append([]string(nil), config.AllowedPurposes...)
		}
		allowedPurposes, err := authmodel.NormalizeAuthProviderAllowedPurposes(request.AllowedPurposes)
		if err != nil {
			return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindBadRequest, "auth.provider_allowed_purposes_invalid")
		}
		request.AllowedPurposes = allowedPurposes
	} else if request.AllowedPurposes != nil {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindBadRequest, "auth.provider_allowed_purposes_invalid")
	}
	if !configurableAuthProviderType(request.Type) {
		return authmodel.AuthProviderConfig{}, false, authProviderApplicationError(apperror.KindBadRequest, "auth.provider_type_not_supported")
	}
	return s.publishSetup(ctx, provider, idempotencyKey, request, principal, config)
}

func MergeTypedAuthProviderCredentials(configs []map[string]any, credentials []authmodel.AuthProviderCredential) []map[string]any {
	byKey := map[string]authmodel.AuthProviderCredential{}
	for _, value := range credentials {
		byKey[strings.ToLower(strings.TrimSpace(value.ProviderKey))] = value
	}
	out := make([]map[string]any, 0, len(configs)+len(credentials))
	seen := map[string]bool{}
	for _, raw := range configs {
		config := authmodel.AuthProviderConfigFromMap(raw)
		key := strings.ToLower(strings.TrimSpace(config.Key))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		if value, ok := byKey[key]; ok {
			authProviderApplyCredential(&config, value)
		}
		out = append(out, config.Map())
	}
	for _, value := range credentials {
		key := strings.ToLower(strings.TrimSpace(value.ProviderKey))
		providerType := strings.ToLower(strings.TrimSpace(value.Type))
		if key == "" || seen[key] || !restorableAuthProviderType(providerType) {
			continue
		}
		label := strings.TrimSpace(value.Label)
		if label == "" {
			label = key
		}
		config := authmodel.AuthProviderConfig{Key: key, Label: label, Type: providerType}
		authProviderApplyCredential(&config, value)
		out = append(out, config.Map())
		seen[key] = true
	}
	return out
}

func restorableAuthProviderType(providerType string) bool {
	switch strings.ToLower(strings.TrimSpace(providerType)) {
	case "oidc", "oauth2", "saml", "ldap", "otp", "code_exchange", "wechat_mini_program":
		return true
	default:
		return false
	}
}

func configurableAuthProviderType(providerType string) bool {
	switch strings.ToLower(strings.TrimSpace(providerType)) {
	case "oidc", "oauth2", "saml", "ldap", "otp", "code_exchange", "wechat_mini_program":
		return true
	default:
		return false
	}
}

func sameAuthProviderType(providerKey, current, requested, adapter string) bool {
	providerKey = strings.ToLower(strings.TrimSpace(providerKey))
	current = strings.ToLower(strings.TrimSpace(current))
	requested = strings.ToLower(strings.TrimSpace(requested))
	adapter = strings.ToLower(strings.TrimSpace(adapter))
	return current == requested || current == "wechat_mini_program" && requested == "code_exchange" || providerKey == "line" && current == "oidc" && requested == "code_exchange" && adapter == "line_liff"
}

func authProviderApplyCredential(config *authmodel.AuthProviderConfig, value authmodel.AuthProviderCredential) {
	if value.Type != "" {
		config.Type = value.Type
	}
	if value.Adapter != "" {
		config.Adapter = value.Adapter
	}
	if value.Label != "" {
		config.Label = strings.TrimSpace(value.Label)
	}
	for target, candidate := range map[*string]string{
		&config.Issuer: value.Issuer, &config.AuthURL: value.AuthURL, &config.TokenURL: value.TokenURL,
		&config.UserInfoURL: value.UserInfoURL, &config.Scope: value.Scope,
	} {
		if strings.TrimSpace(candidate) != "" {
			*target = strings.TrimSpace(candidate)
		}
	}
	if strings.EqualFold(config.Type, "ldap") {
		config.LDAPURL, config.LDAPStartTLS, config.LDAPBindDN = strings.TrimSpace(value.LDAPURL), value.LDAPStartTLS, strings.TrimSpace(value.LDAPBindDN)
		config.LDAPUsersDN, config.LDAPUserSearchFilter = strings.TrimSpace(value.LDAPUsersDN), strings.TrimSpace(value.LDAPUserSearchFilter)
		config.LDAPUsernameAttribute, config.LDAPUUIDAttribute = strings.TrimSpace(value.LDAPUsernameAttribute), strings.TrimSpace(value.LDAPUUIDAttribute)
		config.LDAPEmailAttribute = strings.TrimSpace(value.LDAPEmailAttribute)
		config.LDAPFirstNameAttribute, config.LDAPLastNameAttribute = strings.TrimSpace(value.LDAPFirstNameAttribute), strings.TrimSpace(value.LDAPLastNameAttribute)
		config.ClientSecret, config.VerificationKey = value.ClientSecret, value.VerificationKey
		config.ClientSecretConfigured = value.ClientSecret != ""
		config.VerificationKeyConfigured = value.VerificationKey != ""
		config.Enabled = config.LDAPURL != "" && config.LDAPBindDN != "" && config.ClientSecretConfigured && config.LDAPUsersDN != "" && config.LDAPUserSearchFilter != "" && config.LDAPUsernameAttribute != "" && config.LDAPUUIDAttribute != "" && config.LDAPEmailAttribute != ""
	} else if strings.EqualFold(config.Type, "otp") {
		config.OTPProvider, config.ConnectionKey = strings.TrimSpace(value.OTPProvider), strings.TrimSpace(value.ConnectionKey)
		config.AllowedPurposes = append([]string(nil), value.AllowedPurposes...)
		config.Enabled = config.OTPProvider == "mock" || config.OTPProvider != "" && config.ConnectionKey != ""
	} else if strings.EqualFold(config.Type, "code_exchange") || strings.EqualFold(config.Type, "wechat_mini_program") {
		config.ClientID, config.ClientSecret, config.VerificationKey = value.ClientID, value.ClientSecret, value.VerificationKey
		config.ClientSecretConfigured = value.ClientSecret != ""
		config.VerificationKeyConfigured = value.VerificationKey != ""
		config.Enabled = config.ClientID != "" && (strings.EqualFold(config.Adapter, "line_liff") || config.ClientSecretConfigured) && (!strings.EqualFold(config.Adapter, "alipay_mini_program") || config.VerificationKeyConfigured)
	} else {
		config.ClientID, config.ClientSecret, config.RedirectURL = value.ClientID, value.ClientSecret, value.RedirectURL
		config.ClientSecretConfigured = value.ClientSecret != ""
		config.Enabled = config.ClientID != "" && config.ClientSecretConfigured && config.RedirectURL != ""
		if strings.EqualFold(config.Type, "oidc") && !strings.EqualFold(config.Key, "feishu") && !strings.EqualFold(config.Key, "lark") {
			config.Enabled = config.Enabled && config.Issuer != "" && config.AuthURL != ""
		}
		if strings.EqualFold(config.Type, "oauth2") {
			config.Enabled = config.Enabled && config.Adapter != "" && config.AuthURL != "" && config.TokenURL != "" && config.UserInfoURL != ""
		}
		if strings.EqualFold(config.Type, "saml") {
			config.Enabled = config.Enabled && config.AuthURL != ""
		}
	}
	config.AutoCreateUsers, config.AutoCreateConfigured, config.DefaultRoleKey = value.AutoCreateUsers, true, value.DefaultRoleKey
	config.RoleMappings = make([]authmodel.AuthExternalRoleMapping, 0, len(value.RoleMappings))
	for _, mapping := range value.RoleMappings {
		config.RoleMappings = append(config.RoleMappings, authmodel.AuthExternalRoleMapping{Claim: mapping.Claim, Match: mapping.Match, RoleKey: mapping.RoleKey})
	}
	config.ConfiguredFrom, config.Revision, config.UpdatedAt = "setup", value.Revision, value.UpdatedAt
}

func authProviderApplicationError(kind apperror.ErrorKind, code string) error {
	return &apperror.AppError{Kind: kind, Code: code}
}
