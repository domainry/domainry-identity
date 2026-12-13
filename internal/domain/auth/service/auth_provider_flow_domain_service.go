package service

import authprojection "github.com/domainry/domainry-identity/internal/domain/auth/projection"

import authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/requestcontext"
	authcontract "github.com/domainry/domainry-identity/internal/domain/auth/contract"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

// AuthProviderFlowDomainService coordinates provider authorization flows.
type AuthProviderFlowDomainService struct {
	auth      *AuthDomainService
	providers AuthProviderResolver
	writeback authcontract.AuthProviderExternalIdentityWriteback
	delivery  authcontract.AuthSecurityChallengeDelivery
}

type AuthProviderResolver interface {
	ResolveFind(context.Context, string) (authmodel.AuthProviderConfig, bool, error)
	ResolveEnabled(context.Context, string) (authmodel.AuthProviderConfig, bool, error)
	ResolveFirstByTypeAndPurpose(context.Context, string, string) (authmodel.AuthProviderConfig, bool, error)
	AuthExternalLoginPolicy(context.Context, authmodel.AuthProviderConfig) authmodel.AuthExternalLoginPolicy
}

func (s *AuthProviderFlowDomainService) UseSecurityChallengeDelivery(delivery authcontract.AuthSecurityChallengeDelivery) {
	s.delivery = delivery
}

func NewAuthProviderFlowDomainService(auth *AuthDomainService, providers AuthProviderResolver, writebacks ...authcontract.AuthProviderExternalIdentityWriteback) *AuthProviderFlowDomainService {
	service := &AuthProviderFlowDomainService{auth: auth, providers: providers}
	if len(writebacks) > 0 {
		service.writeback = writebacks[0]
	}
	return service
}
func (s *AuthProviderFlowDomainService) Start(ctx context.Context, tenantID, provider, method, phone string) (authprojection.AuthProviderStartResponse, error) {
	return s.StartForApplication(ctx, tenantID, provider, method, phone, "", "")
}

func (s *AuthProviderFlowDomainService) StartForApplication(ctx context.Context, tenantID, provider, method, phone, applicationKey, returnURL string) (authprojection.AuthProviderStartResponse, error) {
	config, ok, err := s.providers.ResolveEnabled(requestcontext.WithTenantID(ctx, tenantID), provider)
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	if !ok {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.provider_not_configured")
	}
	switch strings.ToLower(config.Type) {
	case "otp":
		if !config.SupportsChallengePurpose(authmodel.AuthChallengePurposeLogin) {
			return authprojection.AuthProviderStartResponse{}, forbidden("auth.provider_purpose_not_enabled")
		}
		if strings.ToUpper(method) != "POST" {
			return authprojection.AuthProviderStartResponse{}, badRequest("auth.provider_start_requires_post")
		}
		result, err := s.auth.BeginOTPChallenge(ctx, tenantID, provider, phone, applicationKey, authmodel.AuthChallengePurposeLogin, "", nil)
		if err != nil {
			return authprojection.AuthProviderStartResponse{}, err
		}
		return s.deliverOTPChallenge(ctx, tenantID, config, phone, result)
	case "saml":
		return s.auth.BeginSAMLLoginForApplication(ctx, tenantID, provider, config.AuthURL, config.ClientID, config.RedirectURL, applicationKey, returnURL)
	case "oidc":
		return s.auth.BeginProviderLoginForApplication(ctx, tenantID, provider, config.AuthURL, config.ClientID, config.RedirectURL, providerAuthorizationScope(config), applicationKey, returnURL)
	case "oauth2":
		result, err := s.auth.BeginProviderLoginForApplication(ctx, tenantID, provider, config.AuthURL, config.ClientID, config.RedirectURL, config.Scope, applicationKey, returnURL)
		if err == nil {
			result.AuthURL = adaptOAuth2ProviderAuthURL(result.AuthURL, config)
		}
		return result, err
	default:
		return authprojection.AuthProviderStartResponse{}, badRequest("auth.provider_start_not_supported")
	}
}

func (s *AuthProviderFlowDomainService) StartExternalAccountLinkForApplication(ctx context.Context, tenantID, userID, provider, applicationKey, returnURL string) (authprojection.AuthProviderStartResponse, error) {
	if strings.TrimSpace(userID) == "" {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.token_required")
	}
	if strings.TrimSpace(returnURL) == "" {
		return authprojection.AuthProviderStartResponse{}, badRequest("auth.external_account_link_return_url_required")
	}
	config, ok, err := s.providers.ResolveEnabled(requestcontext.WithTenantID(ctx, tenantID), provider)
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	if !ok {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.provider_not_configured")
	}
	if !strings.EqualFold(config.Type, "oidc") {
		return authprojection.AuthProviderStartResponse{}, badRequest("auth.external_account_link_not_supported")
	}
	user, found, err := s.auth.identity.UserByID(ctx, strings.TrimSpace(userID))
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	if !found || user.Status != identitymodel.IdentityStatusActive {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.user_disabled")
	}
	return s.auth.BeginProviderLinkForApplication(ctx, tenantID, user.UserID, provider, config.AuthURL, config.ClientID, config.RedirectURL, providerAuthorizationScope(config), applicationKey, returnURL)
}

func providerAuthorizationScope(config authmodel.AuthProviderConfig) string {
	if strings.EqualFold(config.Key, "feishu") || strings.EqualFold(config.Key, "lark") {
		// Feishu/Lark browser login is OAuth 2.0, not OpenID Connect. Sending the
		// OIDC pseudo-scope "openid" makes the provider reject the request (20043),
		// but real Feishu user scopes (for example the verified enterprise email
		// field) must still be forwarded to the authorization endpoint.
		scopes := make([]string, 0, len(strings.Fields(config.Scope)))
		for _, scope := range strings.Fields(config.Scope) {
			if !strings.EqualFold(scope, "openid") {
				scopes = append(scopes, scope)
			}
		}
		return strings.Join(scopes, " ")
	}
	return config.Scope
}

func (s *AuthProviderFlowDomainService) LoginWithPasswordOutcome(ctx context.Context, tenantID, login, password, applicationKey string) (authmodel.AuthenticationOutcome, error) {
	policy, err := s.tenantLoginPolicy(ctx, tenantID)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	if !policy.LocalPasswordEnabled {
		return authmodel.AuthenticationOutcome{}, forbidden("auth.password_login_disabled")
	}
	user, err := s.auth.AuthenticatePassword(ctx, tenantID, login, password)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	totp, err := s.auth.totpState(ctx, tenantID, user.UserID)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	if totp.Enabled && policy.RequireMFAWhenEnrolled {
		result, err := s.auth.beginTOTPChallenge(ctx, tenantID, user.UserID, applicationKey, authmodel.AuthChallengePurposeLoginMFA, totp.Generation, []string{"pwd"})
		if err != nil {
			return authmodel.AuthenticationOutcome{}, err
		}
		challenge := authProviderChallengeFromProjection(result)
		return authmodel.AuthenticationOutcome{Status: authmodel.AuthenticationStatusChallengeRequired, Challenge: &challenge}, nil
	}
	repository, mfaAvailable := s.auth.identityStore.(authrepository.AuthMFARepository)
	if !mfaAvailable {
		return s.authenticatedUserOutcome(ctx, tenantID, user, applicationKey, passwordAuthenticationContext())
	}
	factors, err := repository.ListIdentityMFAFactors(ctx, tenantID, user.UserID)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	active := make([]identitymodel.IdentityMFAFactor, 0, len(factors))
	for _, factor := range factors {
		if strings.EqualFold(strings.TrimSpace(factor.Status), "active") && strings.TrimSpace(factor.VerifiedAt) != "" {
			active = append(active, factor)
		}
	}
	if len(active) == 0 {
		return s.authenticatedUserOutcome(ctx, tenantID, user, applicationKey, passwordAuthenticationContext())
	}
	config, required, available, err := s.verifiedOTPProviderForPurpose(requestcontext.WithTenantID(ctx, tenantID), active, authmodel.AuthChallengePurposeLoginMFA)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	if !required {
		return s.authenticatedUserOutcome(ctx, tenantID, user, applicationKey, passwordAuthenticationContext())
	}
	if totp.Enabled {
		result, err := s.auth.beginTOTPChallenge(ctx, tenantID, user.UserID, applicationKey, authmodel.AuthChallengePurposeLoginMFA, totp.Generation, []string{"pwd"})
		if err != nil {
			return authmodel.AuthenticationOutcome{}, err
		}
		challenge := authProviderChallengeFromProjection(result)
		return authmodel.AuthenticationOutcome{Status: authmodel.AuthenticationStatusChallengeRequired, Challenge: &challenge}, nil
	}
	if !available || strings.TrimSpace(user.Phone) == "" {
		return authmodel.AuthenticationOutcome{}, forbidden("auth.mfa_factor_unavailable")
	}
	result, err := s.auth.BeginOTPChallenge(ctx, tenantID, config.Key, user.Phone, applicationKey, authmodel.AuthChallengePurposeLoginMFA, user.UserID, []string{"pwd"})
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	result, err = s.deliverOTPChallenge(ctx, tenantID, config, user.Phone, result)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	challenge := authProviderChallengeFromProjection(result)
	return authmodel.AuthenticationOutcome{Status: authmodel.AuthenticationStatusChallengeRequired, Challenge: &challenge}, nil
}

func (s *AuthProviderFlowDomainService) tenantLoginPolicy(ctx context.Context, tenantID string) (authmodel.AuthTenantLoginPolicy, error) {
	repository, ok := s.auth.identityStore.(authrepository.AuthTenantLoginPolicyRepository)
	if !ok {
		return authmodel.AuthTenantLoginPolicy{}, internalError("load tenant login policy", errors.New("tenant login policy repository is unavailable"))
	}
	policy, found, err := repository.GetAuthTenantLoginPolicy(ctx, tenantID)
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, internalError("load tenant login policy", err)
	}
	if !found {
		return authmodel.DefaultAuthTenantLoginPolicy(strings.TrimSpace(tenantID)), nil
	}
	return policy, nil
}

func (s *AuthProviderFlowDomainService) VerifyOTPOutcome(ctx context.Context, tenantID, provider, state, code string) (authmodel.AuthenticationOutcome, error) {
	if provider == authmodel.TOTPProvider {
		_, challenge, err := s.auth.consumeOTPChallenge(ctx, tenantID, provider, state, code, []string{authmodel.AuthChallengePurposeLoginMFA}, "")
		if err != nil {
			return authmodel.AuthenticationOutcome{}, err
		}
		user, found, err := s.auth.identity.UserByID(requestcontext.WithTenantID(ctx, tenantID), challenge.UserID)
		if err != nil {
			return authmodel.AuthenticationOutcome{}, err
		}
		if !found || user.Status != identitymodel.IdentityStatusActive {
			return authmodel.AuthenticationOutcome{}, forbidden("auth.user_disabled")
		}
		return s.authenticatedUserOutcome(ctx, tenantID, user, challenge.ApplicationKey, authmodel.AuthenticationContext{Methods: []string{"pwd", "otp", "totp"}, AssuranceLevel: "urn:domainry:acr:2"})
	}
	config, ok, err := s.providers.ResolveEnabled(requestcontext.WithTenantID(ctx, tenantID), provider)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	if !ok {
		return authmodel.AuthenticationOutcome{}, forbidden("auth.provider_not_configured")
	}
	if config.Type != "otp" {
		return authmodel.AuthenticationOutcome{}, badRequest("auth.provider_verify_not_supported")
	}
	assertion, challenge, err := s.auth.consumeOTPChallenge(ctx, tenantID, provider, state, code, []string{authmodel.AuthChallengePurposeLogin, authmodel.AuthChallengePurposeLoginMFA}, "")
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	switch challenge.Purpose {
	case authmodel.AuthChallengePurposeLoginMFA:
		user, found, loadErr := s.auth.identity.UserByID(ctx, challenge.UserID)
		if loadErr != nil {
			return authmodel.AuthenticationOutcome{}, loadErr
		}
		if !found || user.Status != identitymodel.IdentityStatusActive {
			return authmodel.AuthenticationOutcome{}, forbidden("auth.user_disabled")
		}
		methods := append(append([]string(nil), challenge.AuthenticationMethods...), "otp")
		return s.authenticatedUserOutcome(ctx, tenantID, user, challenge.ApplicationKey, authmodel.AuthenticationContext{Methods: methods, AssuranceLevel: "urn:domainry:acr:2"})
	case authmodel.AuthChallengePurposeLogin:
		session, loginErr := s.auth.ExternalLoginWithPolicyForApplicationAndAuthentication(ctx, tenantID, assertion, s.providers.AuthExternalLoginPolicy(ctx, config), challenge.ApplicationKey, authmodel.AuthenticationContext{Methods: []string{"otp"}, AssuranceLevel: "urn:domainry:acr:1"})
		return authenticatedOutcome(session), loginErr
	default:
		return authmodel.AuthenticationOutcome{}, forbidden("auth.provider_state_invalid")
	}
}

func (s *AuthProviderFlowDomainService) authenticatedUserOutcome(ctx context.Context, tenantID string, user identitymodel.IdentityUser, applicationKey string, authentication authmodel.AuthenticationContext) (authmodel.AuthenticationOutcome, error) {
	memberships, ok := s.auth.identityStore.(authrepository.AuthTenantMembershipRepository)
	if !ok {
		session, err := s.auth.issueSessionForAudienceWithAuthentication(ctx, tenantID, user, applicationKey, authentication)
		return authenticatedOutcome(session), err
	}
	subjectID, found, err := memberships.ActiveIdentitySubjectForUser(ctx, tenantID, user.UserID)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	if !found {
		return authmodel.AuthenticationOutcome{}, forbidden("identity.tenant_membership_unavailable")
	}
	active, err := memberships.ListActiveIdentityTenantMemberships(ctx, subjectID)
	if err != nil {
		return authmodel.AuthenticationOutcome{}, err
	}
	if len(active) > 1 {
		selection, selectionErr := s.auth.IssueTenantSelectionCredential(ctx, subjectID, applicationKey, authentication)
		if selectionErr == nil {
			return authmodel.AuthenticationOutcome{Status: authmodel.AuthenticationStatusTenantSelectionRequired, TenantSelection: &selection}, nil
		}
		if apperror.CodeOf(selectionErr) != "identity.tenant_selection_not_required" {
			return authmodel.AuthenticationOutcome{}, selectionErr
		}
	}
	session, err := s.auth.issueSessionForAudienceWithAuthentication(ctx, tenantID, user, applicationKey, authentication)
	return authenticatedOutcome(session), err
}

func (s *AuthProviderFlowDomainService) BeginActionAssurance(ctx context.Context, tenantID, userID string) (authprojection.AuthProviderStartResponse, error) {
	user, found, err := s.auth.identity.UserByID(requestcontext.WithTenantID(ctx, tenantID), strings.TrimSpace(userID))
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	if !found || user.Status != identitymodel.IdentityStatusActive {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.user_disabled")
	}
	totp, err := s.auth.totpState(ctx, tenantID, user.UserID)
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	if totp.Enabled {
		return s.auth.beginTOTPChallenge(ctx, tenantID, user.UserID, "", authmodel.AuthChallengePurposeAction, totp.Generation, nil)
	}
	if strings.TrimSpace(user.Phone) == "" {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.mfa_factor_unavailable")
	}
	repository, ok := s.auth.identityStore.(authrepository.AuthMFARepository)
	if !ok {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.mfa_factor_unavailable")
	}
	factors, err := repository.ListIdentityMFAFactors(ctx, tenantID, user.UserID)
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	config, required, available, err := s.verifiedOTPProviderForPurpose(requestcontext.WithTenantID(ctx, tenantID), factors, authmodel.AuthChallengePurposeAction)
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	if !required || !available {
		return authprojection.AuthProviderStartResponse{}, forbidden("auth.mfa_factor_unavailable")
	}
	result, err := s.auth.BeginOTPChallenge(ctx, tenantID, config.Key, user.Phone, "", authmodel.AuthChallengePurposeAction, user.UserID, nil)
	if err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	return s.deliverOTPChallenge(ctx, tenantID, config, user.Phone, result)
}

func (s *AuthProviderFlowDomainService) verifiedOTPProviderForPurpose(ctx context.Context, factors []identitymodel.IdentityMFAFactor, purpose string) (authmodel.AuthProviderConfig, bool, bool, error) {
	unboundEligible := false
	for _, factor := range factors {
		factorType := strings.ToLower(strings.TrimSpace(factor.Type))
		if !strings.EqualFold(strings.TrimSpace(factor.Status), "active") || strings.TrimSpace(factor.VerifiedAt) == "" || factorType != "otp" && factorType != "sms" && factorType != "external" {
			continue
		}
		providerKey := strings.TrimSpace(factor.Provider)
		if providerKey == "" {
			unboundEligible = true
			continue
		}
		candidate, configured, err := s.providers.ResolveFind(ctx, providerKey)
		if err != nil {
			return authmodel.AuthProviderConfig{}, false, false, err
		}
		if !configured || !strings.EqualFold(candidate.Type, "otp") {
			unboundEligible = true
			continue
		}
		if !candidate.SupportsChallengePurpose(purpose) {
			continue
		}
		if candidate.Enabled {
			return candidate, true, true, nil
		}
		return authmodel.AuthProviderConfig{}, true, false, nil
	}
	if unboundEligible {
		candidate, configured, err := s.providers.ResolveFirstByTypeAndPurpose(ctx, "otp", purpose)
		if err != nil {
			return authmodel.AuthProviderConfig{}, false, false, err
		}
		if configured {
			return candidate, true, candidate.Enabled, nil
		}
	}
	return authmodel.AuthProviderConfig{}, false, false, nil
}

func (s *AuthProviderFlowDomainService) VerifyActionAssurance(ctx context.Context, tenantID, userID, provider, state, code string) (authmodel.AuthActionAssuranceReceipt, error) {
	if provider == authmodel.TOTPProvider {
		_, challenge, err := s.auth.consumeOTPChallenge(ctx, tenantID, provider, state, code, []string{authmodel.AuthChallengePurposeAction}, strings.TrimSpace(userID))
		if err != nil {
			return authmodel.AuthActionAssuranceReceipt{}, err
		}
		return s.auth.IssueActionAssuranceReceipt(ctx, challenge)
	}
	config, ok, err := s.providers.ResolveEnabled(requestcontext.WithTenantID(ctx, tenantID), provider)
	if err != nil {
		return authmodel.AuthActionAssuranceReceipt{}, err
	}
	if !ok || !strings.EqualFold(config.Type, "otp") {
		return authmodel.AuthActionAssuranceReceipt{}, forbidden("auth.provider_not_configured")
	}
	_, challenge, err := s.auth.consumeOTPChallenge(ctx, tenantID, provider, state, code, []string{authmodel.AuthChallengePurposeAction}, strings.TrimSpace(userID))
	if err != nil {
		return authmodel.AuthActionAssuranceReceipt{}, err
	}
	if challenge.Purpose != authmodel.AuthChallengePurposeAction || challenge.UserID != strings.TrimSpace(userID) {
		return authmodel.AuthActionAssuranceReceipt{}, forbidden("auth.action_assurance_challenge_invalid")
	}
	return s.auth.IssueActionAssuranceReceipt(ctx, challenge)
}

func (s *AuthProviderFlowDomainService) deliverOTPChallenge(ctx context.Context, tenantID string, config authmodel.AuthProviderConfig, phone string, result authprojection.AuthProviderStartResponse) (authprojection.AuthProviderStartResponse, error) {
	if strings.EqualFold(strings.TrimSpace(config.OTPProvider), "mock") {
		if err := s.auth.UpdateOTPChallengeDelivery(ctx, tenantID, config.Key, result.State, authmodel.AuthChallengeStatusActive, "mock", ""); err != nil {
			return authprojection.AuthProviderStartResponse{}, err
		}
		result.Status = authmodel.AuthChallengeStatusActive
		return result, nil
	}
	if s.delivery == nil || strings.TrimSpace(config.ConnectionKey) == "" {
		if err := s.auth.UpdateOTPChallengeDelivery(ctx, tenantID, config.Key, result.State, authmodel.AuthChallengeStatusFailed, "", "delivery unavailable"); err != nil {
			return authprojection.AuthProviderStartResponse{}, apperror.New(apperror.KindInternal, "auth.otp_delivery_state_update_failed", err, nil)
		}
		return authprojection.AuthProviderStartResponse{}, &apperror.AppError{Kind: apperror.KindUnavailable, Code: "auth.otp_delivery_unavailable"}
	}
	receipt, err := s.delivery.DeliverSecurityChallenge(ctx, authcontract.AuthSecurityChallengeDeliveryRequest{
		ChallengeID: result.State, TenantID: tenantID, ConnectionKey: config.ConnectionKey, Channel: config.OTPProvider,
		Destination: phone, MaskedDestination: result.MaskedDestination, Message: "Your Domainry verification code is " + result.Code + ". It expires in 10 minutes.", ExpiresAt: result.ExpiresAt,
	})
	if err != nil {
		// Provider errors are untrusted and may echo request fields. Persist only a
		// stable non-sensitive reason; the returned error still carries operational
		// detail for request-scoped logging at the owning boundary.
		if updateErr := s.auth.UpdateOTPChallengeDelivery(ctx, tenantID, config.Key, result.State, authmodel.AuthChallengeStatusFailed, receipt.ResponseRef, "delivery failed"); updateErr != nil {
			return authprojection.AuthProviderStartResponse{}, apperror.New(apperror.KindInternal, "auth.otp_delivery_state_update_failed", updateErr, nil)
		}
		return authprojection.AuthProviderStartResponse{}, &apperror.AppError{Kind: apperror.KindUnavailable, Code: "auth.otp_delivery_failed"}
	}
	if err := s.auth.UpdateOTPChallengeDelivery(ctx, tenantID, config.Key, result.State, authmodel.AuthChallengeStatusActive, receipt.ResponseRef, ""); err != nil {
		return authprojection.AuthProviderStartResponse{}, err
	}
	result.Status, result.Code = authmodel.AuthChallengeStatusActive, ""
	return result, nil
}

func authenticatedOutcome(session authmodel.AuthSession) authmodel.AuthenticationOutcome {
	if strings.TrimSpace(session.AccessToken) == "" {
		return authmodel.AuthenticationOutcome{}
	}
	copy := session
	return authmodel.AuthenticationOutcome{Status: authmodel.AuthenticationStatusAuthenticated, Session: &copy}
}

func authProviderChallengeFromProjection(value authprojection.AuthProviderStartResponse) authmodel.AuthProviderChallenge {
	return authmodel.AuthProviderChallenge{Provider: value.Provider, State: value.State, Type: value.Type, Purpose: value.Purpose, Status: value.Status, MaskedDestination: value.MaskedDestination, RetryAt: value.RetryAt, ExpiresAt: value.ExpiresAt}
}

func adaptOAuth2ProviderAuthURL(raw string, config authmodel.AuthProviderConfig) string {
	adapter := strings.ToLower(strings.TrimSpace(config.Adapter))
	if adapter != "wechat_web" && adapter != "wecom" {
		return raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	query := parsed.Query()
	query.Set("appid", strings.TrimSpace(config.ClientID))
	query.Del("client_id")
	query.Del("nonce")
	query.Del("code_challenge")
	query.Del("code_challenge_method")
	parsed.RawQuery = query.Encode()
	parsed.Fragment = "wechat_redirect"
	return parsed.String()
}
func (s *AuthProviderFlowDomainService) VerifyOTP(ctx context.Context, tenantID, provider, state, code string) (authmodel.AuthSession, error) {
	outcome, err := s.VerifyOTPOutcome(ctx, tenantID, provider, state, code)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if outcome.Session == nil {
		return authmodel.AuthSession{}, forbidden("auth.provider_state_invalid")
	}
	return *outcome.Session, nil
}
func (s *AuthProviderFlowDomainService) ExchangeCode(ctx context.Context, tenantID, provider, code, applicationKey string, adapter authcontract.AuthProviderCodeExchangeAdapter) (authmodel.AuthSession, error) {
	config, ok, err := s.providers.ResolveEnabled(requestcontext.WithTenantID(ctx, tenantID), provider)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !ok {
		return authmodel.AuthSession{}, forbidden("auth.provider_not_configured")
	}
	if !strings.EqualFold(config.Type, "code_exchange") && !strings.EqualFold(config.Type, "wechat_mini_program") {
		return authmodel.AuthSession{}, badRequest("auth.provider_exchange_not_supported")
	}
	if strings.TrimSpace(code) == "" {
		return authmodel.AuthSession{}, badRequest("auth.provider_code_required")
	}
	assertion, err := adapter.ExchangeCode(ctx, provider, config, code)
	if err != nil {
		return authmodel.AuthSession{}, &apperror.AppError{Kind: apperror.KindUnavailable, Code: "auth.provider_code_exchange_failed", Err: err}
	}
	return s.CompleteCallbackForApplication(ctx, tenantID, config, assertion, applicationKey)
}

func (s *AuthProviderFlowDomainService) LoginWithProviderPassword(ctx context.Context, tenantID, provider, login, password, applicationKey string, adapter authcontract.AuthProviderPasswordAdapter) (authmodel.AuthSession, error) {
	config, ok, err := s.providers.ResolveEnabled(requestcontext.WithTenantID(ctx, tenantID), provider)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !ok {
		return authmodel.AuthSession{}, forbidden("auth.provider_not_configured")
	}
	if !strings.EqualFold(config.Type, "ldap") {
		return authmodel.AuthSession{}, badRequest("auth.provider_password_login_not_supported")
	}
	if adapter == nil {
		return authmodel.AuthSession{}, &apperror.AppError{Kind: apperror.KindUnavailable, Code: "auth.provider_password_login_unavailable"}
	}
	if strings.TrimSpace(login) == "" || password == "" {
		return authmodel.AuthSession{}, forbidden("auth.invalid_credentials")
	}
	assertion, err := adapter.Authenticate(ctx, config.Key, config, login, password)
	if err != nil {
		if errors.Is(err, authcontract.ErrAuthProviderInvalidCredentials) {
			return authmodel.AuthSession{}, forbidden("auth.invalid_credentials")
		}
		return authmodel.AuthSession{}, &apperror.AppError{Kind: apperror.KindUnavailable, Code: "auth.provider_password_login_failed", Err: err}
	}
	if normalizeProvider(assertion.Provider) != normalizeProvider(config.Key) || !assertion.ProviderSubjectVerified {
		return authmodel.AuthSession{}, forbidden("auth.invalid_credentials")
	}
	return s.completeProviderLoginForApplication(ctx, tenantID, config, assertion, applicationKey, authmodel.AuthenticationContext{
		Methods: []string{"ldap"}, AssuranceLevel: "urn:domainry:acr:1",
	})
}
func (s *AuthProviderFlowDomainService) ConsumeCallbackChallenge(ctx context.Context, tenantID, provider, state string) (authmodel.AuthProviderConfig, authmodel.AuthProviderChallenge, error) {
	config, ok, err := s.providers.ResolveEnabled(requestcontext.WithTenantID(ctx, tenantID), provider)
	if err != nil {
		return authmodel.AuthProviderConfig{}, authmodel.AuthProviderChallenge{}, err
	}
	if !ok {
		return authmodel.AuthProviderConfig{}, authmodel.AuthProviderChallenge{}, forbidden("auth.provider_not_configured")
	}
	if config.Type != "oidc" && config.Type != "oauth2" && config.Type != "saml" {
		return authmodel.AuthProviderConfig{}, authmodel.AuthProviderChallenge{}, badRequest("auth.provider_callback_not_supported")
	}
	challenge, err := s.auth.ConsumeProviderChallenge(ctx, tenantID, provider, state)
	if err == nil {
		if strings.TrimSpace(challenge.RedirectURL) != strings.TrimSpace(config.RedirectURL) {
			return authmodel.AuthProviderConfig{}, authmodel.AuthProviderChallenge{}, forbidden("auth.provider_state_invalid")
		}
	}
	return config, challenge, err
}
func (s *AuthProviderFlowDomainService) CompleteCallback(ctx context.Context, tenantID string, config authmodel.AuthProviderConfig, assertion authmodel.AuthExternalIdentityAssertion) (authmodel.AuthSession, error) {
	return s.CompleteCallbackForApplication(ctx, tenantID, config, assertion, "")
}

func (s *AuthProviderFlowDomainService) CompleteCallbackForApplication(ctx context.Context, tenantID string, config authmodel.AuthProviderConfig, assertion authmodel.AuthExternalIdentityAssertion, applicationKey string) (authmodel.AuthSession, error) {
	return s.completeProviderLoginForApplication(ctx, tenantID, config, assertion, applicationKey, authmodel.AuthenticationContext{Methods: []string{"federated"}, AssuranceLevel: "urn:domainry:acr:1"})
}

func (s *AuthProviderFlowDomainService) completeProviderLoginForApplication(ctx context.Context, tenantID string, config authmodel.AuthProviderConfig, assertion authmodel.AuthExternalIdentityAssertion, applicationKey string, authentication authmodel.AuthenticationContext) (authmodel.AuthSession, error) {
	result, err := s.auth.ExternalLoginWithPolicyForApplicationAndAuthentication(ctx, tenantID, assertion, s.providers.AuthExternalLoginPolicy(ctx, config), applicationKey, authentication)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if s.writeback != nil {
		if err := s.writeback.WriteAuthProviderExternalIdentity(ctx, assertion, result); err != nil {
			return authmodel.AuthSession{}, err
		}
	}
	return result, nil
}
func (s *AuthProviderFlowDomainService) ExchangeAndCompleteCallback(ctx context.Context, tenantID, provider, state string, input authmodel.AuthProviderCallbackInput, adapter authcontract.AuthProviderCallbackAdapter) (authmodel.AuthSession, error) {
	result, _, err := s.ExchangeAndCompleteCallbackWithChallenge(ctx, tenantID, provider, state, input, adapter)
	return result, err
}

func (s *AuthProviderFlowDomainService) ExchangeAndCompleteCallbackWithChallenge(ctx context.Context, tenantID, provider, state string, input authmodel.AuthProviderCallbackInput, adapter authcontract.AuthProviderCallbackAdapter) (authmodel.AuthSession, authmodel.AuthProviderChallenge, error) {
	config, challenge, err := s.ConsumeCallbackChallenge(ctx, tenantID, provider, state)
	if err != nil {
		return authmodel.AuthSession{}, authmodel.AuthProviderChallenge{}, err
	}
	assertion, err := adapter.Exchange(ctx, provider, config, challenge, input)
	if err != nil {
		return authmodel.AuthSession{}, challenge, err
	}
	if challenge.Purpose == authmodel.AuthChallengePurposeLink {
		if normalizeProvider(assertion.Provider) != normalizeProvider(provider) {
			return authmodel.AuthSession{}, challenge, forbidden("auth.external_account_provider_mismatch")
		}
		linkContext := requestcontext.WithTenantID(ctx, challenge.TenantID)
		if _, err := s.auth.BindVerifiedExternalAccount(linkContext, challenge.TenantID, challenge.UserID, assertion); err != nil {
			return authmodel.AuthSession{}, challenge, err
		}
		result, err := s.CompleteCallbackForApplication(linkContext, challenge.TenantID, config, assertion, challenge.ApplicationKey)
		if err != nil {
			return authmodel.AuthSession{}, challenge, err
		}
		if result.User.UserID != challenge.UserID {
			return authmodel.AuthSession{}, challenge, forbidden("auth.external_account_link_user_mismatch")
		}
		return result, challenge, nil
	}
	resolvedTenantID := challenge.TenantID
	// A tenant-managed signing authority selects identities only inside its own tenant.
	if config.ConfiguredFrom != "setup" {
		discoveredTenantID, found, err := s.auth.ExternalIdentityTenant(ctx, assertion.Provider, assertion.Subject)
		if err != nil {
			return authmodel.AuthSession{}, challenge, err
		}
		if !found {
			discoveredTenantID, found, err = s.auth.ExternalLoginTenant(ctx, assertion.Email)
			if err != nil {
				return authmodel.AuthSession{}, challenge, err
			}
		}
		if found {
			resolvedTenantID = discoveredTenantID
		} else if !s.providers.AuthExternalLoginPolicy(ctx, config).AutoCreateUsers {
			return authmodel.AuthSession{}, challenge, forbidden("auth.external_account_unlinked")
		}
	}
	resolvedContext := requestcontext.WithTenantID(ctx, resolvedTenantID)
	if strings.EqualFold(config.Type, "saml") {
		claims := assertion.Claims
		assertionID, issuer, expiryText := strings.TrimSpace(claims["assertion_id"]), strings.TrimSpace(claims["issuer"]), strings.TrimSpace(claims["not_on_or_after"])
		expiresAt, parseErr := time.Parse(time.RFC3339Nano, expiryText)
		replays, supported := s.auth.identityStore.(authrepository.AuthAssertionReplayRepository)
		if parseErr != nil || assertionID == "" || issuer == "" || !supported {
			return authmodel.AuthSession{}, challenge, forbidden("auth.provider_assertion_invalid")
		}
		claimed, claimErr := replays.ClaimAuthAssertion(resolvedContext, resolvedTenantID, provider, issuer, assertionID, expiresAt)
		if claimErr != nil {
			return authmodel.AuthSession{}, challenge, claimErr
		}
		if !claimed {
			return authmodel.AuthSession{}, challenge, forbidden("auth.provider_assertion_replayed")
		}
	}
	result, err := s.CompleteCallbackForApplication(resolvedContext, resolvedTenantID, config, assertion, challenge.ApplicationKey)
	return result, challenge, err
}
