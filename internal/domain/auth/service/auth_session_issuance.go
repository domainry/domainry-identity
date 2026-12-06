package service

import authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	authcontract "github.com/domainry/domainry-identity/internal/domain/auth/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitypolicy "github.com/domainry/domainry-identity/internal/domain/identity/policy"
)

func (s *AuthDomainService) issueSession(ctx context.Context, tenantID string, user identitymodel.IdentityUser) (authmodel.AuthSession, error) {
	return s.issueSessionForAudienceWithAuthentication(ctx, tenantID, user, s.audience, passwordAuthenticationContext())
}

func (s *AuthDomainService) issueSessionForAudience(ctx context.Context, tenantID string, user identitymodel.IdentityUser, audience string) (authmodel.AuthSession, error) {
	return s.issueSessionForAudienceWithAuthentication(ctx, tenantID, user, audience, passwordAuthenticationContext())
}

func (s *AuthDomainService) issueSessionForAudienceWithAuthentication(ctx context.Context, tenantID string, user identitymodel.IdentityUser, audience string, authentication authmodel.AuthenticationContext) (authmodel.AuthSession, error) {
	return s.issueSessionForAudienceWithIDAndAuthentication(ctx, tenantID, user, "", audience, authentication)
}

func (s *AuthDomainService) issueSessionWithID(ctx context.Context, tenantID string, user identitymodel.IdentityUser, sessionID string) (authmodel.AuthSession, error) {
	return s.issueSessionForAudienceWithIDAndAuthentication(ctx, tenantID, user, sessionID, s.audience, passwordAuthenticationContext())
}

func (s *AuthDomainService) issueSessionForAudienceWithID(ctx context.Context, tenantID string, user identitymodel.IdentityUser, sessionID, audience string) (authmodel.AuthSession, error) {
	return s.issueSessionForAudienceWithIDAndAuthentication(ctx, tenantID, user, sessionID, audience, passwordAuthenticationContext())
}

func (s *AuthDomainService) issueSessionForAudienceWithIDAndAuthentication(ctx context.Context, tenantID string, user identitymodel.IdentityUser, sessionID, audience string, authentication authmodel.AuthenticationContext) (authmodel.AuthSession, error) {
	session, refreshRecord, err := s.prepareSessionForAudienceWithIDAndAuthentication(ctx, tenantID, user, sessionID, audience, authentication)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if err := s.identityStore.CreateAuthRefreshToken(ctx, tenantID, refreshRecord); err != nil {
		return authmodel.AuthSession{}, err
	}
	return session, nil
}

func (s *AuthDomainService) prepareSessionWithID(ctx context.Context, tenantID string, user identitymodel.IdentityUser, sessionID string) (authmodel.AuthSession, identitymodel.AuthRefreshToken, error) {
	return s.prepareSessionForAudienceWithIDAndAuthentication(ctx, tenantID, user, sessionID, s.audience, passwordAuthenticationContext())
}

func (s *AuthDomainService) prepareSessionForAudienceWithID(ctx context.Context, tenantID string, user identitymodel.IdentityUser, sessionID, audience string) (authmodel.AuthSession, identitymodel.AuthRefreshToken, error) {
	return s.prepareSessionForAudienceWithIDAndAuthentication(ctx, tenantID, user, sessionID, audience, passwordAuthenticationContext())
}

func (s *AuthDomainService) prepareSessionForAudienceWithIDAndAuthentication(ctx context.Context, tenantID string, user identitymodel.IdentityUser, sessionID, audience string, authentication authmodel.AuthenticationContext) (authmodel.AuthSession, identitymodel.AuthRefreshToken, error) {
	return s.prepareSessionForAudienceWithIDRoleAndAuthentication(ctx, tenantID, user, sessionID, audience, "", authentication)
}

func (s *AuthDomainService) prepareSessionForAudienceWithIDRoleAndAuthentication(ctx context.Context, tenantID string, user identitymodel.IdentityUser, sessionID, audience, activeRole string, authentication authmodel.AuthenticationContext) (authmodel.AuthSession, identitymodel.AuthRefreshToken, error) {
	tenant, err := identitymodel.NewTenantID(tenantID)
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, err
	}
	tenantID = tenant.String()
	if reconciler, ok := s.identity.(authcontract.AuthSystemManagedRoleReconciler); ok {
		if err := reconciler.ReconcileSystemManagedBusinessRoles(ctx, user.UserID); err != nil {
			return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, err
		}
	}
	roles, err := s.identity.ActiveRolesForUser(ctx, user.UserID)
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, err
	}
	defaultRole := identitypolicy.SelectDefaultRole(roles)
	if activeRole = strings.TrimSpace(activeRole); activeRole == "" {
		activeRole = defaultRole
	}
	requestedRole := activeRole
	roleAuthorization, ok := s.authorization.(authcontract.AuthRoleAuthorization)
	if !ok {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, internalError("role-bounded session authorization is unavailable", nil)
	}
	principal, err := roleAuthorization.ResolvePrincipalForRole(ctx, user.UserID, activeRole)
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, err
	}
	activeRole = strings.TrimSpace(principal.Role.Key)
	if !principal.Known || activeRole == "" || activeRole != requestedRole || principal.AuthorizationRevision == "" {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, forbidden("identity.session_role_unavailable")
	}
	permissions := identitymodel.RolePermissionKeys(principal.Role.Permissions)
	sort.Strings(permissions)
	permissions = slices.Compact(permissions)
	mustChangePassword, err := s.RequiresPasswordChange(ctx, tenantID, user.UserID)
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, err
	}
	now := time.Now()
	authentication = normalizeAuthenticationContext(authentication, now)
	authenticatedProvider, providerSubject, err := s.resolveAuthenticatedExternalIdentity(ctx, tenantID, user.UserID, authentication)
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, err
	}
	expiresAt := now.Add(s.accessTTL)
	if sessionID == "" {
		sessionID, err = s.randomToken()
		if err != nil {
			return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, internalError("generate session identifier", err)
		}
	}
	audience = strings.TrimSpace(audience)
	if audience == "" {
		audience = s.audience
	}
	jti, err := s.randomToken()
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, internalError("generate access token identifier", err)
	}
	claims := authmodel.AuthClaims{
		Issuer: s.issuer, Audience: audience, Subject: user.UserID,
		TenantID: tenantID, SessionID: sessionID, ActiveRole: activeRole,
		AuthorizationRevision: principal.AuthorizationRevision,
		AuthenticationTime:    authentication.AuthenticationTime, AuthenticationMethods: authentication.Methods, AssuranceLevel: authentication.AssuranceLevel,
		AuthenticatedProvider: authenticatedProvider, ProviderSubject: providerSubject,
		IssuedAt: now.Unix(), ExpiresAt: expiresAt.Unix(), JTI: jti,
	}
	accessToken, err := s.signClaims(claims)
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, err
	}
	refreshToken, err := s.randomToken()
	if err != nil {
		return authmodel.AuthSession{}, identitymodel.AuthRefreshToken{}, internalError("generate refresh token", err)
	}
	refreshRecord := identitymodel.AuthRefreshToken{
		UserID:                user.UserID,
		SessionID:             sessionID,
		Audience:              audience,
		ActiveRole:            activeRole,
		AuthenticationTime:    authentication.AuthenticationTime,
		AuthenticationMethods: append([]string(nil), authentication.Methods...),
		AssuranceLevel:        authentication.AssuranceLevel,
		TokenHash:             hashRefreshToken(refreshToken),
		ExpiresAt:             now.Add(s.refreshTTL).Format(time.RFC3339),
		CreatedAt:             now.Format(time.RFC3339),
	}
	return authmodel.AuthSession{
		SessionID: sessionID,

		TenantID:              claims.TenantID,
		AccessToken:           accessToken,
		RefreshToken:          refreshToken,
		TokenType:             "Bearer",
		ExpiresAt:             expiresAt.Format(time.RFC3339),
		User:                  s.authUser(user),
		Roles:                 authRoles(roles),
		DefaultRole:           defaultRole,
		ActiveRole:            activeRole,
		Permissions:           permissions,
		MustChangePassword:    mustChangePassword,
		AuthenticationTime:    claims.AuthenticationTime,
		AuthenticationMethods: append([]string(nil), claims.AuthenticationMethods...),
		AssuranceLevel:        claims.AssuranceLevel,
	}, refreshRecord, nil
}

func (s *AuthDomainService) resolveAuthenticatedExternalIdentity(ctx context.Context, tenantID, userID string, authentication authmodel.AuthenticationContext) (string, string, error) {
	provider := normalizeProvider(authentication.AuthenticatedProvider)
	subject := strings.TrimSpace(authentication.ProviderSubject)
	if provider != "" || subject != "" {
		if provider != "wechat_mini_program" || subject == "" || !authMethodPresent(authentication.Methods, provider) {
			return "", "", forbidden("auth.session_external_identity_invalid")
		}
		return provider, subject, nil
	}
	if !authMethodPresent(authentication.Methods, "wechat_mini_program") {
		return "", "", nil
	}
	accounts, err := s.identityStore.ListIdentityExternalAccounts(ctx, tenantID, userID)
	if err != nil {
		return "", "", err
	}
	for _, account := range accounts {
		if normalizeProvider(account.Provider) != "wechat_mini_program" || strings.TrimSpace(account.ProviderSubject) == "" {
			continue
		}
		if subject != "" {
			return "", "", forbidden("auth.session_external_identity_ambiguous")
		}
		subject = strings.TrimSpace(account.ProviderSubject)
	}
	if subject == "" {
		return "", "", forbidden("auth.session_external_identity_missing")
	}
	return "wechat_mini_program", subject, nil
}

func passwordAuthenticationContext() authmodel.AuthenticationContext {
	return authmodel.AuthenticationContext{Methods: []string{"pwd"}, AssuranceLevel: "urn:domainry:acr:1"}
}

func normalizeAuthenticationContext(value authmodel.AuthenticationContext, now time.Time) authmodel.AuthenticationContext {
	seen := map[string]bool{}
	methods := make([]string, 0, len(value.Methods))
	for _, method := range value.Methods {
		method = strings.ToLower(strings.TrimSpace(method))
		if method == "" || seen[method] {
			continue
		}
		seen[method] = true
		methods = append(methods, method)
	}
	if len(methods) == 0 {
		methods = []string{"pwd"}
	}
	sort.Strings(methods)
	value.Methods = methods
	if value.AuthenticationTime <= 0 {
		value.AuthenticationTime = now.Unix()
	}
	if strings.TrimSpace(value.AssuranceLevel) == "" {
		switch {
		case len(methods) > 1:
			value.AssuranceLevel = "urn:domainry:acr:2"
		case methods[0] == "guest":
			value.AssuranceLevel = "urn:domainry:acr:0"
		default:
			value.AssuranceLevel = "urn:domainry:acr:1"
		}
	}
	return value
}

// IssueSessionForUser signs a new session from current Identity and credential
// facts. It is used after security mutations so callers never keep using the
// pre-mutation token pair.
func (s *AuthDomainService) IssueSessionForUser(ctx context.Context, tenantID, userID string) (authmodel.AuthSession, error) {
	return s.IssueSessionForUserAndAudience(ctx, tenantID, userID, s.audience)
}

func (s *AuthDomainService) IssueSessionForUserAndAudience(ctx context.Context, tenantID, userID, audience string) (authmodel.AuthSession, error) {
	user, ok, err := s.identity.UserByID(ctx, userID)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !ok || user.Status != identitymodel.IdentityStatusActive {
		return authmodel.AuthSession{}, forbidden("auth.user_disabled")
	}
	return s.issueSessionForAudience(ctx, tenantID, user, audience)
}
