package service

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/requestcontext"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitypolicy "github.com/domainry/domainry-identity/internal/domain/identity/policy"
)

const authTenantSelectionTTL = 10 * time.Minute

// SwitchSessionTenantForApplication replaces the current logical session with
// one owned by another active Tenant membership of the same installation
// subject. Access and refresh credentials must describe the same current
// session; the repository performs the cross-Tenant replacement atomically.
func (s *AuthDomainService) SwitchSessionTenantForApplication(ctx context.Context, currentTenantID, targetTenantID, accessToken, refreshToken, applicationKey string) (authmodel.AuthSession, error) {
	currentTenant, err := identitymodel.NewTenantID(currentTenantID)
	if err != nil {
		return authmodel.AuthSession{}, forbidden("auth.tenant_scope_required")
	}
	targetTenant, err := identitymodel.NewTenantID(targetTenantID)
	if err != nil {
		return authmodel.AuthSession{}, forbidden("auth.tenant_scope_required")
	}
	currentTenantID, targetTenantID = currentTenant.String(), targetTenant.String()
	if currentTenantID == targetTenantID {
		return authmodel.AuthSession{}, badRequest("identity.session_tenant_switch_same_tenant")
	}
	accessToken, refreshToken = strings.TrimSpace(accessToken), strings.TrimSpace(refreshToken)
	applicationKey = strings.TrimSpace(applicationKey)
	if accessToken == "" || refreshToken == "" || applicationKey == "" {
		return authmodel.AuthSession{}, badRequest("identity.session_tenant_switch_invalid")
	}

	currentContext := requestcontext.WithTenantID(ctx, currentTenantID)
	claims, err := s.VerifyAccessToken(currentContext, accessToken)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if claims.TenantID != currentTenantID || claims.Audience != applicationKey {
		return authmodel.AuthSession{}, forbidden("identity.application_mismatch")
	}
	currentHash := hashRefreshToken(refreshToken)
	current, found, err := s.identityStore.GetAuthRefreshTokenByHash(currentContext, currentTenantID, currentHash)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || tokenExpired(current.ExpiresAt) {
		return authmodel.AuthSession{}, forbidden("auth.session_expired")
	}
	if current.Audience != applicationKey || current.UserID != claims.Subject || current.SessionID != claims.SessionID ||
		current.AuthenticationTime != claims.AuthenticationTime || !slices.Equal(current.AuthenticationMethods, claims.AuthenticationMethods) || current.AssuranceLevel != claims.AssuranceLevel {
		return authmodel.AuthSession{}, forbidden("identity.session_credential_mismatch")
	}
	if current.RevokedAt != "" {
		if current.ReplacedByHash != "" {
			if _, revokeErr := s.identityStore.RevokeAuthRefreshTokensForUser(currentContext, currentTenantID, current.UserID, time.Now().UTC().Format(time.RFC3339)); revokeErr != nil {
				return authmodel.AuthSession{}, revokeErr
			}
			return authmodel.AuthSession{}, forbidden("auth.refresh_token_reused")
		}
		return authmodel.AuthSession{}, forbidden("auth.session_expired")
	}

	memberships, ok := s.identityStore.(authrepository.AuthTenantMembershipRepository)
	if !ok {
		return authmodel.AuthSession{}, internalError("installation subject membership repository is unavailable", nil)
	}
	subjectID, found, err := memberships.ActiveIdentitySubjectForUser(currentContext, currentTenantID, current.UserID)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found {
		return authmodel.AuthSession{}, forbidden("identity.tenant_membership_unavailable")
	}
	targetMembership, found, err := memberships.GetActiveIdentityTenantMembership(ctx, targetTenantID, subjectID)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || strings.TrimSpace(targetMembership.UserID) == "" {
		return authmodel.AuthSession{}, forbidden("identity.tenant_membership_unavailable")
	}

	applications, ok := s.identityStore.(authrepository.AuthApplicationRepository)
	if !ok {
		return authmodel.AuthSession{}, internalError("target Tenant application repository is unavailable", nil)
	}
	application, found, err := applications.GetAuthApplication(ctx, targetTenantID, applicationKey)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || application.Status != authmodel.AuthApplicationActive {
		return authmodel.AuthSession{}, forbidden("identity.application_not_registered")
	}

	targetContext := requestcontext.WithTenantID(ctx, targetTenantID)
	targetUser, found, err := s.identity.UserByID(targetContext, targetMembership.UserID)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || targetUser.Status != identitymodel.IdentityStatusActive {
		return authmodel.AuthSession{}, forbidden("auth.user_disabled")
	}
	if err := s.validateTenantSwitchAuthentication(targetContext, targetTenantID, targetUser.UserID, current); err != nil {
		return authmodel.AuthSession{}, err
	}
	result, replacement, err := s.prepareSessionForAudienceWithIDAndAuthentication(targetContext, targetTenantID, targetUser, "", applicationKey, authmodel.AuthenticationContext{
		AuthenticationTime: current.AuthenticationTime,
		Methods:            current.AuthenticationMethods,
		AssuranceLevel:     current.AssuranceLevel,
	})
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	rotator, ok := s.identityStore.(authrepository.AuthCrossTenantRefreshRotationRepository)
	if !ok {
		return authmodel.AuthSession{}, internalError("atomic cross-Tenant refresh token rotation is unavailable", nil)
	}
	rotated, err := rotator.RotateAuthRefreshTokenAcrossTenants(ctx, currentTenantID, targetTenantID, current.TokenHash, time.Now().UTC().Format(time.RFC3339), replacement)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !rotated {
		return authmodel.AuthSession{}, forbidden("auth.session_expired")
	}
	return result, nil
}

// IssueTenantSelectionCredential creates the post-authentication bridge used
// before a first Tenant-bound session exists. Only memberships that can accept
// the completed authentication context for the requested application are
// returned; Tenant metadata is deliberately not invented by Identity, so the
// stable Tenant ID is the fallback display label.
func (s *AuthDomainService) IssueTenantSelectionCredential(ctx context.Context, subjectID, applicationKey string, authentication authmodel.AuthenticationContext) (authmodel.TenantSelection, error) {
	subjectID, applicationKey = strings.TrimSpace(subjectID), strings.TrimSpace(applicationKey)
	if subjectID == "" || applicationKey == "" {
		return authmodel.TenantSelection{}, badRequest("identity.tenant_selection_invalid")
	}
	selectionStore, ok := s.identityStore.(authrepository.AuthTenantSelectionRepository)
	if !ok {
		return authmodel.TenantSelection{}, internalError("Tenant selection credential repository is unavailable", nil)
	}
	authentication = normalizeAuthenticationContext(authentication, time.Now().UTC())
	candidates, err := s.tenantMembershipCandidates(ctx, subjectID, applicationKey, authentication)
	if err != nil {
		return authmodel.TenantSelection{}, err
	}
	if len(candidates) < 2 {
		return authmodel.TenantSelection{}, forbidden("identity.tenant_selection_not_required")
	}
	credential, err := s.randomToken()
	if err != nil {
		return authmodel.TenantSelection{}, internalError("generate Tenant selection credential", err)
	}
	now := time.Now().UTC()
	expiresAt := now.Add(authTenantSelectionTTL)
	if err := selectionStore.CreateAuthTenantSelectionCredential(ctx, authmodel.AuthTenantSelectionCredential{
		TokenHash: hashRefreshToken(credential), SubjectID: subjectID, ApplicationKey: applicationKey,
		AuthenticationTime: authentication.AuthenticationTime, AuthenticationMethods: append([]string(nil), authentication.Methods...), AssuranceLevel: authentication.AssuranceLevel,
		ExpiresAt: expiresAt.Format(time.RFC3339), CreatedAt: now.Format(time.RFC3339),
	}); err != nil {
		return authmodel.TenantSelection{}, err
	}
	return authmodel.TenantSelection{Credential: credential, Memberships: candidates, ExpiresAt: expiresAt.Format(time.RFC3339)}, nil
}

// TenantMembershipsForSession projects the same safe Tenant candidates used
// by first-login selection for an existing authenticated session.
func (s *AuthDomainService) TenantMembershipsForSession(ctx context.Context, tenantID, userID, applicationKey string, authentication authmodel.AuthenticationContext) ([]authmodel.TenantMembership, error) {
	tenant, err := identitymodel.NewTenantID(tenantID)
	if err != nil {
		return nil, forbidden("auth.tenant_scope_required")
	}
	userID, applicationKey = strings.TrimSpace(userID), strings.TrimSpace(applicationKey)
	if userID == "" || applicationKey == "" {
		return nil, badRequest("identity.session_tenant_switch_invalid")
	}
	memberships, ok := s.identityStore.(authrepository.AuthTenantMembershipRepository)
	if !ok {
		return nil, internalError("installation subject membership repository is unavailable", nil)
	}
	subjectID, found, err := memberships.ActiveIdentitySubjectForUser(requestcontext.WithTenantID(ctx, tenant.String()), tenant.String(), userID)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, forbidden("identity.tenant_membership_unavailable")
	}
	return s.tenantMembershipCandidates(ctx, subjectID, applicationKey, normalizeAuthenticationContext(authentication, time.Now().UTC()))
}

func (s *AuthDomainService) tenantMembershipCandidates(ctx context.Context, subjectID, applicationKey string, authentication authmodel.AuthenticationContext) ([]authmodel.TenantMembership, error) {
	memberships, ok := s.identityStore.(authrepository.AuthTenantMembershipRepository)
	if !ok {
		return nil, internalError("installation subject membership repository is unavailable", nil)
	}
	applications, ok := s.identityStore.(authrepository.AuthApplicationRepository)
	if !ok {
		return nil, internalError("target Tenant application repository is unavailable", nil)
	}
	active, err := memberships.ListActiveIdentityTenantMemberships(ctx, subjectID)
	if err != nil {
		return nil, err
	}
	candidates := make([]authmodel.TenantMembership, 0, len(active))
	for _, membership := range active {
		tenant, tenantErr := identitymodel.NewTenantID(membership.TenantID)
		if tenantErr != nil || strings.TrimSpace(membership.UserID) == "" {
			continue
		}
		tenantID := tenant.String()
		application, found, lookupErr := applications.GetAuthApplication(ctx, tenantID, applicationKey)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if !found || application.Status != authmodel.AuthApplicationActive {
			continue
		}
		tenantContext := requestcontext.WithTenantID(ctx, tenantID)
		user, found, lookupErr := s.identity.UserByID(tenantContext, membership.UserID)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if !found || user.Status != identitymodel.IdentityStatusActive {
			continue
		}
		policyErr := s.validateTenantSwitchAuthentication(tenantContext, tenantID, user.UserID, identitymodel.AuthRefreshToken{
			AuthenticationTime: authentication.AuthenticationTime, AuthenticationMethods: authentication.Methods, AssuranceLevel: authentication.AssuranceLevel,
		})
		if policyErr != nil {
			switch apperror.CodeOf(policyErr) {
			case "auth.password_login_disabled", "identity.session_tenant_assurance_required":
				continue
			default:
				return nil, policyErr
			}
		}
		roles, lookupErr := s.identity.ActiveRolesForUser(tenantContext, user.UserID)
		if lookupErr != nil {
			return nil, lookupErr
		}
		roleKeys := make([]string, 0, len(roles))
		for _, role := range roles {
			if key := strings.TrimSpace(role.Key); key != "" {
				roleKeys = append(roleKeys, key)
			}
		}
		sort.Strings(roleKeys)
		roleKeys = slices.Compact(roleKeys)
		if len(roleKeys) == 0 {
			continue
		}
		candidates = append(candidates, authmodel.TenantMembership{
			TenantID: tenantID, UserID: user.UserID, Label: tenantID,
			DefaultRole: identitypolicy.SelectDefaultRole(roles), RoleKeys: roleKeys,
		})
	}
	sort.Slice(candidates, func(left, right int) bool { return candidates[left].TenantID < candidates[right].TenantID })
	return candidates, nil
}

// CompleteTenantSelectionForApplication consumes one selection credential and
// creates the first Tenant session in the same owner transaction.
func (s *AuthDomainService) CompleteTenantSelectionForApplication(ctx context.Context, targetTenantID, selectionCredential, applicationKey string) (authmodel.AuthSession, error) {
	tenant, err := identitymodel.NewTenantID(targetTenantID)
	if err != nil {
		return authmodel.AuthSession{}, badRequest("identity.session_tenant_switch_invalid")
	}
	targetTenantID = tenant.String()
	selectionCredential, applicationKey = strings.TrimSpace(selectionCredential), strings.TrimSpace(applicationKey)
	if selectionCredential == "" || applicationKey == "" {
		return authmodel.AuthSession{}, badRequest("identity.session_tenant_switch_invalid")
	}
	selectionStore, ok := s.identityStore.(authrepository.AuthTenantSelectionRepository)
	if !ok {
		return authmodel.AuthSession{}, internalError("Tenant selection credential repository is unavailable", nil)
	}
	tokenHash := hashRefreshToken(selectionCredential)
	selection, found, err := selectionStore.GetAuthTenantSelectionCredential(ctx, tokenHash, applicationKey)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found {
		return authmodel.AuthSession{}, forbidden("auth.tenant_selection_expired")
	}
	if selection.ConsumedAt != "" {
		return authmodel.AuthSession{}, forbidden("auth.tenant_selection_reused")
	}
	now := time.Now().UTC()
	expiresAt, err := time.Parse(time.RFC3339, selection.ExpiresAt)
	if err != nil || !expiresAt.After(now) {
		return authmodel.AuthSession{}, forbidden("auth.tenant_selection_expired")
	}
	memberships, ok := s.identityStore.(authrepository.AuthTenantMembershipRepository)
	if !ok {
		return authmodel.AuthSession{}, internalError("installation subject membership repository is unavailable", nil)
	}
	membership, found, err := memberships.GetActiveIdentityTenantMembership(ctx, targetTenantID, selection.SubjectID)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || strings.TrimSpace(membership.UserID) == "" {
		return authmodel.AuthSession{}, forbidden("identity.tenant_membership_unavailable")
	}
	applications, ok := s.identityStore.(authrepository.AuthApplicationRepository)
	if !ok {
		return authmodel.AuthSession{}, internalError("target Tenant application repository is unavailable", nil)
	}
	application, found, err := applications.GetAuthApplication(ctx, targetTenantID, applicationKey)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || application.Status != authmodel.AuthApplicationActive {
		return authmodel.AuthSession{}, forbidden("identity.application_not_registered")
	}
	targetContext := requestcontext.WithTenantID(ctx, targetTenantID)
	user, found, err := s.identity.UserByID(targetContext, membership.UserID)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || user.Status != identitymodel.IdentityStatusActive {
		return authmodel.AuthSession{}, forbidden("auth.user_disabled")
	}
	authentication := authmodel.AuthenticationContext{
		AuthenticationTime: selection.AuthenticationTime, Methods: append([]string(nil), selection.AuthenticationMethods...), AssuranceLevel: selection.AssuranceLevel,
	}
	if err := s.validateTenantSwitchAuthentication(targetContext, targetTenantID, user.UserID, identitymodel.AuthRefreshToken{
		AuthenticationTime: authentication.AuthenticationTime, AuthenticationMethods: authentication.Methods, AssuranceLevel: authentication.AssuranceLevel,
	}); err != nil {
		return authmodel.AuthSession{}, err
	}
	result, replacement, err := s.prepareSessionForAudienceWithIDAndAuthentication(targetContext, targetTenantID, user, "", applicationKey, authentication)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	consumed, err := selectionStore.ConsumeAuthTenantSelectionCredentialAndCreateRefreshToken(ctx, tokenHash, applicationKey, now.Format(time.RFC3339), targetTenantID, replacement)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !consumed {
		return authmodel.AuthSession{}, forbidden("auth.tenant_selection_reused")
	}
	return result, nil
}

func (s *AuthDomainService) validateTenantSwitchAuthentication(ctx context.Context, tenantID, userID string, current identitymodel.AuthRefreshToken) error {
	policies, ok := s.identityStore.(authrepository.AuthTenantLoginPolicyRepository)
	if !ok {
		return internalError("target Tenant login policy repository is unavailable", nil)
	}
	policy, found, err := policies.GetAuthTenantLoginPolicy(ctx, tenantID)
	if err != nil {
		return err
	}
	if !found {
		policy = authmodel.DefaultAuthTenantLoginPolicy(tenantID)
	}
	if authMethodPresent(current.AuthenticationMethods, "pwd") && !policy.LocalPasswordEnabled {
		return forbidden("auth.password_login_disabled")
	}
	if !policy.RequireMFAWhenEnrolled {
		return nil
	}
	factors, ok := s.identityStore.(authrepository.AuthMFARepository)
	if !ok {
		return internalError("target Tenant MFA repository is unavailable", nil)
	}
	registered, err := factors.ListIdentityMFAFactors(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	for _, factor := range registered {
		if strings.EqualFold(strings.TrimSpace(factor.Status), "active") && strings.TrimSpace(factor.VerifiedAt) != "" && current.AssuranceLevel != "urn:domainry:acr:2" {
			return forbidden("identity.session_tenant_assurance_required")
		}
	}
	return nil
}
