package service

import (
	"context"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/requestcontext"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

// SwitchSessionRoleForApplication replaces the logical login session so the
// previous role-bounded access token becomes invalid immediately. Reusing the
// same session ID would leave the old token active until its expiry.
func (s *AuthDomainService) SwitchSessionRoleForApplication(ctx context.Context, tenantID, accessToken, refreshToken, applicationKey, roleKey string) (authmodel.AuthSession, error) {
	tenant, err := identitymodel.NewTenantID(tenantID)
	if err != nil {
		return authmodel.AuthSession{}, forbidden("auth.tenant_scope_required")
	}
	tenantID = tenant.String()
	ctx = requestcontext.WithTenantID(ctx, tenantID)
	accessToken, refreshToken = strings.TrimSpace(accessToken), strings.TrimSpace(refreshToken)
	applicationKey, roleKey = strings.TrimSpace(applicationKey), strings.TrimSpace(roleKey)
	if accessToken == "" || refreshToken == "" || applicationKey == "" || roleKey == "" {
		return authmodel.AuthSession{}, forbidden("identity.session_role_switch_invalid")
	}
	claims, err := s.VerifyAccessToken(ctx, accessToken)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if claims.TenantID != tenantID || claims.Audience != applicationKey {
		return authmodel.AuthSession{}, forbidden("identity.application_mismatch")
	}
	currentHash := hashRefreshToken(refreshToken)
	current, found, err := s.identityStore.GetAuthRefreshTokenByHash(ctx, tenantID, currentHash)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || tokenExpired(current.ExpiresAt) {
		return authmodel.AuthSession{}, forbidden("auth.session_expired")
	}
	if current.Audience != applicationKey || current.UserID != claims.Subject || current.SessionID != claims.SessionID || current.ActiveRole != claims.ActiveRole {
		return authmodel.AuthSession{}, forbidden("identity.session_credential_mismatch")
	}
	if current.RevokedAt != "" {
		if current.ReplacedByHash != "" {
			if _, revokeErr := s.identityStore.RevokeAuthRefreshTokensForUser(ctx, tenantID, current.UserID, time.Now().UTC().Format(time.RFC3339)); revokeErr != nil {
				return authmodel.AuthSession{}, revokeErr
			}
			return authmodel.AuthSession{}, forbidden("auth.refresh_token_reused")
		}
		return authmodel.AuthSession{}, forbidden("auth.session_expired")
	}
	user, found, err := s.identity.UserByID(ctx, current.UserID)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !found || user.Status != identitymodel.IdentityStatusActive {
		return authmodel.AuthSession{}, forbidden("auth.user_disabled")
	}
	result, replacement, err := s.prepareSessionForAudienceWithIDRoleAndAuthentication(ctx, tenantID, user, "", applicationKey, roleKey, authmodel.AuthenticationContext{
		AuthenticationTime: current.AuthenticationTime, Methods: current.AuthenticationMethods, AssuranceLevel: current.AssuranceLevel,
	})
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	rotator, ok := s.identityStore.(authrepository.AuthRefreshRotationRepository)
	if !ok {
		return authmodel.AuthSession{}, internalError("atomic refresh token rotation is unavailable", nil)
	}
	rotated, err := rotator.RotateAuthRefreshToken(ctx, tenantID, current.TokenHash, time.Now().UTC().Format(time.RFC3339), replacement)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if !rotated {
		return authmodel.AuthSession{}, forbidden("auth.session_expired")
	}
	return result, nil
}
