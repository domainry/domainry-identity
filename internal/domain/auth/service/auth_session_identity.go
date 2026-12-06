package service

import authprojection "github.com/domainry/domainry-identity/internal/domain/auth/projection"

import (
	"context"
	"slices"
	"strings"

	"github.com/domainry/domainry-foundation/requestcontext"
	authcontract "github.com/domainry/domainry-identity/internal/domain/auth/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitypolicy "github.com/domainry/domainry-identity/internal/domain/identity/policy"
)

func (s *AuthDomainService) Me(ctx context.Context, accessToken string) (authprojection.AuthMeResponse, error) {
	claims, err := s.VerifyAccessToken(ctx, accessToken)
	if err != nil {
		return authprojection.AuthMeResponse{}, err
	}
	user, ok, err := s.identity.UserByID(ctx, claims.Subject)
	if err != nil {
		return authprojection.AuthMeResponse{}, err
	}
	if !ok || user.Status != identitymodel.IdentityStatusActive {
		return authprojection.AuthMeResponse{}, forbidden("auth.user_disabled")
	}
	roles, err := s.identity.ActiveRolesForUser(ctx, user.UserID)
	if err != nil {
		return authprojection.AuthMeResponse{}, err
	}
	roleAuthorization, ok := s.authorization.(authcontract.AuthRoleAuthorization)
	if !ok {
		return authprojection.AuthMeResponse{}, internalError("role-bounded session authorization is unavailable", nil)
	}
	principal, err := roleAuthorization.ResolvePrincipalForRole(ctx, user.UserID, claims.ActiveRole)
	if err != nil {
		return authprojection.AuthMeResponse{}, err
	}
	if !principal.Known || strings.TrimSpace(principal.Role.Key) != claims.ActiveRole || principal.AuthorizationRevision == "" {
		return authprojection.AuthMeResponse{}, forbidden("identity.session_role_unavailable")
	}
	// Permissions, their bearer revision, and the independently changing scope
	// revision must come from the same current principal.
	permissions := identitymodel.RolePermissionKeys(principal.Role.Permissions)
	slices.Sort(permissions)
	permissions = slices.Compact(permissions)
	mustChangePassword, err := s.RequiresPasswordChange(ctx, claims.TenantID, user.UserID)
	if err != nil {
		return authprojection.AuthMeResponse{}, err
	}
	return authprojection.AuthMeResponse{
		User:                  s.authUser(user),
		Roles:                 authRoles(roles),
		DefaultRole:           identitypolicy.SelectDefaultRole(roles),
		ActiveRole:            principal.Role.Key,
		Permissions:           permissions,
		AuthorizationRevision: principal.AuthorizationRevision,
		ScopeRevision:         principal.ScopeRevision,
		MustChangePassword:    mustChangePassword,
	}, nil
}

func (s *AuthDomainService) PrincipalFromBearer(ctx context.Context, authorization string, requestID string) (identitymodel.Principal, error) {
	token := bearerToken(authorization)
	if token == "" {
		return identitymodel.Principal{}, forbidden("auth.token_required")
	}
	claims, err := s.VerifyAccessToken(ctx, token)
	if err != nil {
		return identitymodel.Principal{}, err
	}
	tenant, err := identitymodel.NewTenantID(claims.TenantID)
	if err != nil {
		return identitymodel.Principal{}, forbidden("auth.tenant_scope_required")
	}
	tenantID := tenant.String()
	ctx = requestcontext.WithTenantID(ctx, tenantID)
	roleAuthorization, ok := s.authorization.(authcontract.AuthRoleAuthorization)
	if !ok {
		return identitymodel.Principal{}, internalError("role-bounded session authorization is unavailable", nil)
	}
	principal, err := roleAuthorization.ResolvePrincipalForRole(ctx, claims.Subject, claims.ActiveRole)
	if err != nil {
		return identitymodel.Principal{}, err
	}
	if !principal.Known || strings.TrimSpace(principal.Role.Key) != claims.ActiveRole || principal.AuthorizationRevision == "" {
		return identitymodel.Principal{}, forbidden("identity.session_role_unavailable")
	}
	principal.TenantID = tenantID
	principal.RequestID = requestID
	return principal, nil
}
