package auth

import (
	"context"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func (s *AuthApplicationService) TenantLoginPolicy(ctx context.Context, tenantID string) (authmodel.AuthTenantLoginPolicy, error) {
	tenantID = strings.TrimSpace(tenantID)
	repository, ok := s.repository.(authrepository.AuthTenantLoginPolicyRepository)
	if !ok {
		return authmodel.AuthTenantLoginPolicy{}, authMutationError(apperror.KindUnavailable, "auth.login_policy_unavailable")
	}
	policy, found, err := repository.GetAuthTenantLoginPolicy(ctx, tenantID)
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, err
	}
	if !found {
		return authmodel.DefaultAuthTenantLoginPolicy(tenantID), nil
	}
	return policy, nil
}

func (s *AuthApplicationService) PublishTenantLoginPolicy(ctx context.Context, principal identitymodel.Principal, input authmodel.AuthTenantLoginPolicyUpdate) (authmodel.AuthTenantLoginPolicy, error) {
	if !principal.Known || strings.TrimSpace(principal.TenantID) == "" || strings.TrimSpace(principal.UserID) == "" {
		return authmodel.AuthTenantLoginPolicy{}, authMutationError(apperror.KindForbidden, "auth.token_required")
	}
	if input.ExpectedRevision < 0 {
		return authmodel.AuthTenantLoginPolicy{}, authMutationError(apperror.KindBadRequest, "auth.login_policy_revision_invalid")
	}
	repository, ok := s.repository.(authrepository.AuthTenantLoginPolicyRepository)
	if !ok {
		return authmodel.AuthTenantLoginPolicy{}, authMutationError(apperror.KindUnavailable, "auth.login_policy_unavailable")
	}
	before, err := s.TenantLoginPolicy(ctx, principal.TenantID)
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, err
	}
	if before.Revision != input.ExpectedRevision {
		return authmodel.AuthTenantLoginPolicy{}, authMutationError(apperror.KindConflict, "auth.login_policy_revision_conflict")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	candidate := authmodel.AuthTenantLoginPolicy{
		TenantID: principal.TenantID, LocalPasswordEnabled: input.LocalPasswordEnabled,
		RequireMFAWhenEnrolled: input.RequireMFAWhenEnrolled, UpdatedBy: principal.UserID,
		CreatedAt: before.CreatedAt, UpdatedAt: now,
	}
	if candidate.CreatedAt == "" {
		candidate.CreatedAt = now
	}
	changed, err := repository.PublishAuthTenantLoginPolicy(ctx, candidate, input.ExpectedRevision)
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, err
	}
	if !changed {
		return authmodel.AuthTenantLoginPolicy{}, authMutationError(apperror.KindConflict, "auth.login_policy_revision_conflict")
	}
	after, err := s.TenantLoginPolicy(ctx, principal.TenantID)
	if err != nil {
		return authmodel.AuthTenantLoginPolicy{}, err
	}
	if s.audit != nil {
		s.audit(ctx, "auth_tenant_login_policy_published", "auth_tenant_login_policy", principal.TenantID, principal, "Published tenant login policy",
			map[string]any{"local_password_enabled": before.LocalPasswordEnabled, "require_mfa_when_enrolled": before.RequireMFAWhenEnrolled, "revision": before.Revision},
			map[string]any{"local_password_enabled": after.LocalPasswordEnabled, "require_mfa_when_enrolled": after.RequireMFAWhenEnrolled, "revision": after.Revision}, nil)
	}
	return after, nil
}
