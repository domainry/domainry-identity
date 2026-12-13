package auth

import (
	"context"
	"testing"

	"github.com/domainry/domainry-foundation/apperror"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type tenantGuardAuthRepository struct{ calls int }

func (r *tenantGuardAuthRepository) GetIdentityCredential(context.Context, string, string) (identitymodel.IdentityCredential, bool, error) {
	r.calls++
	return identitymodel.IdentityCredential{}, false, nil
}
func (r *tenantGuardAuthRepository) UpsertIdentityCredential(context.Context, string, identitymodel.IdentityCredential) error {
	r.calls++
	return nil
}
func (r *tenantGuardAuthRepository) RecordIdentityLoginSuccess(context.Context, string, string, string) error {
	r.calls++
	return nil
}
func (r *tenantGuardAuthRepository) CreateAuthRefreshToken(context.Context, string, identitymodel.AuthRefreshToken) error {
	r.calls++
	return nil
}
func (r *tenantGuardAuthRepository) GetAuthRefreshTokenByHash(context.Context, string, string) (identitymodel.AuthRefreshToken, bool, error) {
	r.calls++
	return identitymodel.AuthRefreshToken{}, false, nil
}
func (r *tenantGuardAuthRepository) RevokeAuthRefreshToken(context.Context, string, string, string, string) error {
	r.calls++
	return nil
}
func (r *tenantGuardAuthRepository) ListAuthRefreshTokensForUser(context.Context, string, string) ([]identitymodel.AuthRefreshToken, error) {
	r.calls++
	return nil, nil
}
func (r *tenantGuardAuthRepository) RevokeAuthRefreshTokensForUser(context.Context, string, string, string) (int, error) {
	r.calls++
	return 0, nil
}
func (r *tenantGuardAuthRepository) ListIdentityExternalAccounts(context.Context, string, string) ([]identitymodel.IdentityExternalAccount, error) {
	r.calls++
	return nil, nil
}
func (r *tenantGuardAuthRepository) UpsertIdentityExternalAccount(context.Context, string, identitymodel.IdentityExternalAccount) error {
	r.calls++
	return nil
}
func (r *tenantGuardAuthRepository) RemoveIdentityExternalAccount(context.Context, string, string) error {
	r.calls++
	return nil
}
func (r *tenantGuardAuthRepository) TryBeginAuthMutation(context.Context, string, authmodel.AuthMutationClaimRequest) (authmodel.AuthMutationClaimResult, error) {
	r.calls++
	return authmodel.AuthMutationClaimResult{}, nil
}
func (r *tenantGuardAuthRepository) CompleteAuthMutation(context.Context, string, authmodel.AuthMutationCompletion) (authmodel.AuthMutationReceipt, error) {
	r.calls++
	return authmodel.AuthMutationReceipt{}, nil
}

type tenantGuardProviderWriter struct{ calls int }

func (writer *tenantGuardProviderWriter) PublishAuthProviderCredential(context.Context, string, authmodel.AuthProviderCredentialUpsertRequest, identitymodel.Principal) (authmodel.AuthProviderCredential, bool, error) {
	writer.calls++
	return authmodel.AuthProviderCredential{}, true, nil
}

func TestAuthApplicationAuthorizesTenantBeforeRepositoryAccess(t *testing.T) {
	repository := &tenantGuardAuthRepository{}
	service := &AuthApplicationService{repository: repository, mutations: repository, pepper: []byte("pepper")}
	principal := identitymodel.Principal{Known: true, UserID: "user", Role: identitymodel.RoleSchema{Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, "auth.reset_password")}}
	for _, call := range []func() error{
		func() error {
			_, err := service.ChangePasswordIdempotent(t.Context(), principal, "key", "old", "new")
			return err
		},
		func() error {
			_, err := service.ResetPasswordIdempotent(t.Context(), principal, "key", "user", "new", false)
			return err
		},
	} {
		if err := call(); err == nil || apperror.KindOf(err) != apperror.KindForbidden {
			t.Fatalf("missing auth tenant was not rejected: %v", err)
		}
	}
	if repository.calls != 0 {
		t.Fatalf("auth repository was called %d times before tenant authorization", repository.calls)
	}

	writer := &tenantGuardProviderWriter{}
	provider := NewAuthProviderApplicationService([]map[string]any{{"key": "oidc", "type": "oidc"}}, false, writer)
	if _, _, err := provider.SaveSetup(t.Context(), "oidc", "provider-tenant-guard", authmodel.AuthProviderCredentialUpsertRequest{}, principal); err == nil || apperror.KindOf(err) != apperror.KindForbidden {
		t.Fatalf("missing provider tenant was not rejected: %v", err)
	}
	if writer.calls != 0 {
		t.Fatalf("provider writer was called %d times before tenant authorization", writer.calls)
	}
}
