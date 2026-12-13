package identitysdkadapter

import (
	"context"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/requestcontext"
	identitysdk "github.com/domainry/domainry-identity-sdk"
)

// IdentityMutationFence is the application-boundary cutover guard. It is
// checked by both the in-process Module Binding and the standalone service;
// migration operations deliberately use their dedicated repository instead.
type OperationsPersistence interface {
	BindOperationsPersistence()
	OperationsPersistenceBound() bool
}

type IdentityMutationFence interface {
	OperationsPersistence
	IdentityWritesFrozen(context.Context, string) (bool, error)
}

// FederatedLoginTransactionReader resolves the tenant hidden behind opaque
// OIDC/SAML state without consuming the one-time transaction. This keeps a
// single-tenant cutover from blocking callbacks for unrelated SaaS tenants.
type FederatedLoginTransactionReader interface {
	FederatedLoginTenant(context.Context, string, string, time.Time) (string, bool, error)
}

type browserOTPTransactionReader interface {
	BrowserOTPApplication(context.Context, string, string, string, time.Time) (string, error)
}

func (binding *sdkBinding) requireMutableTenant(ctx context.Context, tenantID identitysdk.TenantID) error {
	tenant := strings.TrimSpace(string(tenantID))
	if !identitysdk.TenantID(tenant).Valid() {
		return &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "backend.tenant_scope_required"}
	}
	if err := binding.requireResolvedTenant(ctx, tenantID); err != nil {
		return err
	}
	frozen, err := binding.mutationFence.IdentityWritesFrozen(ctx, tenant)
	if err != nil {
		return &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.write_fence_unavailable", Cause: err}
	}
	if frozen {
		return &identitysdk.Error{Class: identitysdk.ErrorClassConflict, Code: "identity.tenant_writes_frozen"}
	}
	return nil
}

// requireResolvedTenant keeps infrastructure outages distinct from an
// actual tenant mismatch. Conflating both as invalid credentials makes a
// PostgreSQL outage look like a user login failure and hides the dependency
// incident from both HTTP clients and operational metrics.
func (binding *sdkBinding) requireResolvedTenant(ctx context.Context, tenantID identitysdk.TenantID) error {
	if binding.tenantResolver == nil {
		return nil
	}
	resolved, err := binding.tenantResolver.ResolveTenant(ctx, tenantID)
	if err != nil {
		return &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.tenant_resolution_unavailable", Cause: err}
	}
	if resolved != tenantID {
		return &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.invalid_credentials"}
	}
	return nil
}

func (binding *sdkBinding) federatedLoginTenant(ctx context.Context, provider, state string) (identitysdk.TenantID, error) {
	tenantID, found, err := binding.loginTransactions.FederatedLoginTenant(ctx, provider, state, binding.clock.Now().UTC())
	if err != nil {
		return "", &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.login_transaction_unavailable", Cause: err}
	}
	tenant := identitysdk.TenantID(strings.TrimSpace(tenantID))
	if !found || !tenant.Valid() {
		return "", &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "auth.provider_state_invalid"}
	}
	return tenant, nil
}

func (binding *sdkBinding) federatedLoginContext(ctx context.Context, provider, state string) (context.Context, identitysdk.TenantID, error) {
	tenantID, err := binding.federatedLoginTenant(ctx, provider, state)
	if err != nil {
		return ctx, "", err
	}
	return requestcontext.WithTenantID(ctx, string(tenantID)), tenantID, nil
}
