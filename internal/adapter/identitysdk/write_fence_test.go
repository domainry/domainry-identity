package identitysdkadapter

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/domainry/domainry-foundation/requestcontext"
	identitysdk "github.com/domainry/domainry-identity-sdk"
)

type mutationFenceStub struct {
	frozen bool
	err    error
}

type tenantResolverStub struct {
	resolved identitysdk.TenantID
	err      error
}

func (stub tenantResolverStub) ResolveTenant(context.Context, identitysdk.TenantID) (identitysdk.TenantID, error) {
	return stub.resolved, stub.err
}

func (mutationFenceStub) BindOperationsPersistence()       {}
func (mutationFenceStub) OperationsPersistenceBound() bool { return true }

func (stub mutationFenceStub) IdentityWritesFrozen(context.Context, string) (bool, error) {
	return stub.frozen, stub.err
}

type loginTransactionStub struct {
	tenantID string
	found    bool
	err      error
}

func (stub loginTransactionStub) FederatedLoginTenant(context.Context, string, string, time.Time) (string, bool, error) {
	return stub.tenantID, stub.found, stub.err
}

type fixedSDKClock struct{ now time.Time }

func (clock fixedSDKClock) Now() time.Time { return clock.now }

func TestSDKMutationFenceFailsClosedForFrozenAndUnavailableTenants(t *testing.T) {
	for name, fixture := range map[string]struct {
		fence mutationFenceStub
		code  string
		class identitysdk.ErrorClass
	}{
		"frozen":      {fence: mutationFenceStub{frozen: true}, code: "identity.tenant_writes_frozen", class: identitysdk.ErrorClassConflict},
		"unavailable": {fence: mutationFenceStub{err: errors.New("database unavailable")}, code: "identity.write_fence_unavailable", class: identitysdk.ErrorClassUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			binding := &sdkBinding{mutationFence: fixture.fence}
			err := binding.requireMutableTenant(t.Context(), "tenant-a")
			var sdkError *identitysdk.Error
			if !errors.As(err, &sdkError) || sdkError.Code != fixture.code || sdkError.Class != fixture.class {
				t.Fatalf("error=%#v", err)
			}
		})
	}
}

func TestSDKTenantResolutionDistinguishesOutageFromCredentialMismatch(t *testing.T) {
	for name, fixture := range map[string]struct {
		resolver tenantResolverStub
		code     string
		class    identitysdk.ErrorClass
	}{
		"unavailable": {
			resolver: tenantResolverStub{err: errors.New("database unavailable")},
			code:     "identity.tenant_resolution_unavailable",
			class:    identitysdk.ErrorClassUnavailable,
		},
		"mismatch": {
			resolver: tenantResolverStub{resolved: "tenant-b"},
			code:     "auth.invalid_credentials",
			class:    identitysdk.ErrorClassForbidden,
		},
	} {
		t.Run(name, func(t *testing.T) {
			binding := &sdkBinding{tenantResolver: fixture.resolver, mutationFence: mutationFenceStub{}}
			err := binding.requireMutableTenant(t.Context(), "tenant-a")
			var sdkError *identitysdk.Error
			if !errors.As(err, &sdkError) || sdkError.Code != fixture.code || sdkError.Class != fixture.class {
				t.Fatalf("error=%#v", err)
			}
		})
	}
}

func TestFederatedLoginFenceResolvesOnlyTheOpaqueStatesTenant(t *testing.T) {
	now := time.Date(2026, time.August, 27, 12, 0, 0, 0, time.UTC)
	binding := &sdkBinding{
		clock:             fixedSDKClock{now: now},
		loginTransactions: loginTransactionStub{tenantID: "tenant-b", found: true},
	}
	tenantID, err := binding.federatedLoginTenant(t.Context(), "oidc", "opaque-state")
	if err != nil || tenantID != "tenant-b" {
		t.Fatalf("tenant=%q err=%v", tenantID, err)
	}
	binding.loginTransactions = loginTransactionStub{}
	if _, err := binding.federatedLoginTenant(t.Context(), "oidc", "unknown"); err == nil {
		t.Fatal("unknown federated-login state was accepted")
	}
}

func TestFederatedLoginContextCarriesTheTenantResolvedFromOpaqueState(t *testing.T) {
	binding := &sdkBinding{
		clock:             fixedSDKClock{now: time.Date(2026, time.August, 27, 12, 0, 0, 0, time.UTC)},
		loginTransactions: loginTransactionStub{tenantID: "tenant-b", found: true},
	}
	ctx, tenantID, err := binding.federatedLoginContext(t.Context(), "oidc", "opaque-state")
	if err != nil || tenantID != "tenant-b" || requestcontext.TenantID(ctx) != "tenant-b" {
		t.Fatalf("tenant=%q context_tenant=%q err=%v", tenantID, requestcontext.TenantID(ctx), err)
	}
}
