package identitysdkadapter

import (
	"context"

	identitysdk "github.com/domainry/domainry-identity-sdk"
)

func (binding *sdkBinding) forToken(ctx context.Context, token string) (*sdkBinding, error) {
	if binding.tenantResolver == nil {
		return binding, nil
	}
	verified, err := binding.Tokens().Verify(ctx, identitysdk.VerifyTokenRequest{AccessToken: token})
	if err != nil {
		return nil, err
	}
	return binding.forApplication(ctx, identitysdk.ApplicationRef{TenantID: verified.TenantID, ApplicationKey: verified.Audience})
}

func (binding *sdkBinding) forApplication(ctx context.Context, application identitysdk.ApplicationRef) (*sdkBinding, error) {
	applications, err := binding.scopedApplications(ctx, application)
	if err != nil {
		return nil, err
	}
	clone := *binding
	clone.applications = applications
	clone.handlerDelivery = binding.handlerDelivery.ForTenant(string(application.TenantID), applications)
	clone.organizationUnits = binding.organizationUnits.ForTenant(string(application.TenantID), applications)
	return &clone, nil
}
