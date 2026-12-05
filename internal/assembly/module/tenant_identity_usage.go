package moduleassembly

import (
	"context"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identitymodulehost "github.com/domainry/domainry-identity-sdk/modulehost"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitytransaction "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
)

type moduleTenantIdentityUsage struct {
	binding *moduleBinding
	tx      identitytransaction.Executor
}

type moduleTenantIdentityUsageBinder struct {
	binding *moduleBinding
}

func (binder moduleTenantIdentityUsageBinder) AuthorizeTenantIdentityUsage(ctx context.Context, request identitysdk.TenantIdentityUsageAuthorizationRequest) (identitysdk.TenantIdentityUsageAuthorization, error) {
	if binder.binding == nil || binder.binding.tenantUsage == nil {
		return identitysdk.TenantIdentityUsageAuthorization{}, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.tenant_usage_authority_required"}
	}
	grant, err := binder.binding.tenantUsage.Authorize(ctx, request.AccessToken)
	if err != nil {
		return identitysdk.TenantIdentityUsageAuthorization{}, err
	}
	return tenantIdentityUsageAuthorizationToSDK(grant), nil
}

func (binding *moduleBinding) TenantIdentityUsageUnitOfWorkBinder() identitysdk.TenantIdentityUsageUnitOfWorkBinder {
	return moduleTenantIdentityUsageBinder{binding: binding}
}

func (binder moduleTenantIdentityUsageBinder) BindTenantIdentityUsageUnitOfWork(transaction identitysdk.EmbeddedTransaction) (identitysdk.TenantIdentityUsageAggregate, error) {
	tx, ok := embeddedTransactionExecutor(transaction)
	if !ok {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.tenant_usage_transaction_required"}
	}
	if binder.binding == nil || binder.binding.tenantUsage == nil {
		return nil, &identitysdk.Error{Class: identitysdk.ErrorClassForbidden, Code: "identity.tenant_usage_authority_required"}
	}
	return moduleTenantIdentityUsage{binding: binder.binding, tx: tx}, nil
}

func (adapter moduleTenantIdentityUsage) ListTenantIdentityUsage(ctx context.Context, request identitysdk.TenantIdentityUsageRequest) (identitysdk.TenantIdentityUsagePage, error) {
	if adapter.binding == nil || adapter.binding.tenantUsage == nil || adapter.tx == nil {
		return identitysdk.TenantIdentityUsagePage{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.tenant_usage_unavailable"}
	}
	page, err := adapter.binding.tenantUsage.List(identitytransaction.WithExecutor(ctx, adapter.tx), identityapplication.IdentityTenantUsageRequest{
		ContractVersion: request.ContractVersion,
		ContractHash:    request.ContractHash,
		Authorization:   tenantIdentityUsageAuthorizationFromSDK(request.Authorization),
		AccessToken:     request.AccessToken,
		PageSize:        request.PageSize,
		Cursor:          request.Cursor,
	})
	if err != nil {
		return identitysdk.TenantIdentityUsagePage{}, err
	}
	result := identitysdk.TenantIdentityUsagePage{NextCursor: page.NextCursor, Items: make([]identitysdk.TenantIdentityUsage, len(page.Items))}
	for index, item := range page.Items {
		result.Items[index] = identitysdk.TenantIdentityUsage{
			TenantID: item.TenantID,
			Accounts: identitysdk.TenantIdentityAccountCounts{
				ActiveHumanAccounts:               item.Accounts.ActiveHumanAccounts,
				ActiveHumanAccountsWithActiveRole: item.Accounts.ActiveHumanAccountsWithActiveRole,
				DisabledHumanAccounts:             item.Accounts.DisabledHumanAccounts,
				ServiceAccounts:                   item.Accounts.ServiceAccounts,
				AutomationAccounts:                item.Accounts.AutomationAccounts,
			},
		}
	}
	return result, nil
}

func (adapter moduleTenantIdentityUsage) ResolveTenantIdentityUsage(ctx context.Context, request identitysdk.TenantIdentityUsageResolveRequest) (identitysdk.TenantIdentityUsage, error) {
	if adapter.binding == nil || adapter.binding.tenantUsage == nil || adapter.tx == nil {
		return identitysdk.TenantIdentityUsage{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.tenant_usage_unavailable"}
	}
	item, err := adapter.binding.tenantUsage.Resolve(identitytransaction.WithExecutor(ctx, adapter.tx), identityapplication.IdentityTenantUsageResolveRequest{
		ContractVersion: request.ContractVersion,
		ContractHash:    request.ContractHash,
		Authorization:   tenantIdentityUsageAuthorizationFromSDK(request.Authorization),
		AccessToken:     request.AccessToken,
		TenantCode:      request.TenantCode,
	})
	if err != nil {
		return identitysdk.TenantIdentityUsage{}, err
	}
	return identitysdk.TenantIdentityUsage{
		TenantID: item.TenantID,
		Accounts: identitysdk.TenantIdentityAccountCounts{
			ActiveHumanAccounts:               item.Accounts.ActiveHumanAccounts,
			ActiveHumanAccountsWithActiveRole: item.Accounts.ActiveHumanAccountsWithActiveRole,
			DisabledHumanAccounts:             item.Accounts.DisabledHumanAccounts,
			ServiceAccounts:                   item.Accounts.ServiceAccounts,
			AutomationAccounts:                item.Accounts.AutomationAccounts,
		},
	}, nil
}

func tenantIdentityUsageAuthorizationToSDK(grant identitymodel.IdentityTenantUsageGrant) identitysdk.TenantIdentityUsageAuthorization {
	return identitysdk.TenantIdentityUsageAuthorization{
		InstallationID: grant.InstallationID, ApplicationKey: grant.ApplicationKey, SubjectID: grant.SubjectID,
		AuditTenantID: grant.AuditTenantID, PermissionKey: grant.PermissionKey, AuthorizationRevision: grant.AuthorizationRevision,
		AuthorizationAuditID: grant.AuthorizationAuditID,
	}
}

func tenantIdentityUsageAuthorizationFromSDK(grant identitysdk.TenantIdentityUsageAuthorization) identitymodel.IdentityTenantUsageGrant {
	return identitymodel.IdentityTenantUsageGrant{
		InstallationID: grant.InstallationID, ApplicationKey: grant.ApplicationKey, SubjectID: grant.SubjectID,
		AuditTenantID: grant.AuditTenantID, PermissionKey: grant.PermissionKey, AuthorizationRevision: grant.AuthorizationRevision,
		AuthorizationAuditID: grant.AuthorizationAuditID,
	}
}

type moduleTenantIdentityUsageAuthority struct {
	authority identitymodulehost.TenantIdentityUsageInstallationAuthority
}

func (adapter moduleTenantIdentityUsageAuthority) AuthorizeTenantIdentityUsage(ctx context.Context, accessToken, permissionKey string) (identitymodel.IdentityTenantUsageGrant, error) {
	grant, err := adapter.authority.AuthorizeTenantIdentityUsage(ctx, identitymodulehost.TenantIdentityUsageAuthorizationRequest{
		AccessToken: accessToken, PermissionKey: permissionKey,
	})
	if err != nil {
		return identitymodel.IdentityTenantUsageGrant{}, err
	}
	return identitymodel.IdentityTenantUsageGrant{
		InstallationID: grant.InstallationID, ApplicationKey: grant.ApplicationKey, SubjectID: grant.SubjectID,
		AuditTenantID: grant.AuditTenantID, PermissionKey: grant.PermissionKey, AuthorizationRevision: grant.AuthorizationRevision,
		AuthorizationAuditID: grant.AuthorizationAuditID,
	}, nil
}

func (adapter moduleTenantIdentityUsageAuthority) ListAuthorizedTenantIdentityUsage(ctx context.Context, grant identitymodel.IdentityTenantUsageGrant, afterTenantID string, limit int, expectedCatalogRevision string) (identitymodel.IdentityTenantUsageCatalogPage, error) {
	page, err := adapter.authority.ListAuthorizedTenantIdentityUsage(ctx, identitymodulehost.TenantIdentityUsageGrant{
		InstallationID: grant.InstallationID, ApplicationKey: grant.ApplicationKey, SubjectID: grant.SubjectID,
		AuditTenantID: grant.AuditTenantID, PermissionKey: grant.PermissionKey, AuthorizationRevision: grant.AuthorizationRevision,
		AuthorizationAuditID: grant.AuthorizationAuditID,
	}, identitymodulehost.TenantIdentityUsageCatalogQuery{
		AfterTenantID: afterTenantID, Limit: limit, ExpectedCatalogRevision: expectedCatalogRevision,
	})
	if err != nil {
		return identitymodel.IdentityTenantUsageCatalogPage{}, err
	}
	result := identitymodel.IdentityTenantUsageCatalogPage{CatalogRevision: page.CatalogRevision, Tenants: make([]identitymodel.IdentityTenantUsageCatalogEntry, len(page.Tenants))}
	for index, tenant := range page.Tenants {
		result.Tenants[index] = identitymodel.IdentityTenantUsageCatalogEntry{
			TenantID: tenant.TenantID, Status: string(tenant.Status), Known: tenant.Known, Authorized: tenant.Authorized,
		}
	}
	return result, nil
}

func (adapter moduleTenantIdentityUsageAuthority) ResolveAuthorizedTenantIdentityUsage(ctx context.Context, grant identitymodel.IdentityTenantUsageGrant, tenantCode string) (identitymodel.IdentityTenantUsageCatalogEntry, error) {
	tenant, err := adapter.authority.ResolveAuthorizedTenantIdentityUsage(ctx, identitymodulehost.TenantIdentityUsageGrant{
		InstallationID: grant.InstallationID, ApplicationKey: grant.ApplicationKey, SubjectID: grant.SubjectID,
		AuditTenantID: grant.AuditTenantID, PermissionKey: grant.PermissionKey, AuthorizationRevision: grant.AuthorizationRevision,
		AuthorizationAuditID: grant.AuthorizationAuditID,
	}, identitymodulehost.TenantIdentityUsageCatalogResolve{TenantCode: tenantCode})
	if err != nil {
		return identitymodel.IdentityTenantUsageCatalogEntry{}, err
	}
	return identitymodel.IdentityTenantUsageCatalogEntry{
		TenantID: tenant.TenantID, Status: string(tenant.Status), Known: tenant.Known, Authorized: tenant.Authorized,
	}, nil
}

var _ identitysdk.TenantIdentityUsageAggregate = moduleTenantIdentityUsage{}
var _ identitysdk.TenantIdentityUsageUnitOfWorkBinder = moduleTenantIdentityUsageBinder{}
