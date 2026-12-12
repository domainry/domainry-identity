// In-memory identity persistence.
package identity

import (
	"strings"
	"sync"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func identityTenantPrefix(tenantID string) (string, error) {
	tenant, err := identitymodel.NewTenantID(tenantID)
	if err != nil {
		return "", err
	}
	return tenant.String() + "\x00", nil
}

func identityTenantKey(tenantID string, values ...string) (string, error) {
	prefix, err := identityTenantPrefix(tenantID)
	if err != nil {
		return "", err
	}
	return prefix + strings.Join(values, "\x00"), nil
}

type MemoryIdentityStore struct {
	mu                  sync.RWMutex
	organizationUnits   map[string]identitymodel.IdentityOrganizationUnit
	users               map[string]identitymodel.IdentityUser
	roles               map[string]identitymodel.IdentityRole
	userRoles           map[string]identitymodel.IdentityUserRoleAssignment
	entitlementReceipts map[string]identitymodel.IdentityEntitlementBatchReceipt
	roleRequests        map[string]identitymodel.IdentityRoleRequest
	menus               map[string]identitymodel.IdentityMenu
	roleMenus           map[string][]string
	credentials         map[string]identitymodel.IdentityCredential
	refreshTokens       map[string]identitymodel.AuthRefreshToken
	externalAccounts    map[string]identitymodel.IdentityExternalAccount
	workflowWorkloads   map[string]identitymodel.IdentityWorkflowWorkloadBinding
	projectRoleCatalogs map[string]identitymodel.IdentityProjectRoleCatalog
}

func NewMemoryIdentityStore() *MemoryIdentityStore {
	return &MemoryIdentityStore{
		organizationUnits:   map[string]identitymodel.IdentityOrganizationUnit{},
		users:               map[string]identitymodel.IdentityUser{},
		roles:               map[string]identitymodel.IdentityRole{},
		userRoles:           map[string]identitymodel.IdentityUserRoleAssignment{},
		entitlementReceipts: map[string]identitymodel.IdentityEntitlementBatchReceipt{},
		roleRequests:        map[string]identitymodel.IdentityRoleRequest{},
		menus:               map[string]identitymodel.IdentityMenu{},
		roleMenus:           map[string][]string{},
		credentials:         map[string]identitymodel.IdentityCredential{},
		refreshTokens:       map[string]identitymodel.AuthRefreshToken{},
		externalAccounts:    map[string]identitymodel.IdentityExternalAccount{},
		workflowWorkloads:   map[string]identitymodel.IdentityWorkflowWorkloadBinding{},
		projectRoleCatalogs: map[string]identitymodel.IdentityProjectRoleCatalog{},
	}
}
