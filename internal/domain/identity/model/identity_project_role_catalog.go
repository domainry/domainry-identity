package identitymodel

import definitionmodel "github.com/domainry/domainry-identity/internal/domain/definition/model"

// IdentityProjectRoleCatalog preserves the source-owned object directory that
// accompanies a remote application's global role publication. The directory
// is installation-scoped because global roles are shared by every Tenant.
type IdentityProjectRoleCatalog struct {
	SourceOwner string
	Objects     []definitionmodel.ObjectSchema
	SHA256      string
}
