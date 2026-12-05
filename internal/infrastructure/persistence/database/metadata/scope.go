package metadata

import (
	"fmt"
	"strings"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func requireMetadataInstallationScope(scope identitymodel.SystemScope) error {
	if _, err := identitymodel.NewSystemQueryScope(scope); err != nil {
		return err
	}
	if scope.Kind != identitymodel.SystemScopeInstallation {
		return fmt.Errorf("metadata installation scope is required")
	}
	return nil
}

func requireMetadataTenantID(explicit, embedded string) (string, error) {
	tenantID, err := identitymodel.NewTenantID(explicit)
	if err != nil {
		return "", fmt.Errorf("metadata tenant: %w", err)
	}
	embedded = strings.TrimSpace(embedded)
	if len(embedded) > 0 && strings.Compare(tenantID.String(), embedded) != 0 {
		return "", fmt.Errorf("metadata tenant mismatch: explicit %q does not match payload %q", tenantID.String(), embedded)
	}
	return tenantID.String(), nil
}
