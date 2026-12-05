package scimhttp

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type credentialRegistry struct {
	credentials []scopedCredential
}

type scopedCredential struct {
	tenantID string
	digest   [sha256.Size]byte
}

func newCredentialRegistry(configured map[string]string) (*credentialRegistry, error) {
	registry := &credentialRegistry{credentials: make([]scopedCredential, 0, len(configured))}
	seen := map[[sha256.Size]byte]string{}
	for tenantID, token := range configured {
		tenant, err := identitymodel.NewTenantID(strings.TrimSpace(tenantID))
		if err != nil {
			return nil, fmt.Errorf("SCIM bearer token tenant %q is invalid: %w", tenantID, err)
		}
		token = strings.TrimSpace(token)
		if token == "" {
			return nil, fmt.Errorf("SCIM bearer token for tenant %q is empty", tenantID)
		}
		digest := sha256.Sum256([]byte(token))
		if previous, duplicate := seen[digest]; duplicate {
			return nil, fmt.Errorf("SCIM bearer token is reused by tenants %q and %q", previous, tenant.String())
		}
		seen[digest] = tenant.String()
		registry.credentials = append(registry.credentials, scopedCredential{tenantID: tenant.String(), digest: digest})
	}
	return registry, nil
}

func (registry *credentialRegistry) authorize(header string) (string, bool) {
	scheme, token, found := strings.Cut(strings.TrimSpace(header), " ")
	if registry == nil || !found || !strings.EqualFold(strings.TrimSpace(scheme), "Bearer") || strings.TrimSpace(token) == "" {
		return "", false
	}
	digest := sha256.Sum256([]byte(strings.TrimSpace(token)))
	for _, credential := range registry.credentials {
		if subtle.ConstantTimeCompare(digest[:], credential.digest[:]) == 1 {
			return credential.tenantID, true
		}
	}
	return "", false
}
