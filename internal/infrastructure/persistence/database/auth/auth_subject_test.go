package auth

import (
	"strings"
	"testing"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func ensureAuthTestSubject(t *testing.T, repository AuthStore, tenantID, userID string) {
	t.Helper()
	emailLocalPart := strings.NewReplacer(" ", "-", "@", "-").Replace(strings.ToLower(strings.TrimSpace(userID)))
	if err := repository.store.UpsertIdentityUser(t.Context(), tenantID, identitymodel.IdentityUser{
		UserID: userID,
		Name:   userID,
		Email:  emailLocalPart + "@example.test",
		Status: identitymodel.IdentityStatusActive,
	}); err != nil {
		t.Fatal(err)
	}
}
