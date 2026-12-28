package identity

import (
	actioncontract "github.com/domainry/domainry-foundation/action"
	"testing"
)

func TestDirectoryDelegationUsesScopedActionsOnly(t *testing.T) {
	r, err := NewStandaloneIdentityAuthorizationSliceRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"identity.users.search", "identity.organization_units.list", "identity.organization_units.get", "identity.organization_units.create", "identity.organization_units.update"} {
		a, ok := r.Definition(k)
		if !ok || a.Permission == nil || a.Permission.GrantMode != actioncontract.PermissionGrantDirect || len(r.PermissionUsages(k)) == 0 {
			t.Errorf("missing scoped permission %s", k)
		}
	}
	for _, k := range []string{"identity.users.create", "identity.users.force_logout", "identity.user_role_assignments.assign", "auth.providers.setup"} {
		a, ok := r.Definition(k)
		if !ok || a.Permission == nil || a.Permission.GrantMode != actioncontract.PermissionGrantInternal {
			t.Errorf("internal permission changed %s", k)
		}
	}
}
