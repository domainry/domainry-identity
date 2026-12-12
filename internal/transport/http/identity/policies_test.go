package identity

import (
	"context"
	"errors"
	"net/http"
	"testing"

	auditmodel "github.com/domainry/domainry-audit-sdk/contract"
	auditapplication "github.com/domainry/domainry-identity/internal/application/auditbinding"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func TestIdentityPolicyReadHandlers(t *testing.T) {
	repo := &identityHTTPRepository{
		roles: []identitymodel.IdentityRole{{RoleID: "role-1", Key: "sales", Status: identitymodel.IdentityStatusActive}},
	}
	handler, response := newIdentityHTTPHandler(repo)
	handler.policies.ReplaceRoleDefinitions([]identitymodel.RoleSchema{{
		Key:              "sales",
		Permissions:      identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, "customer.read"),
		FieldPermissions: []identitymodel.FieldPermission{{ObjectKey: "customer", FieldKey: "name", Read: true}},
	}})
	for _, test := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
	}{
		{name: "permissions", call: handler.listIdentityRolePermissions},
		{name: "field permissions", call: handler.listIdentityRoleFieldPermissions},
	} {
		t.Run(test.name, func(t *testing.T) {
			response.status, response.value, response.err = 0, nil, nil
			writer, request := identityRoleRequest(http.MethodGet, "/identity/roles/role-1/policy", "", map[string]string{"roleID": " role-1 "})
			test.call(writer, request)
			if response.status != http.StatusOK || response.value == nil || response.err != nil {
				t.Fatalf("status=%d value=%#v err=%v", response.status, response.value, response.err)
			}
		})
	}

	for _, test := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
	}{
		{name: "permissions", call: handler.listIdentityRolePermissions},
		{name: "field permissions", call: handler.listIdentityRoleFieldPermissions},
	} {
		t.Run(test.name+" error", func(t *testing.T) {
			repo.err = errIdentityHTTPTest
			response.status, response.value, response.err = 0, nil, nil
			writer, request := identityRoleRequest(http.MethodGet, "/identity/roles/role-1/policy", "", map[string]string{"roleID": "role-1"})
			test.call(writer, request)
			if response.err != errIdentityHTTPTest {
				t.Fatalf("service error=%v", response.err)
			}
			repo.err = nil
		})
	}
}

func TestIdentityPolicyAuditHelpersCopyMetadata(t *testing.T) {
	if cloneStringAnyMap(nil) != nil {
		t.Fatal("nil metadata should stay nil")
	}
	source := map[string]any{"count": 1}
	clone := cloneStringAnyMap(source)
	clone["count"] = 2
	if source["count"] != 1 {
		t.Fatalf("source metadata mutated: %#v", source)
	}

	handler, _ := newIdentityHTTPHandler(&identityHTTPRepository{})
	_, request := identityRoleRequest(http.MethodPut, "/identity/roles/role-1/permissions", "", nil)
	handler.appendIdentityMutationAudit(request, "event", "role", "role-1", "summary", nil)
	audit := &identityPolicyAuditRepository{}
	handler.audit = auditapplication.NewAuditApplicationService(audit)
	handler.appendIdentityMutationAudit(request, "event", "role", "role-1", "summary", nil)
	if len(audit.events) != 1 || audit.events[0].Metadata["path"] != request.URL.Path {
		t.Fatalf("nil metadata audit=%#v", audit.events)
	}
}

func TestRequiredIdentityMutationAuditFailsClosed(t *testing.T) {
	handler, _ := newIdentityHTTPHandler(&identityHTTPRepository{})
	principal := identitymodel.Principal{Known: true, TenantID: "tenant-1", UserID: "admin-1"}
	request, _ := http.NewRequest(http.MethodPatch, "/identity/organization-units/org-1", nil)
	handler.audit = nil
	if err := handler.appendRequiredIdentityMutationAudit(t.Context(), request, principal, "organization_updated", "identity_organization_unit", "org-1", "updated", nil); err == nil {
		t.Fatal("missing audit dependency did not fail closed")
	}
	injected := errors.New("audit persistence unavailable")
	handler.audit = auditapplication.NewAuditApplicationService(&identityHTTPAuditRepository{err: injected})
	if err := handler.appendRequiredIdentityMutationAudit(t.Context(), request, principal, "organization_updated", "identity_organization_unit", "org-1", "updated", nil); !errors.Is(err, injected) {
		t.Fatalf("audit error=%v", err)
	}
}

type identityPolicyAuditRepository struct {
	events []auditmodel.AuditEvent
}

func (r *identityPolicyAuditRepository) InsertAuditEvent(_ context.Context, _ string, event auditmodel.AuditEvent) error {
	r.events = append(r.events, event)
	return nil
}

func (*identityPolicyAuditRepository) ListAuditEvents(context.Context, string, auditmodel.AuditEventQuery) ([]auditmodel.AuditEvent, error) {
	return nil, nil
}

func (*identityPolicyAuditRepository) ListAuditEventsForSystem(context.Context, identitymodel.SystemScope, auditmodel.AuditEventQuery) ([]auditmodel.AuditEvent, error) {
	return nil, nil
}

func (*identityPolicyAuditRepository) ListAuditOptions(context.Context, string, auditmodel.AuditOptionQuery) ([]auditmodel.AuditOption, error) {
	return nil, nil
}
