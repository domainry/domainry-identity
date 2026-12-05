package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthHandlerRequiresExplicitTenant(t *testing.T) {
	writtenCode := ""
	handler := NewAuthHandler(AuthDependencies{
		WriteError: func(_ http.ResponseWriter, _ *http.Request, status int, code string, _ ...string) {
			if status != http.StatusBadRequest {
				t.Fatalf("status=%d", status)
			}
			writtenCode = code
		},
	})
	request := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	if tenantID, ok := handler.requireTenant(httptest.NewRecorder(), request, ""); ok || tenantID != "" {
		t.Fatalf("missing tenant accepted: tenant=%q ok=%v", tenantID, ok)
	}
	if writtenCode != "backend.tenant_scope_required" {
		t.Fatalf("error code=%q", writtenCode)
	}
	if tenantID, ok := handler.requireTenant(httptest.NewRecorder(), request, " tenant-a "); !ok || tenantID != "tenant-a" {
		t.Fatalf("valid tenant rejected: tenant=%q ok=%v", tenantID, ok)
	}
}

func TestAuthHandlerRejectsPublicMutationsForFrozenBodyTenant(t *testing.T) {
	writtenStatus, writtenCode := 0, ""
	handler := NewAuthHandler(AuthDependencies{
		WritesFrozen: func(_ context.Context, tenantID string) (bool, error) {
			return tenantID == "tenant-a", nil
		},
		WriteError: func(_ http.ResponseWriter, _ *http.Request, status int, code string, _ ...string) {
			writtenStatus, writtenCode = status, code
		},
	})
	request := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	if tenantID, ok := handler.requireTenant(httptest.NewRecorder(), request, "tenant-a"); ok || tenantID != "" {
		t.Fatalf("frozen tenant accepted: tenant=%q ok=%v", tenantID, ok)
	}
	if writtenStatus != http.StatusLocked || writtenCode != "identity.tenant_writes_frozen" {
		t.Fatalf("status=%d code=%q", writtenStatus, writtenCode)
	}
}
