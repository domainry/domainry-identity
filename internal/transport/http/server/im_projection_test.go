package httpserver_test

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/domainry/domainry-identity/internal/platform/config"
	httpserver "github.com/domainry/domainry-identity/internal/transport/http/server"
)

// TestIMProjectionIdentityFixture serves only the opt-in Plane integration
// test. Closing the parent's stdin pipe stops this private loopback server.
func TestIMProjectionIdentityFixture(t *testing.T) {
	ready := os.Getenv("DOMAINRY_IM_PROJECTION_READY")
	if ready == "" {
		t.Skip("run with Plane's im-projection-integration target")
	}
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	cfg := config.FromEnv()
	cfg.Environment = "development"
	cfg.DatabaseDriver = "sqlite"
	cfg.DBPath = filepath.Join(t.TempDir(), "identity.db")
	cfg.ManifestPath = filepath.Join("..", "..", "..", "..", "domainry.template.json")
	cfg.AuthDefaultPassword = "Domainry!123"
	cfg.AuthInitialCredentialRotationRequired = false
	cfg.AuthIssuer = "http://" + server.Listener.Addr().String()
	cfg.AuthAudience = "domainry-runtime"
	cfg.IdentityTenantID = "tenant-primary"
	cfg.IdentityApplicationServiceCredentials = map[string]string{
		"tenant-primary/procurement":  os.Getenv("DOMAINRY_TEST_PROCUREMENT_SECRET"),
		"tenant-primary/service-desk": os.Getenv("DOMAINRY_TEST_DESK_SECRET"),
		"tenant-primary/domainry-im":  os.Getenv("DOMAINRY_TEST_IM_SECRET"),
	}
	cfg.IdentityApplicationPermissionOwners = map[string][]string{"tenant-primary/domainry-im": {"module:im"}}
	policy := []string{"audience:domainry-im", "grant:im.contexts.members.update", "grant:im.contexts.messages.send"}
	cfg.IdentityApplicationServicePolicies = map[string][]string{"tenant-primary/procurement": policy, "tenant-primary/service-desk": policy}
	identityServer, err := httpserver.New(t.Context(), cfg, testServerAssemblyOptions())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := identityServer.CloseContext(context.Background()); err != nil {
			t.Error(err)
		}
	})
	server.Config.Handler = identityServer.Routes()
	server.Start()
	if err := os.WriteFile(ready, []byte(server.URL+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}
