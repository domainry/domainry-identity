package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/domainry/domainry-foundation/processhost"
	saasassembly "github.com/domainry/domainry-identity/internal/assembly/saas"
	"github.com/domainry/domainry-identity/internal/platform/config"
)

func TestIdentityHTTPListenersSeparateProductionSurfaces(t *testing.T) {
	production := config.Config{
		Environment: "production", HTTPPublicAddr: "0.0.0.0:8081",
		HTTPManagementAddr: "127.0.0.1:8082", HTTPOpsAddr: "127.0.0.1:8083",
	}
	listeners := identityHTTPListeners(production, &saasassembly.Service{}, nil)
	if len(listeners) != 3 {
		t.Fatalf("production listener count=%d", len(listeners))
	}
	want := map[string]string{"public": production.HTTPPublicAddr, "management": production.HTTPManagementAddr, "ops": production.HTTPOpsAddr}
	for _, listener := range listeners {
		if listener.server == nil || listener.server.Addr != want[listener.group] {
			t.Fatalf("listener=%+v", listener)
		}
	}

	development := config.Config{Environment: "development", Port: "9091"}
	listeners = identityHTTPListeners(development, &saasassembly.Service{}, nil)
	if len(listeners) != 1 || listeners[0].group != "development" || listeners[0].server.Addr != ":9091" {
		t.Fatalf("development listeners=%+v", listeners)
	}
}

func TestIdentityDevelopmentListenerKeepsMetricsOnOpsDispatch(t *testing.T) {
	host, err := processhost.Open(t.Context(), processhost.Config{ServiceName: "identity-listener-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close(context.Background(), nil) })
	if err := host.RegisterMetricsProvider(processhost.MetricsProviderFunc(func(_ context.Context, writer io.Writer) error {
		_, err := io.WriteString(writer, "domainry_identity_test 1\n")
		return err
	})); err != nil {
		t.Fatal(err)
	}
	listeners := identityHTTPListeners(config.Config{Environment: "development", Port: "9091"}, &saasassembly.Service{}, host)
	response := httptest.NewRecorder()
	listeners[0].server.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "domainry_identity_test 1\n") || !strings.Contains(body, "domainry_library_telemetry_dropped_series_total") {
		t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
	}
}
