package saas

import (
	"net/http"
	"net/http/httptest"
	"testing"

	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
)

func TestMonitoringRoutesAreDispatchedOnlyOnTargetPaths(t *testing.T) {
	monitoring := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusAccepted)
	})
	ordinary := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusNoContent)
	})
	service := &Service{monitoringRoutes: monitoring}
	handler := service.withMonitoringRoutes(ordinary)
	for path, want := range map[string]int{
		monitoringsdk.InternalDescriptorPath: http.StatusAccepted,
		monitoringsdk.InternalSnapshotPath:   http.StatusAccepted,
		"/health":                            http.StatusNoContent,
	} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != want {
			t.Fatalf("%s status=%d want=%d", path, response.Code, want)
		}
	}
}
