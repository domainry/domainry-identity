package identity

import (
	"errors"
	"testing"
	"time"
)

func TestPermissionPublicationMonitoringTracksOnlyExecutingWork(t *testing.T) {
	service := &IdentityPermissionCatalogApplicationService{publication: newPermissionPublicationMonitor()}
	first := service.beginPermissionPublication()
	second := service.beginPermissionPublication()
	now := time.Now().UTC().Add(time.Second)
	snapshot := service.PermissionPublicationMonitoringSnapshot(now)
	if snapshot.InFlight != 2 || snapshot.Total != 0 || snapshot.OldestAge <= 0 {
		t.Fatalf("in-flight snapshot=%+v", snapshot)
	}
	first.finish(nil)
	second.finish(errors.New("publication failed"))
	snapshot = service.PermissionPublicationMonitoringSnapshot(now)
	if snapshot.InFlight != 0 || snapshot.Total != 2 || snapshot.Failures != 1 || snapshot.LastSucceededAt.IsZero() || snapshot.LastFailedAt.IsZero() {
		t.Fatalf("completed snapshot=%+v", snapshot)
	}
}
