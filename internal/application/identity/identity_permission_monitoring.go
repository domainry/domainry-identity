package identity

import (
	"sync"
	"time"
)

// PermissionPublicationMonitoringSnapshot describes the synchronous
// permission publication boundary. Identity does not own an asynchronous
// publication queue, so InFlight is the only pending work and OldestAge is the
// age of the oldest currently executing publication.
type PermissionPublicationMonitoringSnapshot struct {
	InFlight        int64
	Total           uint64
	Failures        uint64
	OldestAge       time.Duration
	LastSucceededAt time.Time
	LastFailedAt    time.Time
}

type permissionPublicationMonitor struct {
	mu              sync.Mutex
	nextID          uint64
	inFlight        map[uint64]time.Time
	total           uint64
	failures        uint64
	lastSucceededAt time.Time
	lastFailedAt    time.Time
}

type permissionPublicationOperation struct {
	monitor *permissionPublicationMonitor
	id      uint64
}

func newPermissionPublicationMonitor() *permissionPublicationMonitor {
	return &permissionPublicationMonitor{inFlight: map[uint64]time.Time{}}
}

func (service *IdentityPermissionCatalogApplicationService) beginPermissionPublication() permissionPublicationOperation {
	if service == nil {
		return permissionPublicationOperation{}
	}
	if service.publication == nil {
		service.publication = newPermissionPublicationMonitor()
	}
	monitor := service.publication
	monitor.mu.Lock()
	monitor.nextID++
	id := monitor.nextID
	monitor.inFlight[id] = time.Now().UTC()
	monitor.mu.Unlock()
	return permissionPublicationOperation{monitor: monitor, id: id}
}

func (operation permissionPublicationOperation) finish(err error) {
	if operation.monitor == nil {
		return
	}
	now := time.Now().UTC()
	operation.monitor.mu.Lock()
	delete(operation.monitor.inFlight, operation.id)
	operation.monitor.total++
	if err != nil {
		operation.monitor.failures++
		operation.monitor.lastFailedAt = now
	} else {
		operation.monitor.lastSucceededAt = now
	}
	operation.monitor.mu.Unlock()
}

func (service *IdentityPermissionCatalogApplicationService) PermissionPublicationMonitoringSnapshot(now time.Time) PermissionPublicationMonitoringSnapshot {
	if service == nil || service.publication == nil {
		return PermissionPublicationMonitoringSnapshot{}
	}
	now = now.UTC()
	service.publication.mu.Lock()
	defer service.publication.mu.Unlock()
	snapshot := PermissionPublicationMonitoringSnapshot{
		InFlight: int64(len(service.publication.inFlight)), Total: service.publication.total, Failures: service.publication.failures,
		LastSucceededAt: service.publication.lastSucceededAt, LastFailedAt: service.publication.lastFailedAt,
	}
	for _, startedAt := range service.publication.inFlight {
		age := now.Sub(startedAt)
		if age < 0 {
			age = 0
		}
		if age > snapshot.OldestAge {
			snapshot.OldestAge = age
		}
	}
	return snapshot
}
