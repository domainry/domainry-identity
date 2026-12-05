package identity

import (
	"context"
	"database/sql"
	"encoding/json"

	privacy "github.com/domainry/domainry-identity/internal/domain/privacy"
	subjectpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/lifecycle/subject"
	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
)

type lifecycleSQLStore interface {
	DB() *sql.DB
	SQLRenderer() ormdialect.Renderer
	ApplyUpsert(*query.InsertBuilder, []string, ...string) *query.InsertBuilder
	BindSubjectLifecyclePersistence()
	SubjectLifecyclePersistenceBound() bool
	OperationsPersistenceBound() bool
}

type IdentitySubjectLifecycleStore struct {
	store               lifecycleSQLStore
	eraseAuthentication subjectpersistence.AuthenticationEraser
}

func NewIdentitySubjectLifecycleStore(store lifecycleSQLStore, eraseAuthentication func(context.Context, *sql.Tx, string, string, string) error) *IdentitySubjectLifecycleStore {
	return &IdentitySubjectLifecycleStore{store: store, eraseAuthentication: eraseAuthentication}
}

func (s *IdentitySubjectLifecycleStore) owner() *subjectpersistence.Store {
	return subjectpersistence.New(s.store, s.eraseAuthentication)
}

func (s *IdentitySubjectLifecycleStore) BindSubjectLifecyclePersistence() {
	s.owner().BindSubjectLifecyclePersistence()
}

func (s *IdentitySubjectLifecycleStore) SubjectLifecyclePersistenceBound() bool {
	return s.owner().SubjectLifecyclePersistenceBound()
}

func (s *IdentitySubjectLifecycleStore) Owner(ctx context.Context) string {
	return s.owner().Owner(ctx)
}

func (s *IdentitySubjectLifecycleStore) ResolveSubject(ctx context.Context, tenantID, subjectType, subjectID string) (string, error) {
	return s.owner().ResolveSubject(ctx, tenantID, subjectType, subjectID)
}

func (s *IdentitySubjectLifecycleStore) PreviewSubject(ctx context.Context, tenantID, userID string) (json.RawMessage, error) {
	return s.owner().PreviewSubject(ctx, tenantID, userID)
}

func (s *IdentitySubjectLifecycleStore) ExportSubject(ctx context.Context, tenantID, userID string) (json.RawMessage, error) {
	return s.owner().ExportSubject(ctx, tenantID, userID)
}

func (s *IdentitySubjectLifecycleStore) exportSubjectRelationships(ctx context.Context, tenantID, userID string) (map[string]any, error) {
	return s.owner().ExportRelationships(ctx, tenantID, userID)
}

func (s *IdentitySubjectLifecycleStore) EraseSubject(ctx context.Context, tenantID, userID string, holds []privacy.LegalHold) (json.RawMessage, error) {
	return s.owner().EraseSubject(ctx, tenantID, userID, holds)
}

func (s *IdentitySubjectLifecycleStore) EraseSubjectForRequest(ctx context.Context, requestID, tenantID, userID string, holds []privacy.LegalHold) (json.RawMessage, error) {
	return s.owner().EraseSubjectForRequest(ctx, requestID, tenantID, userID, holds)
}
