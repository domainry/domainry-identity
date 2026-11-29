package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/domainry/domainry-orm/query"
)

// MonitoringSnapshot contains only installation-level, low-cardinality Auth
// facts. Session, user, workspace, token, and credential identities never
// cross this boundary.
type MonitoringSnapshot struct {
	ActiveSessions    int64
	LockedCredentials int64
	CredentialCount   int64
}

// MonitoringSnapshot returns authoritative logical-session and lockout
// counts. Refresh-token rotation can create multiple rows for one logical
// session, so the inner query de-duplicates workspace/user/session first.
func (s AuthStore) MonitoringSnapshot(ctx context.Context, now time.Time) (MonitoringSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return MonitoringSnapshot{}, err
	}
	if !s.Ready() {
		return MonitoringSnapshot{}, fmt.Errorf("Identity Auth store is unavailable")
	}
	nowMillis := now.UTC().UnixMilli()
	distinctSessions := query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens").
		Distinct().
		Projections(
			query.Project(query.Column("workspace_id")),
			query.Project(query.Column("user_id")),
			query.Project(query.Column("session_id")),
		).
		Where(query.And(
			query.Equal("revoked_at", 0),
			query.GreaterThan("expires_at", nowMillis),
		))
	activeStatement, activeArguments, err := query.NewSelectFromSubquery(s.store.SQLRenderer(), distinctSessions, "active_identity_session").
		Projections(query.Project(query.CountAll())).
		Build()
	if err != nil {
		return MonitoringSnapshot{}, fmt.Errorf("build active Identity session aggregate: %w", err)
	}
	var snapshot MonitoringSnapshot
	if err := s.db.QueryRowContext(ctx, activeStatement, activeArguments...).Scan(&snapshot.ActiveSessions); err != nil {
		return MonitoringSnapshot{}, err
	}

	credentialStatement, credentialArguments, err := query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_credentials").
		Projections(
			query.Project(query.CountAll()),
			query.Project(query.Coalesce(query.Sum(query.CaseWhen(query.GreaterThan("locked_until", nowMillis), 1).Else(0)), query.Value(0))),
		).
		Build()
	if err != nil {
		return MonitoringSnapshot{}, fmt.Errorf("build Identity credential monitoring aggregate: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, credentialStatement, credentialArguments...).Scan(&snapshot.CredentialCount, &snapshot.LockedCredentials); err != nil {
		return MonitoringSnapshot{}, err
	}
	return snapshot, nil
}
