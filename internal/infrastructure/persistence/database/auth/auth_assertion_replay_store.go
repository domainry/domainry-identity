package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"github.com/domainry/domainry-orm/query"
)

func authAssertionReplayHash(tenantID, provider, issuer, assertionID string) string {
	digest := sha256.Sum256([]byte(strings.Join([]string{
		strings.TrimSpace(tenantID),
		strings.ToLower(strings.TrimSpace(provider)),
		strings.TrimSpace(issuer),
		strings.TrimSpace(assertionID),
	}, "\x00")))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func (s AuthStore) ClaimAuthAssertion(ctx context.Context, tenantID, provider, issuer, assertionID string, expiresAt time.Time) (bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return false, err
	}
	provider, issuer, assertionID = strings.ToLower(strings.TrimSpace(provider)), strings.TrimSpace(issuer), strings.TrimSpace(assertionID)
	if provider == "" || issuer == "" || assertionID == "" || expiresAt.IsZero() {
		return false, nil
	}
	now := time.Now().UTC()
	if !expiresAt.After(now) {
		return false, nil
	}

	deleteStatement, deleteArgs, deleteBuildErr := query.NewTenantDeleteBuilder(s.store.SQLRenderer(), "_identity_auth_assertion_replays", tenantID).
		Where(query.LessThanOrEqual("expires_at", now.UnixMilli())).Build()
	if deleteBuildErr == nil {
		_, _ = s.db.ExecContext(ctx, deleteStatement, deleteArgs...)
	}
	replayHash := authAssertionReplayHash(tenantID, provider, issuer, assertionID)
	insertStatement, insertArgs, buildErr := query.NewTenantInsertBuilder(s.store.SQLRenderer(), "_identity_auth_assertion_replays", tenantID).
		Columns("replay_hash", "provider_key", "expires_at", "created_at").
		Values(replayHash, provider, expiresAt.UTC().UnixMilli(), now.UnixMilli()).Build()
	if buildErr != nil {
		return false, buildErr
	}
	_, err = s.db.ExecContext(ctx, insertStatement, insertArgs...)
	if err != nil {
		var existing int
		lookupStatement, lookupArgs, lookupBuildErr := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_auth_assertion_replays", tenantID).
			Projections(query.Project(query.CountAll())).Where(query.Equal("replay_hash", replayHash)).Build()
		if lookupBuildErr != nil {
			return false, lookupBuildErr
		}
		lookupErr := s.db.QueryRowContext(ctx, lookupStatement, lookupArgs...).Scan(&existing)
		if lookupErr == nil && existing > 0 {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
