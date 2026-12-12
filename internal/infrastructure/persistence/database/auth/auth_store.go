package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"

	database "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database"

	"github.com/domainry/domainry-foundation/idempotency"
	"github.com/domainry/domainry-foundation/secrets"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	identitytransaction "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	"github.com/domainry/domainry-orm/batch"
	"github.com/domainry/domainry-orm/query"
)

type AuthStore struct {
	store        *identitypersistence.SQLIdentityStore
	db           *sql.DB
	metrics      idempotency.MetricsCollector
	secrets      secrets.Cipher
	loginSecrets secrets.Cipher
	codeSecrets  secrets.Cipher
	totpSecrets  secrets.Cipher
}

// Ready reports whether the value-backed store has its required persistence
// dependencies. AuthStore is intentionally passed by value, so its zero value
// must be distinguished explicitly instead of being compared with nil.
func (s AuthStore) Ready() bool {
	return s.store != nil && s.db != nil
}

var authRefreshTokenColumns = []string{"user_id", "session_id", "audience", "authentication_time", "authentication_methods", "assurance_level", "token_hash", "expires_at", "revoked_at", "replaced_by_hash", "last_used_at", "created_at"}

var _ authrepository.AuthRepository = AuthStore{}
var _ authrepository.AuthMFARepository = AuthStore{}
var _ authrepository.AuthUserProjectionSecurityRepository = AuthStore{}
var _ authrepository.AuthUserDataScopeRepository = AuthStore{}
var _ authrepository.AuthCredentialDataScopeRepository = AuthStore{}
var _ authrepository.AuthPasswordResetDataScopeRepository = AuthStore{}
var _ authrepository.AuthRefreshTokenDataScopeRepository = AuthStore{}
var _ authrepository.AuthMFADataScopeRepository = AuthStore{}
var _ authrepository.AuthRefreshRotationRepository = AuthStore{}
var _ authrepository.AuthCrossTenantRefreshRotationRepository = AuthStore{}
var _ authrepository.AuthTenantMembershipRepository = AuthStore{}
var _ authrepository.AuthTenantSelectionRepository = AuthStore{}
var _ authrepository.AuthLoginAttemptRepository = AuthStore{}
var _ authrepository.AuthProviderCredentialRepository = AuthStore{}
var _ authrepository.AuthTenantLoginPolicyRepository = AuthStore{}
var _ authrepository.AuthEnterpriseDomainRepository = AuthStore{}
var _ authrepository.AuthLoginTransactionRepository = AuthStore{}
var _ authrepository.AuthOTPTransactionRepository = AuthStore{}
var _ authrepository.AuthAuthorizationCodeRepository = AuthStore{}
var _ authrepository.AuthApplicationRepository = AuthStore{}
var _ authrepository.AuthAssertionReplayRepository = AuthStore{}

func NewAuthStore(store *identitypersistence.SQLIdentityStore, metrics ...idempotency.MetricsCollector) AuthStore {
	result := AuthStore{store: store, db: store.DB()}
	if len(metrics) > 0 {
		result.metrics = metrics[0]
	}
	return result
}

func NewAuthStoreWithKeyProvider(store *identitypersistence.SQLIdentityStore, keys secrets.KeyProvider, metrics ...idempotency.MetricsCollector) AuthStore {
	result := NewAuthStore(store, metrics...)
	result.secrets = secrets.Cipher{Keys: keys, Purpose: "identity.auth-provider-credential"}
	result.loginSecrets = secrets.Cipher{Keys: keys, Purpose: "identity.auth-login-transaction"}
	result.totpSecrets = secrets.Cipher{Keys: keys, Purpose: "identity.auth-totp-factor"}
	result.codeSecrets = secrets.Cipher{Keys: keys, Purpose: "identity.auth-authorization-code"}
	return result
}

func authTenantID(value string) (string, error) {
	tenant, err := identitymodel.NewTenantID(value)
	if err != nil {
		return "", err
	}
	return tenant.String(), nil
}

func authRefreshTokenSelect(s AuthStore, tenantID string) *query.SelectBuilder {
	return query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).Columns(authRefreshTokenColumns...)
}

func authRefreshTokenInsert(s AuthStore, tenantID string, token identitymodel.AuthRefreshToken, updatedAt string) *query.InsertBuilder {
	methods, _ := json.Marshal(token.AuthenticationMethods)
	return query.NewTenantInsertBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Columns("user_id", "session_id", "audience", "authentication_time", "authentication_methods", "assurance_level", "token_hash", "expires_at", "revoked_at", "replaced_by_hash", "last_used_at", "created_at", "updated_at").
		Values(token.UserID, token.SessionID, token.Audience, token.AuthenticationTime*1000, string(methods), token.AssuranceLevel, token.TokenHash, identitypersistence.TimeMillis(token.ExpiresAt), identitypersistence.TimeMillis(token.RevokedAt), database.NullableText(token.ReplacedByHash), identitypersistence.TimeMillis(token.LastUsedAt), identitypersistence.TimeMillis(token.CreatedAt), identitypersistence.TimeMillis(updatedAt))
}

func (s AuthStore) ListUserProjectionSecurityFacts(ctx context.Context, tenantID string, userIDs []string) ([]authmodel.UserProjectionSecurityFact, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil || len(userIDs) == 0 {
		return []authmodel.UserProjectionSecurityFact{}, err
	}
	userIDs = normalizedAuthUserIDs(userIDs)
	ranges, err := (batch.Parameters{Max: s.store.MaxParameters(), Fixed: 9, PerItem: 1, MaxItems: 500}).Ranges(len(userIDs))
	if err != nil {
		return nil, fmt.Errorf("build auth projection security batches: %w", err)
	}
	facts := make([]authmodel.UserProjectionSecurityFact, 0, len(userIDs))
	for _, batch := range ranges {
		rows, err := s.queryUserProjectionSecurityFacts(ctx, tenantID, userIDs[batch.Start:batch.End])
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var fact authmodel.UserProjectionSecurityFact
			var lockedUntil, lastLoginAt int64
			if err := rows.Scan(&fact.UserID, &lockedUntil, &lastLoginAt, &fact.ActiveSessions, &fact.MFAEnabled); err != nil {
				rows.Close()
				return nil, err
			}
			fact.LockedUntil = identitypersistence.TimeString(lockedUntil)
			fact.LastLoginAt = identitypersistence.TimeString(lastLoginAt)
			facts = append(facts, fact)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return facts, nil
}

func (s AuthStore) queryUserProjectionSecurityFacts(ctx context.Context, tenantID string, userIDs []string) (*sql.Rows, error) {
	outerUserID := query.QualifiedColumn("u", "user_id")
	credentialPredicate := query.EqualExpressions(query.Column("subject_id"), outerUserID)
	refreshPredicate := query.And(query.Equal("tenant_id", tenantID), query.EqualExpressions(query.Column("user_id"), outerUserID), query.Equal("revoked_at", int64(0)), query.GreaterThan("expires_at", identitypersistence.TimeMillis(identitypersistence.NowString())))
	mfaPredicate := query.And(query.Equal("tenant_id", tenantID), query.EqualExpressions(query.Column("user_id"), outerUserID), query.Equal("status", "active"), query.NotEqual("verified_at", int64(0)))
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_users", tenantID).Alias("u").
		Projections(
			query.Project(outerUserID),
			query.Project(query.Coalesce(query.ScalarSubquery("_identity_credentials", query.Column("locked_until"), credentialPredicate), query.Value(int64(0)))),
			query.Project(query.Coalesce(query.ScalarSubquery("_identity_credentials", query.Column("last_login_at"), credentialPredicate), query.Value(int64(0)))),
			query.Project(query.ScalarSubquery("_identity_auth_refresh_tokens", query.CountAll(), refreshPredicate)),
			query.Project(query.CaseWhen(
				query.Exists("_identity_mfa_factors", mfaPredicate),
				query.Cast(query.Value(1), "INTEGER"),
			).Else(query.Cast(query.Value(0), "INTEGER"))),
		).
		Where(query.In("user_id", authStringValues(userIDs)...)).Build()
	if err != nil {
		return nil, fmt.Errorf("build auth projection security query: %w", err)
	}
	return s.db.QueryContext(ctx, statement, arguments...)
}

func normalizedAuthUserIDs(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func authStringValues(values []string) []any {
	result := make([]any, len(values))
	for index, value := range values {
		result[index] = value
	}
	return result
}

func (s AuthStore) GetIdentityCredential(ctx context.Context, tenantID, userID string) (identitymodel.IdentityCredential, bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return identitymodel.IdentityCredential{}, false, err
	}
	queryer := identityCredentialExecutor(s.db)
	if transactionExecutor := identitytransaction.ExecutorFromContext(ctx); transactionExecutor != nil {
		queryer = transactionExecutor
	}
	subjectID, found, err := s.activeCredentialSubjectID(ctx, queryer, tenantID, userID)
	if err != nil || !found {
		return identitymodel.IdentityCredential{}, false, err
	}
	statement, arguments, err := query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_credentials").
		Columns("subject_id", "password_hash", "password_updated_at", "failed_login_count", "locked_until", "last_login_at", "must_change_password").
		Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return identitymodel.IdentityCredential{}, false, fmt.Errorf("build identity credential query: %w", err)
	}
	row := queryer.QueryRowContext(ctx, statement, arguments...)
	var credential identitymodel.IdentityCredential
	var passwordUpdatedAt, lockedUntil, lastLoginAt int64
	if err := row.Scan(&credential.UserID, &credential.PasswordHash, &passwordUpdatedAt, &credential.FailedLoginCount, &lockedUntil, &lastLoginAt, &credential.MustChangePassword); err != nil {
		if err == sql.ErrNoRows {
			return identitymodel.IdentityCredential{}, false, nil
		}
		return identitymodel.IdentityCredential{}, false, err
	}
	credential.PasswordUpdatedAt = identitypersistence.TimeString(passwordUpdatedAt)
	credential.LockedUntil, credential.LastLoginAt = identitypersistence.TimeString(lockedUntil), identitypersistence.TimeString(lastLoginAt)
	return credential, true, nil
}

func (s AuthStore) UpsertIdentityCredential(ctx context.Context, tenantID string, credential identitymodel.IdentityCredential) error {
	executor := identityCredentialExecutor(s.db)
	if transactionExecutor := identitytransaction.ExecutorFromContext(ctx); transactionExecutor != nil {
		executor = transactionExecutor
	}
	return s.UpsertIdentityCredentialWithExecutor(ctx, executor, tenantID, credential)
}

type identityCredentialExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s AuthStore) UpsertIdentityCredentialWithExecutor(ctx context.Context, execer identityCredentialExecutor, tenantID string, credential identitymodel.IdentityCredential) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	if credential.UserID == "" || credential.PasswordHash == "" {
		return fmt.Errorf("credential user id and password hash are required")
	}
	subjectID, found, err := s.activeCredentialSubjectID(ctx, execer, tenantID, credential.UserID)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("active Identity Tenant membership for credential subject %q not found", credential.UserID)
	}
	now := identitypersistence.NowString()
	if credential.PasswordUpdatedAt == "" {
		credential.PasswordUpdatedAt = now
	}
	insert := query.NewInsertBuilder(s.store.SQLRenderer(), "_identity_credentials").
		Columns("subject_id", "password_hash", "password_updated_at", "failed_login_count", "locked_until", "last_login_at", "must_change_password", "created_at", "updated_at").
		Values(subjectID, credential.PasswordHash, identitypersistence.TimeMillis(credential.PasswordUpdatedAt), credential.FailedLoginCount, identitypersistence.TimeMillis(credential.LockedUntil), identitypersistence.TimeMillis(credential.LastLoginAt), credential.MustChangePassword, identitypersistence.TimeMillis(now), identitypersistence.TimeMillis(now))
	s.store.ApplyUpsert(insert, []string{"subject_id"}, "password_hash", "password_updated_at", "failed_login_count", "locked_until", "last_login_at", "must_change_password", "updated_at")
	statement, arguments, err := insert.Build()
	if err != nil {
		return fmt.Errorf("build identity credential upsert: %w", err)
	}
	_, err = execer.ExecContext(ctx, statement, arguments...)
	return err
}

func (s AuthStore) RecordIdentityLoginSuccess(ctx context.Context, tenantID, userID, at string) error {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	if at == "" {
		at = identitypersistence.NowString()
	}
	subjectID, found, err := s.activeCredentialSubjectID(ctx, s.db, tenantID, userID)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("active Identity Tenant membership for credential subject %q not found", userID)
	}
	statement, arguments, err := query.NewUpdateBuilder(s.store.SQLRenderer(), "_identity_credentials").
		Set("failed_login_count", 0).Set("locked_until", int64(0)).Set("last_login_at", identitypersistence.TimeMillis(at)).Set("updated_at", identitypersistence.TimeMillis(at)).Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return fmt.Errorf("build identity login success update: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s AuthStore) RecordIdentityLoginFailure(ctx context.Context, tenantID, userID string, maxFailures int, lockedUntil, at string) error {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return fmt.Errorf("credential user id is required")
	}
	if at == "" {
		at = identitypersistence.NowString()
	}
	subjectID, found, err := s.activeCredentialSubjectID(ctx, s.db, tenantID, userID)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("active Identity Tenant membership for credential subject %q not found", userID)
	}
	update := query.NewUpdateBuilder(s.store.SQLRenderer(), "_identity_credentials").
		SetExpression("failed_login_count", query.Add(query.Column("failed_login_count"), query.Value(1)))
	if maxFailures > 0 {
		if strings.TrimSpace(lockedUntil) == "" {
			return fmt.Errorf("credential lock timestamp is required")
		}
		update.SetExpression("locked_until", query.CaseWhen(
			query.GreaterThanOrEqualExpressions(query.Add(query.Column("failed_login_count"), query.Value(1)), query.Value(maxFailures)),
			identitypersistence.TimeMillis(lockedUntil),
		).Else(query.Column("locked_until")))
	}
	statement, arguments, err := update.Set("updated_at", identitypersistence.TimeMillis(at)).Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return fmt.Errorf("build identity login failure update: %w", err)
	}
	result, err := s.db.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("credential login failure update affected %d rows", changed)
	}
	return nil
}

func (s AuthStore) activeCredentialSubjectID(ctx context.Context, queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tenantID, userID string) (string, bool, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return "", false, nil
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_tenant_memberships", tenantID).
		Columns("subject_id").
		Where(query.And(query.Equal("user_id", userID), query.Equal("status", string(identitymodel.IdentityStatusActive)))).
		Limit(1).Build()
	if err != nil {
		return "", false, fmt.Errorf("build active credential membership query: %w", err)
	}
	var subjectID string
	if err := queryer.QueryRowContext(ctx, statement, arguments...).Scan(&subjectID); err == sql.ErrNoRows {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	return subjectID, true, nil
}

func (s AuthStore) CreateAuthRefreshToken(ctx context.Context, tenantID string, token identitymodel.AuthRefreshToken) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	if token.UserID == "" || token.SessionID == "" || token.TokenHash == "" || token.ExpiresAt == "" {
		return fmt.Errorf("refresh token user id, session id, hash, and expiry are required")
	}
	now := identitypersistence.NowString()
	if token.CreatedAt == "" {
		token.CreatedAt = now
	}
	statement, arguments, err := authRefreshTokenInsert(s, tenantID, token, now).Build()
	if err != nil {
		return fmt.Errorf("build auth refresh token insert: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s AuthStore) GetAuthRefreshTokenByHash(ctx context.Context, tenantID, tokenHash string) (identitymodel.AuthRefreshToken, bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return identitymodel.AuthRefreshToken{}, false, err
	}
	statement, arguments, err := authRefreshTokenSelect(s, tenantID).Where(query.Equal("token_hash", tokenHash)).Build()
	if err != nil {
		return identitymodel.AuthRefreshToken{}, false, fmt.Errorf("build auth refresh token query: %w", err)
	}
	row := s.db.QueryRowContext(ctx, statement, arguments...)
	token, err := identitypersistence.ScanAuthRefreshToken(row)
	if err == sql.ErrNoRows {
		return identitymodel.AuthRefreshToken{}, false, nil
	}
	return token, err == nil, err
}

// GlobalRefreshTokenTenant resolves an opaque browser refresh credential to
// its owning Tenant before a scoped authentication request is constructed.
// Token hashes are not globally unique by schema, so ambiguous matches fail
// closed instead of selecting an arbitrary Tenant.
func (s AuthStore) GlobalRefreshTokenTenant(ctx context.Context, tokenHash string) (string, bool, error) {
	tokenHash = strings.TrimSpace(tokenHash)
	if tokenHash == "" {
		return "", false, nil
	}
	statement, arguments, err := query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens").
		Columns("tenant_id").
		Where(query.Equal("token_hash", tokenHash)).
		OrderBy(query.Ascending("tenant_id")).
		Build()
	if err != nil {
		return "", false, fmt.Errorf("build global auth refresh tenant query: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	tenantID := ""
	for rows.Next() {
		var candidate string
		if err := rows.Scan(&candidate); err != nil {
			return "", false, err
		}
		candidate = strings.TrimSpace(candidate)
		if tenantID != "" && tenantID != candidate {
			return "", false, nil
		}
		tenantID = candidate
	}
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	if tenantID == "" {
		return "", false, nil
	}
	if _, err := authTenantID(tenantID); err != nil {
		return "", false, err
	}
	return tenantID, true, nil
}

func (s AuthStore) RevokeAuthRefreshToken(ctx context.Context, tenantID, tokenHash, revokedAt, replacedByHash string) error {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	if revokedAt == "" {
		revokedAt = identitypersistence.NowString()
	}
	statement, arguments, err := query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Set("revoked_at", identitypersistence.TimeMillis(revokedAt)).Set("replaced_by_hash", database.NullableText(replacedByHash)).Set("last_used_at", identitypersistence.TimeMillis(revokedAt)).Set("updated_at", identitypersistence.TimeMillis(revokedAt)).
		Where(query.Equal("token_hash", tokenHash)).Build()
	if err != nil {
		return fmt.Errorf("build auth refresh token revoke: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s AuthStore) RotateAuthRefreshToken(ctx context.Context, tenantID, tokenHash, revokedAt string, replacement identitymodel.AuthRefreshToken) (bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return false, err
	}
	if tokenHash == "" || replacement.UserID == "" || replacement.SessionID == "" || replacement.TokenHash == "" || replacement.ExpiresAt == "" {
		return false, fmt.Errorf("old and replacement refresh token identities are required")
	}
	if revokedAt == "" {
		revokedAt = identitypersistence.NowString()
	}
	if replacement.CreatedAt == "" {
		replacement.CreatedAt = revokedAt
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	statement, arguments, err := query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Set("revoked_at", identitypersistence.TimeMillis(revokedAt)).Set("replaced_by_hash", replacement.TokenHash).Set("last_used_at", identitypersistence.TimeMillis(revokedAt)).Set("updated_at", identitypersistence.TimeMillis(revokedAt)).
		Where(query.And(query.Equal("token_hash", tokenHash), query.Equal("revoked_at", int64(0)))).Build()
	if err != nil {
		return false, fmt.Errorf("build auth refresh token rotation claim: %w", err)
	}
	result, err := tx.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if changed != 1 {
		return false, nil
	}
	statement, arguments, err = authRefreshTokenInsert(s, tenantID, replacement, revokedAt).Build()
	if err != nil {
		return false, fmt.Errorf("build replacement auth refresh token insert: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s AuthStore) RotateAuthRefreshTokenAcrossTenants(ctx context.Context, currentTenantID, targetTenantID, tokenHash, revokedAt string, replacement identitymodel.AuthRefreshToken) (bool, error) {
	currentTenantID, err := authTenantID(currentTenantID)
	if err != nil {
		return false, err
	}
	targetTenantID, err = authTenantID(targetTenantID)
	if err != nil {
		return false, err
	}
	if currentTenantID == targetTenantID {
		return s.RotateAuthRefreshToken(ctx, currentTenantID, tokenHash, revokedAt, replacement)
	}
	if tokenHash == "" || replacement.UserID == "" || replacement.SessionID == "" || replacement.TokenHash == "" || replacement.ExpiresAt == "" {
		return false, fmt.Errorf("old and replacement refresh token identities are required")
	}
	if revokedAt == "" {
		revokedAt = identitypersistence.NowString()
	}
	if replacement.CreatedAt == "" {
		replacement.CreatedAt = revokedAt
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	statement, arguments, err := query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", currentTenantID).
		Set("revoked_at", identitypersistence.TimeMillis(revokedAt)).
		Set("replaced_by_hash", replacement.TokenHash).
		Set("last_used_at", identitypersistence.TimeMillis(revokedAt)).
		Set("updated_at", identitypersistence.TimeMillis(revokedAt)).
		Where(query.And(query.Equal("token_hash", tokenHash), query.Equal("revoked_at", int64(0)))).Build()
	if err != nil {
		return false, fmt.Errorf("build cross-Tenant auth refresh token rotation claim: %w", err)
	}
	result, err := tx.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if changed != 1 {
		return false, nil
	}
	statement, arguments, err = authRefreshTokenInsert(s, targetTenantID, replacement, revokedAt).Build()
	if err != nil {
		return false, fmt.Errorf("build cross-Tenant replacement auth refresh token insert: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s AuthStore) ActiveIdentitySubjectForUser(ctx context.Context, tenantID, userID string) (string, bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return "", false, err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return "", false, nil
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_tenant_memberships", tenantID).
		Columns("subject_id").
		Where(query.And(query.Equal("user_id", userID), query.Equal("status", string(identitymodel.IdentityStatusActive)))).
		Limit(1).Build()
	if err != nil {
		return "", false, fmt.Errorf("build active Identity subject membership lookup: %w", err)
	}
	var subjectID string
	if err := s.db.QueryRowContext(ctx, statement, arguments...).Scan(&subjectID); err == sql.ErrNoRows {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	subjectID = strings.TrimSpace(subjectID)
	return subjectID, subjectID != "", nil
}

func (s AuthStore) GetActiveIdentityTenantMembership(ctx context.Context, tenantID, subjectID string) (identitymodel.IdentityTenantMembership, bool, error) {
	return s.store.GetActiveIdentityTenantMembership(ctx, tenantID, subjectID)
}

func (s AuthStore) ListActiveIdentityTenantMemberships(ctx context.Context, subjectID string) ([]identitymodel.IdentityTenantMembership, error) {
	return s.store.ListActiveIdentityTenantMemberships(ctx, subjectID)
}

func (s AuthStore) ListAuthRefreshTokensForUser(ctx context.Context, tenantID, userID string) ([]identitymodel.AuthRefreshToken, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	statement, arguments, err := authRefreshTokenSelect(s, tenantID).Where(query.Equal("user_id", userID)).OrderBy(query.Descending("created_at")).Build()
	if err != nil {
		return nil, fmt.Errorf("build auth refresh tokens query: %w", err)
	}
	rows, err := s.store.QueryIdentityContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []identitymodel.AuthRefreshToken{}
	for rows.Next() {
		token, err := identitypersistence.ScanAuthRefreshToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, token)
	}
	return out, rows.Err()
}

func (s AuthStore) RevokeAuthRefreshTokensForUser(ctx context.Context, tenantID, userID, revokedAt string) (int, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return 0, err
	}
	if revokedAt == "" {
		revokedAt = identitypersistence.NowString()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	predicate := query.And(query.Equal("user_id", userID), query.Equal("revoked_at", int64(0)))
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Columns("session_id", "expires_at").Where(predicate).Build()
	if err != nil {
		return 0, fmt.Errorf("build active auth sessions query: %w", err)
	}
	rows, err := tx.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	now := identitypersistence.TimeMillis(revokedAt)
	active := map[string]struct{}{}
	for rows.Next() {
		var sessionID string
		var expiresAt int64
		if err := rows.Scan(&sessionID, &expiresAt); err != nil {
			rows.Close()
			return 0, err
		}
		if expiresAt > now {
			active[sessionID] = struct{}{}
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	statement, arguments, err = query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Set("revoked_at", identitypersistence.TimeMillis(revokedAt)).Set("last_used_at", identitypersistence.TimeMillis(revokedAt)).Set("updated_at", identitypersistence.TimeMillis(revokedAt)).Where(predicate).Build()
	if err != nil {
		return 0, fmt.Errorf("build auth sessions revoke: %w", err)
	}
	result, err := tx.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	if _, err := result.RowsAffected(); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(active), nil
}

func (s AuthStore) AuthSessionState(ctx context.Context, tenantID, userID, sessionID string, now time.Time) (string, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return authrepository.AuthSessionStateMissing, err
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Columns("expires_at", "revoked_at").Where(query.And(query.Equal("user_id", userID), query.Equal("session_id", sessionID))).Build()
	if err != nil {
		return authrepository.AuthSessionStateMissing, fmt.Errorf("build auth session state query: %w", err)
	}
	rows, err := s.store.QueryIdentityContext(ctx, statement, arguments...)
	if err != nil {
		return authrepository.AuthSessionStateMissing, err
	}
	defer rows.Close()
	found, revoked := false, false
	for rows.Next() {
		found = true
		var expiresAt, revokedAt int64
		if err := rows.Scan(&expiresAt, &revokedAt); err != nil {
			return authrepository.AuthSessionStateMissing, err
		}
		if revokedAt != 0 {
			revoked = true
			continue
		}
		if expiresAt > now.UTC().UnixMilli() {
			return authrepository.AuthSessionStateActive, nil
		}
	}
	if err := rows.Err(); err != nil {
		return authrepository.AuthSessionStateMissing, err
	}
	if revoked {
		return authrepository.AuthSessionStateRevoked, nil
	}
	if found {
		return authrepository.AuthSessionStateExpired, nil
	}
	return authrepository.AuthSessionStateMissing, nil
}

func (s AuthStore) RevokeOtherAuthSessions(ctx context.Context, tenantID, userID, currentSessionID, revokedAt string) (int, error) {
	return s.revokeLogicalSessions(ctx, tenantID, userID, currentSessionID, true, revokedAt)
}

func (s AuthStore) RevokeAuthSession(ctx context.Context, tenantID, userID, sessionID, revokedAt string) (int, error) {
	return s.revokeLogicalSessions(ctx, tenantID, userID, sessionID, false, revokedAt)
}

func (s AuthStore) revokeLogicalSessions(ctx context.Context, tenantID, userID, sessionID string, exclude bool, revokedAt string) (int, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(sessionID) == "" {
		return 0, fmt.Errorf("auth session user and session id are required")
	}
	if revokedAt == "" {
		revokedAt = identitypersistence.NowString()
	}
	var sessionPredicate query.Predicate = query.Equal("session_id", sessionID)
	if exclude {
		sessionPredicate = query.NotEqual("session_id", sessionID)
	}
	predicate := query.And(query.Equal("user_id", userID), sessionPredicate, query.Equal("revoked_at", int64(0)))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	// Acquire the write slot before reading the candidate sessions. SQLite starts
	// deferred transactions as readers; two concurrent callers that both read
	// first cannot safely upgrade the older snapshot to a writer. The no-op
	// update serializes that transition while retaining the same predicate and
	// transaction semantics on every supported database.
	statement, arguments, err := query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		SetExpression("updated_at", query.Column("updated_at")).Where(predicate).Build()
	if err != nil {
		return 0, fmt.Errorf("build logical auth sessions write fence: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return 0, err
	}
	statement, arguments, err = query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Columns("session_id", "expires_at").Where(predicate).Build()
	if err != nil {
		return 0, fmt.Errorf("build logical auth sessions query: %w", err)
	}
	rows, err := tx.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return 0, err
	}
	active := map[string]struct{}{}
	now := identitypersistence.TimeMillis(revokedAt)
	for rows.Next() {
		var candidate string
		var expiresAt int64
		if err := rows.Scan(&candidate, &expiresAt); err != nil {
			rows.Close()
			return 0, err
		}
		if expiresAt > now {
			active[candidate] = struct{}{}
		}
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	statement, arguments, err = query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_auth_refresh_tokens", tenantID).
		Set("revoked_at", identitypersistence.TimeMillis(revokedAt)).Set("last_used_at", identitypersistence.TimeMillis(revokedAt)).Set("updated_at", identitypersistence.TimeMillis(revokedAt)).Where(predicate).Build()
	if err != nil {
		return 0, fmt.Errorf("build logical auth sessions revoke: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(active), nil
}

func (s AuthStore) ListIdentityExternalAccounts(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityExternalAccount, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	builder := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_external_accounts", tenantID).
		Columns("id", "external_account_id", "user_id", "provider", "provider_subject", "email", "phone", "display_name", "avatar_url", "metadata", "linked_at")
	if strings.TrimSpace(userID) != "" {
		builder.Where(query.Equal("user_id", userID))
	}
	statement, arguments, err := builder.OrderBy(query.Ascending("provider"), query.Ascending("provider_subject")).Build()
	if err != nil {
		return nil, fmt.Errorf("build identity external accounts query: %w", err)
	}
	rows, err := s.store.QueryIdentityContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []identitymodel.IdentityExternalAccount{}
	for rows.Next() {
		var account identitymodel.IdentityExternalAccount
		var email, phone, displayName, avatarURL, metadata sql.NullString
		var linkedAt int64
		if err := rows.Scan(&account.ID, &account.ExternalAccountID, &account.UserID, &account.Provider, &account.ProviderSubject, &email, &phone, &displayName, &avatarURL, &metadata, &linkedAt); err != nil {
			return nil, err
		}
		account.Email, account.Phone = identitypersistence.ValueFromNull(email), identitypersistence.ValueFromNull(phone)
		account.DisplayName, account.AvatarURL, account.Metadata = identitypersistence.ValueFromNull(displayName), identitypersistence.ValueFromNull(avatarURL), identitypersistence.ValueFromNull(metadata)
		account.LinkedAt = identitypersistence.TimeString(linkedAt)
		out = append(out, account)
	}
	return out, rows.Err()
}

func (s AuthStore) GlobalExternalAccountTenant(ctx context.Context, provider, providerSubject string) (string, bool, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	providerSubject = strings.TrimSpace(providerSubject)
	if provider == "" || providerSubject == "" {
		return "", false, nil
	}
	statement, arguments, err := query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_external_accounts").
		Columns("tenant_id").
		Where(query.And(query.Equal("provider", provider), query.Equal("provider_subject", providerSubject))).
		OrderBy(query.Ascending("tenant_id")).
		Limit(2).
		Build()
	if err != nil {
		return "", false, fmt.Errorf("build global external account tenant query: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	tenantID := ""
	for rows.Next() {
		var candidate string
		if err := rows.Scan(&candidate); err != nil {
			return "", false, err
		}
		candidate = strings.TrimSpace(candidate)
		if tenantID != "" {
			return "", false, nil
		}
		tenantID = candidate
	}
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	if tenantID == "" {
		return "", false, nil
	}
	if _, err := authTenantID(tenantID); err != nil {
		return "", false, err
	}
	return tenantID, true, nil
}

func (s AuthStore) GlobalLoginTenant(ctx context.Context, login string) (string, bool, error) {
	loginKey := identitymodel.IdentityLoginNameKey(login)
	if loginKey == nil {
		return "", false, nil
	}
	statement, arguments, err := query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_subjects").
		Columns("subject_id").
		Where(query.And(query.Or(
			query.Equal("login_name_key", loginKey),
			query.Equal("subject_id", strings.TrimSpace(login)),
		), query.Equal("status", string(identitymodel.IdentityStatusActive)))).
		Limit(1).
		Build()
	if err != nil {
		return "", false, fmt.Errorf("build global login subject query: %w", err)
	}
	var subjectID string
	if err := s.db.QueryRowContext(ctx, statement, arguments...).Scan(&subjectID); err == sql.ErrNoRows {
		return "", false, nil
	} else if err != nil {
		return "", false, err
	}
	statement, arguments, err = query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_tenant_memberships").
		Columns("tenant_id").
		Where(query.And(query.Equal("subject_id", subjectID), query.Equal("status", string(identitymodel.IdentityStatusActive)))).
		OrderBy(query.Ascending("tenant_id")).
		Limit(2).
		Build()
	if err != nil {
		return "", false, fmt.Errorf("build global login membership query: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	tenantID := ""
	for rows.Next() {
		var candidate string
		if err := rows.Scan(&candidate); err != nil {
			return "", false, err
		}
		candidate = strings.TrimSpace(candidate)
		if tenantID != "" && tenantID != candidate {
			return "", false, nil
		}
		tenantID = candidate
	}
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	if tenantID == "" {
		return "", false, nil
	}
	if _, err := authTenantID(tenantID); err != nil {
		return "", false, err
	}
	return tenantID, true, nil
}

func (s AuthStore) UpsertIdentityExternalAccount(ctx context.Context, tenantID string, account identitymodel.IdentityExternalAccount) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	if account.ExternalAccountID == "" || account.UserID == "" || account.Provider == "" || account.ProviderSubject == "" {
		return fmt.Errorf("external account id, user id, provider, and subject are required")
	}
	now := identitypersistence.NowString()
	if account.LinkedAt == "" {
		account.LinkedAt = now
	}
	insert := query.NewTenantInsertBuilder(s.store.SQLRenderer(), "_identity_external_accounts", tenantID).
		Columns("external_account_id", "user_id", "provider", "provider_subject", "email", "phone", "display_name", "avatar_url", "metadata", "linked_at", "created_at", "updated_at").
		Values(account.ExternalAccountID, account.UserID, account.Provider, account.ProviderSubject, database.NullableText(account.Email), database.NullableText(account.Phone), database.NullableText(account.DisplayName), database.NullableText(account.AvatarURL), database.NullableText(account.Metadata), identitypersistence.TimeMillis(account.LinkedAt), identitypersistence.TimeMillis(now), identitypersistence.TimeMillis(now))
	s.store.ApplyUpsert(insert, []string{"external_account_id"}, "user_id", "provider", "provider_subject", "email", "phone", "display_name", "avatar_url", "metadata", "linked_at", "updated_at")
	statement, arguments, err := insert.Build()
	if err != nil {
		return fmt.Errorf("build identity external account upsert: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s AuthStore) ListIdentityMFAFactors(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityMFAFactor, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("MFA factor user id is required")
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_mfa_factors", tenantID).
		Columns("id", "mfa_factor_id", "user_id", "factor_type", "label", "provider", "provider_ref", "status", "verified_at", "last_used_at", "created_at", "updated_at").
		Where(query.Equal("user_id", userID)).OrderBy(query.Ascending("created_at"), query.Ascending("id")).Build()
	if err != nil {
		return nil, fmt.Errorf("build identity MFA factors query: %w", err)
	}
	rows, err := s.store.QueryIdentityContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	factors := []identitymodel.IdentityMFAFactor{}
	for rows.Next() {
		var factor identitymodel.IdentityMFAFactor
		var label, provider, providerRef sql.NullString
		var verifiedAt, lastUsedAt, createdAt, updatedAt int64
		if err := rows.Scan(&factor.ID, &factor.MFAFactorID, &factor.UserID, &factor.Type, &label, &provider, &providerRef, &factor.Status, &verifiedAt, &lastUsedAt, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		factor.Label = identitypersistence.ValueFromNull(label)
		factor.Provider = identitypersistence.ValueFromNull(provider)
		factor.ProviderRef = identitypersistence.ValueFromNull(providerRef)
		factor.VerifiedAt = identitypersistence.TimeString(verifiedAt)
		factor.LastUsedAt = identitypersistence.TimeString(lastUsedAt)
		factor.CreatedAt = identitypersistence.TimeString(createdAt)
		factor.UpdatedAt = identitypersistence.TimeString(updatedAt)
		factors = append(factors, factor)
	}
	return factors, rows.Err()
}

func (s AuthStore) UpsertIdentityMFAFactor(ctx context.Context, tenantID string, factor identitymodel.IdentityMFAFactor) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	factor.MFAFactorID, factor.UserID = strings.TrimSpace(factor.MFAFactorID), strings.TrimSpace(factor.UserID)
	factor.Type, factor.Status = strings.TrimSpace(factor.Type), strings.TrimSpace(factor.Status)
	if factor.MFAFactorID == "" || factor.UserID == "" || factor.Type == "" || factor.Status == "" {
		return fmt.Errorf("MFA factor id, user id, type, and status are required")
	}
	now := identitypersistence.NowString()
	if factor.CreatedAt == "" {
		factor.CreatedAt = now
	}
	factor.UpdatedAt = now
	insert := query.NewTenantInsertBuilder(s.store.SQLRenderer(), "_identity_mfa_factors", tenantID).
		Columns("mfa_factor_id", "user_id", "factor_type", "label", "provider", "provider_ref", "status", "verified_at", "last_used_at", "created_at", "updated_at").
		Values(factor.MFAFactorID, factor.UserID, factor.Type, database.NullableText(factor.Label), database.NullableText(factor.Provider), database.NullableText(factor.ProviderRef), factor.Status, identitypersistence.TimeMillis(factor.VerifiedAt), identitypersistence.TimeMillis(factor.LastUsedAt), identitypersistence.TimeMillis(factor.CreatedAt), identitypersistence.TimeMillis(factor.UpdatedAt))
	s.store.ApplyUpsert(insert, []string{"mfa_factor_id"}, "user_id", "factor_type", "label", "provider", "provider_ref", "status", "verified_at", "last_used_at", "updated_at")
	statement, arguments, err := insert.Build()
	if err != nil {
		return fmt.Errorf("build identity MFA factor upsert: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s AuthStore) RevokeIdentityMFAFactor(ctx context.Context, tenantID, userID, factorID string) error {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	userID, factorID = strings.TrimSpace(userID), strings.TrimSpace(factorID)
	if userID == "" || factorID == "" {
		return fmt.Errorf("MFA factor user id and factor id are required")
	}
	statement, arguments, err := query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_mfa_factors", tenantID).
		Set("status", "disabled").Set("updated_at", identitypersistence.TimeMillis(identitypersistence.NowString())).
		Where(query.And(query.Equal("user_id", userID), query.Equal("mfa_factor_id", factorID))).Build()
	if err != nil {
		return fmt.Errorf("build identity MFA factor revoke: %w", err)
	}
	result, err := s.db.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("MFA factor not found")
	}
	return nil
}

func (s AuthStore) RemoveIdentityExternalAccount(ctx context.Context, tenantID, accountID string) error {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return err
	}
	statement, arguments, err := query.NewTenantDeleteBuilder(s.store.SQLRenderer(), "_identity_external_accounts", tenantID).Where(query.Equal("external_account_id", accountID)).Build()
	if err != nil {
		return fmt.Errorf("build identity external account delete: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}
