package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-orm/query"
)

const authTenantSelectionTable = "_identity_auth_tenant_selection_credentials"

var authTenantSelectionColumns = []string{
	"token_hash", "subject_id", "application_key", "authentication_time", "authentication_methods", "assurance_level",
	"expires_at", "consumed_at", "created_at",
}

func (s AuthStore) CreateAuthTenantSelectionCredential(ctx context.Context, credential authmodel.AuthTenantSelectionCredential) error {
	credential.TokenHash = strings.TrimSpace(credential.TokenHash)
	credential.SubjectID = strings.TrimSpace(credential.SubjectID)
	credential.ApplicationKey = strings.TrimSpace(credential.ApplicationKey)
	if credential.TokenHash == "" || credential.SubjectID == "" || credential.ApplicationKey == "" || credential.AuthenticationTime <= 0 || credential.ExpiresAt == "" {
		return fmt.Errorf("complete Tenant selection credential is required")
	}
	now := identitypersistence.NowString()
	if credential.CreatedAt == "" {
		credential.CreatedAt = now
	}
	methods, err := json.Marshal(credential.AuthenticationMethods)
	if err != nil {
		return fmt.Errorf("encode Tenant selection authentication methods: %w", err)
	}
	statement, arguments, err := query.NewInsertBuilder(s.store.SQLRenderer(), authTenantSelectionTable).
		Columns("token_hash", "subject_id", "application_key", "authentication_time", "authentication_methods", "assurance_level", "expires_at", "consumed_at", "created_at", "updated_at").
		Values(credential.TokenHash, credential.SubjectID, credential.ApplicationKey, credential.AuthenticationTime*1000, string(methods), credential.AssuranceLevel,
			identitypersistence.TimeMillis(credential.ExpiresAt), int64(0), identitypersistence.TimeMillis(credential.CreatedAt), identitypersistence.TimeMillis(now)).Build()
	if err != nil {
		return fmt.Errorf("build Tenant selection credential insert: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s AuthStore) GetAuthTenantSelectionCredential(ctx context.Context, tokenHash, applicationKey string) (authmodel.AuthTenantSelectionCredential, bool, error) {
	statement, arguments, err := query.NewSelectBuilder(s.store.SQLRenderer(), authTenantSelectionTable).
		Columns(authTenantSelectionColumns...).
		Where(query.And(query.Equal("token_hash", strings.TrimSpace(tokenHash)), query.Equal("application_key", strings.TrimSpace(applicationKey)))).
		Limit(1).Build()
	if err != nil {
		return authmodel.AuthTenantSelectionCredential{}, false, fmt.Errorf("build Tenant selection credential lookup: %w", err)
	}
	return scanAuthTenantSelectionCredential(s.db.QueryRowContext(ctx, statement, arguments...))
}

func (s AuthStore) ConsumeAuthTenantSelectionCredentialAndCreateRefreshToken(ctx context.Context, tokenHash, applicationKey, consumedAt, targetTenantID string, replacement identitymodel.AuthRefreshToken) (bool, error) {
	targetTenantID, err := authTenantID(targetTenantID)
	if err != nil {
		return false, err
	}
	tokenHash, applicationKey = strings.TrimSpace(tokenHash), strings.TrimSpace(applicationKey)
	if tokenHash == "" || applicationKey == "" || replacement.UserID == "" || replacement.SessionID == "" || replacement.TokenHash == "" || replacement.ExpiresAt == "" {
		return false, fmt.Errorf("selection and replacement refresh token identities are required")
	}
	if consumedAt == "" {
		consumedAt = identitypersistence.NowString()
	}
	if replacement.CreatedAt == "" {
		replacement.CreatedAt = consumedAt
	}
	nowMillis := identitypersistence.TimeMillis(consumedAt)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	statement, arguments, err := query.NewUpdateBuilder(s.store.SQLRenderer(), authTenantSelectionTable).
		Set("consumed_at", nowMillis).
		Set("updated_at", nowMillis).
		Where(query.And(
			query.Equal("token_hash", tokenHash),
			query.Equal("application_key", applicationKey),
			query.Equal("consumed_at", int64(0)),
			query.GreaterThan("expires_at", nowMillis),
		)).Build()
	if err != nil {
		return false, fmt.Errorf("build Tenant selection credential consume: %w", err)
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
	statement, arguments, err = authRefreshTokenInsert(s, targetTenantID, replacement, consumedAt).Build()
	if err != nil {
		return false, fmt.Errorf("build selected Tenant refresh token insert: %w", err)
	}
	if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

type authTenantSelectionScanner interface{ Scan(...any) error }

func scanAuthTenantSelectionCredential(scanner authTenantSelectionScanner) (authmodel.AuthTenantSelectionCredential, bool, error) {
	var credential authmodel.AuthTenantSelectionCredential
	var authenticationTime, expiresAt, consumedAt, createdAt int64
	var methodsJSON string
	if err := scanner.Scan(&credential.TokenHash, &credential.SubjectID, &credential.ApplicationKey, &authenticationTime, &methodsJSON, &credential.AssuranceLevel, &expiresAt, &consumedAt, &createdAt); err == sql.ErrNoRows {
		return authmodel.AuthTenantSelectionCredential{}, false, nil
	} else if err != nil {
		return authmodel.AuthTenantSelectionCredential{}, false, err
	}
	if err := json.Unmarshal([]byte(methodsJSON), &credential.AuthenticationMethods); err != nil {
		return authmodel.AuthTenantSelectionCredential{}, false, fmt.Errorf("decode Tenant selection authentication methods: %w", err)
	}
	credential.AuthenticationTime = authenticationTime / 1000
	credential.ExpiresAt = identitypersistence.TimeString(expiresAt)
	credential.ConsumedAt = identitypersistence.TimeString(consumedAt)
	credential.CreatedAt = identitypersistence.TimeString(createdAt)
	return credential, true, nil
}
