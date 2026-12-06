package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
)

const identityServiceCredentialTable = "_identity_service_credentials"

type identityServiceCredentialExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *SQLIdentityStore) ListIdentityServiceCredentials(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityServiceCredential, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	statement, arguments, err := identityServiceCredentialSelect(s.sqlRenderer(), tenantID).
		Where(query.Equal("user_id", userID)).OrderBy(query.Descending("created_at"), query.Ascending("credential_id")).Build()
	if err != nil {
		return nil, fmt.Errorf("build service credential list: %w", err)
	}
	rows, err := s.reader(ctx).QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []identitymodel.IdentityServiceCredential{}
	for rows.Next() {
		credential, scanErr := scanIdentityServiceCredential(rows, tenantID)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, credential)
	}
	return result, rows.Err()
}

func (s *SQLIdentityStore) CreateIdentityServiceCredential(ctx context.Context, credential identitymodel.IdentityServiceCredential, digest string) error {
	tenantID, err := identityTenantID(credential.TenantID)
	if err != nil {
		return err
	}
	return s.insertIdentityServiceCredential(ctx, s.db, tenantID, credential, digest)
}

func (s *SQLIdentityStore) GetIdentityServiceCredential(ctx context.Context, tenantID, credentialID string) (identitymodel.IdentityServiceCredential, bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, false, err
	}
	statement, arguments, err := identityServiceCredentialSelect(s.sqlRenderer(), tenantID).
		Where(query.Equal("credential_id", credentialID)).Limit(1).Build()
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, false, fmt.Errorf("build service credential lookup: %w", err)
	}
	credential, err := scanIdentityServiceCredential(s.reader(ctx).QueryRowContext(ctx, statement, arguments...), tenantID)
	if err == sql.ErrNoRows {
		return identitymodel.IdentityServiceCredential{}, false, nil
	}
	return credential, err == nil, err
}

func (s *SQLIdentityStore) FindIdentityServiceCredentialByDigest(ctx context.Context, tenantID, applicationKey, digest string) (identitymodel.IdentityServiceCredential, bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, false, err
	}
	statement, arguments, err := identityServiceCredentialSelect(s.sqlRenderer(), tenantID).
		Where(query.And(query.Equal("application_key", applicationKey), query.Equal("token_digest", digest))).Limit(1).Build()
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, false, fmt.Errorf("build service credential digest lookup: %w", err)
	}
	credential, err := scanIdentityServiceCredential(s.reader(ctx).QueryRowContext(ctx, statement, arguments...), tenantID)
	if err == sql.ErrNoRows {
		return identitymodel.IdentityServiceCredential{}, false, nil
	}
	return credential, err == nil, err
}

func (s *SQLIdentityStore) FindIdentityServiceCredentialByDigestGlobal(ctx context.Context, digest string) (identitymodel.IdentityServiceCredential, bool, error) {
	statement, arguments, err := query.NewSelectBuilder(s.sqlRenderer(), identityServiceCredentialTable).
		Columns("tenant_id", "credential_id", "user_id", "application_key", "label", "audiences_json", "grants_json", "expires_at", "status", "last_used_at", "created_at", "updated_at").
		Where(query.Equal("token_digest", digest)).Limit(2).Build()
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, false, fmt.Errorf("build global service credential digest lookup: %w", err)
	}
	rows, err := s.reader(ctx).QueryContext(ctx, statement, arguments...)
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return identitymodel.IdentityServiceCredential{}, false, rows.Err()
	}
	credential, err := scanGlobalIdentityServiceCredential(rows)
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, false, err
	}
	if rows.Next() {
		return identitymodel.IdentityServiceCredential{}, false, fmt.Errorf("service credential digest is not globally unique")
	}
	return credential, true, rows.Err()
}

func (s *SQLIdentityStore) RotateIdentityServiceCredential(ctx context.Context, replacement identitymodel.IdentityServiceCredential, digest, replacedCredentialID string) error {
	tenantID, err := identityTenantID(replacement.TenantID)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := timeMillis(replacement.CreatedAt)
	statement, arguments, err := query.NewTenantUpdateBuilder(s.sqlRenderer(), identityServiceCredentialTable, tenantID).
		Set("status", string(identitymodel.IdentityServiceCredentialRevoked)).Set("updated_at", now).
		Where(query.And(query.Equal("credential_id", replacedCredentialID), query.Equal("user_id", replacement.UserID), query.Equal("status", string(identitymodel.IdentityServiceCredentialActive)))).Build()
	if err != nil {
		return fmt.Errorf("build service credential rotation revoke: %w", err)
	}
	result, err := tx.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return fmt.Errorf("active service credential %q not found", replacedCredentialID)
	}
	if err := s.insertIdentityServiceCredential(ctx, tx, tenantID, replacement, digest); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLIdentityStore) RevokeIdentityServiceCredential(ctx context.Context, tenantID, credentialID string) (bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return false, err
	}
	statement, arguments, err := query.NewTenantUpdateBuilder(s.sqlRenderer(), identityServiceCredentialTable, tenantID).
		Set("status", string(identitymodel.IdentityServiceCredentialRevoked)).Set("updated_at", time.Now().UTC().UnixMilli()).
		Where(query.And(query.Equal("credential_id", credentialID), query.Equal("status", string(identitymodel.IdentityServiceCredentialActive)))).Build()
	if err != nil {
		return false, fmt.Errorf("build service credential revocation: %w", err)
	}
	result, err := s.db.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s *SQLIdentityStore) TouchIdentityServiceCredential(ctx context.Context, tenantID, credentialID, usedAt string) error {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return err
	}
	usedAtMillis := timeMillis(usedAt)
	statement, arguments, err := query.NewTenantUpdateBuilder(s.sqlRenderer(), identityServiceCredentialTable, tenantID).
		Set("last_used_at", usedAtMillis).Set("updated_at", usedAtMillis).
		Where(query.And(query.Equal("credential_id", credentialID), query.Equal("status", string(identitymodel.IdentityServiceCredentialActive)))).Build()
	if err != nil {
		return fmt.Errorf("build service credential usage update: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s *SQLIdentityStore) IdentityServiceCredentialActive(ctx context.Context, tenantID, applicationKey, credentialID string) (bool, error) {
	credential, found, err := s.GetIdentityServiceCredential(ctx, tenantID, credentialID)
	if err != nil || !found || credential.ApplicationKey != applicationKey || credential.Status != identitymodel.IdentityServiceCredentialActive {
		return false, err
	}
	expiresAt, err := time.Parse(time.RFC3339, credential.ExpiresAt)
	if err != nil || !expiresAt.After(time.Now().UTC()) {
		return false, nil
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.sqlRenderer(), "_identity_users", tenantID).
		Columns("status", "account_type").Where(query.Equal("user_id", credential.UserID)).Limit(1).Build()
	if err != nil {
		return false, fmt.Errorf("build service credential owner lookup: %w", err)
	}
	var status, accountType string
	if err := s.reader(ctx).QueryRowContext(ctx, statement, arguments...).Scan(&status, &accountType); err == sql.ErrNoRows {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return status == string(identitymodel.IdentityStatusActive) && (accountType == string(identitymodel.IdentityAccountService) || accountType == string(identitymodel.IdentityAccountAutomation)), nil
}

func (s *SQLIdentityStore) insertIdentityServiceCredential(ctx context.Context, executor identityServiceCredentialExecer, tenantID string, credential identitymodel.IdentityServiceCredential, digest string) error {
	audiences, err := json.Marshal(credential.Audiences)
	if err != nil {
		return err
	}
	grants, err := json.Marshal(credential.Grants)
	if err != nil {
		return err
	}
	statement, arguments, err := query.NewTenantInsertBuilder(s.sqlRenderer(), identityServiceCredentialTable, tenantID).
		Columns("credential_id", "user_id", "application_key", "label", "token_digest", "audiences_json", "grants_json", "expires_at", "status", "last_used_at", "created_at", "updated_at").
		Values(credential.CredentialID, credential.UserID, credential.ApplicationKey, credential.Label, digest, string(audiences), string(grants), timeMillis(credential.ExpiresAt), string(credential.Status), int64(0), timeMillis(credential.CreatedAt), timeMillis(credential.UpdatedAt)).Build()
	if err != nil {
		return fmt.Errorf("build service credential insert: %w", err)
	}
	_, err = executor.ExecContext(ctx, statement, arguments...)
	return err
}

func identityServiceCredentialSelect(renderer ormdialect.Renderer, tenantID string) *query.SelectBuilder {
	return query.NewTenantSelectBuilder(renderer, identityServiceCredentialTable, tenantID).
		Columns("credential_id", "user_id", "application_key", "label", "audiences_json", "grants_json", "expires_at", "status", "last_used_at", "created_at", "updated_at")
}

type identityServiceCredentialScanner interface {
	Scan(...any) error
}

func scanIdentityServiceCredential(scanner identityServiceCredentialScanner, tenantID string) (identitymodel.IdentityServiceCredential, error) {
	var credential identitymodel.IdentityServiceCredential
	var audiencesJSON, grantsJSON string
	var expiresAt, lastUsedAt, createdAt, updatedAt int64
	err := scanner.Scan(&credential.CredentialID, &credential.UserID, &credential.ApplicationKey, &credential.Label, &audiencesJSON, &grantsJSON, &expiresAt, &credential.Status, &lastUsedAt, &createdAt, &updatedAt)
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, err
	}
	if err := json.Unmarshal([]byte(audiencesJSON), &credential.Audiences); err != nil {
		return identitymodel.IdentityServiceCredential{}, err
	}
	if err := json.Unmarshal([]byte(grantsJSON), &credential.Grants); err != nil {
		return identitymodel.IdentityServiceCredential{}, err
	}
	credential.TenantID = tenantID
	credential.ExpiresAt, credential.LastUsedAt = timeString(expiresAt), timeString(lastUsedAt)
	credential.CreatedAt, credential.UpdatedAt = timeString(createdAt), timeString(updatedAt)
	return credential, nil
}

func scanGlobalIdentityServiceCredential(scanner identityServiceCredentialScanner) (identitymodel.IdentityServiceCredential, error) {
	var credential identitymodel.IdentityServiceCredential
	var audiencesJSON, grantsJSON string
	var expiresAt, lastUsedAt, createdAt, updatedAt int64
	err := scanner.Scan(&credential.TenantID, &credential.CredentialID, &credential.UserID, &credential.ApplicationKey, &credential.Label, &audiencesJSON, &grantsJSON, &expiresAt, &credential.Status, &lastUsedAt, &createdAt, &updatedAt)
	if err != nil {
		return identitymodel.IdentityServiceCredential{}, err
	}
	if err := json.Unmarshal([]byte(audiencesJSON), &credential.Audiences); err != nil {
		return identitymodel.IdentityServiceCredential{}, err
	}
	if err := json.Unmarshal([]byte(grantsJSON), &credential.Grants); err != nil {
		return identitymodel.IdentityServiceCredential{}, err
	}
	credential.ExpiresAt, credential.LastUsedAt = timeString(expiresAt), timeString(lastUsedAt)
	credential.CreatedAt, credential.UpdatedAt = timeString(createdAt), timeString(updatedAt)
	return credential, nil
}
