package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-orm/query"
)

type providerSecretPayload struct {
	ClientSecret    string `json:"client_secret,omitempty"`
	VerificationKey string `json:"verification_key,omitempty"`
}

func (s AuthStore) ListAuthProviderCredentials(ctx context.Context, tenantID string) ([]authmodel.AuthProviderCredential, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	statement, args, buildErr := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_auth_provider_credentials", tenantID).
		Columns("provider_key", "configuration_json", "secret_envelope", "revision", "updated_by", "created_at", "updated_at").OrderBy(query.Ascending("provider_key")).Build()
	if buildErr != nil {
		return nil, buildErr
	}
	rows, err := s.db.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []authmodel.AuthProviderCredential{}
	for rows.Next() {
		credential, err := s.scanAuthProviderCredential(ctx, tenantID, rows)
		if err != nil {
			return nil, err
		}
		result = append(result, credential)
	}
	return result, rows.Err()
}

func (s AuthStore) PublishAuthProviderCredential(ctx context.Context, provider string, request authmodel.AuthProviderCredentialUpsertRequest, principal identitymodel.Principal) (authmodel.AuthProviderCredential, bool, error) {
	tenantID, err := authTenantID(principal.TenantID)
	provider = strings.ToLower(strings.TrimSpace(provider))
	if err != nil || provider == "" {
		return authmodel.AuthProviderCredential{}, false, fmt.Errorf("tenant and provider are required")
	}
	credential := authmodel.AuthProviderCredential{
		ProviderKey: provider, Label: strings.TrimSpace(request.Label), ConnectionKey: strings.TrimSpace(request.ConnectionKey), TenantID: tenantID,
		Type: strings.TrimSpace(request.Type), Adapter: strings.TrimSpace(request.Adapter), Issuer: strings.TrimSpace(request.Issuer), AuthURL: strings.TrimSpace(request.AuthURL),
		TokenURL: strings.TrimSpace(request.TokenURL), UserInfoURL: strings.TrimSpace(request.UserInfoURL), Scope: strings.TrimSpace(request.Scope),
		ListUsersURL: strings.TrimSpace(request.ListUsersURL), ClientID: strings.TrimSpace(request.ClientID), ClientSecret: strings.TrimSpace(request.ClientSecret), VerificationKey: strings.TrimSpace(request.VerificationKey),
		RedirectURL: strings.TrimSpace(request.RedirectURL), OTPProvider: strings.TrimSpace(request.OTPProvider), AllowedPurposes: append([]string(nil), request.AllowedPurposes...),
		LDAPURL: strings.TrimSpace(request.LDAPURL), LDAPStartTLS: request.LDAPStartTLS, LDAPBindDN: strings.TrimSpace(request.LDAPBindDN),
		LDAPUsersDN: strings.TrimSpace(request.LDAPUsersDN), LDAPUserSearchFilter: strings.TrimSpace(request.LDAPUserSearchFilter),
		LDAPUsernameAttribute: strings.TrimSpace(request.LDAPUsernameAttribute), LDAPUUIDAttribute: strings.TrimSpace(request.LDAPUUIDAttribute),
		LDAPEmailAttribute: strings.TrimSpace(request.LDAPEmailAttribute), LDAPFirstNameAttribute: strings.TrimSpace(request.LDAPFirstNameAttribute),
		LDAPLastNameAttribute: strings.TrimSpace(request.LDAPLastNameAttribute),
		DefaultRoleKey:        strings.TrimSpace(request.DefaultRoleKey), RoleMappings: append([]authmodel.AuthProviderRoleMapping(nil), request.RoleMappings...),
		UpdatedBy: strings.TrimSpace(principal.UserID),
	}
	if strings.EqualFold(credential.Type, "ldap") {
		credential.ClientSecret = request.LDAPBindPassword
		credential.VerificationKey = strings.TrimSpace(request.LDAPCACertificate)
	}
	if request.AutoCreateUsers != nil {
		credential.AutoCreateUsers = *request.AutoCreateUsers
	}
	current, found, err := s.authProviderCredential(ctx, tenantID, provider)
	if err != nil {
		return authmodel.AuthProviderCredential{}, false, err
	}
	if found {
		if request.ExpectedRevision != current.Revision {
			return authmodel.AuthProviderCredential{}, false, nil
		}
		credential.CreatedAt = current.CreatedAt
		if credential.ClientSecret == "" {
			credential.ClientSecret = current.ClientSecret
		}
		if credential.VerificationKey == "" {
			credential.VerificationKey = current.VerificationKey
		}
	} else if request.ExpectedRevision != 0 {
		return authmodel.AuthProviderCredential{}, false, nil
	}
	credential.Revision = request.ExpectedRevision + 1
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if credential.CreatedAt == "" {
		credential.CreatedAt = now
	}
	credential.UpdatedAt = now
	configurationValue := credential
	configurationValue.CreatedAt, configurationValue.UpdatedAt = "", ""
	configuration, err := json.Marshal(configurationValue)
	if err != nil {
		return authmodel.AuthProviderCredential{}, false, err
	}
	secretJSON, _ := json.Marshal(providerSecretPayload{ClientSecret: credential.ClientSecret, VerificationKey: credential.VerificationKey})
	envelope, err := s.secrets.Encrypt(ctx, tenantID, provider, secretJSON)
	if err != nil {
		return authmodel.AuthProviderCredential{}, false, fmt.Errorf("encrypt auth provider credential: %w", err)
	}
	var statement string
	var args []any
	var buildErr error
	if request.ExpectedRevision == 0 {
		statement, args, buildErr = query.NewTenantInsertBuilder(s.store.SQLRenderer(), "_identity_auth_provider_credentials", tenantID).
			Columns("provider_key", "configuration_json", "secret_envelope", "revision", "updated_by", "created_at", "updated_at").
			Values(provider, string(configuration), envelope, credential.Revision, credential.UpdatedBy, identitypersistence.TimeMillis(credential.CreatedAt), identitypersistence.TimeMillis(credential.UpdatedAt)).
			OnConflictDoNothing("tenant_id", "provider_key").Build()
	} else {
		statement, args, buildErr = query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_auth_provider_credentials", tenantID).
			Set("configuration_json", string(configuration)).Set("secret_envelope", envelope).Set("revision", credential.Revision).
			Set("updated_by", credential.UpdatedBy).Set("updated_at", identitypersistence.TimeMillis(credential.UpdatedAt)).
			Where(query.And(query.Equal("provider_key", provider), query.Equal("revision", request.ExpectedRevision))).Build()
	}
	if buildErr != nil {
		return authmodel.AuthProviderCredential{}, false, buildErr
	}
	result, err := s.db.ExecContext(ctx, statement, args...)
	if err != nil {
		return authmodel.AuthProviderCredential{}, false, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return authmodel.AuthProviderCredential{}, false, err
	}
	return credential, changed == 1, nil
}

func (s AuthStore) authProviderCredential(ctx context.Context, tenantID, provider string) (authmodel.AuthProviderCredential, bool, error) {
	statement, args, buildErr := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_auth_provider_credentials", tenantID).
		Columns("provider_key", "configuration_json", "secret_envelope", "revision", "updated_by", "created_at", "updated_at").
		Where(query.Equal("provider_key", provider)).Limit(1).Build()
	if buildErr != nil {
		return authmodel.AuthProviderCredential{}, false, buildErr
	}
	credential, err := s.scanAuthProviderCredential(ctx, tenantID, s.db.QueryRowContext(ctx, statement, args...))
	if err == sql.ErrNoRows {
		return authmodel.AuthProviderCredential{}, false, nil
	}
	return credential, err == nil, err
}

type authProviderCredentialScanner interface{ Scan(...any) error }

func (s AuthStore) scanAuthProviderCredential(ctx context.Context, tenantID string, scanner authProviderCredentialScanner) (authmodel.AuthProviderCredential, error) {
	var credential authmodel.AuthProviderCredential
	var configuration, envelope string
	var createdAt, updatedAt int64
	if err := scanner.Scan(&credential.ProviderKey, &configuration, &envelope, &credential.Revision, &credential.UpdatedBy, &createdAt, &updatedAt); err != nil {
		return credential, err
	}
	if err := json.Unmarshal([]byte(configuration), &credential); err != nil {
		return credential, fmt.Errorf("decode auth provider credential %q: %w", credential.ProviderKey, err)
	}
	credential.CreatedAt = identitypersistence.TimeString(createdAt)
	credential.UpdatedAt = identitypersistence.TimeString(updatedAt)
	credential.TenantID = tenantID
	plain, err := s.secrets.Decrypt(ctx, tenantID, credential.ProviderKey, envelope)
	if err != nil {
		return credential, fmt.Errorf("decrypt auth provider credential %q: %w", credential.ProviderKey, err)
	}
	var secret providerSecretPayload
	if err := json.Unmarshal(plain, &secret); err != nil {
		return credential, fmt.Errorf("decode auth provider secret %q: %w", credential.ProviderKey, err)
	}
	credential.ClientSecret, credential.VerificationKey = secret.ClientSecret, secret.VerificationKey
	return credential, nil
}
