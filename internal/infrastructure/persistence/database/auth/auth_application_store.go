package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/domainry/domainry-foundation/entityid"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	"github.com/domainry/domainry-orm/batch"
	"github.com/domainry/domainry-orm/query"
)

func (s AuthStore) GetAuthApplication(ctx context.Context, tenantID, applicationKey string) (authmodel.AuthApplicationRegistration, bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return authmodel.AuthApplicationRegistration{}, false, err
	}
	applicationKey = strings.TrimSpace(applicationKey)
	if applicationKey == "" {
		return authmodel.AuthApplicationRegistration{}, false, fmt.Errorf("authentication application key is required")
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_applications", tenantID).
		Columns("id", "application_id", "tenant_id", "application_key", "redirect_urls_json", "status", "created_at", "updated_at").
		Where(query.Equal("application_key", applicationKey)).Limit(1).Build()
	if err != nil {
		return authmodel.AuthApplicationRegistration{}, false, fmt.Errorf("build authentication application lookup: %w", err)
	}
	var registration authmodel.AuthApplicationRegistration
	var redirects []byte
	var createdAt, updatedAt int64
	err = s.store.QueryIdentityRowContext(ctx, statement, arguments...).Scan(
		&registration.ID, &registration.ApplicationID, &registration.TenantID, &registration.ApplicationKey, &redirects,
		&registration.Status, &createdAt, &updatedAt,
	)
	if err == sql.ErrNoRows {
		return authmodel.AuthApplicationRegistration{}, false, nil
	}
	if err != nil {
		return authmodel.AuthApplicationRegistration{}, false, err
	}
	if err := json.Unmarshal(redirects, &registration.RedirectURLs); err != nil {
		return authmodel.AuthApplicationRegistration{}, false, fmt.Errorf("decode authentication application redirects: %w", err)
	}
	registration.CreatedAt = identitypersistence.TimeString(createdAt)
	registration.UpdatedAt = identitypersistence.TimeString(updatedAt)
	return registration, true, nil
}

func (s AuthStore) UpsertAuthApplications(ctx context.Context, tenantID string, registrations []authmodel.AuthApplicationRegistration) error {
	tenantID, err := authTenantID(tenantID)
	if err != nil || len(registrations) == 0 {
		return err
	}
	type applicationRow struct {
		applicationID, applicationKey string
		redirects                     []byte
	}
	rows := make([]applicationRow, len(registrations))
	for index, registration := range registrations {
		applicationKey := strings.TrimSpace(registration.ApplicationKey)
		if applicationKey == "" || strings.TrimSpace(registration.TenantID) != tenantID {
			return fmt.Errorf("authentication application registration does not match tenant scope")
		}
		redirects, marshalErr := json.Marshal(registration.RedirectURLs)
		if marshalErr != nil {
			return fmt.Errorf("encode authentication application redirects: %w", marshalErr)
		}
		applicationID, idErr := entityid.New("idapp")
		if idErr != nil {
			return fmt.Errorf("generate authentication application id: %w", idErr)
		}
		rows[index] = applicationRow{applicationID: applicationID, applicationKey: applicationKey, redirects: redirects}
	}
	const parametersPerRow = 7 // tenant_id plus the six explicit columns below.
	ranges, err := (batch.Parameters{Max: s.store.MaxParameters(), PerItem: parametersPerRow}).Ranges(len(rows))
	if err != nil {
		return fmt.Errorf("plan authentication application upsert batches: %w", err)
	}
	executor := interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	}(s.db)
	if hostExecutor := transaction.ExecutorFromContext(ctx); hostExecutor != nil {
		executor = hostExecutor
	}
	now := identitypersistence.TimeMillis(identitypersistence.NowString())
	for _, batchRange := range ranges {
		insert := query.NewTenantInsertBuilder(s.store.SQLRenderer(), "_identity_applications", tenantID).
			Columns("application_id", "application_key", "redirect_urls_json", "status", "created_at", "updated_at")
		for _, row := range rows[batchRange.Start:batchRange.End] {
			insert.Values(row.applicationID, row.applicationKey, row.redirects, authmodel.AuthApplicationActive, now, now)
		}
		// Re-registration refreshes source-owned redirects while preserving the
		// administrator-owned status of an existing application.
		s.store.ApplyUpsert(insert, []string{"tenant_id", "application_key"}, "redirect_urls_json", "updated_at")
		statement, arguments, buildErr := insert.Build()
		if buildErr != nil {
			return fmt.Errorf("build authentication application batch upsert: %w", buildErr)
		}
		if _, execErr := executor.ExecContext(ctx, statement, arguments...); execErr != nil {
			return fmt.Errorf("upsert authentication application batch: %w", execErr)
		}
	}
	return nil
}

func (s AuthStore) AuthorizationRedirectRegistered(ctx context.Context, tenantID, applicationKey, redirectURL string) (bool, error) {
	registration, found, err := s.GetAuthApplication(ctx, tenantID, applicationKey)
	if err != nil || !found || registration.Status != authmodel.AuthApplicationActive {
		return false, err
	}
	return slices.Contains(registration.RedirectURLs, strings.TrimSpace(redirectURL)), nil
}
