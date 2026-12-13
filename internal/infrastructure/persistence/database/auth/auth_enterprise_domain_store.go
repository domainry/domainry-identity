package auth

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"github.com/domainry/domainry-orm/query"
)

func (s AuthStore) VerifiedEnterpriseDomainTenant(ctx context.Context, domain string, now time.Time) (string, bool, error) {
	statement, arguments, err := query.NewSelectBuilder(s.store.SQLRenderer(), authEnterpriseDomainTable).
		Columns("tenant_id").Where(query.And(
		query.Equal("domain_name", domain), query.Equal("status", authmodel.AuthEnterpriseDomainVerified),
		query.GreaterThan("verified_until", now.UTC().UnixMilli()),
	)).Limit(2).Build()
	if err != nil {
		return "", false, fmt.Errorf("build enterprise sign-in tenant lookup: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return "", false, rows.Err()
	}
	var tenant string
	if err := rows.Scan(&tenant); err != nil {
		return "", false, err
	}
	if rows.Next() {
		return "", false, nil
	}
	return tenant, true, rows.Err()
}

const authEnterpriseDomainTable = "_identity_auth_enterprise_domains"

var authEnterpriseDomainColumns = []string{
	"domain_id", "domain_name", "status", "dns_record_name", "dns_record_value", "challenge_expires_at",
	"verified_at", "verified_until", "revision", "created_by", "updated_by", "created_at", "updated_at",
}

func (s AuthStore) ListAuthEnterpriseDomains(ctx context.Context, tenantID string) ([]authmodel.AuthEnterpriseDomain, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return nil, err
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), authEnterpriseDomainTable, tenantID).
		Columns(authEnterpriseDomainColumns...).OrderBy(query.Ascending("domain_name")).Build()
	if err != nil {
		return nil, fmt.Errorf("build enterprise domain list: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []authmodel.AuthEnterpriseDomain{}
	for rows.Next() {
		item, scanErr := scanAuthEnterpriseDomain(rows, tenantID)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s AuthStore) GetAuthEnterpriseDomain(ctx context.Context, tenantID, domainID string) (authmodel.AuthEnterpriseDomain, bool, error) {
	return s.authEnterpriseDomain(ctx, tenantID, query.Equal("domain_id", domainID))
}

func (s AuthStore) GetAuthEnterpriseDomainByName(ctx context.Context, tenantID, domain string) (authmodel.AuthEnterpriseDomain, bool, error) {
	return s.authEnterpriseDomain(ctx, tenantID, query.Equal("domain_name", domain))
}

func (s AuthStore) authEnterpriseDomain(ctx context.Context, tenantID string, predicate query.Predicate) (authmodel.AuthEnterpriseDomain, bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, false, err
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), authEnterpriseDomainTable, tenantID).
		Columns(authEnterpriseDomainColumns...).Where(predicate).Limit(1).Build()
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, false, fmt.Errorf("build enterprise domain lookup: %w", err)
	}
	item, err := scanAuthEnterpriseDomain(s.db.QueryRowContext(ctx, statement, arguments...), tenantID)
	if err == sql.ErrNoRows {
		return authmodel.AuthEnterpriseDomain{}, false, nil
	}
	return item, err == nil, err
}

func (s AuthStore) PublishAuthEnterpriseDomain(ctx context.Context, item authmodel.AuthEnterpriseDomain, expectedRevision int64) (bool, error) {
	tenantID, err := authTenantID(item.TenantID)
	if err != nil {
		return false, err
	}
	var statement string
	var arguments []any
	if expectedRevision == 0 {
		statement, arguments, err = query.NewTenantInsertBuilder(s.store.SQLRenderer(), authEnterpriseDomainTable, tenantID).
			Columns(authEnterpriseDomainColumns...).Values(
			item.DomainID, item.Domain, item.Status, item.DNSRecordName, item.DNSRecordValue,
			identitypersistence.TimeMillis(item.ChallengeExpiresAt), identitypersistence.TimeMillis(item.VerifiedAt), identitypersistence.TimeMillis(item.VerifiedUntil),
			item.Revision, item.CreatedBy, item.UpdatedBy, identitypersistence.TimeMillis(item.CreatedAt), identitypersistence.TimeMillis(item.UpdatedAt),
		).OnConflictDoNothing("tenant_id", "domain_name").Build()
	} else {
		statement, arguments, err = query.NewTenantUpdateBuilder(s.store.SQLRenderer(), authEnterpriseDomainTable, tenantID).
			Set("status", item.Status).Set("dns_record_name", item.DNSRecordName).Set("dns_record_value", item.DNSRecordValue).
			Set("challenge_expires_at", identitypersistence.TimeMillis(item.ChallengeExpiresAt)).
			Set("verified_at", identitypersistence.TimeMillis(item.VerifiedAt)).Set("verified_until", identitypersistence.TimeMillis(item.VerifiedUntil)).
			Set("revision", item.Revision).Set("updated_by", item.UpdatedBy).Set("updated_at", identitypersistence.TimeMillis(item.UpdatedAt)).
			Where(query.And(query.Equal("domain_id", item.DomainID), query.Equal("revision", expectedRevision))).Build()
	}
	if err != nil {
		return false, fmt.Errorf("build enterprise domain publish: %w", err)
	}
	result, err := s.db.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return false, err
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s AuthStore) TenantEnterpriseDomainPolicyConfigured(ctx context.Context, tenantID string) (bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return false, err
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), authEnterpriseDomainTable, tenantID).
		Columns("domain_id").Limit(1).Build()
	if err != nil {
		return false, fmt.Errorf("build enterprise domain policy lookup: %w", err)
	}
	var domainID string
	err = s.db.QueryRowContext(ctx, statement, arguments...).Scan(&domainID)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

func (s AuthStore) TenantDomainVerified(ctx context.Context, tenantID, domain string, now time.Time) (bool, error) {
	tenantID, err := authTenantID(tenantID)
	if err != nil {
		return false, err
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), authEnterpriseDomainTable, tenantID).
		Columns("domain_id").Where(query.And(
		query.Equal("domain_name", domain), query.Equal("status", authmodel.AuthEnterpriseDomainVerified),
		query.GreaterThan("verified_until", now.UTC().UnixMilli()),
	)).Limit(1).Build()
	if err != nil {
		return false, fmt.Errorf("build verified enterprise domain lookup: %w", err)
	}
	var domainID string
	err = s.db.QueryRowContext(ctx, statement, arguments...).Scan(&domainID)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

type authEnterpriseDomainScanner interface {
	Scan(...any) error
}

func scanAuthEnterpriseDomain(scanner authEnterpriseDomainScanner, tenantID string) (authmodel.AuthEnterpriseDomain, error) {
	item := authmodel.AuthEnterpriseDomain{TenantID: tenantID}
	var challengeExpiresAt, verifiedAt, verifiedUntil, createdAt, updatedAt int64
	if err := scanner.Scan(
		&item.DomainID, &item.Domain, &item.Status, &item.DNSRecordName, &item.DNSRecordValue, &challengeExpiresAt,
		&verifiedAt, &verifiedUntil, &item.Revision, &item.CreatedBy, &item.UpdatedBy, &createdAt, &updatedAt,
	); err != nil {
		return authmodel.AuthEnterpriseDomain{}, err
	}
	item.ChallengeExpiresAt = identitypersistence.TimeString(challengeExpiresAt)
	item.VerifiedAt = identitypersistence.TimeString(verifiedAt)
	item.VerifiedUntil = identitypersistence.TimeString(verifiedUntil)
	item.CreatedAt = identitypersistence.TimeString(createdAt)
	item.UpdatedAt = identitypersistence.TimeString(updatedAt)
	return item, nil
}
