package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/entityid"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

const (
	authEnterpriseDomainChallengeTTL    = 24 * time.Hour
	authEnterpriseDomainVerificationTTL = 30 * 24 * time.Hour
	authEnterpriseDomainDNSLookupTTL    = 5 * time.Second
)

type AuthEnterpriseDomainTXTResolver interface {
	LookupTXT(context.Context, string) ([]string, error)
}

func (s *AuthApplicationService) ConfigureEnterpriseDomainResolver(resolver AuthEnterpriseDomainTXTResolver) {
	s.enterpriseDomainResolver = resolver
}

func (s *AuthApplicationService) ListEnterpriseDomains(ctx context.Context, principal identitymodel.Principal) ([]authmodel.AuthEnterpriseDomain, error) {
	repository, err := s.enterpriseDomainRepository(principal)
	if err != nil {
		return nil, err
	}
	items, err := repository.ListAuthEnterpriseDomains(ctx, principal.TenantID)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for index := range items {
		items[index] = effectiveAuthEnterpriseDomain(items[index], now)
	}
	return items, nil
}

func (s *AuthApplicationService) CreateEnterpriseDomain(ctx context.Context, principal identitymodel.Principal, input authmodel.AuthEnterpriseDomainCreate) (authmodel.AuthEnterpriseDomain, error) {
	repository, err := s.enterpriseDomainRepository(principal)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, err
	}
	domain, err := authmodel.NormalizeAuthEnterpriseDomain(input.Domain)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, authMutationErrorWithCause(apperror.KindBadRequest, "auth.enterprise_domain_invalid", err)
	}
	now := time.Now().UTC()
	_, found, err := repository.GetAuthEnterpriseDomainByName(ctx, principal.TenantID, domain)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, err
	}
	if found {
		return authmodel.AuthEnterpriseDomain{}, authMutationError(apperror.KindConflict, "auth.enterprise_domain_exists")
	}
	challenge := make([]byte, 24)
	if _, err := rand.Read(challenge); err != nil {
		return authmodel.AuthEnterpriseDomain{}, authMutationErrorWithCause(apperror.KindInternal, "auth.enterprise_domain_challenge_failed", err)
	}
	domainID, err := entityid.New("idom")
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, authMutationErrorWithCause(apperror.KindInternal, "auth.enterprise_domain_id_failed", err)
	}
	createdAt, createdBy, revision := now.Format(time.RFC3339Nano), principal.UserID, int64(1)
	item := authmodel.AuthEnterpriseDomain{
		DomainID: domainID, TenantID: principal.TenantID, Domain: domain, Status: authmodel.AuthEnterpriseDomainPending,
		DNSRecordName: "_domainry-challenge." + domain, DNSRecordValue: "domainry-verification=" + base64.RawURLEncoding.EncodeToString(challenge),
		ChallengeExpiresAt: now.Add(authEnterpriseDomainChallengeTTL).Format(time.RFC3339Nano), Revision: revision,
		CreatedBy: createdBy, UpdatedBy: principal.UserID, CreatedAt: createdAt, UpdatedAt: now.Format(time.RFC3339Nano),
	}
	changed, err := repository.PublishAuthEnterpriseDomain(ctx, item, 0)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, err
	}
	if !changed {
		return authmodel.AuthEnterpriseDomain{}, authMutationError(apperror.KindConflict, "auth.enterprise_domain_revision_conflict")
	}
	if s.audit != nil {
		s.audit(ctx, "auth_enterprise_domain_challenge_created", "auth_enterprise_domain", item.DomainID, principal, "Created enterprise domain DNS challenge", nil,
			map[string]any{"domain": item.Domain, "status": item.Status, "challenge_expires_at": item.ChallengeExpiresAt, "revision": item.Revision}, nil)
	}
	return item, nil
}

func (s *AuthApplicationService) PrepareEnterpriseDomainVerification(ctx context.Context, principal identitymodel.Principal, domainID string, expectedRevision int64) (authmodel.AuthEnterpriseDomainVerification, error) {
	repository, err := s.enterpriseDomainRepository(principal)
	if err != nil {
		return authmodel.AuthEnterpriseDomainVerification{}, err
	}
	domainID = strings.TrimSpace(domainID)
	if domainID == "" {
		return authmodel.AuthEnterpriseDomainVerification{}, authMutationError(apperror.KindBadRequest, "auth.enterprise_domain_id_required")
	}
	if expectedRevision < 1 {
		return authmodel.AuthEnterpriseDomainVerification{}, authMutationError(apperror.KindBadRequest, "auth.enterprise_domain_revision_invalid")
	}
	item, found, err := repository.GetAuthEnterpriseDomain(ctx, principal.TenantID, domainID)
	if err != nil {
		return authmodel.AuthEnterpriseDomainVerification{}, err
	}
	if !found {
		return authmodel.AuthEnterpriseDomainVerification{}, authMutationError(apperror.KindNotFound, "auth.enterprise_domain_not_found")
	}
	if item.Revision != expectedRevision {
		return authmodel.AuthEnterpriseDomainVerification{}, authMutationError(apperror.KindConflict, "auth.enterprise_domain_revision_conflict")
	}
	now := time.Now().UTC()
	effective := effectiveAuthEnterpriseDomain(item, now)
	if effective.Status == authmodel.AuthEnterpriseDomainVerified {
		return authmodel.AuthEnterpriseDomainVerification{Snapshot: effective, ExpectedRevision: expectedRevision}, nil
	}
	challengeExpiresAt, parseErr := time.Parse(time.RFC3339Nano, item.ChallengeExpiresAt)
	if parseErr != nil || !challengeExpiresAt.After(now) || item.Status != authmodel.AuthEnterpriseDomainPending {
		return authmodel.AuthEnterpriseDomainVerification{}, authMutationError(apperror.KindConflict, "auth.enterprise_domain_challenge_expired")
	}
	if s.enterpriseDomainResolver == nil {
		return authmodel.AuthEnterpriseDomainVerification{}, authMutationError(apperror.KindUnavailable, "auth.enterprise_domain_resolver_unavailable")
	}
	lookupContext, cancel := context.WithTimeout(ctx, authEnterpriseDomainDNSLookupTTL)
	defer cancel()
	records, err := s.enterpriseDomainResolver.LookupTXT(lookupContext, item.DNSRecordName)
	if err != nil {
		return authmodel.AuthEnterpriseDomainVerification{}, authMutationErrorWithCause(apperror.KindUnavailable, "auth.enterprise_domain_dns_lookup_failed", err)
	}
	for _, record := range records {
		if strings.TrimSpace(record) == item.DNSRecordValue {
			return authmodel.AuthEnterpriseDomainVerification{Snapshot: item, ExpectedRevision: expectedRevision}, nil
		}
	}
	return authmodel.AuthEnterpriseDomainVerification{}, authMutationError(apperror.KindBadRequest, "auth.enterprise_domain_dns_record_missing")
}

func (s *AuthApplicationService) CommitEnterpriseDomainVerification(ctx context.Context, principal identitymodel.Principal, verification authmodel.AuthEnterpriseDomainVerification) (authmodel.AuthEnterpriseDomain, error) {
	repository, err := s.enterpriseDomainRepository(principal)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, err
	}
	snapshot := verification.Snapshot
	if strings.TrimSpace(snapshot.DomainID) == "" || verification.ExpectedRevision < 1 || snapshot.Revision != verification.ExpectedRevision {
		return authmodel.AuthEnterpriseDomain{}, authMutationError(apperror.KindBadRequest, "auth.enterprise_domain_verification_invalid")
	}
	item, found, err := repository.GetAuthEnterpriseDomain(ctx, principal.TenantID, snapshot.DomainID)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, err
	}
	if !found {
		return authmodel.AuthEnterpriseDomain{}, authMutationError(apperror.KindNotFound, "auth.enterprise_domain_not_found")
	}
	if item.Revision != verification.ExpectedRevision || item.Domain != snapshot.Domain || item.Status != snapshot.Status ||
		item.DNSRecordName != snapshot.DNSRecordName || item.DNSRecordValue != snapshot.DNSRecordValue || item.ChallengeExpiresAt != snapshot.ChallengeExpiresAt {
		return authmodel.AuthEnterpriseDomain{}, authMutationError(apperror.KindConflict, "auth.enterprise_domain_revision_conflict")
	}
	now := time.Now().UTC()
	if effectiveAuthEnterpriseDomain(item, now).Status == authmodel.AuthEnterpriseDomainVerified {
		return item, nil
	}
	challengeExpiresAt, parseErr := time.Parse(time.RFC3339Nano, item.ChallengeExpiresAt)
	if parseErr != nil || !challengeExpiresAt.After(now) || item.Status != authmodel.AuthEnterpriseDomainPending {
		return authmodel.AuthEnterpriseDomain{}, authMutationError(apperror.KindConflict, "auth.enterprise_domain_challenge_expired")
	}
	before := item
	item.Status = authmodel.AuthEnterpriseDomainVerified
	item.VerifiedAt = now.Format(time.RFC3339Nano)
	item.VerifiedUntil = now.Add(authEnterpriseDomainVerificationTTL).Format(time.RFC3339Nano)
	item.Revision++
	item.UpdatedBy = principal.UserID
	item.UpdatedAt = now.Format(time.RFC3339Nano)
	changed, err := repository.PublishAuthEnterpriseDomain(ctx, item, verification.ExpectedRevision)
	if err != nil {
		return authmodel.AuthEnterpriseDomain{}, err
	}
	if !changed {
		return authmodel.AuthEnterpriseDomain{}, authMutationError(apperror.KindConflict, "auth.enterprise_domain_revision_conflict")
	}
	if s.audit != nil {
		s.audit(ctx, "auth_enterprise_domain_verified", "auth_enterprise_domain", item.DomainID, principal, "Verified enterprise domain ownership",
			map[string]any{"domain": before.Domain, "status": before.Status, "revision": before.Revision},
			map[string]any{"domain": item.Domain, "status": item.Status, "verified_until": item.VerifiedUntil, "revision": item.Revision}, nil)
	}
	return item, nil
}

func (s *AuthApplicationService) enterpriseDomainRepository(principal identitymodel.Principal) (authrepository.AuthEnterpriseDomainRepository, error) {
	if !principal.Known || strings.TrimSpace(principal.TenantID) == "" || strings.TrimSpace(principal.UserID) == "" {
		return nil, authMutationError(apperror.KindForbidden, "auth.token_required")
	}
	repository, ok := s.repository.(authrepository.AuthEnterpriseDomainRepository)
	if !ok {
		return nil, authMutationError(apperror.KindUnavailable, "auth.enterprise_domain_unavailable")
	}
	return repository, nil
}

func effectiveAuthEnterpriseDomain(item authmodel.AuthEnterpriseDomain, now time.Time) authmodel.AuthEnterpriseDomain {
	expiresAt := item.ChallengeExpiresAt
	if item.Status == authmodel.AuthEnterpriseDomainVerified {
		expiresAt = item.VerifiedUntil
	}
	parsed, err := time.Parse(time.RFC3339Nano, expiresAt)
	if err != nil || !parsed.After(now) {
		item.Status = authmodel.AuthEnterpriseDomainExpired
	}
	return item
}
