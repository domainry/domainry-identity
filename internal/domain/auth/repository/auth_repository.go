package repository

import (
	"context"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type AuthRepository interface {
	GetIdentityCredential(context.Context, string, string) (identitymodel.IdentityCredential, bool, error)
	UpsertIdentityCredential(context.Context, string, identitymodel.IdentityCredential) error
	RecordIdentityLoginSuccess(context.Context, string, string, string) error
	CreateAuthRefreshToken(context.Context, string, identitymodel.AuthRefreshToken) error
	GetAuthRefreshTokenByHash(context.Context, string, string) (identitymodel.AuthRefreshToken, bool, error)
	RevokeAuthRefreshToken(context.Context, string, string, string, string) error
	ListAuthRefreshTokensForUser(context.Context, string, string) ([]identitymodel.AuthRefreshToken, error)
	RevokeAuthRefreshTokensForUser(context.Context, string, string, string) (int, error)
	ListIdentityExternalAccounts(context.Context, string, string) ([]identitymodel.IdentityExternalAccount, error)
	UpsertIdentityExternalAccount(context.Context, string, identitymodel.IdentityExternalAccount) error
	RemoveIdentityExternalAccount(context.Context, string, string) error
}

type AuthMutationRepository interface {
	TryBeginAuthMutation(context.Context, string, authmodel.AuthMutationClaimRequest) (authmodel.AuthMutationClaimResult, error)
	CompleteAuthMutation(context.Context, string, authmodel.AuthMutationCompletion) (authmodel.AuthMutationReceipt, error)
}

const (
	AuthSessionStateMissing = "missing"
	AuthSessionStateActive  = "active"
	AuthSessionStateRevoked = "revoked"
	AuthSessionStateExpired = "expired"
)

// AuthSessionRepository is the durable authority for logical login sessions.
// A logical session keeps the same session ID while refresh tokens rotate.
type AuthSessionRepository interface {
	AuthSessionState(context.Context, string, string, string, time.Time) (string, error)
	RevokeOtherAuthSessions(context.Context, string, string, string, string) (int, error)
	RevokeAuthSession(context.Context, string, string, string, string) (int, error)
}

// AuthRefreshRotationRepository atomically consumes one active refresh token
// and inserts its replacement in the same database transaction. A false result
// means another caller already consumed the old token.
type AuthRefreshRotationRepository interface {
	RotateAuthRefreshToken(context.Context, string, string, string, identitymodel.AuthRefreshToken) (bool, error)
}

// AuthCrossTenantRefreshRotationRepository replaces a logical session across
// Tenant boundaries in one owner transaction. The old Tenant session must be
// revoked before the replacement in the target Tenant becomes visible.
type AuthCrossTenantRefreshRotationRepository interface {
	RotateAuthRefreshTokenAcrossTenants(context.Context, string, string, string, string, identitymodel.AuthRefreshToken) (bool, error)
}

// AuthTenantMembershipRepository is the installation-subject boundary used
// by authentication session mutation. Auth must resolve the current Tenant
// user back to one installation subject before it can admit a target Tenant.
type AuthTenantMembershipRepository interface {
	ActiveIdentitySubjectForUser(context.Context, string, string) (string, bool, error)
	GetActiveIdentityTenantMembership(context.Context, string, string) (identitymodel.IdentityTenantMembership, bool, error)
	ListActiveIdentityTenantMemberships(context.Context, string) ([]identitymodel.IdentityTenantMembership, error)
}

// AuthTenantSelectionRepository owns the short-lived installation-scoped
// credential between completed authentication and the first Tenant session.
// Final consume and refresh-token creation are one transaction so concurrent
// selections can never create two first sessions.
type AuthTenantSelectionRepository interface {
	CreateAuthTenantSelectionCredential(context.Context, authmodel.AuthTenantSelectionCredential) error
	GetAuthTenantSelectionCredential(context.Context, string, string) (authmodel.AuthTenantSelectionCredential, bool, error)
	ConsumeAuthTenantSelectionCredentialAndCreateRefreshToken(context.Context, string, string, string, string, identitymodel.AuthRefreshToken) (bool, error)
}

// AuthLoginAttemptRepository owns the atomic failed-login counter update. The
// password verifier must not implement lockout as a read-modify-upsert because
// concurrent failures could overwrite one another and avoid the lock threshold.
type AuthLoginAttemptRepository interface {
	RecordIdentityLoginFailure(context.Context, string, string, int, string, string) error
}

type AuthProviderCredentialRepository interface {
	ListAuthProviderCredentials(context.Context, string) ([]authmodel.AuthProviderCredential, error)
}

type AuthTenantLoginPolicyRepository interface {
	GetAuthTenantLoginPolicy(context.Context, string) (authmodel.AuthTenantLoginPolicy, bool, error)
	PublishAuthTenantLoginPolicy(context.Context, authmodel.AuthTenantLoginPolicy, int64) (bool, error)
}

type AuthEnterpriseDomainRepository interface {
	ListAuthEnterpriseDomains(context.Context, string) ([]authmodel.AuthEnterpriseDomain, error)
	GetAuthEnterpriseDomain(context.Context, string, string) (authmodel.AuthEnterpriseDomain, bool, error)
	GetAuthEnterpriseDomainByName(context.Context, string, string) (authmodel.AuthEnterpriseDomain, bool, error)
	PublishAuthEnterpriseDomain(context.Context, authmodel.AuthEnterpriseDomain, int64) (bool, error)
	TenantEnterpriseDomainPolicyConfigured(context.Context, string) (bool, error)
	TenantDomainVerified(context.Context, string, string, time.Time) (bool, error)
}

// AuthLoginTransactionRepository persists secret-bearing, one-time external
// login state. Consume must be atomic across processes and replicas.
type AuthLoginTransactionRepository interface {
	CreateAuthLoginTransaction(context.Context, authmodel.AuthProviderChallenge) error
	ConsumeAuthLoginTransaction(context.Context, string, string, string, time.Time) (authmodel.AuthProviderChallenge, bool, error)
}

// AuthExternalAccountTenantRepository resolves a verified provider subject
// to the one Tenant that owns its linked Identity user. Authentication must
// fail closed when no link exists or persisted data is ambiguous.
type AuthExternalAccountTenantRepository interface {
	GlobalExternalAccountTenant(context.Context, string, string) (string, bool, error)
}

// AuthLoginTenantRepository resolves a globally unique login name to the
// one Tenant that owns its pre-provisioned Identity user. Federated login
// uses this only after a trusted provider has returned a verified identity.
type AuthLoginTenantRepository interface {
	GlobalLoginTenant(context.Context, string) (string, bool, error)
}

// AuthOTPTransactionRepository owns both delivery throttling and verification
// attempts across replicas while keeping the phone and code encrypted at rest.
// Create returns false when the subject is still inside its delivery cooldown.
// A non-empty consumed challenge with valid=false represents a wrong code; an
// empty challenge represents invalid state.
type AuthOTPTransactionRepository interface {
	CreateAuthOTPTransaction(context.Context, authmodel.AuthProviderChallenge, string, time.Time, time.Time) (bool, error)
	UpdateAuthOTPTransactionStatus(context.Context, string, string, string, string, string, string, time.Time) error
	ConsumeAuthOTPTransaction(context.Context, string, string, string, string, []string, string, int, time.Time) (authmodel.AuthProviderChallenge, bool, error)
}

// AuthEmailCredentialRepository consumes the grant, changes the credential and
// revokes existing sessions in one owner transaction. A false result includes
// expired, replayed, mismatched or superseded grants without revealing users.
type AuthEmailCredentialRepository interface {
	CompleteEmailCredential(context.Context, string, string, string, string, string, int, time.Time) (string, bool, error)
}

// AuthAuthorizationCodeRepository owns the short-lived handoff from the
// Identity provider callback to a Runtime browser gateway. Codes are hashed at
// rest and atomically consumed once.
type AuthAuthorizationCodeRepository interface {
	CreateAuthAuthorizationCode(context.Context, authmodel.AuthAuthorizationCode) error
	ConsumeAuthAuthorizationCode(context.Context, string, string, string, string, string, time.Time) (authmodel.AuthSession, bool, error)
}

// AuthAuthorizationCodeTenantRepository restores server-owned Tenant
// scope from an opaque authorization code before its atomic scoped consume.
type AuthAuthorizationCodeTenantRepository interface {
	AuthorizationCodeTenant(context.Context, string, string, string, time.Time) (string, bool, error)
}

type AuthApplicationRepository interface {
	GetAuthApplication(context.Context, string, string) (authmodel.AuthApplicationRegistration, bool, error)
	UpsertAuthApplications(context.Context, string, []authmodel.AuthApplicationRegistration) error
	AuthorizationRedirectRegistered(context.Context, string, string, string) (bool, error)
}

// AuthAssertionReplayRepository atomically records an external identity
// assertion. A false result means the same signed assertion was already used.
type AuthAssertionReplayRepository interface {
	ClaimAuthAssertion(context.Context, string, string, string, string, time.Time) (bool, error)
}

type AuthMFARepository interface {
	ListIdentityMFAFactors(context.Context, string, string) ([]identitymodel.IdentityMFAFactor, error)
	UpsertIdentityMFAFactor(context.Context, string, identitymodel.IdentityMFAFactor) error
	RevokeIdentityMFAFactor(context.Context, string, string, string) error
}

type AuthUserProjectionSecurityRepository interface {
	ListUserProjectionSecurityFacts(context.Context, string, []string) ([]authmodel.UserProjectionSecurityFact, error)
}

// These target-user authorization boundaries keep each security capability
// independently adaptable. Implementations resolve persisted Identity users
// inside the supplied scope; mutations perform their candidate lookup and
// final tenant-scoped DML in one transaction and repeat the same scope on
// the final write.
type AuthUserDataScopeRepository interface {
	IdentityUserExistsWithinDataScope(context.Context, string, string, identitymodel.IdentityDataScopeFilter) (bool, error)
}

type AuthCredentialDataScopeRepository interface {
	UnlockIdentityCredentialWithinDataScope(context.Context, string, string, identitymodel.IdentityDataScopeFilter) (bool, bool, error)
}

type AuthPasswordResetDataScopeRepository interface {
	ResetIdentityCredentialWithinDataScope(context.Context, string, string, string, string, bool, identitymodel.IdentityDataScopeFilter) (bool, error)
}

type AuthRefreshTokenDataScopeRepository interface {
	RevokeAuthRefreshTokensForUserWithinDataScope(context.Context, string, string, string, identitymodel.IdentityDataScopeFilter) (int, bool, error)
}

type AuthMFADataScopeRepository interface {
	RevokeIdentityMFAFactorWithinDataScope(context.Context, string, string, string, identitymodel.IdentityDataScopeFilter) (bool, bool, error)
}

// AuthTOTPRepository uses the Identity-owned encrypted MFA store. Enrollment
// and activation share the same transaction authority as OTP verification.
type AuthTOTPRepository interface {
	TOTPFactorState(context.Context, string, string) (authmodel.TOTPFactorState, error)
	CreateTOTPEnrollment(context.Context, authmodel.AuthProviderChallenge, authmodel.TOTPSecret) error
}
