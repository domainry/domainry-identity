package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/requestcontext"
	identitysdk "github.com/domainry/domainry-identity-sdk"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type IdentityServiceCredentialRepository interface {
	ListIdentityServiceCredentials(context.Context, string, string) ([]identitymodel.IdentityServiceCredential, error)
	CreateIdentityServiceCredential(context.Context, identitymodel.IdentityServiceCredential, string) error
	GetIdentityServiceCredential(context.Context, string, string) (identitymodel.IdentityServiceCredential, bool, error)
	FindIdentityServiceCredentialByDigest(context.Context, string, string, string) (identitymodel.IdentityServiceCredential, bool, error)
	FindIdentityServiceCredentialByDigestGlobal(context.Context, string) (identitymodel.IdentityServiceCredential, bool, error)
	RotateIdentityServiceCredential(context.Context, identitymodel.IdentityServiceCredential, string, string) error
	RevokeIdentityServiceCredential(context.Context, string, string) (bool, error)
	TouchIdentityServiceCredential(context.Context, string, string, string) error
	IdentityServiceCredentialActive(context.Context, string, string, string) (bool, error)
}

const (
	IdentitySCIMCredentialAudience = "domainry-identity-scim"
	IdentitySCIMCredentialResource = "identity.scim"
	IdentitySCIMCredentialAction   = "provision"
)

type IdentityServiceCredentialApplicationService struct {
	repository IdentityServiceCredentialRepository
	identity   *IdentityApplicationService
	now        func() time.Time
}

type IdentityManagedServiceCredentialDecision struct {
	Authenticated        bool
	ServicePolicyAllowed bool
	CredentialID         string
	TenantID             identitysdk.TenantID
	ApplicationKey       identitysdk.ApplicationKey
}

func NewIdentityServiceCredentialApplicationService(repository IdentityServiceCredentialRepository, identity *IdentityApplicationService) *IdentityServiceCredentialApplicationService {
	return &IdentityServiceCredentialApplicationService{repository: repository, identity: identity, now: func() time.Time { return time.Now().UTC() }}
}

func (s *IdentityServiceCredentialApplicationService) List(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityServiceCredential, error) {
	if s == nil || s.repository == nil {
		return nil, serviceCredentialError(apperror.KindUnavailable, "identity.service_credential_unavailable")
	}
	return s.repository.ListIdentityServiceCredentials(ctx, strings.TrimSpace(tenantID), strings.TrimSpace(userID))
}

func (s *IdentityServiceCredentialApplicationService) Create(ctx context.Context, tenantID, userID string, input identitymodel.IdentityServiceCredential) (identitymodel.IdentityServiceCredentialSecret, error) {
	if s == nil || s.repository == nil {
		return identitymodel.IdentityServiceCredentialSecret{}, serviceCredentialError(apperror.KindUnavailable, "identity.service_credential_unavailable")
	}
	input.TenantID, input.UserID = strings.TrimSpace(tenantID), strings.TrimSpace(userID)
	if err := s.validateOwner(ctx, input.TenantID, input.UserID); err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, err
	}
	normalized, err := s.normalize(input)
	if err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, err
	}
	raw, digest, err := newIdentityServiceCredentialToken()
	if err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, serviceCredentialCause(apperror.KindInternal, "identity.service_credential_generation_failed", err)
	}
	if err := s.repository.CreateIdentityServiceCredential(ctx, normalized, digest); err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, err
	}
	return identitymodel.IdentityServiceCredentialSecret{IdentityServiceCredential: normalized, Token: raw}, nil
}

func (s *IdentityServiceCredentialApplicationService) Rotate(ctx context.Context, tenantID, userID, credentialID string) (identitymodel.IdentityServiceCredentialSecret, error) {
	if s == nil || s.repository == nil {
		return identitymodel.IdentityServiceCredentialSecret{}, serviceCredentialError(apperror.KindUnavailable, "identity.service_credential_unavailable")
	}
	tenantID, userID, credentialID = strings.TrimSpace(tenantID), strings.TrimSpace(userID), strings.TrimSpace(credentialID)
	if err := s.validateOwner(ctx, tenantID, userID); err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, err
	}
	current, found, err := s.repository.GetIdentityServiceCredential(ctx, tenantID, credentialID)
	if err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, err
	}
	if !found || current.UserID != userID {
		return identitymodel.IdentityServiceCredentialSecret{}, serviceCredentialError(apperror.KindNotFound, "identity.service_credential_not_found")
	}
	if current.Status != identitymodel.IdentityServiceCredentialActive {
		return identitymodel.IdentityServiceCredentialSecret{}, serviceCredentialError(apperror.KindConflict, "identity.service_credential_not_active")
	}
	replacement := current
	replacement.CredentialID = newIdentityServiceCredentialID()
	replacement.Status = identitymodel.IdentityServiceCredentialActive
	replacement.LastUsedAt = ""
	replacement.CreatedAt, replacement.UpdatedAt = s.now().Format(time.RFC3339Nano), s.now().Format(time.RFC3339Nano)
	raw, digest, err := newIdentityServiceCredentialToken()
	if err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, serviceCredentialCause(apperror.KindInternal, "identity.service_credential_generation_failed", err)
	}
	if err := s.repository.RotateIdentityServiceCredential(ctx, replacement, digest, credentialID); err != nil {
		return identitymodel.IdentityServiceCredentialSecret{}, err
	}
	return identitymodel.IdentityServiceCredentialSecret{IdentityServiceCredential: replacement, Token: raw}, nil
}

func (s *IdentityServiceCredentialApplicationService) Revoke(ctx context.Context, tenantID, userID, credentialID string) error {
	tenantID, userID, credentialID = strings.TrimSpace(tenantID), strings.TrimSpace(userID), strings.TrimSpace(credentialID)
	if err := s.validateOwner(ctx, tenantID, userID); err != nil {
		return err
	}
	current, found, err := s.repository.GetIdentityServiceCredential(ctx, tenantID, credentialID)
	if err != nil {
		return err
	}
	if !found || current.UserID != userID {
		return serviceCredentialError(apperror.KindNotFound, "identity.service_credential_not_found")
	}
	changed, err := s.repository.RevokeIdentityServiceCredential(ctx, tenantID, credentialID)
	if err != nil {
		return err
	}
	if !changed && current.Status != identitymodel.IdentityServiceCredentialRevoked {
		return serviceCredentialError(apperror.KindConflict, "identity.service_credential_not_active")
	}
	return nil
}

func (s *IdentityServiceCredentialApplicationService) AuthorizeApplicationServiceRequest(ctx context.Context, authorization string, request identitysdk.ExchangeApplicationServiceTokenRequest) (IdentityManagedServiceCredentialDecision, error) {
	raw := managedCredentialBearer(authorization)
	if raw == "" || !request.Application.TenantID.Valid() || !request.Application.ApplicationKey.Valid() {
		return IdentityManagedServiceCredentialDecision{}, nil
	}
	digest := sha256.Sum256([]byte(raw))
	credential, found, err := s.repository.FindIdentityServiceCredentialByDigest(ctx, string(request.Application.TenantID), string(request.Application.ApplicationKey), hex.EncodeToString(digest[:]))
	if err != nil || !found {
		return IdentityManagedServiceCredentialDecision{}, err
	}
	decision := IdentityManagedServiceCredentialDecision{
		Authenticated: true, CredentialID: credential.CredentialID,
		TenantID: request.Application.TenantID, ApplicationKey: request.Application.ApplicationKey,
	}
	if credential.Status != identitymodel.IdentityServiceCredentialActive || identityServiceCredentialExpired(credential.ExpiresAt, s.now()) {
		return IdentityManagedServiceCredentialDecision{}, nil
	}
	if err := s.validateOwner(ctx, credential.TenantID, credential.UserID); err != nil {
		if apperror.KindOf(err) == apperror.KindForbidden || apperror.KindOf(err) == apperror.KindNotFound {
			return IdentityManagedServiceCredentialDecision{}, nil
		}
		return IdentityManagedServiceCredentialDecision{}, err
	}
	if !stringSetContains(credential.Audiences, string(request.Audience)) || !serviceGrantsContain(credential.Grants, request.Grants) {
		return decision, nil
	}
	if err := s.repository.TouchIdentityServiceCredential(ctx, credential.TenantID, credential.CredentialID, s.now().Format(time.RFC3339Nano)); err != nil {
		return IdentityManagedServiceCredentialDecision{}, err
	}
	decision.ServicePolicyAllowed = true
	return decision, nil
}

// AuthorizeSCIMRequest resolves a tenant solely from a managed credential.
// The raw token never selects its own tenant and must carry the exact SCIM
// audience and grant profile created by an Identity administrator.
func (s *IdentityServiceCredentialApplicationService) AuthorizeSCIMRequest(ctx context.Context, authorization string) (string, bool, error) {
	if s == nil || s.repository == nil {
		return "", false, serviceCredentialError(apperror.KindUnavailable, "identity.service_credential_unavailable")
	}
	raw := managedCredentialBearer(authorization)
	if raw == "" {
		return "", false, nil
	}
	digest := sha256.Sum256([]byte(raw))
	credential, found, err := s.repository.FindIdentityServiceCredentialByDigestGlobal(ctx, hex.EncodeToString(digest[:]))
	if err != nil || !found {
		return "", false, err
	}
	if credential.Status != identitymodel.IdentityServiceCredentialActive || identityServiceCredentialExpired(credential.ExpiresAt, s.now()) {
		return "", false, nil
	}
	if err := s.validateOwner(ctx, credential.TenantID, credential.UserID); err != nil {
		if apperror.KindOf(err) == apperror.KindForbidden || apperror.KindOf(err) == apperror.KindNotFound {
			return "", false, nil
		}
		return "", false, err
	}
	if !stringSetContains(credential.Audiences, IdentitySCIMCredentialAudience) || !serviceGrantsContain(credential.Grants, []identitysdk.ApplicationServiceGrant{{
		Resource: identitysdk.ResourceType(IdentitySCIMCredentialResource), Action: identitysdk.Action(IdentitySCIMCredentialAction),
	}}) {
		return "", false, nil
	}
	if err := s.repository.TouchIdentityServiceCredential(ctx, credential.TenantID, credential.CredentialID, s.now().Format(time.RFC3339Nano)); err != nil {
		return "", false, err
	}
	return credential.TenantID, true, nil
}

func (s *IdentityServiceCredentialApplicationService) Active(ctx context.Context, scope identitysdk.ApplicationScope, credentialID string) (bool, error) {
	return s.repository.IdentityServiceCredentialActive(ctx, string(scope.TenantID), string(scope.ApplicationKey), strings.TrimSpace(credentialID))
}

func (s *IdentityServiceCredentialApplicationService) validateOwner(ctx context.Context, tenantID, userID string) error {
	if s.identity == nil || strings.TrimSpace(tenantID) == "" || strings.TrimSpace(userID) == "" {
		return serviceCredentialError(apperror.KindBadRequest, "identity.service_credential_owner_invalid")
	}
	user, found, err := s.identity.FindUser(requestcontext.WithTenantID(ctx, tenantID), userID)
	if err != nil {
		return err
	}
	if !found {
		return serviceCredentialError(apperror.KindNotFound, "backend.identity.user_not_found")
	}
	if user.Status != identitymodel.IdentityStatusActive || user.AccountType != identitymodel.IdentityAccountService && user.AccountType != identitymodel.IdentityAccountAutomation {
		return serviceCredentialError(apperror.KindForbidden, "identity.service_credential_owner_inactive")
	}
	return nil
}

func (s *IdentityServiceCredentialApplicationService) normalize(input identitymodel.IdentityServiceCredential) (identitymodel.IdentityServiceCredential, error) {
	input.ApplicationKey = strings.TrimSpace(input.ApplicationKey)
	if !identitysdk.ApplicationKey(input.ApplicationKey).Valid() || input.ApplicationKey != input.UserID {
		return identitymodel.IdentityServiceCredential{}, serviceCredentialError(apperror.KindBadRequest, "identity.service_credential_application_invalid")
	}
	input.Label = strings.TrimSpace(input.Label)
	if input.Label == "" || len(input.Label) > 120 {
		return identitymodel.IdentityServiceCredential{}, serviceCredentialError(apperror.KindBadRequest, "identity.service_credential_label_invalid")
	}
	input.Audiences = normalizeServiceCredentialAudiences(input.Audiences)
	input.Grants = normalizeServiceCredentialGrants(input.Grants)
	if len(input.Audiences) == 0 || len(input.Grants) == 0 {
		return identitymodel.IdentityServiceCredential{}, serviceCredentialError(apperror.KindBadRequest, "identity.service_credential_scope_required")
	}
	expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(input.ExpiresAt))
	if err != nil || !expiresAt.After(s.now().Add(5*time.Minute)) {
		return identitymodel.IdentityServiceCredential{}, serviceCredentialError(apperror.KindBadRequest, "identity.service_credential_expiry_invalid")
	}
	input.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
	input.CredentialID = newIdentityServiceCredentialID()
	input.Status = identitymodel.IdentityServiceCredentialActive
	now := s.now().Format(time.RFC3339Nano)
	input.CreatedAt, input.UpdatedAt, input.LastUsedAt = now, now, ""
	return input, nil
}

func normalizeServiceCredentialAudiences(values []string) []string {
	seen := map[string]bool{}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if !identitysdk.ApplicationKey(value).Valid() || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func normalizeServiceCredentialGrants(values []identitymodel.IdentityServiceGrant) []identitymodel.IdentityServiceGrant {
	seen := map[string]bool{}
	result := make([]identitymodel.IdentityServiceGrant, 0, len(values))
	for _, value := range values {
		value.Resource, value.Action = strings.TrimSpace(value.Resource), strings.TrimSpace(value.Action)
		key := value.Resource + "\x00" + value.Action
		if !identitysdk.ResourceType(value.Resource).Valid() || !identitysdk.Action(value.Action).Valid() || seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, value)
	}
	sort.Slice(result, func(left, right int) bool {
		return result[left].Resource+"\x00"+result[left].Action < result[right].Resource+"\x00"+result[right].Action
	})
	return result
}

func serviceGrantsContain(allowed []identitymodel.IdentityServiceGrant, requested []identitysdk.ApplicationServiceGrant) bool {
	set := map[string]bool{}
	for _, grant := range allowed {
		set[grant.Resource+"\x00"+grant.Action] = true
	}
	for _, grant := range requested {
		if !set[string(grant.Resource)+"\x00"+string(grant.Action)] {
			return false
		}
	}
	return len(requested) > 0
}

func stringSetContains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func identityServiceCredentialExpired(value string, now time.Time) bool {
	expiresAt, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
	return err != nil || !expiresAt.After(now)
}

func newIdentityServiceCredentialToken() (string, string, error) {
	buffer := make([]byte, 32)
	if _, err := rand.Read(buffer); err != nil {
		return "", "", err
	}
	raw := "drys_" + base64.RawURLEncoding.EncodeToString(buffer)
	digest := sha256.Sum256([]byte(raw))
	return raw, hex.EncodeToString(digest[:]), nil
}

func newIdentityServiceCredentialID() string {
	buffer := make([]byte, 12)
	if _, err := rand.Read(buffer); err != nil {
		return "svc_" + base64.RawURLEncoding.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return "svc_" + base64.RawURLEncoding.EncodeToString(buffer)
}

func managedCredentialBearer(value string) string {
	parts := strings.Fields(strings.TrimSpace(value))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

func serviceCredentialError(kind apperror.ErrorKind, code string) error {
	return apperror.New(kind, code, nil, nil)
}

func serviceCredentialCause(kind apperror.ErrorKind, code string, cause error) error {
	return apperror.New(kind, code, cause, nil)
}
