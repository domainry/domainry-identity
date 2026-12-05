package identity

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	auditcontract "github.com/domainry/domainry-audit-sdk/contract"
	"github.com/domainry/domainry-foundation/apperror"
	auditapplication "github.com/domainry/domainry-identity/internal/application/auditbinding"
	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identityrepository "github.com/domainry/domainry-identity/internal/domain/identity/repository"
)

const (
	IdentityTenantUsageContractVersionV1 = "domainry-identity-tenant-usage-v1"
	IdentityTenantUsageContractVersionV2 = "domainry-identity-tenant-usage-v2"
	IdentityTenantUsageContractVersionV3 = "domainry-identity-tenant-usage-v3"
	IdentityTenantUsageContractHashV2    = "0705cf964029a8ed6841c36a0a8300ca41ff8fbfe3c7d1aebab288189bf3916c"
	IdentityTenantUsageContractHashV3    = "fe567154a860226e396662fdfb71e4a4cb27de45d06c61fa15854985273d8840"
)

const (
	IdentityTenantUsageAggregatePermission = identitycontract.IdentityTenantIdentityUsageAggregate
	IdentityTenantUsageDefaultPageSize     = 50
	IdentityTenantUsageMaxPageSize         = 100
)

const identityTenantUsageSystemPurpose = "aggregate authorized Tenant identity usage"

type IdentityTenantUsageRequest struct {
	ContractVersion string
	ContractHash    string
	Authorization   identitymodel.IdentityTenantUsageGrant
	AccessToken     string
	PageSize        int
	Cursor          string
}

type IdentityTenantUsageResolveRequest struct {
	ContractVersion string
	ContractHash    string
	Authorization   identitymodel.IdentityTenantUsageGrant
	AccessToken     string
	TenantCode      string
}

type IdentityTenantUsageAuthority interface {
	AuthorizeTenantIdentityUsage(context.Context, string, string) (identitymodel.IdentityTenantUsageGrant, error)
	ListAuthorizedTenantIdentityUsage(context.Context, identitymodel.IdentityTenantUsageGrant, string, int, string) (identitymodel.IdentityTenantUsageCatalogPage, error)
	ResolveAuthorizedTenantIdentityUsage(context.Context, identitymodel.IdentityTenantUsageGrant, string) (identitymodel.IdentityTenantUsageCatalogEntry, error)
}

type IdentityTenantUsageDependencies struct {
	ApplicationKey string
	Authority      IdentityTenantUsageAuthority
	Repository     identityrepository.IdentityTenantUsageRepository
	Audit          auditapplication.AuditAppender
	// CursorKey is the host-owned stable AES-256 key used only for opaque usage
	// cursors. Persisting the same key preserves pagination across restarts;
	// changing or losing it invalidates outstanding cursors fail closed.
	CursorKey []byte
}

type IdentityTenantUsageApplicationService struct {
	dependencies IdentityTenantUsageDependencies
}

func NewIdentityTenantUsageApplicationService(dependencies IdentityTenantUsageDependencies) *IdentityTenantUsageApplicationService {
	dependencies.CursorKey = append([]byte(nil), dependencies.CursorKey...)
	return &IdentityTenantUsageApplicationService{dependencies: dependencies}
}

func (s *IdentityTenantUsageApplicationService) Authorize(ctx context.Context, accessToken string) (identitymodel.IdentityTenantUsageGrant, error) {
	if s == nil || s.dependencies.Authority == nil || strings.TrimSpace(s.dependencies.ApplicationKey) == "" {
		return identitymodel.IdentityTenantUsageGrant{}, identityTenantUsageError(apperror.KindInternal, "backend.identity.tenant_usage_unavailable")
	}
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return identitymodel.IdentityTenantUsageGrant{}, identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_request_invalid")
	}
	grant, err := s.dependencies.Authority.AuthorizeTenantIdentityUsage(ctx, accessToken, IdentityTenantUsageAggregatePermission)
	if err != nil {
		return identitymodel.IdentityTenantUsageGrant{}, fmt.Errorf("authorize Identity Tenant usage: %w", err)
	}
	grant = normalizeIdentityTenantUsageGrant(grant)
	if !validIdentityTenantUsageGrant(grant, s.dependencies.ApplicationKey) {
		return identitymodel.IdentityTenantUsageGrant{}, identityTenantUsageError(apperror.KindForbidden, "backend.identity.tenant_usage_authority_invalid")
	}
	return grant, nil
}

func (s *IdentityTenantUsageApplicationService) List(ctx context.Context, request IdentityTenantUsageRequest) (identitymodel.IdentityTenantUsagePage, error) {
	if s == nil || s.dependencies.Authority == nil || s.dependencies.Repository == nil || s.dependencies.Audit == nil || strings.TrimSpace(s.dependencies.ApplicationKey) == "" || len(s.dependencies.CursorKey) != 32 {
		return identitymodel.IdentityTenantUsagePage{}, identityTenantUsageError(apperror.KindInternal, "backend.identity.tenant_usage_unavailable")
	}
	request.ContractVersion = strings.TrimSpace(request.ContractVersion)
	request.ContractHash = strings.TrimSpace(request.ContractHash)
	request.AccessToken = strings.TrimSpace(request.AccessToken)
	request.Cursor = strings.TrimSpace(request.Cursor)
	if !validIdentityTenantUsageListContract(request.ContractVersion, request.ContractHash) || request.AccessToken == "" && !validIdentityTenantUsageGrant(normalizeIdentityTenantUsageGrant(request.Authorization), s.dependencies.ApplicationKey) {
		return identitymodel.IdentityTenantUsagePage{}, identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_request_invalid")
	}
	pageSize, err := normalizeIdentityTenantUsagePageSize(request.PageSize)
	if err != nil {
		return identitymodel.IdentityTenantUsagePage{}, err
	}
	grant, err := s.authorization(ctx, request.Authorization, request.AccessToken)
	if err != nil {
		return identitymodel.IdentityTenantUsagePage{}, err
	}
	afterTenantID, expectedCatalogRevision, err := decodeIdentityTenantUsageCursor(request.Cursor, s.dependencies.CursorKey, grant, request.ContractVersion, request.ContractHash, pageSize)
	if err != nil {
		return identitymodel.IdentityTenantUsagePage{}, err
	}
	catalog, err := s.dependencies.Authority.ListAuthorizedTenantIdentityUsage(ctx, grant, afterTenantID, pageSize+1, expectedCatalogRevision)
	if err != nil {
		return identitymodel.IdentityTenantUsagePage{}, fmt.Errorf("list authorized Tenant usage catalog: %w", err)
	}
	catalog.CatalogRevision = strings.TrimSpace(catalog.CatalogRevision)
	if err := validateIdentityTenantUsageCatalog(catalog, afterTenantID, pageSize+1, expectedCatalogRevision); err != nil {
		return identitymodel.IdentityTenantUsagePage{}, err
	}
	selected := catalog.Tenants
	hasNext := len(selected) > pageSize
	if hasNext {
		selected = selected[:pageSize]
	}
	tenantIDs := make([]string, len(selected))
	for index, tenant := range selected {
		tenantIDs[index] = tenant.TenantID
	}
	items, err := s.count(ctx, tenantIDs)
	if err != nil {
		return identitymodel.IdentityTenantUsagePage{}, err
	}
	result := identitymodel.IdentityTenantUsagePage{Items: items}
	if hasNext {
		result.NextCursor, err = encodeIdentityTenantUsageCursor(items[len(items)-1].TenantID, catalog.CatalogRevision, s.dependencies.CursorKey, grant, request.ContractVersion, request.ContractHash, pageSize)
		if err != nil {
			return identitymodel.IdentityTenantUsagePage{}, err
		}
	}
	principal := identityTenantUsageAuditPrincipal(grant)
	if err := s.dependencies.Audit.AppendAudit(ctx, auditapplication.AuditAppendRequest{
		Family:    auditcontract.EventFamilyIdentityGovernance,
		Event:     "identity.tenant_identity_usage.aggregate",
		ObjectKey: "identity.tenant_identity_usage",
		RecordID:  grant.InstallationID,
		Principal: principal,
		Summary:   "Aggregated authorized Tenant identity account usage",
		Metadata: map[string]any{
			"application_key": grant.ApplicationKey, "catalog_revision": catalog.CatalogRevision,
			"authority_audit_id": grant.AuthorizationAuditID, "contract_version": request.ContractVersion, "contract_hash": request.ContractHash,
			"page_size": pageSize, "result_count": len(items), "has_next": hasNext,
		},
	}); err != nil {
		return identitymodel.IdentityTenantUsagePage{}, fmt.Errorf("append Identity Tenant usage audit: %w", err)
	}
	return result, nil
}

func (s *IdentityTenantUsageApplicationService) Resolve(ctx context.Context, request IdentityTenantUsageResolveRequest) (identitymodel.IdentityTenantUsage, error) {
	if s == nil || s.dependencies.Authority == nil || s.dependencies.Repository == nil || s.dependencies.Audit == nil || strings.TrimSpace(s.dependencies.ApplicationKey) == "" {
		return identitymodel.IdentityTenantUsage{}, identityTenantUsageError(apperror.KindInternal, "backend.identity.tenant_usage_unavailable")
	}
	request.ContractVersion = strings.TrimSpace(request.ContractVersion)
	request.ContractHash = strings.TrimSpace(request.ContractHash)
	request.AccessToken = strings.TrimSpace(request.AccessToken)
	rawTenantCode := request.TenantCode
	request.TenantCode = strings.TrimSpace(request.TenantCode)
	if request.ContractVersion != IdentityTenantUsageContractVersionV3 || request.ContractHash != IdentityTenantUsageContractHashV3 ||
		request.AccessToken == "" && !validIdentityTenantUsageGrant(normalizeIdentityTenantUsageGrant(request.Authorization), s.dependencies.ApplicationKey) ||
		request.TenantCode == "" || request.TenantCode != rawTenantCode || len(request.TenantCode) > 191 {
		return identitymodel.IdentityTenantUsage{}, identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_resolve_request_invalid")
	}
	grant, err := s.authorization(ctx, request.Authorization, request.AccessToken)
	if err != nil {
		return identitymodel.IdentityTenantUsage{}, err
	}
	tenant, err := s.dependencies.Authority.ResolveAuthorizedTenantIdentityUsage(ctx, grant, request.TenantCode)
	if err != nil {
		return identitymodel.IdentityTenantUsage{}, fmt.Errorf("resolve authorized Tenant usage scope: %w", err)
	}
	if err := validateIdentityTenantUsageExactCatalog(tenant); err != nil {
		return identitymodel.IdentityTenantUsage{}, err
	}
	items, err := s.count(ctx, []string{tenant.TenantID})
	if err != nil {
		return identitymodel.IdentityTenantUsage{}, err
	}
	if len(items) != 1 || items[0].TenantID != tenant.TenantID {
		return identitymodel.IdentityTenantUsage{}, identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_aggregate_invalid")
	}
	principal := identityTenantUsageAuditPrincipal(grant)
	if err := s.dependencies.Audit.AppendAudit(ctx, auditapplication.AuditAppendRequest{
		Family:    auditcontract.EventFamilyIdentityGovernance,
		Event:     "identity.tenant_identity_usage.resolve",
		ObjectKey: "identity.tenant_identity_usage",
		RecordID:  grant.InstallationID,
		Principal: principal,
		Summary:   "Resolved authorized Tenant identity account usage",
		Metadata: map[string]any{
			"application_key": grant.ApplicationKey, "authority_audit_id": grant.AuthorizationAuditID,
			"contract_version": request.ContractVersion, "contract_hash": request.ContractHash, "result_count": 1,
		},
	}); err != nil {
		return identitymodel.IdentityTenantUsage{}, fmt.Errorf("append exact Identity Tenant usage audit: %w", err)
	}
	return items[0], nil
}

func (s *IdentityTenantUsageApplicationService) authorization(ctx context.Context, authorization identitymodel.IdentityTenantUsageGrant, accessToken string) (identitymodel.IdentityTenantUsageGrant, error) {
	authorization = normalizeIdentityTenantUsageGrant(authorization)
	if validIdentityTenantUsageGrant(authorization, s.dependencies.ApplicationKey) {
		return authorization, nil
	}
	return s.Authorize(ctx, accessToken)
}

func validIdentityTenantUsageListContract(version, hash string) bool {
	return version == IdentityTenantUsageContractVersionV2 && hash == IdentityTenantUsageContractHashV2 ||
		version == IdentityTenantUsageContractVersionV3 && hash == IdentityTenantUsageContractHashV3
}

func (s *IdentityTenantUsageApplicationService) count(ctx context.Context, tenantIDs []string) ([]identitymodel.IdentityTenantUsage, error) {
	items := make([]identitymodel.IdentityTenantUsage, len(tenantIDs))
	itemIndex := make(map[string]int, len(tenantIDs))
	for index, tenantID := range tenantIDs {
		items[index].TenantID = tenantID
		itemIndex[tenantID] = index
	}
	groups, err := s.dependencies.Repository.CountIdentityTenantUsage(ctx, tenantIDs)
	if err != nil {
		return nil, fmt.Errorf("count Identity Tenant usage: %w", err)
	}
	if err := applyIdentityTenantUsageGroups(items, itemIndex, groups); err != nil {
		return nil, err
	}
	activeHumanRoles, err := s.dependencies.Repository.CountIdentityTenantActiveHumanAccountsWithActiveRole(ctx, tenantIDs)
	if err != nil {
		return nil, fmt.Errorf("count active human Identity Tenant role usage: %w", err)
	}
	if err := applyIdentityTenantActiveHumanRoleCounts(items, itemIndex, activeHumanRoles); err != nil {
		return nil, err
	}
	return items, nil
}

func normalizeIdentityTenantUsagePageSize(value int) (int, error) {
	if value == 0 {
		return IdentityTenantUsageDefaultPageSize, nil
	}
	if value < 1 || value > IdentityTenantUsageMaxPageSize {
		return 0, identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_page_size_invalid")
	}
	return value, nil
}

func normalizeIdentityTenantUsageGrant(grant identitymodel.IdentityTenantUsageGrant) identitymodel.IdentityTenantUsageGrant {
	grant.InstallationID = strings.TrimSpace(grant.InstallationID)
	grant.ApplicationKey = strings.TrimSpace(grant.ApplicationKey)
	grant.SubjectID = strings.TrimSpace(grant.SubjectID)
	grant.AuditTenantID = strings.TrimSpace(grant.AuditTenantID)
	grant.PermissionKey = strings.TrimSpace(grant.PermissionKey)
	grant.AuthorizationRevision = strings.TrimSpace(grant.AuthorizationRevision)
	grant.AuthorizationAuditID = strings.TrimSpace(grant.AuthorizationAuditID)
	return grant
}

func validIdentityTenantUsageGrant(grant identitymodel.IdentityTenantUsageGrant, applicationKey string) bool {
	if grant.InstallationID == "" || grant.ApplicationKey == "" || grant.SubjectID == "" || grant.AuditTenantID == "" || grant.AuthorizationRevision == "" || grant.AuthorizationAuditID == "" {
		return false
	}
	if grant.ApplicationKey != strings.TrimSpace(applicationKey) || grant.PermissionKey != IdentityTenantUsageAggregatePermission {
		return false
	}
	_, err := identitymodel.NewTenantID(grant.AuditTenantID)
	return err == nil
}

func validateIdentityTenantUsageCatalog(catalog identitymodel.IdentityTenantUsageCatalogPage, afterTenantID string, fetchLimit int, expectedRevision string) error {
	if catalog.CatalogRevision == "" || len(catalog.Tenants) > fetchLimit || (expectedRevision != "" && catalog.CatalogRevision != expectedRevision) {
		return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_catalog_invalid")
	}
	previous := strings.TrimSpace(afterTenantID)
	for _, tenant := range catalog.Tenants {
		tenantID := strings.TrimSpace(tenant.TenantID)
		if !tenant.Known || !tenant.Authorized || tenant.Status != "active" || tenantID == "" || tenantID != tenant.TenantID || tenantID <= previous {
			return identityTenantUsageError(apperror.KindForbidden, "backend.identity.tenant_usage_catalog_scope_invalid")
		}
		if _, err := identitymodel.NewTenantID(tenantID); err != nil {
			return identityTenantUsageError(apperror.KindForbidden, "backend.identity.tenant_usage_catalog_scope_invalid")
		}
		previous = tenantID
	}
	return nil
}

func validateIdentityTenantUsageExactCatalog(tenant identitymodel.IdentityTenantUsageCatalogEntry) error {
	tenantID := strings.TrimSpace(tenant.TenantID)
	if !tenant.Known || !tenant.Authorized || tenant.Status != "active" || tenantID == "" || tenantID != tenant.TenantID {
		return identityTenantUsageError(apperror.KindForbidden, "backend.identity.tenant_usage_catalog_scope_invalid")
	}
	if _, err := identitymodel.NewTenantID(tenantID); err != nil {
		return identityTenantUsageError(apperror.KindForbidden, "backend.identity.tenant_usage_catalog_scope_invalid")
	}
	return nil
}

func applyIdentityTenantUsageGroups(items []identitymodel.IdentityTenantUsage, itemIndex map[string]int, groups []identitymodel.IdentityTenantUsageGroup) error {
	seen := make(map[string]struct{}, len(groups))
	for _, group := range groups {
		tenantID := strings.TrimSpace(group.TenantID)
		index, allowed := itemIndex[tenantID]
		if !allowed || tenantID != group.TenantID || group.Count < 1 {
			return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_aggregate_invalid")
		}
		key := group.TenantID + "\x00" + string(group.AccountType) + "\x00" + string(group.Status)
		if _, duplicate := seen[key]; duplicate {
			return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_aggregate_invalid")
		}
		seen[key] = struct{}{}
		if group.AccountType != identitymodel.IdentityAccountHuman && group.AccountType != identitymodel.IdentityAccountService && group.AccountType != identitymodel.IdentityAccountAutomation {
			return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_account_type_invalid")
		}
		switch group.Status {
		case identitymodel.IdentityStatusDeleted:
			continue
		case identitymodel.IdentityStatusActive, identitymodel.IdentityStatusDisabled:
		default:
			return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_account_status_invalid")
		}
		counts := &items[index].Accounts
		switch group.AccountType {
		case identitymodel.IdentityAccountHuman:
			if group.Status == identitymodel.IdentityStatusActive {
				counts.ActiveHumanAccounts += group.Count
			} else {
				counts.DisabledHumanAccounts += group.Count
			}
		case identitymodel.IdentityAccountService:
			counts.ServiceAccounts += group.Count
		case identitymodel.IdentityAccountAutomation:
			counts.AutomationAccounts += group.Count
		}
	}
	return nil
}

func applyIdentityTenantActiveHumanRoleCounts(items []identitymodel.IdentityTenantUsage, itemIndex map[string]int, counts []identitymodel.IdentityTenantActiveHumanRoleCount) error {
	seen := make(map[string]struct{}, len(counts))
	for _, count := range counts {
		tenantID := strings.TrimSpace(count.TenantID)
		index, allowed := itemIndex[tenantID]
		if !allowed || tenantID != count.TenantID || count.Count < 1 {
			return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_aggregate_invalid")
		}
		if _, duplicate := seen[tenantID]; duplicate {
			return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_aggregate_invalid")
		}
		seen[tenantID] = struct{}{}
		if count.Count > items[index].Accounts.ActiveHumanAccounts {
			return identityTenantUsageError(apperror.KindConflict, "backend.identity.tenant_usage_aggregate_invalid")
		}
		items[index].Accounts.ActiveHumanAccountsWithActiveRole = count.Count
	}
	return nil
}

type identityTenantUsageCursor struct {
	Version               int    `json:"v"`
	ContractVersion       string `json:"contract_version"`
	ContractHash          string `json:"contract_hash"`
	PageSize              int    `json:"page_size"`
	AfterTenantID         string `json:"after_tenant_id"`
	InstallationID        string `json:"installation_id"`
	ApplicationKey        string `json:"application_key"`
	SubjectID             string `json:"subject_id"`
	PermissionKey         string `json:"permission_key"`
	AuthorizationRevision string `json:"authorization_revision"`
	CatalogRevision       string `json:"catalog_revision"`
}

const identityTenantUsageCursorAdditionalData = "domainry.identity.tenant-usage.cursor.v2:" + IdentityTenantUsageContractHashV2

func encodeIdentityTenantUsageCursor(afterTenantID, catalogRevision string, key []byte, grant identitymodel.IdentityTenantUsageGrant, contractVersion, contractHash string, pageSize int) (string, error) {
	payload, err := json.Marshal(identityTenantUsageCursor{
		Version: 2, ContractVersion: contractVersion, ContractHash: contractHash, PageSize: pageSize,
		AfterTenantID: afterTenantID, InstallationID: grant.InstallationID, ApplicationKey: grant.ApplicationKey,
		SubjectID: grant.SubjectID, PermissionKey: grant.PermissionKey, AuthorizationRevision: grant.AuthorizationRevision, CatalogRevision: catalogRevision,
	})
	if err != nil {
		return "", fmt.Errorf("encode Identity Tenant usage cursor: %w", err)
	}
	aead, err := identityTenantUsageCursorAEAD(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate Identity Tenant usage cursor nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, payload, []byte(identityTenantUsageCursorAdditionalData))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func decodeIdentityTenantUsageCursor(value string, key []byte, grant identitymodel.IdentityTenantUsageGrant, contractVersion, contractHash string, pageSize int) (string, string, error) {
	if value == "" {
		return "", "", nil
	}
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(sealed) > 4096 {
		return "", "", identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_cursor_invalid")
	}
	aead, err := identityTenantUsageCursorAEAD(key)
	if err != nil || len(sealed) < aead.NonceSize() {
		return "", "", identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_cursor_invalid")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	payload, err := aead.Open(nil, nonce, ciphertext, []byte(identityTenantUsageCursorAdditionalData))
	if err != nil {
		return "", "", identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_cursor_invalid")
	}
	var cursor identityTenantUsageCursor
	if err := json.Unmarshal(payload, &cursor); err != nil || cursor.Version != 2 {
		return "", "", identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_cursor_invalid")
	}
	rawAfterTenantID := cursor.AfterTenantID
	cursor.AfterTenantID = strings.TrimSpace(cursor.AfterTenantID)
	cursor.InstallationID = strings.TrimSpace(cursor.InstallationID)
	cursor.ApplicationKey = strings.TrimSpace(cursor.ApplicationKey)
	cursor.SubjectID = strings.TrimSpace(cursor.SubjectID)
	cursor.PermissionKey = strings.TrimSpace(cursor.PermissionKey)
	cursor.AuthorizationRevision = strings.TrimSpace(cursor.AuthorizationRevision)
	cursor.CatalogRevision = strings.TrimSpace(cursor.CatalogRevision)
	if cursor.AfterTenantID == "" || cursor.AfterTenantID != rawAfterTenantID || cursor.CatalogRevision == "" ||
		cursor.ContractVersion != contractVersion || cursor.ContractHash != contractHash || cursor.PageSize != pageSize ||
		cursor.InstallationID != grant.InstallationID || cursor.ApplicationKey != grant.ApplicationKey || cursor.SubjectID != grant.SubjectID ||
		cursor.PermissionKey != grant.PermissionKey || cursor.AuthorizationRevision != grant.AuthorizationRevision {
		return "", "", identityTenantUsageError(apperror.KindForbidden, "backend.identity.tenant_usage_cursor_scope_invalid")
	}
	if _, err := identitymodel.NewTenantID(cursor.AfterTenantID); err != nil {
		return "", "", identityTenantUsageError(apperror.KindBadRequest, "backend.identity.tenant_usage_cursor_invalid")
	}
	return cursor.AfterTenantID, cursor.CatalogRevision, nil
}

func identityTenantUsageCursorAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, identityTenantUsageError(apperror.KindInternal, "backend.identity.tenant_usage_cursor_key_invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize Identity Tenant usage cursor cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize Identity Tenant usage cursor AEAD: %w", err)
	}
	return aead, nil
}

func identityTenantUsageAuditPrincipal(grant identitymodel.IdentityTenantUsageGrant) identitymodel.Principal {
	return identitymodel.Principal{
		Known: true, TenantID: grant.AuditTenantID, UserID: grant.SubjectID,
		SystemScope:           identitymodel.NewSystemScope(identitymodel.SystemScopeInstallation, identityTenantUsageSystemPurpose),
		Role:                  identitymodel.RoleSchema{Key: "installation_identity_usage_reader"},
		AuthorizationRevision: grant.AuthorizationRevision,
	}
}

func identityTenantUsageError(kind apperror.ErrorKind, code string) error {
	return &apperror.AppError{Kind: kind, Code: code}
}
