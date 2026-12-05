package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	operationreceipt "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/operationreceipt"
	"github.com/domainry/domainry-orm/query"
)

const (
	tenantBootstrapOperationOwner          = "identity"
	tenantBootstrapOperationKind           = "identity.tenant_bootstrap"
	tenantBootstrapOperationIdempotencyKey = "tenant_bootstrap"
)

type TenantIdentityProvisionStage string

const (
	TenantIdentityProvisionStageUser           TenantIdentityProvisionStage = "user"
	TenantIdentityProvisionStageRole           TenantIdentityProvisionStage = "role"
	TenantIdentityProvisionStageRoleAssignment TenantIdentityProvisionStage = "role_assignment"
	TenantIdentityProvisionStageCompany        TenantIdentityProvisionStage = "company"
)

// ProvisionTenantIdentityWithExecutor persists only Identity-owned state
// through a host-owned transaction. It deliberately does not commit or roll
// back that transaction.
func (s *SQLIdentityStore) ProvisionTenantIdentityWithExecutor(
	ctx context.Context,
	execer identityUserExecer,
	tenantID string,
	admin identitymodel.IdentityUser,
	roles []identitymodel.IdentityRole,
	organizations []identitymodel.IdentityOrganizationUnit,
	users []identitymodel.IdentityUser,
	assignments []identitymodel.IdentityUserRoleAssignment,
	adminRoleID string,
	after func(TenantIdentityProvisionStage) error,
) error {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return err
	}
	if err := s.writeIdentityUser(ctx, execer, tenantID, admin); err != nil {
		return fmt.Errorf("provision tenant administrator: %w", err)
	}
	if after != nil {
		if err := after(TenantIdentityProvisionStageUser); err != nil {
			return err
		}
	}
	if err := s.roleStore().UpsertBatchWithExecutor(ctx, execer, tenantID, roles); err != nil {
		return fmt.Errorf("provision tenant roles: %w", err)
	}
	for _, organization := range organizations {
		if err := s.writeIdentityOrganizationUnit(ctx, execer, tenantID, organization); err != nil {
			return fmt.Errorf("provision acceptance organization %s: %w", organization.OrganizationUnitID, err)
		}
	}
	for _, user := range users {
		if err := s.writeIdentityUser(ctx, execer, tenantID, user); err != nil {
			return fmt.Errorf("provision acceptance user %s: %w", user.UserID, err)
		}
	}
	for _, assignment := range assignments {
		if err := s.writeIdentityUserRoleAssignment(ctx, execer, tenantID, assignment); err != nil {
			return fmt.Errorf("assign acceptance role %s/%s: %w", assignment.UserID, assignment.RoleID, err)
		}
	}
	if after != nil {
		if err := after(TenantIdentityProvisionStageRole); err != nil {
			return err
		}
	}
	if err := s.writeIdentityUserRoleAssignment(ctx, execer, tenantID, identitymodel.IdentityUserRoleAssignment{
		UserID: admin.UserID, RoleID: strings.TrimSpace(adminRoleID), Source: "tenant_provisioning_v1_legacy", Status: "active",
	}); err != nil {
		return fmt.Errorf("assign tenant administrator role: %w", err)
	}
	if after != nil {
		if err := after(TenantIdentityProvisionStageRoleAssignment); err != nil {
			return err
		}
	}
	return nil
}

// ProvisionTenantAcceptanceFixturesWithExecutor appends only explicitly
// gated verification identities. The trusted company root, administrator,
// administrator assignment, and administrator credential are never touched.
func (s *SQLIdentityStore) ProvisionTenantAcceptanceFixturesWithExecutor(
	ctx context.Context,
	execer identityUserExecer,
	tenantID string,
	roles []identitymodel.IdentityRole,
	organizations []identitymodel.IdentityOrganizationUnit,
	users []identitymodel.IdentityUser,
	assignments []identitymodel.IdentityUserRoleAssignment,
) error {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return err
	}
	if err := s.roleStore().UpsertBatchWithExecutor(ctx, execer, tenantID, roles); err != nil {
		return fmt.Errorf("provision acceptance roles: %w", err)
	}
	for _, organization := range organizations {
		if err := s.writeIdentityOrganizationUnit(ctx, execer, tenantID, organization); err != nil {
			return fmt.Errorf("provision acceptance organization %s: %w", organization.OrganizationUnitID, err)
		}
	}
	for _, user := range users {
		if err := s.writeIdentityUser(ctx, execer, tenantID, user); err != nil {
			return fmt.Errorf("provision acceptance user %s: %w", user.UserID, err)
		}
	}
	for _, assignment := range assignments {
		if err := s.writeIdentityUserRoleAssignment(ctx, execer, tenantID, assignment); err != nil {
			return fmt.Errorf("assign acceptance role %s/%s: %w", assignment.UserID, assignment.RoleID, err)
		}
	}
	return nil
}

type TenantIdentityBootstrapGraph struct {
	Company      identitymodel.IdentityOrganizationUnit
	InitialAdmin identitymodel.IdentityUser
	Roles        []identitymodel.IdentityRole
	AdminRoleID  string
}

type TenantIdentityBootstrapReceipt struct {
	OperationID                       string `json:"operation_id"`
	TenantID                          string `json:"tenant_id"`
	InvocationID                      string `json:"invocation_id"`
	RequestFingerprint                string `json:"request_fingerprint"`
	ContractVersion                   string `json:"contract_version"`
	ContractHash                      string `json:"contract_hash"`
	CompanyID                         string `json:"company_id"`
	InitialAdminUserID                string `json:"initial_admin_user_id"`
	InitialAdminLoginID               string `json:"initial_admin_login_id"`
	RoleCatalogSHA256                 string `json:"role_catalog_sha256"`
	InitialTenantAdministratorRoleKey string `json:"initial_tenant_administrator_role_key"`
	CredentialClaimedAt               string `json:"credential_claimed_at,omitempty"`
	CreatedAt                         string `json:"created_at"`
}

type tenantIdentityBootstrapReceiptJSON struct {
	OperationID                       string `json:"operation_id"`
	TenantID                          string `json:"tenant_id"`
	InvocationID                      string `json:"invocation_id"`
	RequestFingerprint                string `json:"request_fingerprint"`
	ContractVersion                   string `json:"contract_version"`
	ContractHash                      string `json:"contract_hash"`
	CompanyID                         string `json:"company_id"`
	InitialAdminUserID                string `json:"initial_admin_user_id"`
	InitialAdminLoginID               string `json:"initial_admin_login_id"`
	RoleCatalogSHA256                 string `json:"role_catalog_sha256"`
	InitialTenantAdministratorRoleKey string `json:"initial_tenant_administrator_role_key"`
	CredentialClaimedAt               int64  `json:"credential_claimed_at,omitempty"`
	CreatedAt                         int64  `json:"created_at"`
}

func (value TenantIdentityBootstrapReceipt) MarshalJSON() ([]byte, error) {
	return json.Marshal(tenantIdentityBootstrapReceiptJSON{
		OperationID: value.OperationID, TenantID: value.TenantID, InvocationID: value.InvocationID, RequestFingerprint: value.RequestFingerprint,
		ContractVersion: value.ContractVersion, ContractHash: value.ContractHash, CompanyID: value.CompanyID,
		InitialAdminUserID: value.InitialAdminUserID, InitialAdminLoginID: value.InitialAdminLoginID, RoleCatalogSHA256: value.RoleCatalogSHA256,
		InitialTenantAdministratorRoleKey: value.InitialTenantAdministratorRoleKey,
		CredentialClaimedAt:               timeMillis(value.CredentialClaimedAt), CreatedAt: timeMillis(value.CreatedAt),
	})
}

func (value *TenantIdentityBootstrapReceipt) UnmarshalJSON(raw []byte) error {
	var stored tenantIdentityBootstrapReceiptJSON
	if err := json.Unmarshal(raw, &stored); err != nil {
		return err
	}
	*value = TenantIdentityBootstrapReceipt{
		OperationID: stored.OperationID, TenantID: stored.TenantID, InvocationID: stored.InvocationID, RequestFingerprint: stored.RequestFingerprint,
		ContractVersion: stored.ContractVersion, ContractHash: stored.ContractHash, CompanyID: stored.CompanyID,
		InitialAdminUserID: stored.InitialAdminUserID, InitialAdminLoginID: stored.InitialAdminLoginID, RoleCatalogSHA256: stored.RoleCatalogSHA256,
		InitialTenantAdministratorRoleKey: stored.InitialTenantAdministratorRoleKey,
		CredentialClaimedAt:               timeString(stored.CredentialClaimedAt), CreatedAt: timeString(stored.CreatedAt),
	}
	return nil
}

func TenantIdentityBootstrapReceiptID(tenantID, invocationID string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(tenantID) + "\x00tenant_identity_bootstrap_v1\x00" + strings.TrimSpace(invocationID)))
	return "tenant_bootstrap_" + hex.EncodeToString(digest[:16])
}

// TenantIdentityBootstrapStateExistsWithExecutor rejects adoption or
// mutation of a partially initialized Tenant. Every lookup uses the
// host-owned transaction and Tenant scope.
func (s *SQLIdentityStore) TenantIdentityBootstrapStateExistsWithExecutor(ctx context.Context, execer identityUserExecer, tenantID string) (bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return false, err
	}
	for _, table := range []string{
		"_identity_organization_units", "_identity_users", "_identity_roles",
		"_identity_user_role_assignments", "_identity_credentials",
	} {
		statement, arguments, err := query.NewTenantSelectBuilder(s.sqlRenderer(), table, tenantID).
			Projections(query.Project(query.CountAll())).Build()
		if err != nil {
			return false, fmt.Errorf("build tenant bootstrap state query for %s: %w", table, err)
		}
		var count int
		if err := execer.QueryRowContext(ctx, statement, arguments...).Scan(&count); err != nil {
			return false, fmt.Errorf("query tenant bootstrap state for %s: %w", table, err)
		}
		if count != 0 {
			return true, nil
		}
	}
	return false, nil
}

// WriteTenantIdentityBootstrapGraphWithExecutor writes only the trusted
// Tenant Identity graph. Parentage, the normalized provisioned-role
// directory, and the sole initial role assignment are supplied as already
// validated, purpose-specific values by the module assembly.
func (s *SQLIdentityStore) WriteTenantIdentityBootstrapGraphWithExecutor(ctx context.Context, execer identityUserExecer, tenantID string, graph TenantIdentityBootstrapGraph, after func(TenantIdentityProvisionStage) error) error {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return err
	}
	if err := s.writeIdentityOrganizationUnit(ctx, execer, tenantID, graph.Company); err != nil {
		return fmt.Errorf("provision tenant company: %w", err)
	}
	if after != nil {
		if err := after(TenantIdentityProvisionStageCompany); err != nil {
			return err
		}
	}
	if err := s.writeIdentityUser(ctx, execer, tenantID, graph.InitialAdmin); err != nil {
		return fmt.Errorf("provision tenant initial administrator: %w", err)
	}
	if after != nil {
		if err := after(TenantIdentityProvisionStageUser); err != nil {
			return err
		}
	}
	if err := s.roleStore().UpsertBatchWithExecutor(ctx, execer, tenantID, graph.Roles); err != nil {
		return fmt.Errorf("provision tenant bootstrap roles: %w", err)
	}
	if after != nil {
		if err := after(TenantIdentityProvisionStageRole); err != nil {
			return err
		}
	}
	if err := s.writeIdentityUserRoleAssignment(ctx, execer, tenantID, identitymodel.IdentityUserRoleAssignment{
		UserID: graph.InitialAdmin.UserID, RoleID: strings.TrimSpace(graph.AdminRoleID), Source: "tenant_bootstrap_v1", Status: "active",
	}); err != nil {
		return fmt.Errorf("assign tenant initial administrator role: %w", err)
	}
	if after != nil {
		if err := after(TenantIdentityProvisionStageRoleAssignment); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLIdentityStore) GetTenantIdentityBootstrapReceiptWithExecutor(ctx context.Context, execer identityUserExecer, tenantID, invocationID string) (TenantIdentityBootstrapReceipt, bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return TenantIdentityBootstrapReceipt{}, false, err
	}
	if !s.OperationsPersistenceBound() {
		return TenantIdentityBootstrapReceipt{}, false, fmt.Errorf("identity shared Operations persistence is not bound")
	}
	operation, found, err := operationreceipt.LoadReferenced(ctx, execer, s.sqlRenderer(), tenantID, tenantBootstrapOperationOwner, tenantBootstrapOperationKind, tenantBootstrapOperationIdempotencyKey)
	if err != nil || !found {
		return TenantIdentityBootstrapReceipt{}, found, err
	}
	if operation.Reference != strings.TrimSpace(invocationID) {
		return TenantIdentityBootstrapReceipt{}, false, nil
	}
	return decodeTenantIdentityBootstrapReceipt(operation, tenantID)
}

func (s *SQLIdentityStore) TenantIdentityBootstrapReceiptExistsWithExecutor(ctx context.Context, execer identityUserExecer, tenantID string) (bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return false, err
	}
	if !s.OperationsPersistenceBound() {
		return false, fmt.Errorf("identity shared Operations persistence is not bound")
	}
	_, found, err := operationreceipt.Load(ctx, execer, s.sqlRenderer(), tenantID, tenantBootstrapOperationOwner, tenantBootstrapOperationKind, tenantBootstrapOperationIdempotencyKey)
	return found, err
}

func (s *SQLIdentityStore) InsertTenantIdentityBootstrapReceiptWithExecutor(ctx context.Context, execer identityUserExecer, receipt TenantIdentityBootstrapReceipt) error {
	var err error
	receipt.TenantID, err = identityTenantID(receipt.TenantID)
	if err != nil {
		return err
	}
	if !s.OperationsPersistenceBound() {
		return fmt.Errorf("identity shared Operations persistence is not bound")
	}
	if receipt.CreatedAt == "" {
		receipt.CreatedAt = nowString()
	}
	resultJSON, err := json.Marshal(receipt)
	if err != nil {
		return fmt.Errorf("encode tenant bootstrap receipt: %w", err)
	}
	metadataJSON, _ := json.Marshal(map[string]string{
		"contract_version": receipt.ContractVersion,
		"contract_hash":    receipt.ContractHash,
		"role_catalog":     receipt.RoleCatalogSHA256,
	})
	relatedIDsJSON, _ := json.Marshal([]string{receipt.TenantID, receipt.CompanyID, receipt.InitialAdminUserID})
	if err := operationreceipt.InsertSucceeded(ctx, execer, s.sqlRenderer(), operationreceipt.Succeeded{
		OperationID: receipt.OperationID, TenantID: receipt.TenantID, Owner: tenantBootstrapOperationOwner, Kind: tenantBootstrapOperationKind,
		ActionKey: "identity.tenant.bootstrap", ResourceType: "tenant", ResourceID: receipt.TenantID,
		IdempotencyKey: tenantBootstrapOperationIdempotencyKey, RequestFingerprint: receipt.RequestFingerprint,
		RequestedBy: "identity.tenant_bootstrap", Reason: "bootstrap tenant identity graph", Reference: receipt.InvocationID,
		ResultJSON: resultJSON, MetadataJSON: metadataJSON, RelatedIDsJSON: relatedIDsJSON, CompletedAt: receipt.CreatedAt,
	}); err != nil {
		return fmt.Errorf("insert tenant bootstrap receipt: %w", err)
	}
	return nil
}

func (s *SQLIdentityStore) GetCommittedTenantIdentityBootstrapReceipt(ctx context.Context, tenantID, receiptID string) (TenantIdentityBootstrapReceipt, bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return TenantIdentityBootstrapReceipt{}, false, err
	}
	if !s.OperationsPersistenceBound() {
		return TenantIdentityBootstrapReceipt{}, false, fmt.Errorf("identity shared Operations persistence is not bound")
	}
	operation, found, err := operationreceipt.LoadByID(ctx, s.DB(), s.sqlRenderer(), tenantID, tenantBootstrapOperationOwner, tenantBootstrapOperationKind, receiptID)
	if err != nil || !found {
		return TenantIdentityBootstrapReceipt{}, found, err
	}
	return decodeTenantIdentityBootstrapReceipt(operation, tenantID)
}

func (s *SQLIdentityStore) MarkTenantIdentityBootstrapCredentialClaimed(ctx context.Context, tenantID, receiptID string) (bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return false, err
	}
	if !s.OperationsPersistenceBound() {
		return false, fmt.Errorf("identity shared Operations persistence is not bound")
	}
	operation, found, err := operationreceipt.LoadByID(ctx, s.DB(), s.sqlRenderer(), tenantID, tenantBootstrapOperationOwner, tenantBootstrapOperationKind, receiptID)
	if err != nil || !found {
		return false, err
	}
	receipt, found, err := decodeTenantIdentityBootstrapReceipt(operation, tenantID)
	if err != nil || !found || receipt.CredentialClaimedAt != "" {
		return false, err
	}
	receipt.CredentialClaimedAt = nowString()
	next, err := json.Marshal(receipt)
	if err != nil {
		return false, err
	}
	return operationreceipt.UpdateSucceededResult(ctx, s.DB(), s.sqlRenderer(), tenantID, tenantBootstrapOperationOwner, tenantBootstrapOperationKind, receiptID, operation.ResultJSON, next, receipt.CredentialClaimedAt)
}

func decodeTenantIdentityBootstrapReceipt(operation operationreceipt.Receipt, tenantID string) (TenantIdentityBootstrapReceipt, bool, error) {
	var receipt TenantIdentityBootstrapReceipt
	if err := json.Unmarshal(operation.ResultJSON, &receipt); err != nil {
		return TenantIdentityBootstrapReceipt{}, false, fmt.Errorf("decode tenant bootstrap operation: %w", err)
	}
	if receipt.OperationID != operation.OperationID || receipt.TenantID != tenantID || receipt.TenantID != operation.ResourceID ||
		receipt.InvocationID != operation.Reference || receipt.RequestFingerprint != operation.RequestFingerprint || receipt.CreatedAt != operation.CreatedAt {
		return TenantIdentityBootstrapReceipt{}, false, fmt.Errorf("identity shared tenant bootstrap operation scope mismatch")
	}
	return receipt, true, nil
}
