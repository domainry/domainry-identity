package moduleassembly

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	authapplication "github.com/domainry/domainry-identity/internal/application/auth"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	identitytransaction "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	"golang.org/x/crypto/bcrypt"
)

const tenantBootstrapCredentialTTL = 5 * time.Minute

type tenantBootstrapPendingCredential struct {
	tenantID           string
	loginID            string
	password           []byte
	mustChangePassword bool
	committed          bool
	timer              *time.Timer
}

type initialCredentialRotationPolicy string

const initialCredentialRotationDisabled initialCredentialRotationPolicy = "disabled"

func initialCredentialRotationPolicyFromConfig(required bool) initialCredentialRotationPolicy {
	if required {
		return "required"
	}
	return initialCredentialRotationDisabled
}

func (binding *moduleBinding) initialCredentialRotationRequired() bool {
	return binding == nil || binding.initialCredentialRotation != initialCredentialRotationDisabled
}

type tenantBootstrapRoleCatalog struct {
	roles                             []identitymodel.RoleSchema
	sourceOwner                       string
	sha256                            string
	initialTenantAdministratorRoleKey string
}

// BootstrapTenantIdentity implements the trusted bootstrap boundary.
// The caller supplies graph identity and the compiler-owned manifest initial
// administrator password, but cannot choose roles.
// Every durable write joins the host-owned transaction and the transaction-
// phase response contains only a non-secret receipt.
func (binding *moduleBinding) BootstrapTenantIdentity(ctx context.Context, request identitysdk.TenantIdentityBootstrapRequest, transaction identitysdk.EmbeddedTransaction) (identitysdk.TenantIdentityBootstrapReceipt, error) {
	if binding == nil || binding.runtime == nil || binding.runtime.Identity == nil || binding.runtime.IdentityStore == nil || binding.runtime.IdentityActions == nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	tx, ok := embeddedTransactionExecutor(transaction)
	if !ok {
		return identitysdk.TenantIdentityBootstrapReceipt{}, bootstrapError(identitysdk.ErrorClassInternal, "identity.tenant_bootstrap_transaction_required", nil)
	}
	request = normalizeTenantBootstrapRequest(request)
	roleCatalog := binding.tenantBootstrapRoleCatalogSnapshot()
	if err := validateTenantBootstrapRequest(request, roleCatalog); err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, err
	}
	mustChangePassword := binding.initialCredentialRotationRequired()
	fingerprint := tenantBootstrapFingerprint(request, roleCatalog, mustChangePassword)
	stored, found, err := binding.runtime.IdentityStore.GetTenantIdentityBootstrapReceiptWithExecutor(ctx, tx, request.TenantID, request.InvocationID)
	if err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, fmt.Errorf("load tenant bootstrap receipt: %w", err)
	}
	if found {
		if stored.RequestFingerprint != fingerprint || stored.ContractVersion != request.ContractVersion || stored.ContractHash != request.ContractHash ||
			stored.RoleCatalogSHA256 != roleCatalog.sha256 || stored.InitialTenantAdministratorRoleKey != roleCatalog.initialTenantAdministratorRoleKey {
			return identitysdk.TenantIdentityBootstrapReceipt{}, bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_idempotency_conflict", nil)
		}
		return tenantBootstrapReceipt(stored, true), nil
	}
	if exists, err := binding.runtime.IdentityStore.TenantIdentityBootstrapReceiptExistsWithExecutor(ctx, tx, request.TenantID); err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, fmt.Errorf("inspect tenant bootstrap receipt: %w", err)
	} else if exists {
		return identitysdk.TenantIdentityBootstrapReceipt{}, bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_already_completed", nil)
	}
	if exists, err := binding.runtime.IdentityStore.TenantIdentityBootstrapStateExistsWithExecutor(ctx, tx, request.TenantID); err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, fmt.Errorf("inspect tenant bootstrap state: %w", err)
	} else if exists {
		return identitysdk.TenantIdentityBootstrapReceipt{}, bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_state_conflict", nil)
	}

	password := request.InitialAdminPassword
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, fmt.Errorf("hash tenant bootstrap credential: %w", err)
	}
	adminRoleID := identitypersistence.GlobalRoleID(roleCatalog.sourceOwner, roleCatalog.initialTenantAdministratorRoleKey)
	if adminRoleID == "" {
		return identitysdk.TenantIdentityBootstrapReceipt{}, bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_role_catalog_invalid", nil)
	}
	companyID := request.CompanyID
	graph := identitypersistence.TenantIdentityBootstrapGraph{
		Company: identitymodel.IdentityOrganizationUnit{
			OrganizationUnitID: companyID, Code: request.CompanyCode, Name: request.CompanyName,
			NodeType: identitymodel.IdentityOrganizationUnitCompany, Path: "/" + companyID,
			AncestorIDs: []string{}, Depth: 0, SortOrder: 0, Status: identitymodel.IdentityStatusActive,
		},
		InitialAdmin: identitymodel.IdentityUser{
			UserID: request.InitialAdminUserID, Name: request.InitialAdminName, Email: request.InitialAdminLoginID,
			AccountType: identitymodel.IdentityAccountHuman, OrgID: companyID,
			ReportingPath: "/" + request.InitialAdminUserID, Status: identitymodel.IdentityStatusActive,
		},
		Roles: nil, AdminRoleID: adminRoleID,
	}
	applications, err := authapplication.NewAuthApplicationRegistrationService(binding.runtime.AuthStore, request.TenantID)
	if err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, err
	}
	var redirects []string
	if binding.application.TenantID.Valid() {
		registered, found, err := binding.runtime.AuthStore.GetAuthApplication(identitytransaction.WithExecutor(ctx, tx), string(binding.application.TenantID), string(binding.application.ApplicationKey))
		if err != nil {
			return identitysdk.TenantIdentityBootstrapReceipt{}, err
		}
		if found {
			redirects = registered.RedirectURLs
		}
	}
	if _, err := applications.Register(identitytransaction.WithExecutor(ctx, tx), string(binding.application.ApplicationKey), redirects); err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, fmt.Errorf("register tenant bootstrap application: %w", err)
	}
	if err := binding.runtime.IdentityStore.WriteTenantIdentityBootstrapGraphWithExecutor(ctx, tx, request.TenantID, graph, func(stage identitypersistence.TenantIdentityProvisionStage) error {
		return injectTenantBootstrapFailure(transaction.TenantProvisionFailures, stage)
	}); err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, err
	}
	if err := binding.runtime.AuthStore.UpsertIdentityCredentialWithExecutor(ctx, tx, request.TenantID, identitymodel.IdentityCredential{
		UserID: request.InitialAdminUserID, PasswordHash: string(passwordHash), MustChangePassword: mustChangePassword,
	}); err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, fmt.Errorf("provision tenant bootstrap credential: %w", err)
	}
	if transaction.TenantProvisionFailures != nil {
		if err := transaction.TenantProvisionFailures.InjectTenantProvisionFailure(identitysdk.TenantProvisionFailureAfterCredential); err != nil {
			return identitysdk.TenantIdentityBootstrapReceipt{}, err
		}
	}
	receipt := identitypersistence.TenantIdentityBootstrapReceipt{
		OperationID: identitypersistence.TenantIdentityBootstrapReceiptID(request.TenantID, request.InvocationID),
		TenantID:    request.TenantID, InvocationID: request.InvocationID, RequestFingerprint: fingerprint,
		ContractVersion: request.ContractVersion, ContractHash: request.ContractHash,
		CompanyID:          request.CompanyID,
		InitialAdminUserID: request.InitialAdminUserID, InitialAdminLoginID: request.InitialAdminLoginID,
		RoleCatalogSHA256:                 roleCatalog.sha256,
		InitialTenantAdministratorRoleKey: roleCatalog.initialTenantAdministratorRoleKey,
	}
	if err := binding.runtime.IdentityStore.InsertTenantIdentityBootstrapReceiptWithExecutor(ctx, tx, receipt); err != nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, err
	}
	if transaction.TenantProvisionFailures != nil {
		if err := transaction.TenantProvisionFailures.InjectTenantProvisionFailure(identitysdk.TenantProvisionFailureAfterBootstrapReceipt); err != nil {
			return identitysdk.TenantIdentityBootstrapReceipt{}, err
		}
	}
	binding.storeTenantBootstrapCredential(receipt.OperationID, request.TenantID, request.InitialAdminLoginID, []byte(password), mustChangePassword)
	return tenantBootstrapReceipt(receipt, false), nil
}

// CompleteTenantIdentityBootstrap is the host's mandatory completion
// hook. Rollback destroys the volatile secret immediately. Commit must be
// visible through the ordinary database pool before the secret becomes
// claimable; all pending secrets also expire after a short bounded lifetime.
func (binding *moduleBinding) CompleteTenantIdentityBootstrap(ctx context.Context, completion identitysdk.TenantIdentityBootstrapCompletion) error {
	if binding == nil || binding.runtime == nil || binding.runtime.IdentityStore == nil {
		return bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	completion.TenantID = strings.TrimSpace(completion.TenantID)
	completion.ReceiptID = strings.TrimSpace(completion.ReceiptID)
	if _, err := identitymodel.NewTenantID(completion.TenantID); err != nil || completion.ReceiptID == "" {
		return bootstrapError(identitysdk.ErrorClassBadRequest, "identity.tenant_bootstrap_completion_invalid", err)
	}
	switch completion.Outcome {
	case identitysdk.TenantIdentityBootstrapTransactionRolledBack:
		binding.discardTenantBootstrapCredential(completion.ReceiptID)
		return nil
	case identitysdk.TenantIdentityBootstrapTransactionCommitted:
		receipt, found, err := binding.runtime.IdentityStore.GetCommittedTenantIdentityBootstrapReceipt(ctx, completion.TenantID, completion.ReceiptID)
		if err != nil {
			binding.discardTenantBootstrapCredential(completion.ReceiptID)
			return fmt.Errorf("verify committed tenant bootstrap receipt: %w", err)
		}
		if !found {
			binding.discardTenantBootstrapCredential(completion.ReceiptID)
			return bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_credential_not_committed", nil)
		}
		binding.bootstrapMu.Lock()
		credential, available := binding.bootstrapCredentials[completion.ReceiptID]
		if available && credential.tenantID == completion.TenantID && receipt.InitialAdminLoginID == credential.loginID {
			credential.committed = true
		}
		binding.bootstrapMu.Unlock()
		if !available || credential.tenantID != completion.TenantID || receipt.InitialAdminLoginID != credential.loginID {
			return bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_credential_unavailable", nil)
		}
		return nil
	default:
		return bootstrapError(identitysdk.ErrorClassBadRequest, "identity.tenant_bootstrap_completion_invalid", nil)
	}
}

// ClaimTenantIdentityBootstrapCredential reads through the ordinary
// database pool, and also requires the host's verified commit completion, so
// an uncommitted or rolled-back receipt can never release a credential.
func (binding *moduleBinding) ClaimTenantIdentityBootstrapCredential(ctx context.Context, claim identitysdk.TenantIdentityBootstrapCredentialClaim) (identitysdk.TenantIdentityBootstrapOneTimeCredential, error) {
	if binding == nil || binding.runtime == nil || binding.runtime.IdentityStore == nil {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	claim.TenantID = strings.TrimSpace(claim.TenantID)
	claim.ReceiptID = strings.TrimSpace(claim.ReceiptID)
	if _, err := identitymodel.NewTenantID(claim.TenantID); err != nil || claim.ReceiptID == "" {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassBadRequest, "identity.tenant_bootstrap_credential_claim_invalid", err)
	}
	binding.bootstrapMu.Lock()
	defer binding.bootstrapMu.Unlock()
	credential, available := binding.bootstrapCredentials[claim.ReceiptID]
	if !available || credential.tenantID != claim.TenantID {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_credential_unavailable", nil)
	}
	if !credential.committed {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_completion_required", nil)
	}
	receipt, found, err := binding.runtime.IdentityStore.GetCommittedTenantIdentityBootstrapReceipt(ctx, claim.TenantID, claim.ReceiptID)
	if err != nil {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, fmt.Errorf("load committed tenant bootstrap receipt: %w", err)
	}
	if !found {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_credential_not_committed", nil)
	}
	if receipt.CredentialClaimedAt != "" {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_credential_already_claimed", nil)
	}
	claimed, err := binding.runtime.IdentityStore.MarkTenantIdentityBootstrapCredentialClaimed(ctx, claim.TenantID, claim.ReceiptID)
	if err != nil {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, fmt.Errorf("claim tenant bootstrap credential: %w", err)
	}
	if !claimed {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassConflict, "identity.tenant_bootstrap_credential_already_claimed", nil)
	}
	delete(binding.bootstrapCredentials, claim.ReceiptID)
	credential.timer.Stop()
	password := string(credential.password)
	clear(credential.password)
	return identitysdk.TenantIdentityBootstrapOneTimeCredential{LoginID: credential.loginID, InitialPassword: password, MustChangePassword: credential.mustChangePassword}, nil
}

func (binding *moduleBinding) storeTenantBootstrapCredential(receiptID, tenantID, loginID string, password []byte, mustChangePassword bool) {
	credential := &tenantBootstrapPendingCredential{tenantID: tenantID, loginID: loginID, password: append([]byte(nil), password...), mustChangePassword: mustChangePassword}
	binding.bootstrapMu.Lock()
	if binding.bootstrapCredentials == nil {
		binding.bootstrapCredentials = make(map[string]*tenantBootstrapPendingCredential)
	}
	if previous := binding.bootstrapCredentials[receiptID]; previous != nil {
		previous.timer.Stop()
		clear(previous.password)
	}
	binding.bootstrapCredentials[receiptID] = credential
	credential.timer = time.AfterFunc(tenantBootstrapCredentialTTL, func() {
		binding.expireTenantBootstrapCredential(receiptID, credential)
	})
	binding.bootstrapMu.Unlock()
}

func (binding *moduleBinding) expireTenantBootstrapCredential(receiptID string, expected *tenantBootstrapPendingCredential) {
	binding.bootstrapMu.Lock()
	credential, found := binding.bootstrapCredentials[receiptID]
	if !found || credential != expected {
		binding.bootstrapMu.Unlock()
		return
	}
	delete(binding.bootstrapCredentials, receiptID)
	binding.bootstrapMu.Unlock()
	clear(credential.password)
}

func (binding *moduleBinding) discardTenantBootstrapCredential(receiptID string) {
	binding.bootstrapMu.Lock()
	credential, found := binding.bootstrapCredentials[receiptID]
	delete(binding.bootstrapCredentials, receiptID)
	binding.bootstrapMu.Unlock()
	if found {
		credential.timer.Stop()
		clear(credential.password)
	}
}

func normalizeTenantBootstrapRequest(request identitysdk.TenantIdentityBootstrapRequest) identitysdk.TenantIdentityBootstrapRequest {
	request.ContractVersion = strings.TrimSpace(request.ContractVersion)
	request.ContractHash = strings.TrimSpace(request.ContractHash)
	request.InvocationID = strings.TrimSpace(request.InvocationID)
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.CompanyID = strings.TrimSpace(request.CompanyID)
	request.CompanyCode = strings.TrimSpace(request.CompanyCode)
	request.CompanyName = strings.TrimSpace(request.CompanyName)
	request.InitialAdminUserID = strings.TrimSpace(request.InitialAdminUserID)
	request.InitialAdminLoginID = strings.ToLower(strings.TrimSpace(request.InitialAdminLoginID))
	request.InitialAdminName = strings.TrimSpace(request.InitialAdminName)
	return request
}

func validateTenantBootstrapRequest(request identitysdk.TenantIdentityBootstrapRequest, roleCatalog tenantBootstrapRoleCatalog) error {
	if request.ContractVersion != identitysdk.TenantIdentityBootstrapContractVersion || request.ContractHash != identitysdk.TenantIdentityBootstrapContractHash {
		return bootstrapError(identitysdk.ErrorClassBadRequest, "identity.tenant_bootstrap_contract_unsupported", nil)
	}
	if len(roleCatalog.roles) == 0 || roleCatalog.sha256 == "" || roleCatalog.initialTenantAdministratorRoleKey == "" {
		return bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_role_catalog_unavailable", nil)
	}
	if _, err := identitymodel.NewTenantID(request.TenantID); err != nil {
		return bootstrapError(identitysdk.ErrorClassBadRequest, "identity.tenant_bootstrap_invalid", err)
	}
	identifiers := map[string]string{
		"invocation_id": request.InvocationID, "company_id": request.CompanyID,
		"initial_admin_user_id": request.InitialAdminUserID,
	}
	for field, value := range identifiers {
		if err := identitysdk.ValidateIdentifier(field, value); err != nil || strings.Contains(value, "/") {
			return &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.tenant_bootstrap_invalid", Cause: err, Params: map[string]string{"field": field}}
		}
	}
	values := []string{request.CompanyCode, request.CompanyName, request.InitialAdminLoginID, request.InitialAdminName}
	for _, value := range values {
		if value == "" {
			return bootstrapError(identitysdk.ErrorClassBadRequest, "identity.tenant_bootstrap_invalid", nil)
		}
	}
	if request.InitialAdminPassword == "" || len(request.InitialAdminPassword) > 72 {
		return &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.tenant_bootstrap_invalid", Params: map[string]string{"field": "initial_admin_password"}}
	}
	return nil
}

func tenantBootstrapFingerprint(request identitysdk.TenantIdentityBootstrapRequest, roleCatalog tenantBootstrapRoleCatalog, mustChangePassword bool) string {
	values := []string{
		request.ContractVersion, request.ContractHash, request.InvocationID, request.TenantID,
		request.CompanyID, request.CompanyCode, request.CompanyName,
		request.InitialAdminUserID, request.InitialAdminLoginID, request.InitialAdminName, request.InitialAdminPassword,
		fmt.Sprintf("must_change_password=%t", mustChangePassword),
	}
	values = append(values, roleCatalog.sha256, roleCatalog.initialTenantAdministratorRoleKey)
	canonical, _ := json.Marshal(values)
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:])
}

func tenantBootstrapReceipt(receipt identitypersistence.TenantIdentityBootstrapReceipt, replayed bool) identitysdk.TenantIdentityBootstrapReceipt {
	return identitysdk.TenantIdentityBootstrapReceipt{
		ContractVersion: receipt.ContractVersion, ContractHash: receipt.ContractHash,
		ReceiptID: receipt.OperationID, InvocationID: receipt.InvocationID, TenantID: receipt.TenantID,
		CompanyID:          receipt.CompanyID,
		InitialAdminUserID: receipt.InitialAdminUserID, InitialAdminLoginID: receipt.InitialAdminLoginID,
		RoleCatalogSHA256:                 receipt.RoleCatalogSHA256,
		InitialTenantAdministratorRoleKey: receipt.InitialTenantAdministratorRoleKey,
		Replayed:                          replayed,
	}
}

func (binding *moduleBinding) tenantBootstrapRoleCatalogSnapshot() tenantBootstrapRoleCatalog {
	binding.bootstrapMu.Lock()
	defer binding.bootstrapMu.Unlock()
	catalog := binding.bootstrapRoleCatalog
	catalog.roles = append([]identitymodel.RoleSchema(nil), catalog.roles...)
	return catalog
}

func newTenantBootstrapRoleCatalog(inputs []identitysdk.ProjectRoleDefinition, definitions []identitymodel.RoleSchema, initialAdministratorRoleKey string) (tenantBootstrapRoleCatalog, error) {
	initialAdministratorRoleKey = strings.TrimSpace(initialAdministratorRoleKey)
	if initialAdministratorRoleKey == "" {
		return tenantBootstrapRoleCatalog{}, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.tenant_bootstrap_initial_administrator_role_required"}
	}
	selected := append([]identitymodel.RoleSchema(nil), definitions...)
	sort.Slice(selected, func(left, right int) bool { return selected[left].Key < selected[right].Key })
	var administrator *identitymodel.RoleSchema
	for index := range selected {
		definition := &selected[index]
		if definition.Key == initialAdministratorRoleKey {
			administrator = definition
		}
	}
	if administrator == nil {
		return tenantBootstrapRoleCatalog{}, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.tenant_bootstrap_initial_administrator_role_missing", Params: map[string]string{"role_key": initialAdministratorRoleKey}}
	}
	if !tenantBootstrapInitialAdministratorRole(*administrator) {
		return tenantBootstrapRoleCatalog{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.tenant_bootstrap_initial_administrator_role_invalid", Params: map[string]string{"role_key": initialAdministratorRoleKey}}
	}
	digestCatalog := identitysdk.ProjectRoleCatalog{Roles: inputs, InitialTenantAdministratorRoleKey: initialAdministratorRoleKey}
	digest, err := identitysdk.TenantBootstrapProjectRoleCatalogSHA256(digestCatalog)
	if err != nil {
		return tenantBootstrapRoleCatalog{}, fmt.Errorf("digest tenant bootstrap role catalog: %w", err)
	}
	return tenantBootstrapRoleCatalog{
		roles: selected, sha256: digest,
		initialTenantAdministratorRoleKey: initialAdministratorRoleKey,
	}, nil
}

func tenantBootstrapInitialAdministratorRole(definition identitymodel.RoleSchema) bool {
	audience := definition.Audience
	if audience == "" {
		audience = identitymodel.IdentityRoleAudienceAny
	}
	mode := definition.AssignmentMode
	if mode == "" {
		mode = identitymodel.IdentityRoleAssignmentManual
	}
	return (audience == identitymodel.IdentityRoleAudienceAny || audience == identitymodel.IdentityRoleAudienceUser) && mode == identitymodel.IdentityRoleAssignmentManual && strings.TrimSpace(definition.RequiredBindingKey) == ""
}

func injectTenantBootstrapFailure(injector identitysdk.TenantProvisionFailureInjector, stage identitypersistence.TenantIdentityProvisionStage) error {
	if injector == nil {
		return nil
	}
	points := map[identitypersistence.TenantIdentityProvisionStage]string{
		identitypersistence.TenantIdentityProvisionStageCompany:        identitysdk.TenantProvisionFailureAfterCompany,
		identitypersistence.TenantIdentityProvisionStageUser:           identitysdk.TenantProvisionFailureAfterIdentityUser,
		identitypersistence.TenantIdentityProvisionStageRole:           identitysdk.TenantProvisionFailureAfterIdentityRole,
		identitypersistence.TenantIdentityProvisionStageRoleAssignment: identitysdk.TenantProvisionFailureAfterRoleAssignment,
	}
	if point := points[stage]; point != "" {
		return injector.InjectTenantProvisionFailure(point)
	}
	return nil
}

func bootstrapError(class identitysdk.ErrorClass, code string, cause error) *identitysdk.Error {
	return &identitysdk.Error{Class: class, Code: code, Cause: cause}
}

var _ identitysdk.TenantIdentityBootstrap = (*moduleBinding)(nil)

// bootstrapBinding prevents the earlier TenantProvisioner methods on the
// implementation from leaking through a dynamic type assertion on the
// bootstrap factory result. Ordinary tenant-bound bindings retain that
// separately named capability for existing hosts.
type bootstrapBinding struct{ inner *moduleBinding }

func newBootstrapBinding(inner *moduleBinding) identitysdk.BootstrapBinding {
	return &bootstrapBinding{inner: inner}
}

func (binding *bootstrapBinding) BootstrapTenantIdentity(ctx context.Context, request identitysdk.TenantIdentityBootstrapRequest, transaction identitysdk.EmbeddedTransaction) (identitysdk.TenantIdentityBootstrapReceipt, error) {
	if binding == nil {
		return identitysdk.TenantIdentityBootstrapReceipt{}, bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	return binding.inner.BootstrapTenantIdentity(ctx, request, transaction)
}

func (binding *bootstrapBinding) ClaimTenantIdentityBootstrapCredential(ctx context.Context, claim identitysdk.TenantIdentityBootstrapCredentialClaim) (identitysdk.TenantIdentityBootstrapOneTimeCredential, error) {
	if binding == nil {
		return identitysdk.TenantIdentityBootstrapOneTimeCredential{}, bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	return binding.inner.ClaimTenantIdentityBootstrapCredential(ctx, claim)
}

func (binding *bootstrapBinding) CompleteTenantIdentityBootstrap(ctx context.Context, completion identitysdk.TenantIdentityBootstrapCompletion) error {
	if binding == nil {
		return bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	return binding.inner.CompleteTenantIdentityBootstrap(ctx, completion)
}

func (binding *bootstrapBinding) BindBootstrapProjectRoleCatalog(ctx context.Context, catalog identitysdk.ProjectRoleCatalog) error {
	if binding == nil {
		return bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	return binding.inner.BindBootstrapProjectRoleCatalog(ctx, catalog)
}

func (binding *bootstrapBinding) BindOperationsPersistence() error {
	if binding == nil || binding.inner == nil {
		return bootstrapError(identitysdk.ErrorClassUnavailable, "identity.tenant_bootstrap_unavailable", nil)
	}
	return binding.inner.BindOperationsPersistence()
}

func (binding *bootstrapBinding) Close(ctx context.Context) error {
	if binding == nil {
		return nil
	}
	return binding.inner.Close(ctx)
}

func (binding *bootstrapBinding) TenantAcceptanceFixtureProvisioner() identitysdk.EmbeddedTenantAcceptanceFixtureProvisioner {
	if binding == nil {
		return nil
	}
	return binding.inner
}

var _ identitysdk.BootstrapBinding = (*bootstrapBinding)(nil)
var _ identitysdk.EmbeddedTenantAcceptanceFixtureProvisionerBinding = (*bootstrapBinding)(nil)
