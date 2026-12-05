package moduleassembly

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identitypersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity"
	"golang.org/x/crypto/bcrypt"
)

func (binding *moduleBinding) ProvisionTenantIdentity(ctx context.Context, request identitysdk.TenantIdentityProvisionRequest, transaction identitysdk.EmbeddedTransaction) (identitysdk.TenantIdentityProvisionResult, error) {
	if binding == nil || binding.runtime == nil || binding.runtime.Identity == nil || binding.runtime.IdentityStore == nil || binding.runtime.IdentityActions == nil {
		return identitysdk.TenantIdentityProvisionResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.tenant_provisioning_unavailable"}
	}
	tx, ok := embeddedTransactionExecutor(transaction)
	if !ok {
		return identitysdk.TenantIdentityProvisionResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.tenant_provisioning_transaction_required"}
	}
	request.TenantID = strings.TrimSpace(request.TenantID)
	request.AdminLoginID = strings.ToLower(strings.TrimSpace(request.AdminLoginID))
	request.AdminName = strings.TrimSpace(request.AdminName)
	if _, err := identitymodel.NewTenantID(request.TenantID); err != nil || request.AdminLoginID == "" || request.AdminName == "" {
		return identitysdk.TenantIdentityProvisionResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.tenant_provisioning_invalid", Cause: err}
	}
	password := request.InitialPassword
	if password == "" {
		var err error
		password, err = tenantInitialPassword()
		if err != nil {
			return identitysdk.TenantIdentityProvisionResult{}, err
		}
	} else if !validBootstrapInitialPassword(password) {
		return identitysdk.TenantIdentityProvisionResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.tenant_provisioning_initial_password_invalid"}
	}
	passwordHash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return identitysdk.TenantIdentityProvisionResult{}, fmt.Errorf("hash initial tenant password: %w", err)
	}
	roles, err := binding.runtime.IdentityStore.ListIdentityRoles(ctx, request.TenantID)
	if err != nil {
		return identitysdk.TenantIdentityProvisionResult{}, fmt.Errorf("load global roles for tenant provisioning: %w", err)
	}
	organizations, users, assignments, credentials, err := acceptanceFixtures(request, roles)
	if err != nil {
		return identitysdk.TenantIdentityProvisionResult{}, err
	}
	admin := identitymodel.IdentityUser{
		UserID: "admin", Name: request.AdminName, Email: request.AdminLoginID,
		AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive,
	}
	adminRoleID := ""
	for _, role := range roles {
		if role.ScopeType == identitymodel.IdentityRoleScopeGlobal && role.Key == "admin" && role.Status == identitymodel.IdentityStatusActive {
			adminRoleID = role.RoleID
			break
		}
	}
	if adminRoleID == "" {
		return identitysdk.TenantIdentityProvisionResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.global_administrator_role_unavailable"}
	}
	if err := binding.runtime.IdentityStore.ProvisionTenantIdentityWithExecutor(ctx, tx, request.TenantID, admin, nil, organizations, users, assignments, adminRoleID, func(stage identitypersistence.TenantIdentityProvisionStage) error {
		if transaction.TenantProvisionFailures == nil {
			return nil
		}
		point := ""
		switch stage {
		case identitypersistence.TenantIdentityProvisionStageUser:
			point = identitysdk.TenantProvisionFailureAfterIdentityUser
		case identitypersistence.TenantIdentityProvisionStageRole:
			point = identitysdk.TenantProvisionFailureAfterIdentityRole
		case identitypersistence.TenantIdentityProvisionStageRoleAssignment:
			point = identitysdk.TenantProvisionFailureAfterRoleAssignment
		}
		if point == "" {
			return nil
		}
		return transaction.TenantProvisionFailures.InjectTenantProvisionFailure(point)
	}); err != nil {
		return identitysdk.TenantIdentityProvisionResult{}, err
	}
	if err := binding.runtime.AuthStore.UpsertIdentityCredentialWithExecutor(ctx, tx, request.TenantID, identitymodel.IdentityCredential{
		UserID: "admin", PasswordHash: string(passwordHash), MustChangePassword: binding.initialCredentialRotationRequired(),
	}); err != nil {
		return identitysdk.TenantIdentityProvisionResult{}, fmt.Errorf("provision tenant administrator credential: %w", err)
	}
	for _, credential := range credentials {
		if err := binding.runtime.AuthStore.UpsertIdentityCredentialWithExecutor(ctx, tx, request.TenantID, credential); err != nil {
			return identitysdk.TenantIdentityProvisionResult{}, fmt.Errorf("provision acceptance actor credential: %w", err)
		}
	}
	if transaction.TenantProvisionFailures != nil {
		if err := transaction.TenantProvisionFailures.InjectTenantProvisionFailure(identitysdk.TenantProvisionFailureAfterCredential); err != nil {
			return identitysdk.TenantIdentityProvisionResult{}, err
		}
	}
	return identitysdk.TenantIdentityProvisionResult{
		AdminLoginID: request.AdminLoginID, InitialPassword: password, MustChangePassword: binding.initialCredentialRotationRequired(), ProvisionedRoles: 0,
	}, nil
}

func acceptanceFixtures(request identitysdk.TenantIdentityProvisionRequest, roles []identitymodel.IdentityRole) ([]identitymodel.IdentityOrganizationUnit, []identitymodel.IdentityUser, []identitymodel.IdentityUserRoleAssignment, []identitymodel.IdentityCredential, error) {
	roleIDs := map[string]string{}
	for _, role := range roles {
		roleIDs[strings.TrimSpace(role.Key)] = role.RoleID
	}
	organizations := make([]identitymodel.IdentityOrganizationUnit, 0, len(request.AcceptanceOrganizations))
	organizationIDs := map[string]bool{}
	for index, item := range request.AcceptanceOrganizations {
		id, code, name, nodeType := strings.TrimSpace(item.ID), strings.TrimSpace(item.Code), strings.TrimSpace(item.Name), identitymodel.IdentityOrganizationUnitType(strings.TrimSpace(item.NodeType))
		if id == "" {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("organization", index, "id", "required", nil)
		}
		if organizationIDs[id] {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("organization", index, "id", "duplicate", map[string]string{"organization_id": id})
		}
		if code == "" {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("organization", index, "code", "required", map[string]string{"organization_id": id})
		}
		if name == "" {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("organization", index, "name", "required", map[string]string{"organization_id": id})
		}
		if !nodeType.Valid() {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("organization", index, "node_type", "invalid", map[string]string{"organization_id": id})
		}
		organizationIDs[id] = true
		organizations = append(organizations, identitymodel.IdentityOrganizationUnit{OrganizationUnitID: id, Code: code, Name: name, NodeType: nodeType, Path: "/" + id, AncestorIDs: []string{}, Depth: 0, SortOrder: index, Status: identitymodel.IdentityStatusActive})
	}
	users := make([]identitymodel.IdentityUser, 0, len(request.AcceptanceActors))
	assignments := make([]identitymodel.IdentityUserRoleAssignment, 0, len(request.AcceptanceActors))
	credentials := make([]identitymodel.IdentityCredential, 0, len(request.AcceptanceActors))
	userIDs := map[string]bool{}
	for index, actor := range request.AcceptanceActors {
		id, loginID, name := strings.TrimSpace(actor.ID), strings.ToLower(strings.TrimSpace(actor.LoginID)), strings.TrimSpace(actor.Name)
		roleKey := strings.TrimSpace(actor.RoleKey)
		organizationID, managerUserID := strings.TrimSpace(actor.OrganizationID), strings.TrimSpace(actor.ManagerUserID)
		roleID, roleFound := roleIDs[roleKey]
		if id == "" {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "id", "required", nil)
		}
		if userIDs[id] {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "id", "duplicate", map[string]string{"actor_id": id})
		}
		if loginID == "" {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "login_id", "required", map[string]string{"actor_id": id})
		}
		if name == "" {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "name", "required", map[string]string{"actor_id": id})
		}
		if roleKey == "" {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "role_key", "required", map[string]string{"actor_id": id})
		}
		if !roleFound {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "role_key", "unknown", map[string]string{"actor_id": id, "role_key": roleKey})
		}
		if organizationID != "" && !organizationIDs[organizationID] {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "organization_id", "unknown", map[string]string{"actor_id": id, "organization_id": organizationID})
		}
		if !validBootstrapInitialPassword(actor.InitialPassword) {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "initial_password", "policy_violation", map[string]string{"actor_id": id})
		}
		passwordHash, err := bcrypt.GenerateFromPassword([]byte(actor.InitialPassword), bcrypt.DefaultCost)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("hash acceptance actor password: %w", err)
		}
		userIDs[id] = true
		users = append(users, identitymodel.IdentityUser{UserID: id, Name: name, Email: loginID, AccountType: identitymodel.IdentityAccountHuman, OrgID: organizationID, ManagerUserID: managerUserID, ReportingPath: acceptanceReportingPath(id, managerUserID), Status: identitymodel.IdentityStatusActive})
		assignments = append(assignments, identitymodel.IdentityUserRoleAssignment{UserID: id, RoleID: roleID, Source: "runtime_acceptance_fixture", Status: "active"})
		credentials = append(credentials, identitymodel.IdentityCredential{UserID: id, PasswordHash: string(passwordHash), MustChangePassword: false})
	}
	for index, user := range users {
		if user.ManagerUserID != "" && !userIDs[user.ManagerUserID] {
			return nil, nil, nil, nil, acceptanceFixtureInvalid("actor", index, "manager_user_id", "unknown", map[string]string{"actor_id": user.UserID, "manager_user_id": user.ManagerUserID})
		}
	}
	return organizations, users, assignments, credentials, nil
}

func (binding *moduleBinding) ProvisionTenantAcceptanceFixtures(ctx context.Context, request identitysdk.TenantAcceptanceFixtureRequest, transaction identitysdk.EmbeddedTransaction) error {
	if binding == nil || binding.runtime == nil || binding.runtime.Identity == nil || binding.runtime.IdentityStore == nil {
		return &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.tenant_acceptance_fixture_unavailable"}
	}
	tx, ok := embeddedTransactionExecutor(transaction)
	if !ok {
		return &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.tenant_provisioning_transaction_required"}
	}
	request.TenantID = strings.TrimSpace(request.TenantID)
	if _, err := identitymodel.NewTenantID(request.TenantID); err != nil {
		return &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.tenant_acceptance_fixture_invalid", Cause: err}
	}
	if len(request.Organizations) == 0 && len(request.Actors) == 0 {
		return nil
	}
	allRoles, err := binding.runtime.IdentityStore.ListIdentityRoles(ctx, request.TenantID)
	if err != nil {
		return err
	}
	organizations, users, assignments, credentials, err := acceptanceFixtures(identitysdk.TenantIdentityProvisionRequest{
		TenantID: request.TenantID, AcceptanceOrganizations: request.Organizations, AcceptanceActors: request.Actors,
	}, allRoles)
	if err != nil {
		return err
	}
	if err := binding.runtime.IdentityStore.ProvisionTenantAcceptanceFixturesWithExecutor(ctx, tx, request.TenantID, nil, organizations, users, assignments); err != nil {
		return err
	}
	for _, credential := range credentials {
		if err := binding.runtime.AuthStore.UpsertIdentityCredentialWithExecutor(ctx, tx, request.TenantID, credential); err != nil {
			return fmt.Errorf("provision acceptance actor credential: %w", err)
		}
	}
	return nil
}

func acceptanceFixtureInvalid(kind string, index int, field, reason string, values map[string]string) *identitysdk.Error {
	params := map[string]string{
		"fixture_kind":  kind,
		"fixture_index": strconv.Itoa(index),
		"field":         field,
		"reason":        reason,
	}
	for key, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			params[key] = value
		}
	}
	return &identitysdk.Error{
		Class:   identitysdk.ErrorClassInternal,
		Code:    "identity.tenant_acceptance_fixture_invalid",
		Message: fmt.Sprintf("%s[%d].%s reason=%s", kind, index, field, reason),
		Params:  params,
	}
}

func acceptanceReportingPath(userID, managerUserID string) string {
	if managerUserID == "" {
		return "/" + userID
	}
	return "/" + managerUserID + "/" + userID
}

func (binding *moduleBinding) ReconcileTenantRoles(ctx context.Context, request identitysdk.TenantRoleReconcileRequest, transaction identitysdk.EmbeddedTransaction) (identitysdk.TenantRoleReconcileResult, error) {
	if binding == nil || binding.runtime == nil || binding.runtime.Identity == nil || binding.runtime.IdentityStore == nil {
		return identitysdk.TenantRoleReconcileResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassUnavailable, Code: "identity.tenant_role_reconciliation_unavailable"}
	}
	_, ok := embeddedTransactionExecutor(transaction)
	if !ok {
		return identitysdk.TenantRoleReconcileResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassInternal, Code: "identity.tenant_provisioning_transaction_required"}
	}
	tenantID := strings.TrimSpace(request.TenantID)
	if _, err := identitymodel.NewTenantID(tenantID); err != nil {
		return identitysdk.TenantRoleReconcileResult{}, &identitysdk.Error{Class: identitysdk.ErrorClassBadRequest, Code: "identity.tenant_provisioning_invalid", Cause: err}
	}
	return identitysdk.TenantRoleReconcileResult{ProvisionedRoles: 0}, nil
}

func tenantInitialPassword() (string, error) {
	buffer := make([]byte, 18)
	if _, err := rand.Read(buffer); err != nil {
		return "", fmt.Errorf("generate initial tenant password: %w", err)
	}
	return "Vd!9" + base64.RawURLEncoding.EncodeToString(buffer), nil
}

func validBootstrapInitialPassword(password string) bool {
	if len(password) > 72 || len([]rune(password)) < 12 {
		return false
	}
	var upper, lower, number, symbol bool
	for _, value := range password {
		switch {
		case unicode.IsUpper(value):
			upper = true
		case unicode.IsLower(value):
			lower = true
		case unicode.IsDigit(value):
			number = true
		case unicode.IsPunct(value) || unicode.IsSymbol(value):
			symbol = true
		}
	}
	return upper && lower && number && symbol
}

var _ identitysdk.EmbeddedTenantProvisioner = (*moduleBinding)(nil)
var _ identitysdk.EmbeddedTenantAcceptanceFixtureProvisioner = (*moduleBinding)(nil)
var _ identitysdk.BootstrapBinding = (*moduleBinding)(nil)
