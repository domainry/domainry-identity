package identity

import (
	"net/http"
	"strings"
	"testing"

	"github.com/domainry/domainry-foundation/apperror"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func TestIdentityUserReadHandlers(t *testing.T) {
	repository := &identityHTTPRepository{users: []identitymodel.IdentityUser{{UserID: "user-1", Email: "one@example.test", Status: identitymodel.IdentityStatusActive}}}
	handler, response := newIdentityHTTPHandler(repository)

	w, request := identityRoleRequest(http.MethodGet, "/identity/users", "", nil)
	handler.listIdentityUsers(w, request)
	users, ok := response.value.([]identitymodel.IdentityUser)
	if response.status != http.StatusOK || !ok || len(users) != 1 {
		t.Fatalf("list status=%d value=%#v err=%v", response.status, response.value, response.err)
	}

	response.status, response.value, response.err = 0, nil, nil
	w, request = identityRoleRequest(http.MethodGet, "/identity/users/user-1", "", map[string]string{"userID": " user-1 "})
	handler.getIdentityUser(w, request)
	user, ok := response.value.(identitymodel.IdentityUser)
	if response.status != http.StatusOK || !ok || user.UserID != "user-1" {
		t.Fatalf("get status=%d value=%#v err=%v", response.status, response.value, response.err)
	}
	if resourceHash := w.Header().Get(identityResourceHashHeader); resourceHash == "" || resourceHash == "empty" {
		t.Fatalf("get resource hash=%q", resourceHash)
	}

	response.status, response.value, response.err = 0, nil, nil
	w, request = identityRoleRequest(http.MethodGet, "/identity/users/missing", "", map[string]string{"userID": "missing"})
	handler.getIdentityUser(w, request)
	if response.status != http.StatusNotFound || response.err != nil {
		t.Fatalf("missing status=%d err=%v", response.status, response.err)
	}

	repository.err = errIdentityHTTPTest
	for _, call := range []func(http.ResponseWriter, *http.Request){handler.listIdentityUsers, handler.getIdentityUser} {
		response.status, response.value, response.err = 0, nil, nil
		call(w, request)
		if response.status != http.StatusInternalServerError || response.err != errIdentityHTTPTest {
			t.Fatalf("service failure status=%d err=%v", response.status, response.err)
		}
	}
}

func TestIdentityUserMutationHandlers(t *testing.T) {
	tests := []struct {
		name       string
		call       func(*IdentityHandler, http.ResponseWriter, *http.Request)
		method     string
		body       string
		path       map[string]string
		wantStatus int
		wantID     string
		wantState  identitymodel.IdentityStatus
	}{
		{name: "create", call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.createIdentityUser(w, r) }, method: http.MethodPost, body: `{"user_id":"user-1","name":"User One","email":"one@example.test","status":"active"}`, wantStatus: http.StatusCreated, wantID: "user-1"},
		{name: "update path id", call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.updateIdentityUser(w, r) }, method: http.MethodPatch, body: `{"user_id":"body-id","name":"User One","email":"one@example.test"}`, path: map[string]string{"userID": " user-2 "}, wantStatus: http.StatusOK, wantID: "user-2"},
		{name: "update body id", call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.updateIdentityUser(w, r) }, method: http.MethodPatch, body: `{"user_id":"body-id","name":"User One","email":"one@example.test"}`, path: map[string]string{"userID": " "}, wantStatus: http.StatusOK, wantID: "body-id"},
		{name: "disable", call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.disableIdentityUser(w, r) }, method: http.MethodPost, path: map[string]string{"userID": " user-3 "}, wantStatus: http.StatusNoContent, wantID: "user-3", wantState: identitymodel.IdentityStatusDisabled},
		{name: "enable", call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.enableIdentityUser(w, r) }, method: http.MethodPost, path: map[string]string{"userID": " user-3 "}, wantStatus: http.StatusNoContent, wantID: "user-3", wantState: identitymodel.IdentityStatusActive},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &identityHTTPRepository{}
			if test.name != "create" {
				repository.users = []identitymodel.IdentityUser{{UserID: test.wantID, Name: "Existing User", Email: test.wantID + "@example.test", Status: identitymodel.IdentityStatusActive}}
			}
			handler, response := newIdentityHTTPHandler(repository)
			response.status, response.value, response.err = 0, nil, nil
			w, request := identityRoleRequest(test.method, "/identity/users/test", test.body, test.path)
			if test.method == http.MethodPatch {
				expectCurrentResource(t, request, "identity.user", test.wantID, repository.users[0])
			}
			test.call(handler, w, request)
			status := response.status
			if test.wantStatus == http.StatusNoContent {
				status = w.Code
			}
			if status != test.wantStatus || response.err != nil {
				t.Fatalf("status=%d callback=%d err=%v", status, response.status, response.err)
			}
			if test.wantState == "" {
				if repository.lastUser.UserID != test.wantID {
					t.Fatalf("user=%+v want id=%q", repository.lastUser, test.wantID)
				}
			} else if repository.lastUserID != test.wantID || repository.lastStatus != test.wantState {
				t.Fatalf("user id=%q status=%q", repository.lastUserID, repository.lastStatus)
			}
		})
	}
}

func TestCreateIdentityUserIssuesOneTimeInitialCredential(t *testing.T) {
	repository := &identityHTTPRepository{}
	handler, response := newIdentityHTTPHandler(repository)
	security := handler.userSecurity.(*identityHTTPUserSecurity)
	security.initialPassword = "Vd!9random-initial-password"
	w, request := identityRoleRequest(
		http.MethodPost,
		"/identity/users",
		`{"user_id":"user-1","name":"User One","email":"one@example.test","status":"active"}`,
		nil,
	)

	handler.createIdentityUser(w, request)

	result, ok := response.value.(identityUserProvisioningResponse)
	if response.status != http.StatusCreated || response.err != nil || !ok {
		t.Fatalf("status=%d value=%#v err=%v", response.status, response.value, response.err)
	}
	if result.UserID != "user-1" || result.InitialPassword != security.initialPassword || !result.MustChangePassword {
		t.Fatalf("provisioning response=%#v", result)
	}
	if security.issuedUserID != "user-1" {
		t.Fatalf("issued user=%q", security.issuedUserID)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
		t.Fatalf("credential response cache policy=%v", w.Header())
	}
}

func TestCreateIdentityServiceAccountDoesNotIssueLoginCredential(t *testing.T) {
	repository := &identityHTTPRepository{}
	handler, response := newIdentityHTTPHandler(repository)
	security := handler.userSecurity.(*identityHTTPUserSecurity)
	w, request := identityRoleRequest(
		http.MethodPost,
		"/identity/users",
		`{"user_id":"service-1","name":"CRM API","email":"service-1@service.invalid","account_type":"service","status":"active"}`,
		nil,
	)

	handler.createIdentityUser(w, request)

	result, ok := response.value.(identityUserProvisioningResponse)
	if response.status != http.StatusCreated || response.err != nil || !ok {
		t.Fatalf("status=%d value=%#v err=%v", response.status, response.value, response.err)
	}
	if result.UserID != "service-1" || result.AccountType != identitymodel.IdentityAccountService || result.InitialPassword != "" || result.MustChangePassword || security.issuedUserID != "" {
		t.Fatalf("service account provisioning response=%#v issued_user=%q", result, security.issuedUserID)
	}
}

func TestCreateIdentityUserRejectsExistingAccountWithoutRotatingCredential(t *testing.T) {
	repository := &identityHTTPRepository{users: []identitymodel.IdentityUser{{
		UserID: "user-1", Name: "Existing User", Email: "existing@example.test", Status: identitymodel.IdentityStatusActive,
	}}}
	handler, response := newIdentityHTTPHandler(repository)
	security := handler.userSecurity.(*identityHTTPUserSecurity)
	w, request := identityRoleRequest(
		http.MethodPost,
		"/identity/users",
		`{"user_id":"user-1","name":"Replacement","email":"replacement@example.test","status":"active"}`,
		nil,
	)

	expectCurrentResource(t, request, "identity.user", "user-1", repository.users[0])
	handler.createIdentityUser(w, request)

	if response.status != http.StatusConflict || apperror.CodeOf(response.err) != "backend.identity.user_already_exists" {
		t.Fatalf("status=%d err=%v", response.status, response.err)
	}
	if security.issuedUserID != "" || repository.upsertUserCalls != 0 {
		t.Fatalf("credential rotated or user overwritten: issued=%q upserts=%d", security.issuedUserID, repository.upsertUserCalls)
	}
}

func TestCreateIdentityUserRollsBackWhenCredentialIssueFails(t *testing.T) {
	repository := &identityHTTPRepository{}
	handler, response := newIdentityHTTPHandler(repository)
	handler.userSecurity = &identityHTTPUserSecurity{err: errIdentityHTTPTest}
	w, request := identityRoleRequest(
		http.MethodPost,
		"/identity/users",
		`{"user_id":"user-1","name":"User One","email":"one@example.test","status":"active"}`,
		nil,
	)

	handler.createIdentityUser(w, request)

	if response.status != http.StatusInternalServerError || response.err != errIdentityHTTPTest {
		t.Fatalf("status=%d err=%v", response.status, response.err)
	}
	if repository.upsertUserCalls != 1 || len(repository.users) != 0 || repository.removeUserCalls != 0 {
		t.Fatalf("transaction rollback: upserts=%d remaining=%d compensating deletes=%d", repository.upsertUserCalls, len(repository.users), repository.removeUserCalls)
	}
}

func TestIdentityUserMutationHandlersRejectInvalidJSONAndServiceFailures(t *testing.T) {
	for _, callName := range []string{"create", "update"} {
		repository := &identityHTTPRepository{}
		handler, response := newIdentityHTTPHandler(repository)
		w, request := identityRoleRequest(http.MethodPost, "/identity/users", `{`, map[string]string{"userID": "user-1"})
		if callName == "create" {
			handler.createIdentityUser(w, request)
		} else {
			handler.updateIdentityUser(w, request)
		}
		if response.status != http.StatusBadRequest {
			t.Fatalf("%s invalid JSON status=%d", callName, response.status)
		}
	}

	tests := []struct {
		name string
		repo *identityHTTPRepository
		call func(*IdentityHandler, http.ResponseWriter, *http.Request)
		body string
	}{
		{name: "create", repo: &identityHTTPRepository{upsertUserErr: errIdentityHTTPTest}, call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.createIdentityUser(w, r) }, body: `{"user_id":"user-1","name":"User One","email":"one@example.test"}`},
		{name: "update", repo: &identityHTTPRepository{upsertUserErr: errIdentityHTTPTest}, call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.updateIdentityUser(w, r) }, body: `{"user_id":"user-1","name":"User One","email":"one@example.test"}`},
		{name: "disable", repo: &identityHTTPRepository{statusErr: errIdentityHTTPTest}, call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.disableIdentityUser(w, r) }},
		{name: "enable", repo: &identityHTTPRepository{statusErr: errIdentityHTTPTest}, call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.enableIdentityUser(w, r) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.name != "create" {
				test.repo.users = []identitymodel.IdentityUser{{UserID: "user-1", Name: "Existing User", Email: "existing@example.test", Status: identitymodel.IdentityStatusActive}}
			}
			handler, response := newIdentityHTTPHandler(test.repo)
			w, request := identityRoleRequest(http.MethodPost, "/identity/users/user-1", test.body, map[string]string{"userID": "user-1"})
			if test.name == "update" {
				expectCurrentResource(t, request, "identity.user", "user-1", test.repo.users[0])
			}
			test.call(handler, w, request)
			if response.status != http.StatusInternalServerError || response.err != errIdentityHTTPTest {
				t.Fatalf("status=%d err=%v", response.status, response.err)
			}
		})
	}
}

func TestIdentityUserMutationHandlersForwardPostWriteReadFailures(t *testing.T) {
	tests := []struct {
		name string
		repo *identityHTTPRepository
		call func(*IdentityHandler, http.ResponseWriter, *http.Request)
	}{
		{
			name: "create read error",
			repo: &identityHTTPRepository{listUsersErrAfterUpsert: errIdentityHTTPTest},
			call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.createIdentityUser(w, r) },
		},
		{
			name: "create missing persisted user",
			repo: &identityHTTPRepository{dropUpsertUser: true},
			call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.createIdentityUser(w, r) },
		},
		{
			name: "update read error",
			repo: &identityHTTPRepository{listUsersErrAfterUpsert: errIdentityHTTPTest},
			call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.updateIdentityUser(w, r) },
		},
		{
			name: "update missing persisted user",
			repo: &identityHTTPRepository{dropUpsertUser: true},
			call: func(h *IdentityHandler, w http.ResponseWriter, r *http.Request) { h.updateIdentityUser(w, r) },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if strings.HasPrefix(test.name, "update ") {
				test.repo.users = []identitymodel.IdentityUser{{UserID: "user-1", Name: "Existing User", Email: "existing@example.test", Status: identitymodel.IdentityStatusActive}}
			}
			handler, response := newIdentityHTTPHandler(test.repo)
			w, request := identityRoleRequest(
				http.MethodPost,
				"/identity/users/user-1",
				`{"user_id":"user-1","name":"User One","email":"one@example.test","status":"active"}`,
				map[string]string{"userID": "user-1"},
			)
			test.call(handler, w, request)
			if response.status != http.StatusInternalServerError {
				t.Fatalf("status=%d err=%v value=%#v", response.status, response.err, response.value)
			}
		})
	}
}

func TestUpdateIdentityUserUsesCurrentResourceForOwnerControlledAuthoring(t *testing.T) {
	repository := &identityHTTPRepository{users: []identitymodel.IdentityUser{{UserID: "user-1", Name: "Existing User", Email: "existing@example.test", Status: identitymodel.IdentityStatusActive}}}
	handler, response := newIdentityHTTPHandler(repository)
	handler.principal = func(*http.Request) identitymodel.Principal {
		return identitymodel.Principal{
			Known: true, TenantID: "tenant-1", UserID: "builder",
			Role: identitymodel.RoleSchema{Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, "identity.users.update")},
		}
	}
	w, request := identityRoleRequest(
		http.MethodPatch,
		"/identity/users/user-1",
		`{"user_id":"user-1","name":"User One","email":"one@example.test","status":"active"}`,
		map[string]string{"userID": "user-1"},
	)
	request.Header.Set("Builder-Task-ID", "task-1")
	request.Header.Set("Idempotency-Key", "update-user-1")
	expected, err := identityAuthoringResourceHash("identity.user", "user-1", repository.users[0], true)
	if err != nil {
		t.Fatalf("resource hash: %v", err)
	}
	request.Header.Set("Expected-Schema-Hash", expected)
	handler.updateIdentityUser(w, request)
	if response.status != http.StatusOK || response.err != nil || repository.upsertUserCalls != 1 {
		t.Fatalf("status=%d err=%v value=%#v upserts=%d", response.status, response.err, response.value, repository.upsertUserCalls)
	}
}

func TestIdentityUserScopeContextHandlersUseImpactAndManagedAuthoringContracts(t *testing.T) {
	orgA := "org-a"
	repository := &identityHTTPRepository{
		organizationUnits: []identitymodel.IdentityOrganizationUnit{
			{OrganizationUnitID: "org-a", Name: "A", Code: "A", NodeType: "company", Path: "/org-a", Status: identitymodel.IdentityStatusActive},
			{OrganizationUnitID: "org-b", Name: "B", Code: "B", NodeType: "department", Path: "/org-a/org-b", ParentID: &orgA, Status: identitymodel.IdentityStatusActive},
		},
		users: []identitymodel.IdentityUser{
			{UserID: "user-1", Name: "User One", Email: "one@example.test", OrgID: "org-a", ReportingPath: "/user-1", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
			{UserID: "manager-1", Name: "Manager", Email: "manager@example.test", OrgID: "org-b", ReportingPath: "/manager-1", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Version: 1},
		},
	}
	handler, response := newIdentityHTTPHandler(repository)

	w, request := identityRoleRequest(
		http.MethodPost,
		"/identity/users/user-1/scope-context-impact",
		`{"org_id":"org-b","manager_user_id":"manager-1"}`,
		map[string]string{"userID": "user-1"},
	)
	handler.previewIdentityUserScopeContext(w, request)
	impact, ok := response.value.(identitymodel.IdentityUserScopeContextImpact)
	if response.status != http.StatusOK || response.err != nil || !ok || impact.Proposed.OrgID != "org-b" || !impact.ScopeRevisionWillChange {
		t.Fatalf("preview status=%d value=%#v err=%v", response.status, response.value, response.err)
	}

	response.status, response.value, response.err = 0, nil, nil
	w, request = identityRoleRequest(
		http.MethodPut,
		"/identity/users/user-1/scope-context",
		`{"org_id":"org-b","manager_user_id":"manager-1","business_reason":"align reporting scope"}`,
		map[string]string{"userID": "user-1"},
	)
	request.Header.Set("Builder-Task-ID", "scope-context-task")
	request.Header.Set("Idempotency-Key", "scope-context-user-1")
	expected, err := identityAuthoringResourceHash("identity.user", "user-1", repository.users[0], true)
	if err != nil {
		t.Fatalf("resource hash: %v", err)
	}
	request.Header.Set("Expected-Schema-Hash", expected)
	handler.updateIdentityUserScopeContext(w, request)
	if response.status != http.StatusOK || response.err != nil || repository.users[0].OrgID != "org-b" || repository.users[0].ManagerUserID != "manager-1" {
		t.Fatalf("update status=%d user=%#v err=%v", response.status, repository.users[0], response.err)
	}
}

func TestIdentityUserScopeContextUpdateRequiresPlainBusinessReason(t *testing.T) {
	handler, response := newIdentityHTTPHandler(&identityHTTPRepository{})
	w, request := identityRoleRequest(
		http.MethodPut,
		"/identity/users/user-1/scope-context",
		`{"org_id":"org-a","business_reason":"<script>move</script>"}`,
		map[string]string{"userID": "user-1"},
	)
	handler.updateIdentityUserScopeContext(w, request)
	if response.status != http.StatusBadRequest || response.err != nil {
		t.Fatalf("status=%d err=%v", response.status, response.err)
	}
}

func TestDeleteIdentityUserWithoutProfileReferences(t *testing.T) {
	for _, test := range []struct {
		name      string
		removeErr error
		wantCode  int
	}{
		{name: "success", wantCode: http.StatusNoContent},
		{name: "repository failure", removeErr: errIdentityHTTPTest, wantCode: http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := &identityHTTPRepository{
				removeUserErr: test.removeErr,
				users:         []identitymodel.IdentityUser{{UserID: "user-1", Status: identitymodel.IdentityStatusActive}},
			}
			handler, response := newIdentityHTTPHandler(repository)
			handler.principal = func(*http.Request) identitymodel.Principal {
				return identitymodel.Principal{Known: true, TenantID: "tenant-1", Role: identitymodel.RoleSchema{Permissions: identitymodel.RolePermissionsWithScope(identitymodel.IdentityDataScopeAll, "identity.users.delete")}}
			}
			w, request := identityRoleRequest(http.MethodDelete, "/identity/users/user-1", "", map[string]string{"userID": " user-1 "})
			handler.deleteIdentityUser(w, request)
			status := response.status
			if test.wantCode == http.StatusNoContent {
				status = w.Code
			}
			if status != test.wantCode || repository.lastUserID != "user-1" {
				t.Fatalf("status=%d callback=%d user=%q err=%v", status, response.status, repository.lastUserID, response.err)
			}
		})
	}
}

func TestDisableIdentityUserRevokesSessionsAndPreservesBusinessProfiles(t *testing.T) {
	repository := &identityHTTPRepository{
		users: []identitymodel.IdentityUser{{UserID: "user-1", WorkerNo: "E001", WorkStatus: identitymodel.IdentityWorkActive, Status: identitymodel.IdentityStatusActive}},
		profileBindings: []identitymodel.IdentityProfileBinding{{
			IdentityUserID: "user-1", ObjectKey: "member_profile", ProfileID: "member-1", Status: identitymodel.IdentityProfileBindingActive,
		}},
	}
	handler, response := newIdentityHTTPHandler(repository)
	security := handler.userSecurity.(*identityHTTPUserSecurity)
	writer, request := identityRoleRequest(http.MethodPost, "/identity/users/user-1/disable", "", map[string]string{"userID": "user-1"})
	handler.disableIdentityUser(writer, request)
	if writer.Code != http.StatusNoContent || response.err != nil || security.revoked != 1 {
		t.Fatalf("status=%d revoked=%d err=%v", writer.Code, security.revoked, response.err)
	}
	if repository.users[0].WorkStatus != identitymodel.IdentityWorkActive || repository.profileBindings[0].Status != identitymodel.IdentityProfileBindingActive {
		t.Fatalf("business facts changed: users=%#v profiles=%#v", repository.users, repository.profileBindings)
	}
}

func TestDisableIdentityUserReportsSessionRevocationAvailabilityAndFailure(t *testing.T) {
	for _, test := range []struct {
		name     string
		security IdentityUserSecurity
		wantCode int
	}{
		{"unavailable", nil, http.StatusServiceUnavailable},
		{"failure", &identityHTTPUserSecurity{err: errIdentityHTTPTest}, http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := &identityHTTPRepository{users: []identitymodel.IdentityUser{{UserID: "user-1", Status: identitymodel.IdentityStatusActive}}}
			handler, response := newIdentityHTTPHandler(repository)
			handler.userSecurity = test.security
			writer, request := identityRoleRequest(http.MethodPost, "/identity/users/user-1/disable", "", map[string]string{"userID": "user-1"})
			handler.disableIdentityUser(writer, request)
			if response.status != test.wantCode {
				t.Fatalf("status=%d want=%d err=%v", response.status, test.wantCode, response.err)
			}
		})
	}
}

func TestRevokeIdentityUserMFAFactor(t *testing.T) {
	for _, test := range []struct {
		name     string
		err      error
		wantCode int
	}{
		{name: "success", wantCode: http.StatusOK},
		{name: "failure", err: errIdentityHTTPTest, wantCode: http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler, response := newIdentityHTTPHandler(&identityHTTPRepository{})
			security := handler.userSecurity.(*identityHTTPUserSecurity)
			security.err = test.err
			writer, request := identityRoleRequest(http.MethodDelete, "/identity/users/user-1/mfa/factor-1", "", map[string]string{"userID": "user-1", "factorID": "factor-1"})
			handler.revokeIdentityUserMFAFactor(writer, request)
			if response.status != test.wantCode {
				t.Fatalf("status=%d want=%d err=%v", response.status, test.wantCode, response.err)
			}
			if security.revokedFactorID != "factor-1" {
				t.Fatalf("factor id=%q", security.revokedFactorID)
			}
		})
	}
}

func TestDeleteIdentityUserProfileReferenceBoundaries(t *testing.T) {
	for _, test := range []struct {
		name         string
		total        int
		referenceErr error
		wantCode     int
	}{
		{name: "profile reference blocks delete", total: 2, wantCode: http.StatusConflict},
		{name: "profile reference lookup failure", referenceErr: errIdentityHTTPTest, wantCode: http.StatusInternalServerError},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := &identityHTTPRepository{}
			inspection := identityapplication.IdentityUserDeletionInspection{}
			if test.total > 0 {
				inspection.BusinessProfileReferences = []identitymodel.IdentityUserRecordReference{{ObjectKey: "member_profile", FieldKey: "identity_user", Count: test.total}}
			}
			handler, response := newIdentityHTTPHandler(repository, &identityHTTPDeletionInspector{inspection: inspection, err: test.referenceErr})
			repository.users = []identitymodel.IdentityUser{{UserID: "user-1", Status: identitymodel.IdentityStatusActive}}
			w, request := identityRoleRequest(http.MethodDelete, "/identity/users/user-1", "", map[string]string{"userID": " user-1 "})
			handler.deleteIdentityUser(w, request)
			if response.status != test.wantCode || repository.removeUserCalls != 0 {
				t.Fatalf("status=%d remove calls=%d err=%v", response.status, repository.removeUserCalls, response.err)
			}
			if test.referenceErr != nil && response.err == nil {
				t.Fatal("reference lookup failure was not propagated")
			}
		})
	}
}

func TestIdentityUserDeletionImpactHandler(t *testing.T) {
	repository := &identityHTTPRepository{
		users: []identitymodel.IdentityUser{{UserID: "user-1", Status: identitymodel.IdentityStatusActive}},
		profileBindings: []identitymodel.IdentityProfileBinding{{
			IdentityUserID: "user-1", ObjectKey: "member_profile", ProfileID: "member-1", Status: identitymodel.IdentityProfileBindingActive,
		}},
		assignments: []identitymodel.IdentityUserRoleAssignment{{UserID: "user-1", RoleID: "member", Status: "active"}},
	}
	handler, response := newIdentityHTTPHandler(repository)
	w, request := identityRoleRequest(http.MethodGet, "/identity/users/user-1/deletion-impact", "", map[string]string{"userID": " user-1 "})
	handler.getIdentityUserDeletionImpact(w, request)
	impact, ok := response.value.(identitymodel.IdentityUserDeletionImpact)
	if response.status != http.StatusOK || !ok || impact.CanDelete || len(impact.ProfileBindings) != 1 || len(impact.ActiveRoleIDs) != 1 {
		t.Fatalf("response=%+v impact=%+v", response, impact)
	}
}

func TestIdentityUserDisableImpactHandler(t *testing.T) {
	repository := &identityHTTPRepository{
		users: []identitymodel.IdentityUser{{UserID: "user-1", Status: identitymodel.IdentityStatusActive}},
		profileBindings: []identitymodel.IdentityProfileBinding{{
			IdentityUserID: "user-1", BindingKey: "member", ObjectKey: "member_profile", ProfileID: "member-1", Status: identitymodel.IdentityProfileBindingActive,
		}},
		assignments: []identitymodel.IdentityUserRoleAssignment{{UserID: "user-1", RoleID: "member", Status: "active"}},
	}
	handler, response := newIdentityHTTPHandler(repository)
	w, request := identityRoleRequest(http.MethodGet, "/identity/users/user-1/disable-impact", "", map[string]string{"userID": " user-1 "})
	handler.getIdentityUserDisableImpact(w, request)
	impact, ok := response.value.(identitymodel.IdentityUserDisableImpact)
	if response.status != http.StatusOK || !ok || len(impact.ProfileBindings) != 1 || len(impact.ActiveEntitlementRoleIDs) != 1 || !impact.SessionsWillBeRevoked || !impact.BusinessFactsPreserved {
		t.Fatalf("response=%+v impact=%+v", response, impact)
	}
}

func TestIdentityUserImpactHandlersForwardServiceErrors(t *testing.T) {
	handler, response := newIdentityHTTPHandler(&identityHTTPRepository{err: errIdentityHTTPTest})
	for _, call := range []func(http.ResponseWriter, *http.Request){
		handler.getIdentityUserDeletionImpact,
		handler.getIdentityUserDisableImpact,
	} {
		response.status, response.value, response.err = 0, nil, nil
		w, request := identityRoleRequest(http.MethodGet, "/identity/users/user-1/impact", "", map[string]string{"userID": "user-1"})
		call(w, request)
		if response.status != http.StatusInternalServerError || response.err != errIdentityHTTPTest {
			t.Fatalf("status=%d err=%v", response.status, response.err)
		}
	}
}
