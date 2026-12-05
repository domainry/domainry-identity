package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/domainry/domainry-foundation/apperror"
	auditapplication "github.com/domainry/domainry-identity/internal/application/auditbinding"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

type tenantUsageAuthorityStub struct {
	grant        identitymodel.IdentityTenantUsageGrant
	entries      []identitymodel.IdentityTenantUsageCatalogEntry
	page         *identitymodel.IdentityTenantUsageCatalogPage
	authorizeErr error
	listErr      error
	resolveErr   error
	permissions  []string
	queries      []tenantUsageCatalogQuery
}

func (stub *tenantUsageAuthorityStub) ResolveAuthorizedTenantIdentityUsage(_ context.Context, _ identitymodel.IdentityTenantUsageGrant, tenantCode string) (identitymodel.IdentityTenantUsageCatalogEntry, error) {
	if stub.resolveErr != nil {
		return identitymodel.IdentityTenantUsageCatalogEntry{}, stub.resolveErr
	}
	if tenantCode == "night-tokyo" && len(stub.entries) > 0 {
		return stub.entries[0], nil
	}
	return identitymodel.IdentityTenantUsageCatalogEntry{}, nil
}

type tenantUsageCatalogQuery struct {
	after            string
	limit            int
	expectedRevision string
}

func (stub *tenantUsageAuthorityStub) AuthorizeTenantIdentityUsage(_ context.Context, _ string, permissionKey string) (identitymodel.IdentityTenantUsageGrant, error) {
	stub.permissions = append(stub.permissions, permissionKey)
	return stub.grant, stub.authorizeErr
}

func (stub *tenantUsageAuthorityStub) ListAuthorizedTenantIdentityUsage(_ context.Context, _ identitymodel.IdentityTenantUsageGrant, after string, limit int, expectedRevision string) (identitymodel.IdentityTenantUsageCatalogPage, error) {
	stub.queries = append(stub.queries, tenantUsageCatalogQuery{after: after, limit: limit, expectedRevision: expectedRevision})
	if stub.listErr != nil {
		return identitymodel.IdentityTenantUsageCatalogPage{}, stub.listErr
	}
	if stub.page != nil {
		return *stub.page, nil
	}
	page := identitymodel.IdentityTenantUsageCatalogPage{CatalogRevision: "catalog-1"}
	for _, entry := range stub.entries {
		if entry.TenantID > after {
			page.Tenants = append(page.Tenants, entry)
		}
		if len(page.Tenants) == limit {
			break
		}
	}
	return page, nil
}

type tenantUsageRepositoryStub struct {
	groups           []identitymodel.IdentityTenantUsageGroup
	activeRoleCounts []identitymodel.IdentityTenantActiveHumanRoleCount
	err              error
	activeRoleErr    error
	tenantCalls      [][]string
	activeRoleCalls  [][]string
}

func (stub *tenantUsageRepositoryStub) CountIdentityTenantActiveHumanAccountsWithActiveRole(_ context.Context, tenantIDs []string) ([]identitymodel.IdentityTenantActiveHumanRoleCount, error) {
	stub.activeRoleCalls = append(stub.activeRoleCalls, append([]string(nil), tenantIDs...))
	allowed := make(map[string]struct{}, len(tenantIDs))
	for _, tenantID := range tenantIDs {
		allowed[tenantID] = struct{}{}
	}
	var counts []identitymodel.IdentityTenantActiveHumanRoleCount
	for _, count := range stub.activeRoleCounts {
		if _, ok := allowed[count.TenantID]; ok {
			counts = append(counts, count)
		}
	}
	return counts, stub.activeRoleErr
}

func (stub *tenantUsageRepositoryStub) CountIdentityTenantUsage(_ context.Context, tenantIDs []string) ([]identitymodel.IdentityTenantUsageGroup, error) {
	stub.tenantCalls = append(stub.tenantCalls, append([]string(nil), tenantIDs...))
	allowed := make(map[string]struct{}, len(tenantIDs))
	for _, tenantID := range tenantIDs {
		allowed[tenantID] = struct{}{}
	}
	var groups []identitymodel.IdentityTenantUsageGroup
	for _, group := range stub.groups {
		if _, ok := allowed[group.TenantID]; ok {
			groups = append(groups, group)
		}
	}
	return groups, stub.err
}

type tenantUsageAuditStub struct {
	err      error
	requests []auditapplication.AuditAppendRequest
}

func (stub *tenantUsageAuditStub) AppendAudit(_ context.Context, request auditapplication.AuditAppendRequest) error {
	stub.requests = append(stub.requests, request)
	return stub.err
}

func tenantUsageGrant() identitymodel.IdentityTenantUsageGrant {
	return identitymodel.IdentityTenantUsageGrant{
		InstallationID: "installation-1", ApplicationKey: "nightpos", SubjectID: "billing-service",
		AuditTenantID: "tenant-audit", PermissionKey: IdentityTenantUsageAggregatePermission, AuthorizationRevision: "auth-7",
		AuthorizationAuditID: "authority-audit-1",
	}
}

func activeTenantUsageEntry(tenantID string) identitymodel.IdentityTenantUsageCatalogEntry {
	return identitymodel.IdentityTenantUsageCatalogEntry{TenantID: tenantID, Status: "active", Known: true, Authorized: true}
}

func newTenantUsageService(authority *tenantUsageAuthorityStub, repository *tenantUsageRepositoryStub, audit *tenantUsageAuditStub) *IdentityTenantUsageApplicationService {
	return newTenantUsageServiceWithKey(authority, repository, audit, tenantUsageCursorKey)
}

var tenantUsageCursorKey = []byte("0123456789abcdef0123456789abcdef")

func newTenantUsageServiceWithKey(authority *tenantUsageAuthorityStub, repository *tenantUsageRepositoryStub, audit *tenantUsageAuditStub, cursorKey []byte) *IdentityTenantUsageApplicationService {
	return NewIdentityTenantUsageApplicationService(IdentityTenantUsageDependencies{
		ApplicationKey: "nightpos", Authority: authority, Repository: repository, Audit: audit, CursorKey: cursorKey,
	})
}

func TestTenantIdentityUsageUsesTrustedKeysetCatalogAndGroupedCounts(t *testing.T) {
	authority := &tenantUsageAuthorityStub{
		grant: tenantUsageGrant(),
		entries: []identitymodel.IdentityTenantUsageCatalogEntry{
			activeTenantUsageEntry("tenant-a"), activeTenantUsageEntry("tenant-b"), activeTenantUsageEntry("tenant-c"),
		},
	}
	repository := &tenantUsageRepositoryStub{groups: []identitymodel.IdentityTenantUsageGroup{
		{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 2},
		{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusDisabled, Count: 1},
		{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusDeleted, Count: 9},
		{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountService, Status: identitymodel.IdentityStatusActive, Count: 3},
		{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountService, Status: identitymodel.IdentityStatusDisabled, Count: 2},
		{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountAutomation, Status: identitymodel.IdentityStatusActive, Count: 4},
		{TenantID: "tenant-b", AccountType: identitymodel.IdentityAccountAutomation, Status: identitymodel.IdentityStatusDisabled, Count: 1},
		{TenantID: "tenant-c", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 8},
	}, activeRoleCounts: []identitymodel.IdentityTenantActiveHumanRoleCount{
		{TenantID: "tenant-a", Count: 1},
		{TenantID: "tenant-c", Count: 4},
	}}
	audit := &tenantUsageAuditStub{}
	service := newTenantUsageService(authority, repository, audit)
	first, err := service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "installation-token", PageSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Items) != 2 || first.NextCursor == "" {
		t.Fatalf("first page=%+v", first)
	}
	if got := first.Items[0].Accounts; got.ActiveHumanAccounts != 2 || got.ActiveHumanAccountsWithActiveRole != 1 || got.DisabledHumanAccounts != 1 || got.ServiceAccounts != 5 || got.AutomationAccounts != 4 {
		t.Fatalf("tenant-a counts=%+v", got)
	}
	if got := first.Items[1].Accounts; got.ActiveHumanAccounts != 0 || got.AutomationAccounts != 1 {
		t.Fatalf("tenant-b counts=%+v", got)
	}
	if !reflect.DeepEqual(repository.tenantCalls, [][]string{{"tenant-a", "tenant-b"}}) {
		t.Fatalf("aggregate queries=%v", repository.tenantCalls)
	}
	if !reflect.DeepEqual(repository.activeRoleCalls, [][]string{{"tenant-a", "tenant-b"}}) {
		t.Fatalf("active human role aggregate queries=%v", repository.activeRoleCalls)
	}
	if len(authority.permissions) != 1 || authority.permissions[0] != IdentityTenantUsageAggregatePermission || len(authority.queries) != 1 || authority.queries[0].limit != 3 {
		t.Fatalf("authority calls permissions=%v queries=%+v", authority.permissions, authority.queries)
	}
	if len(audit.requests) != 1 || !audit.requests[0].Principal.SystemScope.Valid() || audit.requests[0].Principal.TenantID != "tenant-audit" || audit.requests[0].Principal.UserID != "billing-service" {
		t.Fatalf("audit requests=%+v", audit.requests)
	}
	if audit.requests[0].Metadata["authority_audit_id"] != "authority-audit-1" || audit.requests[0].Before != nil || audit.requests[0].After != nil {
		t.Fatalf("success audit is not linked/minimal: %+v", audit.requests[0])
	}

	second, err := service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "installation-token", PageSize: 2, Cursor: first.NextCursor,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Items) != 1 || second.Items[0].TenantID != "tenant-c" || second.Items[0].Accounts.ActiveHumanAccounts != 8 || second.Items[0].Accounts.ActiveHumanAccountsWithActiveRole != 4 || second.NextCursor != "" {
		t.Fatalf("second page=%+v", second)
	}
	if len(authority.queries) != 2 || authority.queries[1].after != "tenant-b" || authority.queries[1].expectedRevision != "catalog-1" {
		t.Fatalf("second catalog query=%+v", authority.queries)
	}
}

func TestTenantIdentityUsageResolveCountsOnlyExactAuthoritySelectedTenant(t *testing.T) {
	authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant(), entries: []identitymodel.IdentityTenantUsageCatalogEntry{
		activeTenantUsageEntry("tenant-a"), activeTenantUsageEntry("tenant-b"),
	}}
	repository := &tenantUsageRepositoryStub{
		groups: []identitymodel.IdentityTenantUsageGroup{
			{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 4},
			{TenantID: "tenant-b", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 99},
		},
		activeRoleCounts: []identitymodel.IdentityTenantActiveHumanRoleCount{{TenantID: "tenant-a", Count: 3}, {TenantID: "tenant-b", Count: 99}},
	}
	audit := &tenantUsageAuditStub{}
	result, err := newTenantUsageService(authority, repository, audit).Resolve(t.Context(), IdentityTenantUsageResolveRequest{
		ContractVersion: IdentityTenantUsageContractVersionV3,
		ContractHash:    IdentityTenantUsageContractHashV3,
		AccessToken:     "installation-token",
		TenantCode:      "night-tokyo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.TenantID != "tenant-a" || result.Accounts.ActiveHumanAccounts != 4 || result.Accounts.ActiveHumanAccountsWithActiveRole != 3 ||
		len(repository.tenantCalls) != 1 || !reflect.DeepEqual(repository.tenantCalls[0], []string{"tenant-a"}) ||
		len(repository.activeRoleCalls) != 1 || !reflect.DeepEqual(repository.activeRoleCalls[0], []string{"tenant-a"}) {
		t.Fatalf("result=%#v repository=%#v", result, repository)
	}
	if len(audit.requests) != 1 || audit.requests[0].Event != "identity.tenant_identity_usage.resolve" || audit.requests[0].Metadata["authority_audit_id"] != "authority-audit-1" {
		t.Fatalf("audits=%#v", audit.requests)
	}
}

func TestTenantIdentityUsageResolveRejectsUntrustedOrInactiveExactScopeBeforeCounting(t *testing.T) {
	for name, entry := range map[string]identitymodel.IdentityTenantUsageCatalogEntry{
		"unknown":      {TenantID: "tenant-a", Status: "active", Known: false, Authorized: true},
		"unauthorized": {TenantID: "tenant-a", Status: "active", Known: true, Authorized: false},
		"inactive":     {TenantID: "tenant-a", Status: "inactive", Known: true, Authorized: true},
	} {
		t.Run(name, func(t *testing.T) {
			authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant(), entries: []identitymodel.IdentityTenantUsageCatalogEntry{entry}}
			repository := &tenantUsageRepositoryStub{}
			_, err := newTenantUsageService(authority, repository, &tenantUsageAuditStub{}).Resolve(t.Context(), IdentityTenantUsageResolveRequest{
				ContractVersion: IdentityTenantUsageContractVersionV3, ContractHash: IdentityTenantUsageContractHashV3,
				AccessToken: "installation-token", TenantCode: "night-tokyo",
			})
			if apperror.CodeOf(err) != "backend.identity.tenant_usage_catalog_scope_invalid" || len(repository.tenantCalls) != 0 {
				t.Fatalf("error=%v calls=%#v", err, repository.tenantCalls)
			}
		})
	}
}

func TestTenantIdentityUsageRejectsUntrustedCatalogEntriesBeforeQuery(t *testing.T) {
	tests := []struct {
		name    string
		entries []identitymodel.IdentityTenantUsageCatalogEntry
	}{
		{name: "inactive", entries: []identitymodel.IdentityTenantUsageCatalogEntry{{TenantID: "tenant-a", Status: "inactive", Known: true, Authorized: true}}},
		{name: "unknown status", entries: []identitymodel.IdentityTenantUsageCatalogEntry{{TenantID: "tenant-a", Status: "unknown", Known: true, Authorized: true}}},
		{name: "unauthorized", entries: []identitymodel.IdentityTenantUsageCatalogEntry{{TenantID: "tenant-a", Status: "active", Known: true, Authorized: false}}},
		{name: "unknown Tenant", entries: []identitymodel.IdentityTenantUsageCatalogEntry{{TenantID: "tenant-unknown", Status: "active", Known: false, Authorized: true}}},
		{name: "blank id", entries: []identitymodel.IdentityTenantUsageCatalogEntry{{TenantID: "", Status: "active", Known: true, Authorized: true}}},
		{name: "unordered", entries: []identitymodel.IdentityTenantUsageCatalogEntry{activeTenantUsageEntry("tenant-b"), activeTenantUsageEntry("tenant-a")}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			page := identitymodel.IdentityTenantUsageCatalogPage{CatalogRevision: "catalog-1", Tenants: test.entries}
			authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant(), page: &page}
			repository, audit := &tenantUsageRepositoryStub{}, &tenantUsageAuditStub{}
			_, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{
				ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 2,
			})
			if err == nil || len(repository.tenantCalls) != 0 || len(audit.requests) != 0 {
				t.Fatalf("err=%v repository=%v audit=%v", err, repository.tenantCalls, audit.requests)
			}
		})
	}
}

func TestTenantIdentityUsageFailsClosedForAuthorityLimitsAndAggregateDimensions(t *testing.T) {
	authorityError := errors.New("installation permission denied")
	authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant(), authorizeErr: authorityError}
	repository, audit := &tenantUsageRepositoryStub{}, &tenantUsageAuditStub{}
	if _, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token",
	}); !errors.Is(err, authorityError) || len(repository.tenantCalls) != 0 {
		t.Fatalf("authority error=%v queries=%v", err, repository.tenantCalls)
	}
	grantWithoutAudit := tenantUsageGrant()
	grantWithoutAudit.AuthorizationAuditID = ""
	authority = &tenantUsageAuthorityStub{grant: grantWithoutAudit, entries: []identitymodel.IdentityTenantUsageCatalogEntry{activeTenantUsageEntry("tenant-a")}}
	if _, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token",
	}); apperror.CodeOf(err) != "backend.identity.tenant_usage_authority_invalid" || len(repository.tenantCalls) != 0 {
		t.Fatalf("missing authority audit receipt err=%v queries=%v", err, repository.tenantCalls)
	}

	authority = &tenantUsageAuthorityStub{grant: tenantUsageGrant(), entries: []identitymodel.IdentityTenantUsageCatalogEntry{activeTenantUsageEntry("tenant-a")}}
	service := newTenantUsageService(authority, repository, audit)
	for _, pageSize := range []int{-1, IdentityTenantUsageMaxPageSize + 1} {
		if _, err := service.List(t.Context(), IdentityTenantUsageRequest{ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: pageSize}); apperror.CodeOf(err) != "backend.identity.tenant_usage_page_size_invalid" {
			t.Fatalf("page size %d error=%v", pageSize, err)
		}
	}

	for _, group := range []identitymodel.IdentityTenantUsageGroup{
		{TenantID: "tenant-a", AccountType: "unknown", Status: identitymodel.IdentityStatusActive, Count: 1},
		{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: "pending", Count: 1},
	} {
		t.Run(string(group.AccountType)+string(group.Status)+group.TenantID, func(t *testing.T) {
			repo := &tenantUsageRepositoryStub{groups: []identitymodel.IdentityTenantUsageGroup{group}}
			_, err := newTenantUsageService(authority, repo, &tenantUsageAuditStub{}).List(t.Context(), IdentityTenantUsageRequest{
				ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1,
			})
			if err == nil {
				t.Fatal("invalid aggregate dimension accepted")
			}
		})
	}
	repo := &tenantUsageRepositoryStub{
		groups:           []identitymodel.IdentityTenantUsageGroup{{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 1}},
		activeRoleCounts: []identitymodel.IdentityTenantActiveHumanRoleCount{{TenantID: "tenant-a", Count: 2}},
	}
	if _, err := newTenantUsageService(authority, repo, &tenantUsageAuditStub{}).List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1,
	}); apperror.CodeOf(err) != "backend.identity.tenant_usage_aggregate_invalid" {
		t.Fatalf("active role count exceeding active human accounts err=%v", err)
	}
}

func TestTenantIdentityUsageRequiresCurrentContractVersionAndHash(t *testing.T) {
	for _, request := range []IdentityTenantUsageRequest{
		{ContractVersion: IdentityTenantUsageContractVersionV1, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token"},
		{ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: "stale-hash", AccessToken: "token"},
		{ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2},
	} {
		authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant()}
		_, err := newTenantUsageService(authority, &tenantUsageRepositoryStub{}, &tenantUsageAuditStub{}).List(t.Context(), request)
		if apperror.CodeOf(err) != "backend.identity.tenant_usage_request_invalid" || len(authority.permissions) != 0 {
			t.Fatalf("request=%+v err=%v authority_calls=%d", request, err, len(authority.permissions))
		}
	}
}

func TestTenantIdentityUsageAuditFailureReturnsNoResultAndReadsAreNotReplayCached(t *testing.T) {
	authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant(), entries: []identitymodel.IdentityTenantUsageCatalogEntry{activeTenantUsageEntry("tenant-a")}}
	repository := &tenantUsageRepositoryStub{groups: []identitymodel.IdentityTenantUsageGroup{{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 1}}}
	auditFailure := errors.New("audit unavailable")
	audit := &tenantUsageAuditStub{err: auditFailure}
	result, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1,
	})
	if !errors.Is(err, auditFailure) || len(result.Items) != 0 {
		t.Fatalf("audit failure result=%+v err=%v", result, err)
	}

	audit.err = nil
	first, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	repository.groups[0].Count = 2
	// A reconstructed service models restart: current usage is intentionally
	// re-read and each successful read receives a new audit event.
	second, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	if first.Items[0].Accounts.ActiveHumanAccounts != 1 || second.Items[0].Accounts.ActiveHumanAccounts != 2 || len(audit.requests) != 3 {
		t.Fatalf("first=%+v second=%+v audits=%d", first, second, len(audit.requests))
	}
}

func TestTenantIdentityUsageCursorCannotMixAuthorizationOrCatalogRevisions(t *testing.T) {
	authority := &tenantUsageAuthorityStub{
		grant: tenantUsageGrant(),
		entries: []identitymodel.IdentityTenantUsageCatalogEntry{
			activeTenantUsageEntry("tenant-a"), activeTenantUsageEntry("tenant-b"),
		},
	}
	repository := &tenantUsageRepositoryStub{}
	audit := &tenantUsageAuditStub{}
	service := newTenantUsageService(authority, repository, audit)
	first, err := service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1,
	})
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first page=%+v err=%v", first, err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(first.NextCursor)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"tenant-a", "installation-1", "nightpos", "billing-service", "auth-7", "catalog-1"} {
		if strings.Contains(first.NextCursor, secret) || strings.Contains(string(decoded), secret) {
			t.Fatalf("opaque cursor exposed %q: token=%q decoded=%q", secret, first.NextCursor, decoded)
		}
	}
	baselineQueries, baselineAudits := len(repository.tenantCalls), len(audit.requests)

	authority.grant.AuthorizationRevision = "auth-8"
	_, err = service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1, Cursor: first.NextCursor,
	})
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_cursor_scope_invalid" || len(repository.tenantCalls) != baselineQueries || len(audit.requests) != baselineAudits {
		t.Fatalf("authorization revision mix err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}
	authority.grant = tenantUsageGrant()
	authority.grant.SubjectID = "another-subject"
	_, err = service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1, Cursor: first.NextCursor,
	})
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_cursor_scope_invalid" || len(repository.tenantCalls) != baselineQueries || len(audit.requests) != baselineAudits {
		t.Fatalf("subject scope mix err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}
	authority.grant = tenantUsageGrant()
	authority.grant.ApplicationKey = "another-application"
	otherApplicationService := NewIdentityTenantUsageApplicationService(IdentityTenantUsageDependencies{
		ApplicationKey: "another-application", Authority: authority, Repository: repository, Audit: audit, CursorKey: tenantUsageCursorKey,
	})
	_, err = otherApplicationService.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1, Cursor: first.NextCursor,
	})
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_cursor_scope_invalid" || len(repository.tenantCalls) != baselineQueries || len(audit.requests) != baselineAudits {
		t.Fatalf("application scope mix err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}

	authority.grant = tenantUsageGrant()
	forgedGrant := tenantUsageGrant()
	forgedGrant.InstallationID = "installation-outside"
	forgedCursor, err := encodeIdentityTenantUsageCursor("tenant-a", "catalog-1", tenantUsageCursorKey, forgedGrant, IdentityTenantUsageContractVersionV2, IdentityTenantUsageContractHashV2, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1, Cursor: forgedCursor,
	})
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_cursor_scope_invalid" || len(repository.tenantCalls) != baselineQueries || len(audit.requests) != baselineAudits {
		t.Fatalf("installation scope tamper err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}

	_, err = service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 2, Cursor: first.NextCursor,
	})
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_cursor_scope_invalid" || len(repository.tenantCalls) != baselineQueries || len(audit.requests) != baselineAudits {
		t.Fatalf("page-size scope mix err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}

	drifted := identitymodel.IdentityTenantUsageCatalogPage{CatalogRevision: "catalog-2", Tenants: []identitymodel.IdentityTenantUsageCatalogEntry{activeTenantUsageEntry("tenant-b")}}
	authority.page = &drifted
	_, err = service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1, Cursor: first.NextCursor,
	})
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_catalog_invalid" || len(repository.tenantCalls) != baselineQueries || len(audit.requests) != baselineAudits {
		t.Fatalf("catalog revision drift err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}

	_, err = service.List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1, Cursor: first.NextCursor + "tampered",
	})
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_cursor_invalid" || len(repository.tenantCalls) != baselineQueries || len(audit.requests) != baselineAudits {
		t.Fatalf("tampered cursor err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}
	// Every denied post-authorization attempt still crossed the authority's
	// synchronous allow/deny audit boundary; none emitted Identity's success audit.
	if len(authority.permissions) != 8 {
		t.Fatalf("authority audit decisions=%d want=8", len(authority.permissions))
	}
}

func TestTenantIdentityUsageCursorRestartKeySemanticsFailClosed(t *testing.T) {
	authority := &tenantUsageAuthorityStub{
		grant: tenantUsageGrant(),
		entries: []identitymodel.IdentityTenantUsageCatalogEntry{
			activeTenantUsageEntry("tenant-a"), activeTenantUsageEntry("tenant-b"),
		},
	}
	repository := &tenantUsageRepositoryStub{}
	audit := &tenantUsageAuditStub{}
	request := IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1,
	}
	first, err := newTenantUsageService(authority, repository, audit).List(t.Context(), request)
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first page=%+v err=%v", first, err)
	}

	// Reconstructing the service with the same persisted host key preserves the
	// cursor while still re-authorizing and re-reading current facts.
	restarted := newTenantUsageServiceWithKey(authority, repository, audit, append([]byte(nil), tenantUsageCursorKey...))
	request.Cursor = first.NextCursor
	second, err := restarted.List(t.Context(), request)
	if err != nil || len(second.Items) != 1 || second.Items[0].TenantID != "tenant-b" {
		t.Fatalf("same-key restart page=%+v err=%v", second, err)
	}
	queryCount, auditCount := len(repository.tenantCalls), len(audit.requests)

	rotatedKey := []byte("fedcba9876543210fedcba9876543210")
	_, err = newTenantUsageServiceWithKey(authority, repository, audit, rotatedKey).List(t.Context(), request)
	if apperror.CodeOf(err) != "backend.identity.tenant_usage_cursor_invalid" || len(repository.tenantCalls) != queryCount || len(audit.requests) != auditCount {
		t.Fatalf("rotated-key restart err=%v queries=%d audits=%d", err, len(repository.tenantCalls), len(audit.requests))
	}
}

func TestTenantIdentityUsageRepositoryFailureHasAuthorityAttemptAuditButNoSuccessAudit(t *testing.T) {
	authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant(), entries: []identitymodel.IdentityTenantUsageCatalogEntry{activeTenantUsageEntry("tenant-a")}}
	repositoryFailure := errors.New("aggregate query failed")
	repository := &tenantUsageRepositoryStub{err: repositoryFailure}
	audit := &tenantUsageAuditStub{}
	_, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1,
	})
	if !errors.Is(err, repositoryFailure) || len(authority.permissions) != 1 || len(audit.requests) != 0 {
		t.Fatalf("err=%v authority=%d success_audits=%d", err, len(authority.permissions), len(audit.requests))
	}
}

func TestTenantIdentityUsageActiveRoleRepositoryFailureHasNoSuccessAudit(t *testing.T) {
	authority := &tenantUsageAuthorityStub{grant: tenantUsageGrant(), entries: []identitymodel.IdentityTenantUsageCatalogEntry{activeTenantUsageEntry("tenant-a")}}
	repositoryFailure := errors.New("active role aggregate query failed")
	repository := &tenantUsageRepositoryStub{
		groups:        []identitymodel.IdentityTenantUsageGroup{{TenantID: "tenant-a", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 1}},
		activeRoleErr: repositoryFailure,
	}
	audit := &tenantUsageAuditStub{}
	_, err := newTenantUsageService(authority, repository, audit).List(t.Context(), IdentityTenantUsageRequest{
		ContractVersion: IdentityTenantUsageContractVersionV2, ContractHash: IdentityTenantUsageContractHashV2, AccessToken: "token", PageSize: 1,
	})
	if !errors.Is(err, repositoryFailure) || len(repository.tenantCalls) != 1 || len(repository.activeRoleCalls) != 1 || len(audit.requests) != 0 {
		t.Fatalf("err=%v inventory_queries=%d active_role_queries=%d success_audits=%d", err, len(repository.tenantCalls), len(repository.activeRoleCalls), len(audit.requests))
	}
}

func TestApplyTenantIdentityUsageGroupsRejectsOutOfPageTenant(t *testing.T) {
	items := []identitymodel.IdentityTenantUsage{{TenantID: "tenant-a"}}
	err := applyIdentityTenantUsageGroups(items, map[string]int{"tenant-a": 0}, []identitymodel.IdentityTenantUsageGroup{{
		TenantID: "tenant-outside", AccountType: identitymodel.IdentityAccountHuman, Status: identitymodel.IdentityStatusActive, Count: 1,
	}})
	if err == nil {
		t.Fatal("out-of-page aggregate row accepted")
	}
}
