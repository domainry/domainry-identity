package moduleassembly

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	identitysdk "github.com/domainry/domainry-identity-sdk"
	identityscope "github.com/domainry/domainry-identity-sdk/application"
	organizationunit "github.com/domainry/domainry-identity-sdk/organizationunit"
	identityapplication "github.com/domainry/domainry-identity/internal/application/identity"
	identitycomposition "github.com/domainry/domainry-identity/internal/composition"
	ormsqlite "github.com/domainry/domainry-orm/sqlite"
	_ "modernc.org/sqlite"
)

func TestHandlerDeliveryModuleExposesOnlyTransactionBoundNarrowCapability(t *testing.T) {
	binding := &moduleBinding{}
	if _, exposed := any(binding).(identitysdk.HandlerDeliveryBinding); exposed {
		t.Fatal("embedded module exposed an unbound HandlerDelivery")
	}
	binder := binding.HandlerDeliveryUnitOfWorkBinder()
	if _, err := binder.BindHandlerDeliveryUnitOfWork(identitysdk.EmbeddedTransaction{Executor: &sql.DB{}}); err == nil {
		t.Fatal("plain database handle was accepted as a transaction")
	} else {
		var sdkErr *identitysdk.Error
		if !errors.As(err, &sdkErr) || sdkErr.Code != "identity.handler_delivery_transaction_required" {
			t.Fatalf("plain database transaction error=%v", err)
		}
	}
	capability, err := binder.BindHandlerDeliveryUnitOfWork(identitysdk.EmbeddedTransaction{Executor: &sql.Tx{}})
	if err != nil || capability == nil {
		t.Fatalf("bound capability=%v err=%v", capability, err)
	}
	if _, leaked := any(capability).(identitysdk.HandlerDeliveryUnitOfWorkBinder); leaked {
		t.Fatal("project capability leaked the transaction binder")
	}
}

func TestHandlerDeliveryModuleScopesWorkloadAuthorityToBoundApplication(t *testing.T) {
	application := identitysdk.ApplicationRef{TenantID: "tenant-primary", ApplicationKey: "runtime-app"}
	adapter := moduleHandlerDelivery{binding: &moduleBinding{runtime: &identitycomposition.Core{}, application: application}}
	authority := &identitysdk.HandlerWorkloadAuthority{TenantID: application.TenantID, SubjectID: "workflow:directory-sync", RoleKey: "directory_sync_service", WorkflowKey: "directory-sync", DefinitionVersionID: "definition-1", DefinitionVersion: 1, ReleaseID: "release-1", ReleaseDigest: "digest-1"}
	ctx, err := adapter.authorizedContext(t.Context(), "", authority)
	if err != nil {
		t.Fatal(err)
	}
	scope, ok := identityscope.ScopeFromContext(ctx)
	if !ok || scope.TenantID != application.TenantID || scope.ApplicationKey != application.ApplicationKey {
		t.Fatalf("workload application scope=%+v found=%v", scope, ok)
	}
	if _, err := adapter.authorizedContext(t.Context(), "bearer", authority); err == nil {
		t.Fatal("module accepted bearer and workload authority together")
	}
	crossTenant := *authority
	crossTenant.TenantID = "tenant-other"
	if _, err := adapter.authorizedContext(t.Context(), "", &crossTenant); err == nil {
		t.Fatal("module accepted cross-tenant workload authority")
	}
}

func TestOrganizationUnitModuleExposesOnlyTransactionBoundNarrowCapability(t *testing.T) {
	binding := &moduleBinding{}
	if _, exposed := any(binding).(organizationunit.Binding); exposed {
		t.Fatal("embedded module exposed an unbound OrganizationUnitDelivery")
	}
	binder := binding.OrganizationUnitDeliveryUnitOfWorkBinder()
	if _, err := binder.BindOrganizationUnitDeliveryUnitOfWork(identitysdk.EmbeddedTransaction{Executor: &sql.DB{}}); err == nil {
		t.Fatal("plain database handle was accepted as a transaction")
	} else {
		var sdkErr *identitysdk.Error
		if !errors.As(err, &sdkErr) || sdkErr.Code != "identity.organization_unit_delivery_transaction_required" {
			t.Fatalf("plain database transaction error=%v", err)
		}
	}
	capability, err := binder.BindOrganizationUnitDeliveryUnitOfWork(identitysdk.EmbeddedTransaction{Executor: &sql.Tx{}})
	if err != nil || capability == nil {
		t.Fatalf("bound capability=%v err=%v", capability, err)
	}
	if _, leaked := any(capability).(organizationunit.UnitOfWorkBinder); leaked {
		t.Fatal("project capability leaked the OrganizationUnit transaction binder")
	}
}

func TestTenantIdentityUsageModuleRequiresAuthorityAndTransactionBoundCapability(t *testing.T) {
	binding := &moduleBinding{}
	if _, exposed := any(binding).(identitysdk.TenantIdentityUsageAggregate); exposed {
		t.Fatal("embedded module exposed an unbound Tenant identity usage aggregate")
	}
	binder := binding.TenantIdentityUsageUnitOfWorkBinder()
	if _, err := binder.BindTenantIdentityUsageUnitOfWork(identitysdk.EmbeddedTransaction{Executor: &sql.DB{}}); err == nil {
		t.Fatal("plain database handle was accepted as a Tenant usage transaction")
	}
	if _, err := binder.BindTenantIdentityUsageUnitOfWork(identitysdk.EmbeddedTransaction{Executor: &sql.Tx{}}); err == nil {
		t.Fatal("Tenant usage binder accepted a missing installation authority")
	} else {
		var sdkErr *identitysdk.Error
		if !errors.As(err, &sdkErr) || sdkErr.Code != "identity.tenant_usage_authority_required" {
			t.Fatalf("missing authority error=%v", err)
		}
	}
	binding.tenantUsage = identityapplication.NewIdentityTenantUsageApplicationService(identityapplication.IdentityTenantUsageDependencies{})
	capability, err := binder.BindTenantIdentityUsageUnitOfWork(identitysdk.EmbeddedTransaction{Executor: &sql.Tx{}})
	if err != nil || capability == nil {
		t.Fatalf("bound Tenant usage capability=%v err=%v", capability, err)
	}
	if _, leaked := any(capability).(identitysdk.TenantIdentityUsageUnitOfWorkBinder); leaked {
		t.Fatal("project capability leaked the Tenant usage transaction binder")
	}
}

func TestDeliveryBindersAcceptDomainryORMSQLiteImmediateTransaction(t *testing.T) {
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "embedded-delivery.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	transaction, err := ormsqlite.NewProfile().BeginWrite(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(t.Context())

	binding := &moduleBinding{}
	carrier := identitysdk.EmbeddedTransaction{Executor: transaction}
	if capability, err := binding.HandlerDeliveryUnitOfWorkBinder().BindHandlerDeliveryUnitOfWork(carrier); err != nil || capability == nil {
		t.Fatalf("bind HandlerDelivery to SQLite immediate transaction: capability=%v err=%v", capability, err)
	}
	if capability, err := binding.OrganizationUnitDeliveryUnitOfWorkBinder().BindOrganizationUnitDeliveryUnitOfWork(carrier); err != nil || capability == nil {
		t.Fatalf("bind OrganizationUnitDelivery to SQLite immediate transaction: capability=%v err=%v", capability, err)
	}
	binding.tenantUsage = identityapplication.NewIdentityTenantUsageApplicationService(identityapplication.IdentityTenantUsageDependencies{})
	if capability, err := binding.TenantIdentityUsageUnitOfWorkBinder().BindTenantIdentityUsageUnitOfWork(carrier); err != nil || capability == nil {
		t.Fatalf("bind TenantIdentityUsage to SQLite immediate transaction: capability=%v err=%v", capability, err)
	}
}
