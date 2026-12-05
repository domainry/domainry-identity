package identity

import (
	"context"
	"fmt"
	"strings"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identityrepository "github.com/domainry/domainry-identity/internal/domain/identity/repository"
)

func syncManifestIdentityRoles(ctx context.Context, identityStore identityrepository.IdentitySeedRepository, desired []identitymodel.IdentityRole) error {
	tenantID := manifestIdentityTenantID(ctx)
	existing, err := identityStore.ListIdentityRoles(ctx, tenantID)
	if err != nil {
		return err
	}
	existingIDs := map[string]bool{}
	for _, role := range existing {
		existingIDs[role.RoleID] = true
	}
	for _, role := range desired {
		if strings.TrimSpace(role.RoleID) == "" || existingIDs[role.RoleID] {
			continue
		}
		if role.Status == "" {
			role.Status = identitymodel.IdentityStatusActive
		}
		if err := identityStore.UpsertIdentityRole(ctx, tenantID, role); err != nil {
			return fmt.Errorf("sync identity role %s: %w", role.RoleID, err)
		}
	}
	return nil
}

func syncManifestIdentityUsers(ctx context.Context, identityStore identityrepository.IdentitySeedRepository, desiredUsers []identitymodel.IdentityUser, desiredUserRoles []identitymodel.IdentityUserRoleAssignment) error {
	tenantID := manifestIdentityTenantID(ctx)
	if _, err := identitymodel.NewTenantID(tenantID); err != nil {
		return fmt.Errorf("sync manifest identity users requires initialized tenant: %w", err)
	}
	for _, user := range desiredUsers {
		if strings.TrimSpace(user.UserID) == "" {
			continue
		}
		if user.Status == "" {
			user.Status = identitymodel.IdentityStatusActive
		}
		if err := identityStore.UpsertIdentityUser(ctx, tenantID, user); err != nil {
			return fmt.Errorf("sync identity user %s: %w", user.UserID, err)
		}
	}
	for _, assignment := range desiredUserRoles {
		if strings.TrimSpace(assignment.UserID) == "" || strings.TrimSpace(assignment.RoleID) == "" {
			continue
		}
		if err := identityStore.AssignIdentityUserRole(ctx, tenantID, assignment); err != nil {
			return fmt.Errorf("sync identity user role %s/%s: %w", assignment.UserID, assignment.RoleID, err)
		}
	}
	return nil
}
