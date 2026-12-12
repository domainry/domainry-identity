package service

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identityrepository "github.com/domainry/domainry-identity/internal/domain/identity/repository"
)

func (s *IdentityDomainService) ListOrganizationUnits(ctx context.Context) ([]identitymodel.IdentityOrganizationUnit, error) {
	return s.repo.ListIdentityOrganizationUnits(ctx, s.tenant)
}

func (s *IdentityDomainService) ListOrganizationUnitsWithinDataScope(ctx context.Context, actor identitymodel.Principal, permissionKey string) ([]identitymodel.IdentityOrganizationUnit, error) {
	repository, ok := s.repo.(identityrepository.IdentityOrganizationUnitDataScopeRepository)
	if !ok {
		return nil, internalError("identity organization-unit data-scope repository unavailable", nil)
	}
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	return repository.ListIdentityOrganizationUnitsWithinDataScope(ctx, s.tenant, filter)
}

func (s *IdentityDomainService) OrganizationUnitByIDWithinDataScope(ctx context.Context, organizationUnitID string, actor identitymodel.Principal, permissionKey string) (identitymodel.IdentityOrganizationUnit, bool, error) {
	repository, ok := s.repo.(identityrepository.IdentityOrganizationUnitDataScopeRepository)
	if !ok {
		return identitymodel.IdentityOrganizationUnit{}, false, internalError("identity organization-unit data-scope repository unavailable", nil)
	}
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	return repository.GetIdentityOrganizationUnitWithinDataScope(ctx, s.tenant, strings.TrimSpace(organizationUnitID), filter)
}

func (s *IdentityDomainService) UpsertOrganizationUnit(ctx context.Context, organizationUnit identitymodel.IdentityOrganizationUnit) error {
	updates, err := s.prepareOrganizationUnitUpsert(ctx, organizationUnit)
	if err != nil {
		return err
	}
	return s.repo.UpsertIdentityOrganizationUnitsAtomically(ctx, s.tenant, updates)
}

// PrepareOrganizationUnitForAtomicDelivery applies the canonical hierarchy
// validation and derives all descendant paths without persisting. Composite
// organization delivery writes the returned graph in its host transaction.
func (s *IdentityDomainService) PrepareOrganizationUnitForAtomicDelivery(ctx context.Context, organizationUnit identitymodel.IdentityOrganizationUnit) (identitymodel.IdentityOrganizationUnit, []identitymodel.IdentityOrganizationUnit, error) {
	updates, err := s.prepareOrganizationUnitUpsert(ctx, organizationUnit)
	if err != nil {
		return identitymodel.IdentityOrganizationUnit{}, nil, err
	}
	for _, update := range updates {
		if update.OrganizationUnitID == strings.TrimSpace(organizationUnit.OrganizationUnitID) {
			root := update
			related := make([]identitymodel.IdentityOrganizationUnit, 0, len(updates)-1)
			for _, candidate := range updates {
				if candidate.OrganizationUnitID != root.OrganizationUnitID {
					related = append(related, candidate)
				}
			}
			return root, related, nil
		}
	}
	return identitymodel.IdentityOrganizationUnit{}, nil, internalError("prepared organization unit missing", nil)
}

func (s *IdentityDomainService) UpsertOrganizationUnitWithinDataScope(ctx context.Context, organizationUnit identitymodel.IdentityOrganizationUnit, actor identitymodel.Principal, permissionKey string) error {
	repository, ok := s.repo.(identityrepository.IdentityOrganizationUnitDataScopeMutationRepository)
	if !ok {
		return internalError("identity organization-unit data-scope mutation repository unavailable", nil)
	}
	updates, err := s.prepareOrganizationUnitUpsert(ctx, organizationUnit)
	if err != nil {
		return err
	}
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	allowed, err := repository.UpsertIdentityOrganizationUnitsWithinDataScopeAtomically(ctx, s.tenant, updates, filter)
	if err != nil {
		return err
	}
	if !allowed {
		return forbidden("auth.permission_denied")
	}
	return nil
}

func (s *IdentityDomainService) prepareOrganizationUnitUpsert(ctx context.Context, organizationUnit identitymodel.IdentityOrganizationUnit) ([]identitymodel.IdentityOrganizationUnit, error) {
	organizationUnit.OrganizationUnitID = strings.TrimSpace(organizationUnit.OrganizationUnitID)
	organizationUnit.Code = strings.TrimSpace(organizationUnit.Code)
	organizationUnit.Name = strings.TrimSpace(organizationUnit.Name)
	issues, err := s.validation.ValidateOrganizationUnitConfiguration(ctx, organizationUnit)
	if err != nil {
		return nil, err
	}
	if err := s.validation.FirstConfigurationError(issues); err != nil {
		return nil, err
	}
	if organizationUnit.Status == "" {
		organizationUnit.Status = identitymodel.IdentityStatusActive
	}
	organizationUnits, err := s.repo.ListIdentityOrganizationUnits(ctx, s.tenant)
	if err != nil {
		return nil, err
	}
	byID := map[string]identitymodel.IdentityOrganizationUnit{}
	for _, item := range organizationUnits {
		byID[item.OrganizationUnitID] = item
	}
	if organizationUnit.ParentID != nil {
		parentID := strings.TrimSpace(*organizationUnit.ParentID)
		if parentID == "" {
			organizationUnit.ParentID = nil
		} else {
			organizationUnit.ParentID = &parentID
			parent, ok := byID[parentID]
			if !ok {
				return nil, badRequest("backend.identity.parent_organization_unit_not_found", "organization_unit", parentID)
			}
			for {
				if parent.OrganizationUnitID == organizationUnit.OrganizationUnitID {
					return nil, badRequest("backend.identity.organization_unit_cycle")
				}
				if parent.ParentID == nil || strings.TrimSpace(*parent.ParentID) == "" {
					break
				}
				nextParent, ok := byID[strings.TrimSpace(*parent.ParentID)]
				if !ok {
					break
				}
				parent = nextParent
			}
		}
	}
	for _, existingOrganizationUnit := range organizationUnits {
		if existingOrganizationUnit.OrganizationUnitID == organizationUnit.OrganizationUnitID {
			continue
		}
		if identityParentID(existingOrganizationUnit.ParentID) == identityParentID(organizationUnit.ParentID) &&
			strings.EqualFold(strings.TrimSpace(existingOrganizationUnit.Name), organizationUnit.Name) {
			return nil, badRequest("backend.identity.organization_unit_name_exists", "organization_unit", organizationUnit.Name)
		}
	}
	updates, err := identityOrganizationUnitSubtreeUpdates(organizationUnit, organizationUnits)
	if err != nil {
		return nil, err
	}
	return updates, nil
}

func identityOrganizationUnitSubtreeUpdates(root identitymodel.IdentityOrganizationUnit, existing []identitymodel.IdentityOrganizationUnit) ([]identitymodel.IdentityOrganizationUnit, error) {
	byID := make(map[string]identitymodel.IdentityOrganizationUnit, len(existing)+1)
	for _, item := range existing {
		byID[item.OrganizationUnitID] = item
	}
	// Hierarchy facts are owned by Identity and are never accepted from callers.
	root.Path, root.AncestorIDs, root.Depth = "", nil, 0
	byID[root.OrganizationUnitID] = root

	children := make(map[string][]string, len(byID))
	for id, item := range byID {
		if parentID := identityParentID(item.ParentID); parentID != "" {
			children[parentID] = append(children[parentID], id)
		}
	}
	for parentID := range children {
		sort.Strings(children[parentID])
	}

	derived := make(map[string]identitymodel.IdentityOrganizationUnit, len(byID))
	visiting := make(map[string]bool, len(byID))
	var derive func(string) (identitymodel.IdentityOrganizationUnit, error)
	derive = func(id string) (identitymodel.IdentityOrganizationUnit, error) {
		if item, ok := derived[id]; ok {
			return item, nil
		}
		item, ok := byID[id]
		if !ok {
			return identitymodel.IdentityOrganizationUnit{}, badRequest("backend.identity.parent_organization_unit_not_found", "organization_unit", id)
		}
		if visiting[id] {
			return identitymodel.IdentityOrganizationUnit{}, badRequest("backend.identity.organization_unit_cycle")
		}
		visiting[id] = true
		parentID := identityParentID(item.ParentID)
		if parentID == "" {
			item.Path = "/" + item.OrganizationUnitID
			item.AncestorIDs = []string{}
			item.Depth = 0
		} else {
			parent, err := derive(parentID)
			if err != nil {
				return identitymodel.IdentityOrganizationUnit{}, err
			}
			item.AncestorIDs = append(append([]string{}, parent.AncestorIDs...), parent.OrganizationUnitID)
			item.Depth = len(item.AncestorIDs)
			item.Path = strings.TrimRight(parent.Path, "/") + "/" + item.OrganizationUnitID
		}
		visiting[id] = false
		derived[id] = item
		return item, nil
	}

	updates := make([]identitymodel.IdentityOrganizationUnit, 0, len(byID))
	queue := []string{root.OrganizationUnitID}
	seen := map[string]bool{}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		item, err := derive(id)
		if err != nil {
			return nil, err
		}
		updates = append(updates, item)
		queue = append(queue, children[id]...)
	}
	sort.Slice(updates, func(left, right int) bool {
		if updates[left].Depth == updates[right].Depth {
			return updates[left].OrganizationUnitID < updates[right].OrganizationUnitID
		}
		return updates[left].Depth < updates[right].Depth
	})
	return updates, nil
}

func (s *IdentityDomainService) ListUsers(ctx context.Context) ([]identitymodel.IdentityUser, error) {
	return s.repo.ListIdentityUsers(ctx, s.tenant)
}

func (s *IdentityDomainService) ListUsersWithinDataScope(ctx context.Context, actor identitymodel.Principal, permissionKey string) ([]identitymodel.IdentityUser, error) {
	repository, ok := s.repo.(identityrepository.IdentityUserDataScopeRepository)
	if !ok {
		return nil, internalError("identity user data-scope repository unavailable", nil)
	}
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	return repository.ListIdentityUsersWithinDataScope(ctx, s.tenant, filter)
}

func (s *IdentityDomainService) UserByID(ctx context.Context, userID string) (identitymodel.IdentityUser, bool, error) {
	return s.userByID(ctx, strings.TrimSpace(userID))
}

func (s *IdentityDomainService) UserByIDWithinDataScope(ctx context.Context, userID string, actor identitymodel.Principal, permissionKey string) (identitymodel.IdentityUser, bool, error) {
	repository, ok := s.repo.(identityrepository.IdentityUserDataScopeRepository)
	if !ok {
		return identitymodel.IdentityUser{}, false, internalError("identity user data-scope repository unavailable", nil)
	}
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	return repository.GetIdentityUserWithinDataScope(ctx, s.tenant, strings.TrimSpace(userID), filter)
}

func (s *IdentityDomainService) UserByLogin(ctx context.Context, login string) (identitymodel.IdentityUser, bool, error) {
	login = strings.ToLower(strings.TrimSpace(login))
	if login == "" {
		return identitymodel.IdentityUser{}, false, nil
	}
	users, err := s.repo.ListIdentityUsers(ctx, s.tenant)
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	for _, user := range users {
		if strings.ToLower(strings.TrimSpace(user.UserID)) == login || strings.ToLower(strings.TrimSpace(user.Email)) == login {
			return user, true, nil
		}
	}
	return identitymodel.IdentityUser{}, false, nil
}

func (s *IdentityDomainService) UpsertUser(ctx context.Context, user identitymodel.IdentityUser) error {
	existing, hadExisting, err := s.repo.GetIdentityUser(ctx, s.tenant, strings.TrimSpace(user.UserID))
	if err != nil {
		return err
	}
	user, err = s.prepareUser(ctx, user)
	if err != nil {
		return err
	}
	updates := []identitymodel.IdentityUser{user}
	if hadExisting && existing.ReportingPath != user.ReportingPath {
		descendants, err := s.rebuildUserReportingPathReferences(ctx, existing.ReportingPath, user.ReportingPath)
		if err != nil {
			return err
		}
		updates = append(updates, descendants...)
	}
	return s.repo.UpsertIdentityUsersAtomically(ctx, s.tenant, updates)
}

func (s *IdentityDomainService) CreateUserWithinDataScope(ctx context.Context, user identitymodel.IdentityUser, actor identitymodel.Principal, permissionKey string) error {
	user.UserID = strings.TrimSpace(user.UserID)
	if user.UserID == "" {
		return badRequest("backend.identity.user_required", "user", "")
	}
	if _, found, err := s.repo.GetIdentityUser(ctx, s.tenant, user.UserID); err != nil {
		return err
	} else if found {
		return conflict("backend.identity.user_already_exists", "user", user.UserID)
	}
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	if !filter.Unrestricted {
		user.OrgID = strings.TrimSpace(user.OrgID)
		if user.OrgID == "" || !identityStringValueIn(filter.OwnerOrgIDs, user.OrgID) {
			return forbidden("auth.permission_denied")
		}
		organizationUnits, err := s.repo.ListIdentityOrganizationUnits(ctx, s.tenant)
		if err != nil {
			return err
		}
		trustedOrg := false
		for _, unit := range organizationUnits {
			if unit.OrganizationUnitID == user.OrgID {
				trustedOrg = true
				break
			}
		}
		if !trustedOrg {
			return notFound("backend.identity.organization_unit_not_found", "organization_unit", user.OrgID)
		}
	}
	prepared, err := s.prepareUser(ctx, user)
	if err != nil {
		return err
	}
	repository, ok := s.repo.(identityrepository.IdentityUserCreateRepository)
	if !ok {
		return internalError("identity user create repository unavailable", nil)
	}
	return repository.CreateIdentityUser(ctx, s.tenant, prepared)
}

func identityStringValueIn(values []string, expected string) bool {
	expected = strings.TrimSpace(expected)
	for _, value := range values {
		if strings.TrimSpace(value) == expected {
			return true
		}
	}
	return false
}

func (s *IdentityDomainService) UpdateUserWithinDataScope(ctx context.Context, user identitymodel.IdentityUser, actor identitymodel.Principal, permissionKey string) error {
	user.UserID = strings.TrimSpace(user.UserID)
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	dataRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeRepository)
	if !ok {
		return internalError("identity user data-scope repository unavailable", nil)
	}
	existing, found, err := dataRepository.GetIdentityUserWithinDataScope(ctx, s.tenant, user.UserID, filter)
	if err != nil {
		return err
	}
	if !found {
		return notFound("backend.identity.user_not_found", "user", user.UserID)
	}
	if identityUserScopeContextChanged(existing, user) {
		return forbidden("backend.identity.user_scope_context_dedicated_action_required")
	}
	return s.updatePreparedUserWithinDataScope(ctx, user, existing, filter)
}

func (s *IdentityDomainService) PreviewUserScopeContextWithinDataScope(ctx context.Context, userID string, input identitymodel.IdentityUserScopeContextInput, actor identitymodel.Principal, permissionKey string) (identitymodel.IdentityUserScopeContextImpact, error) {
	existing, proposed, filter, err := s.prepareUserScopeContextWithinDataScope(ctx, userID, input, actor, permissionKey)
	if err != nil {
		return identitymodel.IdentityUserScopeContextImpact{}, err
	}
	users, err := s.repo.ListIdentityUsers(ctx, s.tenant)
	if err != nil {
		return identitymodel.IdentityUserScopeContextImpact{}, err
	}
	affectedReportingUsers := 0
	if existing.ManagerUserID != proposed.ManagerUserID {
		prefix := strings.TrimRight(strings.TrimSpace(existing.ReportingPath), "/") + "/"
		for _, user := range users {
			if strings.HasPrefix(strings.TrimSpace(user.ReportingPath), prefix) {
				if !filter.Unrestricted && !identitycontract.IdentityPermissionDataScopeAllows(actor, permissionKey, identitycontract.IdentityResourceFacts{
					RecordID: user.UserID, OwnerUserID: user.UserID, OwnerOrgID: user.OrgID,
				}) {
					return identitymodel.IdentityUserScopeContextImpact{}, forbidden("backend.identity.data_scope_denied")
				}
				affectedReportingUsers++
			}
		}
	}
	changed := identityUserScopeContextChanged(existing, proposed)
	return identitymodel.IdentityUserScopeContextImpact{
		UserID:  existing.UserID,
		Current: identityUserScopeContext(existing), Proposed: identityUserScopeContext(proposed),
		ScopeRevisionWillChange: changed, SessionsRequireReauthorization: changed,
		AffectedReportingUserCount: affectedReportingUsers,
	}, nil
}

func (s *IdentityDomainService) UpdateUserScopeContextWithinDataScope(ctx context.Context, userID string, input identitymodel.IdentityUserScopeContextInput, actor identitymodel.Principal, permissionKey string) error {
	existing, proposed, filter, err := s.prepareUserScopeContextWithinDataScope(ctx, userID, input, actor, permissionKey)
	if err != nil {
		return err
	}
	return s.updatePreparedUserWithinDataScope(ctx, proposed, existing, filter)
}

func (s *IdentityDomainService) prepareUserScopeContextWithinDataScope(ctx context.Context, userID string, input identitymodel.IdentityUserScopeContextInput, actor identitymodel.Principal, permissionKey string) (identitymodel.IdentityUser, identitymodel.IdentityUser, identitymodel.IdentityDataScopeFilter, error) {
	userID = strings.TrimSpace(userID)
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	dataRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeRepository)
	if !ok {
		return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, internalError("identity user data-scope repository unavailable", nil)
	}
	existing, found, err := dataRepository.GetIdentityUserWithinDataScope(ctx, s.tenant, userID, filter)
	if err != nil {
		return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, err
	}
	if !found {
		return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, notFound("backend.identity.user_not_found", "user", userID)
	}
	proposed := existing
	proposed.OrgID = strings.TrimSpace(input.OrgID)
	proposed.SupportOrgID = strings.TrimSpace(input.SupportOrgID)
	proposed.ManagerUserID = strings.TrimSpace(input.ManagerUserID)
	if proposed.OrgID == "" {
		return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, badRequest("backend.identity.user_organization_required", "org_id", "")
	}
	if err := validateIdentityUserScopeContextAuthority(actor, permissionKey, proposed, filter); err != nil {
		return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, err
	}
	proposed, err = s.prepareUser(ctx, proposed)
	if err != nil {
		return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, err
	}
	if proposed.ManagerUserID != "" {
		if _, managerFound, managerErr := dataRepository.GetIdentityUserWithinDataScope(ctx, s.tenant, proposed.ManagerUserID, filter); managerErr != nil {
			return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, managerErr
		} else if !managerFound {
			return identitymodel.IdentityUser{}, identitymodel.IdentityUser{}, filter, forbidden("backend.identity.data_scope_denied")
		}
	}
	return existing, proposed, filter, nil
}

func validateIdentityUserScopeContextAuthority(actor identitymodel.Principal, permissionKey string, proposed identitymodel.IdentityUser, filter identitymodel.IdentityDataScopeFilter) error {
	if filter.Unrestricted {
		return nil
	}
	if filter.Denied() || len(filter.OwnerOrgIDs) == 0 {
		return forbidden("backend.identity.data_scope_denied")
	}
	if !identitycontract.IdentityPermissionDataScopeAllows(actor, permissionKey, identitycontract.IdentityResourceFacts{RecordID: proposed.UserID, OwnerUserID: proposed.UserID, OwnerOrgID: proposed.OrgID}) {
		return forbidden("backend.identity.data_scope_denied")
	}
	if proposed.SupportOrgID != "" && !identityStringSliceContains(filter.OwnerOrgIDs, proposed.SupportOrgID) {
		return forbidden("backend.identity.data_scope_denied")
	}
	return nil
}

func (s *IdentityDomainService) updatePreparedUserWithinDataScope(ctx context.Context, user, existing identitymodel.IdentityUser, filter identitymodel.IdentityDataScopeFilter) error {
	user, err := s.prepareUser(ctx, user)
	if err != nil {
		return err
	}
	updates := []identitymodel.IdentityUser{user}
	if existing.ReportingPath != user.ReportingPath {
		descendants, rebuildErr := s.rebuildUserReportingPathReferences(ctx, existing.ReportingPath, user.ReportingPath)
		if rebuildErr != nil {
			return rebuildErr
		}
		updates = append(updates, descendants...)
	}
	mutationRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeMutationRepository)
	if !ok {
		return internalError("identity user data-scope mutation repository unavailable", nil)
	}
	updated, err := mutationRepository.UpdateIdentityUsersWithinDataScopeAtomically(ctx, s.tenant, updates, filter)
	if err != nil {
		return err
	}
	if !updated {
		return notFound("backend.identity.user_not_found", "user", user.UserID)
	}
	return nil
}

func identityUserScopeContextChanged(left, right identitymodel.IdentityUser) bool {
	return strings.TrimSpace(left.OrgID) != strings.TrimSpace(right.OrgID) ||
		strings.TrimSpace(left.SupportOrgID) != strings.TrimSpace(right.SupportOrgID) ||
		strings.TrimSpace(left.ManagerUserID) != strings.TrimSpace(right.ManagerUserID)
}

func identityUserScopeContext(user identitymodel.IdentityUser) identitymodel.IdentityUserScopeContextInput {
	return identitymodel.IdentityUserScopeContextInput{
		OrgID: strings.TrimSpace(user.OrgID), SupportOrgID: strings.TrimSpace(user.SupportOrgID), ManagerUserID: strings.TrimSpace(user.ManagerUserID),
	}
}

func (s *IdentityDomainService) prepareUser(ctx context.Context, user identitymodel.IdentityUser) (identitymodel.IdentityUser, error) {
	user.UserID = strings.TrimSpace(user.UserID)
	user.Name = strings.TrimSpace(user.Name)
	user.GivenName = strings.TrimSpace(user.GivenName)
	user.MiddleName = strings.TrimSpace(user.MiddleName)
	user.FamilyName = strings.TrimSpace(user.FamilyName)
	user.NamePrefix = strings.TrimSpace(user.NamePrefix)
	user.NameSuffix = strings.TrimSpace(user.NameSuffix)
	user.NativeName = strings.TrimSpace(user.NativeName)
	user.NameLocale = strings.TrimSpace(user.NameLocale)
	user.AccountType = identitymodel.IdentityAccountType(strings.ToLower(strings.TrimSpace(string(user.AccountType))))
	if user.AccountType == "" {
		user.AccountType = identitymodel.IdentityAccountHuman
	}
	user.Locale = strings.TrimSpace(user.Locale)
	user.Timezone = strings.TrimSpace(user.Timezone)
	user.OrgID = strings.TrimSpace(user.OrgID)
	user.SupportOrgID = strings.TrimSpace(user.SupportOrgID)
	user.ManagerUserID = strings.TrimSpace(user.ManagerUserID)
	user.WorkerNo = strings.TrimSpace(user.WorkerNo)
	user.WorkerType = identitymodel.IdentityWorkerType(strings.TrimSpace(string(user.WorkerType)))
	user.WorkStatus = identitymodel.IdentityWorkStatus(strings.TrimSpace(string(user.WorkStatus)))
	if user.AccountType == identitymodel.IdentityAccountHuman && user.WorkerType == "" {
		user.WorkerType = identitymodel.IdentityWorkerEmployee
	}
	if user.AccountType == identitymodel.IdentityAccountHuman && user.WorkStatus == "" {
		user.WorkStatus = identitymodel.IdentityWorkActive
	}
	user.StartDate = strings.TrimSpace(user.StartDate)
	user.EndDate = strings.TrimSpace(user.EndDate)
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))
	issues, err := s.validation.ValidateUserConfiguration(ctx, user)
	if err != nil {
		return identitymodel.IdentityUser{}, err
	}
	if err := s.validation.FirstConfigurationError(issues); err != nil {
		return identitymodel.IdentityUser{}, err
	}
	users, err := s.repo.ListIdentityUsers(ctx, s.tenant)
	if err != nil {
		return identitymodel.IdentityUser{}, err
	}
	for _, existing := range users {
		if existing.UserID != user.UserID {
			continue
		}
		if strings.TrimSpace(user.Locale) == "" {
			user.Locale = existing.Locale
		}
		if user.Version < 1 {
			user.Version = existing.Version
		}
		break
	}
	if strings.TrimSpace(user.Locale) == "" {
		user.Locale = "en-US"
	}
	if user.Version < 1 {
		user.Version = 1
	}
	for _, existing := range users {
		if existing.UserID != user.UserID && strings.EqualFold(strings.TrimSpace(existing.Email), user.Email) {
			return identitymodel.IdentityUser{}, badRequest("backend.identity.user_email_exists", "email", user.Email)
		}
	}
	user.ReportingPath = "/" + user.UserID
	if user.ManagerUserID != "" {
		byID := make(map[string]identitymodel.IdentityUser, len(users))
		for _, existing := range users {
			byID[existing.UserID] = existing
		}
		managerPath := identityUserReportingPath(user.ManagerUserID, byID)
		if managerPath != "" {
			user.ReportingPath = strings.TrimRight(managerPath, "/") + "/" + user.UserID
		}
	}
	user.Phone = strings.TrimSpace(user.Phone)
	return user, nil
}

// PrepareUserForAtomicDelivery returns the canonical target plus any
// reporting-path projections that must move with it. The caller persists the
// returned set in one transaction with its other Identity-owned effects.
func (s *IdentityDomainService) PrepareUserForAtomicDelivery(ctx context.Context, user identitymodel.IdentityUser) (identitymodel.IdentityUser, []identitymodel.IdentityUser, error) {
	existing, found, err := s.repo.GetIdentityUser(ctx, s.tenant, strings.TrimSpace(user.UserID))
	if err != nil {
		return identitymodel.IdentityUser{}, nil, err
	}
	prepared, err := s.prepareUser(ctx, user)
	if err != nil {
		return identitymodel.IdentityUser{}, nil, err
	}
	if !found || existing.ReportingPath == prepared.ReportingPath {
		return prepared, nil, nil
	}
	related, err := s.rebuildUserReportingPathReferences(ctx, existing.ReportingPath, prepared.ReportingPath)
	return prepared, related, err
}

func identityUserReportingPath(userID string, users map[string]identitymodel.IdentityUser) string {
	path := []string{}
	visited := map[string]bool{}
	for cursor := strings.TrimSpace(userID); cursor != "" && !visited[cursor]; {
		visited[cursor] = true
		user, found := users[cursor]
		if !found {
			break
		}
		path = append(path, user.UserID)
		cursor = strings.TrimSpace(user.ManagerUserID)
	}
	for left, right := 0, len(path)-1; left < right; left, right = left+1, right-1 {
		path[left], path[right] = path[right], path[left]
	}
	if len(path) == 0 {
		return ""
	}
	return "/" + strings.Join(path, "/")
}

func (s *IdentityDomainService) rebuildUserReportingPathReferences(ctx context.Context, oldPath, newPath string) ([]identitymodel.IdentityUser, error) {
	oldPath = strings.TrimRight(strings.TrimSpace(oldPath), "/")
	newPath = strings.TrimRight(strings.TrimSpace(newPath), "/")
	if oldPath == "" || newPath == "" || oldPath == newPath {
		return nil, nil
	}
	users, err := s.repo.ListIdentityUsers(ctx, s.tenant)
	if err != nil {
		return nil, err
	}
	descendants := []identitymodel.IdentityUser{}
	for _, descendant := range users {
		path := strings.TrimRight(strings.TrimSpace(descendant.ReportingPath), "/")
		if !strings.HasPrefix(path, oldPath+"/") {
			continue
		}
		descendant.ReportingPath = newPath + strings.TrimPrefix(path, oldPath)
		descendants = append(descendants, descendant)
	}
	return descendants, nil
}

// UpdateUserLocale changes only the authenticated user's locale through a
// tenant-scoped compare-and-swap.
func (s *IdentityDomainService) UpdateUserLocale(ctx context.Context, tenantID, userID, locale string, expectedVersion int64) (identitymodel.IdentityUser, error) {
	tenant, err := identitymodel.NewTenantCommandScope(tenantID)
	if err != nil {
		return identitymodel.IdentityUser{}, forbidden("backend.tenant_scope_required")
	}
	userID = strings.TrimSpace(userID)
	locale = strings.TrimSpace(locale)
	if userID == "" {
		return identitymodel.IdentityUser{}, forbidden("auth.token_required")
	}
	if locale == "" {
		return identitymodel.IdentityUser{}, badRequest("backend.identity.user_locale_required")
	}
	if expectedVersion < 1 {
		return identitymodel.IdentityUser{}, badRequest("backend.identity.user_version_required")
	}
	localeRepo, ok := s.repo.(identityrepository.IdentityUserLocaleRepository)
	if !ok {
		return identitymodel.IdentityUser{}, internalError("update identity user locale", fmt.Errorf("identity locale repository is unavailable"))
	}
	updated, matched, err := localeRepo.UpdateIdentityUserLocale(ctx, tenant.TenantID().String(), userID, locale, expectedVersion)
	if err != nil {
		return identitymodel.IdentityUser{}, err
	}
	if matched {
		return updated, nil
	}
	if _, found, err := s.repo.GetIdentityUser(ctx, tenant.TenantID().String(), userID); err != nil {
		return identitymodel.IdentityUser{}, err
	} else if !found {
		return identitymodel.IdentityUser{}, notFound("backend.identity.user_not_found", "user", userID)
	}
	return identitymodel.IdentityUser{}, conflict("backend.identity.user_version_conflict", "user", userID)
}

func identityParentID(value *string) string {
	if value == nil {
		return ""
	}
	return strings.TrimSpace(*value)
}

func (s *IdentityDomainService) RemoveUser(ctx context.Context, userID string) error {
	return s.removeUser(ctx, userID, identitymodel.IdentityDataScopeFilter{Unrestricted: true})
}

func (s *IdentityDomainService) RemoveUserWithinDataScope(ctx context.Context, userID string, actor identitymodel.Principal, permissionKey string) error {
	return s.removeUser(ctx, userID, identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey))
}

func (s *IdentityDomainService) removeUser(ctx context.Context, userID string, filter identitymodel.IdentityDataScopeFilter) error {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return badRequest("backend.identity.user_required", "user", "")
	}
	if filter.Unrestricted {
		if _, found, err := s.userByID(ctx, userID); err != nil {
			return err
		} else if !found {
			return notFound("backend.identity.user_not_found", "user", userID)
		}
	} else {
		dataRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeRepository)
		if !ok {
			return internalError("identity user data-scope repository unavailable", nil)
		}
		if _, found, err := dataRepository.GetIdentityUserWithinDataScope(ctx, s.tenant, userID, filter); err != nil {
			return err
		} else if !found {
			return notFound("backend.identity.user_not_found", "user", userID)
		}
	}
	bindings, err := s.repo.ListIdentityProfileBindingsByUser(ctx, s.tenant, userID)
	if err != nil {
		return err
	}
	if len(bindings) > 0 {
		profiles := make([]string, 0, len(bindings))
		for _, binding := range bindings {
			profiles = append(profiles, binding.ObjectKey+":"+binding.ProfileID)
		}
		return conflict(
			"backend.identity.user_profile_bindings_exist",
			"user", userID,
			"profiles", strings.Join(profiles, ","),
		)
	}
	users, err := s.repo.ListIdentityUsers(ctx, s.tenant)
	if err != nil {
		return err
	}
	for _, user := range users {
		if strings.TrimSpace(user.ManagerUserID) == userID {
			return conflict("backend.identity.user_direct_reports_exist", "user", userID, "direct_report", user.UserID)
		}
	}
	if filter.Unrestricted {
		return s.repo.RemoveIdentityUser(ctx, s.tenant, userID)
	}
	mutationRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeMutationRepository)
	if !ok {
		return internalError("identity user data-scope mutation repository unavailable", nil)
	}
	removed, err := mutationRepository.RemoveIdentityUserWithinDataScope(ctx, s.tenant, userID, filter)
	if err != nil {
		return err
	}
	if !removed {
		return notFound("backend.identity.user_not_found", "user", userID)
	}
	return nil
}

func (s *IdentityDomainService) UserDeletionImpact(ctx context.Context, userID string) (identitymodel.IdentityUserDeletionImpact, error) {
	return s.userDeletionImpact(ctx, userID, identitymodel.IdentityDataScopeFilter{Unrestricted: true})
}

func (s *IdentityDomainService) UserDeletionImpactWithinDataScope(ctx context.Context, userID string, actor identitymodel.Principal, permissionKey string) (identitymodel.IdentityUserDeletionImpact, error) {
	return s.userDeletionImpact(ctx, userID, identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey))
}

func (s *IdentityDomainService) userDeletionImpact(ctx context.Context, userID string, filter identitymodel.IdentityDataScopeFilter) (identitymodel.IdentityUserDeletionImpact, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return identitymodel.IdentityUserDeletionImpact{}, badRequest("backend.identity.user_required")
	}
	if filter.Unrestricted {
		if _, found, err := s.userByID(ctx, userID); err != nil {
			return identitymodel.IdentityUserDeletionImpact{}, err
		} else if !found {
			return identitymodel.IdentityUserDeletionImpact{}, notFound("backend.identity.user_not_found", "user", userID)
		}
	} else {
		dataRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeRepository)
		if !ok {
			return identitymodel.IdentityUserDeletionImpact{}, internalError("identity user data-scope repository unavailable", nil)
		}
		if _, found, err := dataRepository.GetIdentityUserWithinDataScope(ctx, s.tenant, userID, filter); err != nil {
			return identitymodel.IdentityUserDeletionImpact{}, err
		} else if !found {
			return identitymodel.IdentityUserDeletionImpact{}, notFound("backend.identity.user_not_found", "user", userID)
		}
	}
	bindings, err := s.repo.ListIdentityProfileBindingsByUser(ctx, s.tenant, userID)
	if err != nil {
		return identitymodel.IdentityUserDeletionImpact{}, err
	}
	assignments, err := s.repo.ListIdentityUserRoleAssignments(ctx, s.tenant, userID)
	if err != nil {
		return identitymodel.IdentityUserDeletionImpact{}, err
	}
	roleIDs := []string{}
	for _, assignment := range assignments {
		if identityAssignmentActive(assignment, time.Now()) {
			roleIDs = append(roleIDs, assignment.RoleID)
		}
	}
	sort.Strings(roleIDs)
	sort.Slice(bindings, func(left, right int) bool {
		if bindings[left].ObjectKey == bindings[right].ObjectKey {
			return bindings[left].ProfileID < bindings[right].ProfileID
		}
		return bindings[left].ObjectKey < bindings[right].ObjectKey
	})
	return identitymodel.IdentityUserDeletionImpact{
		UserID: userID, ProfileBindings: bindings, ActiveRoleIDs: roleIDs,
		CredentialsAndSessionsRevoked: true, CanDelete: len(bindings) == 0,
	}, nil
}

func (s *IdentityDomainService) SetUserStatus(ctx context.Context, userID string, status identitymodel.IdentityStatus) error {
	return s.repo.SetIdentityUserStatus(ctx, s.tenant, userID, status)
}

func (s *IdentityDomainService) SetUserStatusWithinDataScope(ctx context.Context, userID string, status identitymodel.IdentityStatus, actor identitymodel.Principal, permissionKey string) error {
	userID = strings.TrimSpace(userID)
	filter := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	dataRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeRepository)
	if !ok {
		return internalError("identity user data-scope repository unavailable", nil)
	}
	if _, found, err := dataRepository.GetIdentityUserWithinDataScope(ctx, s.tenant, userID, filter); err != nil {
		return err
	} else if !found {
		return notFound("backend.identity.user_not_found", "user", userID)
	}
	mutationRepository, ok := s.repo.(identityrepository.IdentityUserDataScopeMutationRepository)
	if !ok {
		return internalError("identity user data-scope mutation repository unavailable", nil)
	}
	updated, err := mutationRepository.SetIdentityUserStatusWithinDataScope(ctx, s.tenant, userID, status, filter)
	if err != nil {
		return err
	}
	if !updated {
		return notFound("backend.identity.user_not_found", "user", userID)
	}
	return nil
}

func (s *IdentityDomainService) userByID(ctx context.Context, userID string) (identitymodel.IdentityUser, bool, error) {
	users, err := s.repo.ListIdentityUsers(ctx, s.tenant)
	if err != nil {
		return identitymodel.IdentityUser{}, false, err
	}
	for _, user := range users {
		if user.UserID == userID {
			return user, true, nil
		}
	}
	return identitymodel.IdentityUser{}, false, nil
}
