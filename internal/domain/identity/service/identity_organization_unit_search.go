package service

import (
	"cmp"
	"context"
	"sort"
	"strconv"
	"strings"

	identitycontract "github.com/domainry/domainry-identity/internal/domain/identity/contract"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	identityrepository "github.com/domainry/domainry-identity/internal/domain/identity/repository"
)

func (s *IdentityDomainService) SearchOrganizationUnitsWithinDataScope(ctx context.Context, query identitymodel.IdentityListQuery, actor identitymodel.Principal, permissionKey string) (identitymodel.IdentityOrganizationUnitPage, error) {
	if len(query.Search) > 256 || len(query.SearchFields) > 4 || len(query.Filters) > 3 || len(query.Sort) > 5 {
		return identitymodel.IdentityOrganizationUnitPage{}, badRequest("backend.identity.organization_unit_query_invalid")
	}
	searchFields, err := identityProjectionFields(query.SearchFields, []string{"name", "code", "organization_unit_id", "path"}, map[string]bool{
		"name": true, "code": true, "organization_unit_id": true, "path": true,
	}, "backend.identity.organization_unit_search_field_invalid")
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	filters, err := identityProjectionFilters(query.Filters, map[string]bool{
		"node_type": true, "parent_id": true, "status": true,
	}, "backend.identity.organization_unit_filter_field_invalid")
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	for field, value := range filters {
		if len(value) > 128 {
			return identitymodel.IdentityOrganizationUnitPage{}, badRequest("backend.identity.organization_unit_filter_invalid", "field", field)
		}
	}
	sortRules, err := identityProjectionSort(query, []identitymodel.IdentitySortRule{
		{Field: "depth", Direction: "asc"},
		{Field: "parent_id", Direction: "asc"},
		{Field: "sort_order", Direction: "asc"},
		{Field: "id", Direction: "asc"},
	}, map[string]bool{
		"id": true, "organization_unit_id": true, "code": true, "name": true, "node_type": true,
		"parent_id": true, "path": true, "depth": true, "sort_order": true, "status": true,
	}, "backend.identity.organization_unit_sort_invalid")
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	cursor := identityProjectionPagination(query)
	query.PageSize = cursor.PageSize()
	query.SearchFields = searchFields
	query.Filters = mapStringAny(filters)
	query.Sort = sortRules
	scope := identitycontract.IdentityPermissionDataScopeFilter(actor, permissionKey)
	if repository, ok := s.repo.(identityrepository.IdentityOrganizationUnitDataScopeSearchRepository); ok {
		return repository.SearchIdentityOrganizationUnitsWithinDataScope(ctx, s.tenant, query, scope)
	}
	repository, ok := s.repo.(identityrepository.IdentityOrganizationUnitDataScopeRepository)
	if !ok {
		return identitymodel.IdentityOrganizationUnitPage{}, internalError("identity organization-unit data-scope repository unavailable", nil)
	}
	items, err := repository.ListIdentityOrganizationUnitsWithinDataScope(ctx, s.tenant, scope)
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	needle := strings.ToLower(strings.TrimSpace(query.Search))
	filtered := make([]identitymodel.IdentityOrganizationUnit, 0, len(items))
	for _, item := range items {
		value := func(field string) string { return identityOrganizationUnitValue(item, field) }
		if identityProjectionMatchesSearch(needle, searchFields, value) && identityProjectionMatchesFilters(filters, value) {
			filtered = append(filtered, item)
		}
	}
	sort.SliceStable(filtered, func(left, right int) bool {
		return identityOrganizationUnitLess(sortRules, filtered[left], filtered[right])
	})
	page, err := identityProjectionPage(cursor, filtered, func(item identitymodel.IdentityOrganizationUnit) string {
		return strconv.FormatInt(item.ID, 10)
	})
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	return identitymodel.IdentityOrganizationUnitPage{
		Items: page.Items, PageSize: cursor.PageSize(), Total: len(filtered), HasNext: page.HasNext, NextID: page.NextID,
	}, nil
}

func identityOrganizationUnitValue(item identitymodel.IdentityOrganizationUnit, field string) string {
	switch field {
	case "id":
		return strconv.FormatInt(item.ID, 10)
	case "organization_unit_id":
		return item.OrganizationUnitID
	case "code":
		return item.Code
	case "name":
		return item.Name
	case "node_type":
		return string(item.NodeType)
	case "parent_id":
		if item.ParentID != nil {
			return *item.ParentID
		}
		return ""
	case "path":
		return item.Path
	case "depth":
		return strconv.Itoa(item.Depth)
	case "sort_order":
		return strconv.Itoa(item.SortOrder)
	case "status":
		return string(item.Status)
	default:
		return ""
	}
}

func identityOrganizationUnitLess(rules []identitymodel.IdentitySortRule, left, right identitymodel.IdentityOrganizationUnit) bool {
	for _, rule := range rules {
		comparison := 0
		switch rule.Field {
		case "id":
			comparison = cmp.Compare(left.ID, right.ID)
		case "depth":
			comparison = cmp.Compare(left.Depth, right.Depth)
		case "sort_order":
			comparison = cmp.Compare(left.SortOrder, right.SortOrder)
		default:
			comparison = strings.Compare(strings.ToLower(identityOrganizationUnitValue(left, rule.Field)), strings.ToLower(identityOrganizationUnitValue(right, rule.Field)))
		}
		if comparison == 0 {
			continue
		}
		if rule.Direction == "desc" {
			return comparison > 0
		}
		return comparison < 0
	}
	return false
}
