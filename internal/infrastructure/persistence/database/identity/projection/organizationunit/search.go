package organizationunit

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"

	"github.com/domainry/domainry-foundation/pagination"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	projectionpersistence "github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/identity/projection"
)

var organizationUnitProjectionColumns = map[string]string{
	"id": "id", "organization_unit_id": "organization_unit_id", "code": "code", "name": "name",
	"node_type": "node_type", "parent_id": "parent_id", "path": "path", "depth": "depth",
	"sort_order": "sort_order", "status": "status",
}

func (s *Store) SearchWithinDataScope(ctx context.Context, tenantID string, queryValue identitymodel.IdentityListQuery, scope identitymodel.IdentityDataScopeFilter) (identitymodel.IdentityOrganizationUnitPage, error) {
	tenant, err := identitymodel.NewTenantID(tenantID)
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	conditions := projectionpersistence.Predicates(queryValue, organizationUnitProjectionColumns)
	if !scope.Unrestricted {
		conditions = append(conditions, organizationUnitDataScopePredicate(scope))
	}
	projection := projectionpersistence.New(s.backend)
	total, err := projection.Count(ctx, tenant.String(), "_identity_organization_units", conditions)
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	columns := []string{"id", "organization_unit_id", "code", "name", "node_type", "parent_id", "path", "ancestor_ids", "depth", "sort_order", "status"}
	statement, arguments, err := projection.PageSQL(ctx, tenant.String(), "_identity_organization_units", columns, queryValue, conditions)
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	rows, err := s.backend.QueryIdentityContext(ctx, statement, arguments...)
	if err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	defer rows.Close()
	cursor := pagination.NewCursor(queryValue.AfterID, queryValue.PageSize, pagination.CursorOptions{DefaultPageSize: 20, MaximumPageSize: 200})
	items := make([]identitymodel.IdentityOrganizationUnit, 0, cursor.FetchLimit())
	for rows.Next() {
		var item identitymodel.IdentityOrganizationUnit
		var parentID sql.NullString
		var nodeType, ancestors, status string
		if err := rows.Scan(&item.ID, &item.OrganizationUnitID, &item.Code, &item.Name, &nodeType, &parentID, &item.Path, &ancestors, &item.Depth, &item.SortOrder, &status); err != nil {
			return identitymodel.IdentityOrganizationUnitPage{}, err
		}
		if parentID.Valid {
			value := parentID.String
			item.ParentID = &value
		}
		item.NodeType = identitymodel.IdentityOrganizationUnitType(nodeType)
		item.Status = identitymodel.IdentityStatus(status)
		if err := json.Unmarshal([]byte(ancestors), &item.AncestorIDs); err != nil {
			return identitymodel.IdentityOrganizationUnitPage{}, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return identitymodel.IdentityOrganizationUnitPage{}, err
	}
	page := pagination.Boundary(cursor, items, func(item identitymodel.IdentityOrganizationUnit) string {
		return strconv.FormatInt(item.ID, 10)
	})
	return identitymodel.IdentityOrganizationUnitPage{
		Items: page.Items, PageSize: cursor.PageSize(), Total: total, HasNext: page.HasNext, NextID: page.NextID,
	}, nil
}
