package menu

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/timevalue"
	"github.com/domainry/domainry-identity/internal/infrastructure/persistence/database/transaction"
	ormdialect "github.com/domainry/domainry-orm/dialect"
	"github.com/domainry/domainry-orm/query"
)

type Backend interface {
	DB() *sql.DB
	SQLRenderer() ormdialect.Renderer
	ApplyUpsert(*query.InsertBuilder, []string, ...string) *query.InsertBuilder
}

type Store struct {
	backend Backend
	now     func() string
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func New(backend Backend, now func() string) *Store {
	return &Store{backend: backend, now: now}
}

// Authoring writes, readback and the idempotency receipt share the host transaction.
func (s *Store) executor(ctx context.Context) transaction.Executor {
	if tx := transaction.ExecutorFromContext(ctx); tx != nil {
		return tx
	}
	return s.backend.DB()
}

func (s *Store) write(ctx context.Context, fn func(execer) error) error {
	if tx := transaction.ExecutorFromContext(ctx); tx != nil {
		return fn(tx)
	}
	tx, err := s.backend.DB().BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveIdentityMenusAtomically(ctx context.Context, tenantID string, menus []identitymodel.IdentityMenu) error {
	return s.write(ctx, func(tx execer) error {
		for _, menu := range menus {
			if err := s.removeStatements(ctx, tx, menu, true); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListIdentityMenus(ctx context.Context, tenantID string) ([]identitymodel.IdentityMenu, error) {
	return s.LoadMenus(ctx, tenantID)
}

func (s *Store) UpsertIdentityMenu(ctx context.Context, tenantID string, menu identitymodel.IdentityMenu) error {
	_ = tenantID
	if menu.MenuID == "" {
		return fmt.Errorf("menu id is required")
	}
	if menu.Key == "" {
		menu.Key = menu.MenuID
	}
	if menu.Status == "" {
		menu.Status = identitymodel.IdentityStatusActive
	}
	menu.SourceOwner = strings.TrimSpace(menu.SourceOwner)
	if menu.SourceOwner == "" {
		return fmt.Errorf("menu source owner is required")
	}
	var persistedStatus string
	statement, arguments, err := query.NewSelectBuilder(s.backend.SQLRenderer(), "_identity_menus").Columns("status").Where(query.Equal("menu_id", menu.MenuID)).Build()
	if err != nil {
		return fmt.Errorf("build identity menu status query: %w", err)
	}
	err = s.executor(ctx).QueryRowContext(ctx, statement, arguments...).Scan(&persistedStatus)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if identitymodel.IdentityStatus(persistedStatus) == identitymodel.IdentityStatusDeleted {
		return nil
	}
	now := timevalue.Millis(s.now())
	insert := query.NewInsertBuilder(s.backend.SQLRenderer(), "_identity_menus").
		Columns("menu_id", "source_owner", "menu_key", "label", "description", "route", "icon", "parent_id", "sort_order", "status", "created_at", "updated_at").
		Values(menu.MenuID, menu.SourceOwner, menu.Key, menu.Label, menu.Description, menu.Route, menu.Icon, nullableText(menu.ParentID), menu.SortOrder, string(menu.Status), now, now)
	s.backend.ApplyUpsert(insert, []string{"menu_id"}, "source_owner", "menu_key", "label", "description", "route", "icon", "parent_id", "sort_order", "status", "updated_at")
	statement, arguments, err = insert.Build()
	if err != nil {
		return fmt.Errorf("build identity menu upsert: %w", err)
	}
	if _, err := s.executor(ctx).ExecContext(ctx, statement, arguments...); err != nil {
		return err
	}
	return nil
}

func (s *Store) RemoveIdentityMenu(ctx context.Context, tenantID, menuID string) error {
	menus, err := s.ListIdentityMenus(ctx, tenantID)
	if err != nil {
		return err
	}
	var menu identitymodel.IdentityMenu
	found := false
	for _, candidate := range menus {
		if candidate.MenuID == menuID {
			menu = candidate
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("menu not found: %s", menuID)
	}
	return s.write(ctx, func(tx execer) error {
		return s.removeStatements(ctx, tx, menu, false)
	})
}

func (s *Store) removeStatements(ctx context.Context, execer execer, menu identitymodel.IdentityMenu, requireAffected bool) error {
	statement, arguments, err := query.NewDeleteBuilder(s.backend.SQLRenderer(), "_identity_role_menu_assignments").
		Where(query.In("menu_id", menu.MenuID, menu.Key)).Build()
	if err != nil {
		return fmt.Errorf("build identity menu assignment delete: %w", err)
	}
	if _, err := execer.ExecContext(ctx, statement, arguments...); err != nil {
		return err
	}
	statement, arguments, err = query.NewUpdateBuilder(s.backend.SQLRenderer(), "_identity_menus").
		Set("status", string(identitymodel.IdentityStatusDeleted)).Set("updated_at", timevalue.Millis(s.now())).Where(query.Equal("menu_id", menu.MenuID)).Build()
	if err != nil {
		return fmt.Errorf("build identity menu soft delete: %w", err)
	}
	result, err := execer.ExecContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	if requireAffected {
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("menu not found: %s", menu.MenuID)
		}
	}
	return nil
}

func (s *Store) SetIdentityRoleMenus(ctx context.Context, tenantID, roleID string, menuIDs []string) error {
	return s.write(ctx, func(tx execer) error {
		_ = tenantID
		statement, arguments, err := query.NewDeleteBuilder(s.backend.SQLRenderer(), "_identity_role_menu_assignments").Where(query.Equal("role_id", roleID)).Build()
		if err != nil {
			return fmt.Errorf("build identity role-menu reset: %w", err)
		}
		if _, err := tx.ExecContext(ctx, statement, arguments...); err != nil {
			return err
		}
		now := timevalue.Millis(s.now())
		menuIDs = uniqueSortedStrings(menuIDs)
		if len(menuIDs) == 0 {
			return nil
		}
		insert := query.NewInsertBuilder(s.backend.SQLRenderer(), "_identity_role_menu_assignments").Columns("role_id", "menu_id", "created_at", "updated_at")
		for _, menuID := range menuIDs {
			insert.Values(roleID, menuID, now, now)
		}
		statement, arguments, err = insert.Build()
		if err != nil {
			return fmt.Errorf("build identity role-menu insert: %w", err)
		}
		_, err = tx.ExecContext(ctx, statement, arguments...)
		return err
	})
}

func (s *Store) ListIdentityRoleMenuAssignments(ctx context.Context, tenantID, roleID string) ([]identitymodel.IdentityRoleMenuAssignment, error) {
	return s.LoadRoleMenuAssignments(ctx, tenantID, roleID)
}

func (s *Store) LoadMenus(ctx context.Context, tenantID string) ([]identitymodel.IdentityMenu, error) {
	_ = tenantID
	statement, arguments, err := query.NewSelectBuilder(s.backend.SQLRenderer(), "_identity_menus").
		Columns("id", "menu_id", "source_owner", "menu_key", "label", "description", "route", "icon", "parent_id", "sort_order", "status").
		Where(query.NotEqual("status", string(identitymodel.IdentityStatusDeleted))).OrderBy(query.Ascending("sort_order"), query.Ascending("menu_key")).Build()
	if err != nil {
		return nil, fmt.Errorf("build identity menus query: %w", err)
	}
	rows, err := s.executor(ctx).QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []identitymodel.IdentityMenu{}
	for rows.Next() {
		var menu identitymodel.IdentityMenu
		var parentID sql.NullString
		var status string
		if err := rows.Scan(&menu.ID, &menu.MenuID, &menu.SourceOwner, &menu.Key, &menu.Label, &menu.Description, &menu.Route, &menu.Icon, &parentID, &menu.SortOrder, &status); err != nil {
			return nil, err
		}
		menu.ParentID = valueFromNull(parentID)
		menu.Status = identitymodel.IdentityStatus(status)
		out = append(out, menu)
	}
	return out, rows.Err()
}

func (s *Store) LoadRoleMenuAssignments(ctx context.Context, tenantID, roleID string) ([]identitymodel.IdentityRoleMenuAssignment, error) {
	_ = tenantID
	builder := query.NewSelectBuilder(s.backend.SQLRenderer(), "_identity_role_menu_assignments").Columns("role_id", "menu_id")
	if strings.TrimSpace(roleID) != "" {
		builder.Where(query.Equal("role_id", roleID))
	}
	statement, arguments, err := builder.OrderBy(query.Ascending("role_id"), query.Ascending("menu_id")).Build()
	if err != nil {
		return nil, fmt.Errorf("build identity role-menu assignments query: %w", err)
	}
	rows, err := s.executor(ctx).QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []identitymodel.IdentityRoleMenuAssignment{}
	for rows.Next() {
		var assignment identitymodel.IdentityRoleMenuAssignment
		if err := rows.Scan(&assignment.RoleID, &assignment.MenuID); err != nil {
			return nil, err
		}
		out = append(out, assignment)
	}
	return out, rows.Err()
}

func identityTenantID(value string) (string, error) {
	tenant, err := identitymodel.NewTenantID(value)
	if err != nil {
		return "", err
	}
	return tenant.String(), nil
}

func nullableText(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func uniqueSortedStrings(values []string) []string {
	seen := map[string]struct{}{}
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			seen[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(seen))
	for value := range seen {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func identityID(parts ...string) string {
	value := strings.Join(parts, "_")
	return strings.NewReplacer(".", "_", ":", "_", "/", "_").Replace(value)
}

func valueFromNull(value sql.NullString) string {
	if !value.Valid {
		return ""
	}
	return value.String
}
