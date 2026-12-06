package identity

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
	"github.com/domainry/domainry-orm/query"
)

const (
	identitySubjectTable          = "_identity_subjects"
	identityTenantMembershipTable = "_identity_tenant_memberships"
)

func (s *SQLIdentityStore) ensureIdentitySubjectMembershipForUser(ctx context.Context, execer identityUserExecer, tenantID string, user identitymodel.IdentityUser) error {
	accountType := user.AccountType
	if accountType == "" {
		accountType = identitymodel.IdentityAccountHuman
	}
	if accountType != identitymodel.IdentityAccountHuman {
		return nil
	}
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return err
	}
	subjectID := strings.TrimSpace(user.UserID)
	loginName := strings.ToLower(strings.TrimSpace(user.Email))
	if loginName == "" {
		return nil
	}
	loginNameKey, ok := identitymodel.IdentityLoginNameKey(loginName).(string)
	if subjectID == "" || !ok {
		return fmt.Errorf("human Identity user requires a stable subject id and login")
	}
	now := time.Now().UTC().UnixMilli()
	lookup, arguments, err := query.NewSelectBuilder(s.sqlRenderer(), identitySubjectTable).
		Columns("status").Where(query.Equal("subject_id", subjectID)).Limit(1).Build()
	if err != nil {
		return err
	}
	var subjectStatus identitymodel.IdentityStatus
	switch lookupErr := execer.QueryRowContext(ctx, lookup, arguments...).Scan(&subjectStatus); lookupErr {
	case sql.ErrNoRows:
		insert, insertArguments, buildErr := query.NewInsertBuilder(s.sqlRenderer(), identitySubjectTable).
			Columns("subject_id", "login_name", "login_name_key", "status", "version", "created_at", "updated_at").
			Values(subjectID, loginName, loginNameKey, string(identitymodel.IdentityStatusActive), int64(1), now, now).Build()
		if buildErr != nil {
			return buildErr
		}
		if _, executeErr := execer.ExecContext(ctx, insert, insertArguments...); executeErr != nil {
			return identitySubjectWriteError(executeErr)
		}
	case nil:
		if !identitySubjectStatusValid(subjectStatus) {
			return fmt.Errorf("installation subject %q has invalid status", subjectID)
		}
	default:
		return lookupErr
	}

	membershipStatus := user.Status
	if membershipStatus == "" {
		membershipStatus = identitymodel.IdentityStatusActive
	}
	if subjectStatus == identitymodel.IdentityStatusDisabled {
		membershipStatus = identitymodel.IdentityStatusDisabled
	}
	statement, arguments, err := query.NewTenantSelectBuilder(s.sqlRenderer(), identityTenantMembershipTable, tenantID).
		Columns("status").Where(query.Equal("subject_id", subjectID)).Limit(1).Build()
	if err != nil {
		return err
	}
	var currentStatus identitymodel.IdentityStatus
	switch membershipErr := execer.QueryRowContext(ctx, statement, arguments...).Scan(&currentStatus); membershipErr {
	case sql.ErrNoRows:
		insert, insertArguments, buildErr := query.NewTenantInsertBuilder(s.sqlRenderer(), identityTenantMembershipTable, tenantID).
			Columns("subject_id", "user_id", "status", "created_at", "updated_at").
			Values(subjectID, subjectID, string(membershipStatus), now, now).Build()
		if buildErr != nil {
			return buildErr
		}
		_, executeErr := execer.ExecContext(ctx, insert, insertArguments...)
		return executeErr
	case nil:
		if currentStatus == membershipStatus {
			return nil
		}
		update, updateArguments, buildErr := query.NewTenantUpdateBuilder(s.sqlRenderer(), identityTenantMembershipTable, tenantID).
			Set("status", string(membershipStatus)).Set("updated_at", now).
			Where(query.Equal("subject_id", subjectID)).Build()
		if buildErr != nil {
			return buildErr
		}
		_, executeErr := execer.ExecContext(ctx, update, updateArguments...)
		return executeErr
	default:
		return membershipErr
	}
}

func (s *SQLIdentityStore) CreateIdentitySubject(ctx context.Context, subject identitymodel.IdentitySubject) error {
	subject.SubjectID = strings.TrimSpace(subject.SubjectID)
	subject.LoginName = strings.ToLower(strings.TrimSpace(subject.LoginName))
	loginNameKey, ok := identitymodel.IdentityLoginNameKey(subject.LoginName).(string)
	if subject.SubjectID == "" || !ok || !identitySubjectStatusValid(subject.Status) {
		return fmt.Errorf("valid installation subject is required")
	}
	now := time.Now().UTC()
	createdAt := timeMillis(subject.CreatedAt)
	if createdAt == 0 {
		createdAt = now.UnixMilli()
	}
	updatedAt := timeMillis(subject.UpdatedAt)
	if updatedAt == 0 {
		updatedAt = createdAt
	}
	statement, arguments, err := query.NewInsertBuilder(s.sqlRenderer(), identitySubjectTable).
		Columns("subject_id", "login_name", "login_name_key", "status", "version", "created_at", "updated_at").
		Values(subject.SubjectID, subject.LoginName, loginNameKey, string(subject.Status), int64(1), createdAt, updatedAt).Build()
	if err != nil {
		return fmt.Errorf("build installation subject insert: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s *SQLIdentityStore) GetIdentitySubject(ctx context.Context, subjectID string) (identitymodel.IdentitySubject, bool, error) {
	statement, arguments, err := identitySubjectSelect(s).
		Where(query.Equal("subject_id", strings.TrimSpace(subjectID))).Limit(1).Build()
	if err != nil {
		return identitymodel.IdentitySubject{}, false, fmt.Errorf("build installation subject lookup: %w", err)
	}
	return scanIdentitySubjectResult(s.reader(ctx).QueryRowContext(ctx, statement, arguments...))
}

func (s *SQLIdentityStore) FindIdentitySubjectByLogin(ctx context.Context, login string) (identitymodel.IdentitySubject, bool, error) {
	loginNameKey, ok := identitymodel.IdentityLoginNameKey(login).(string)
	if !ok {
		return identitymodel.IdentitySubject{}, false, nil
	}
	statement, arguments, err := identitySubjectSelect(s).
		Where(query.Equal("login_name_key", loginNameKey)).Limit(1).Build()
	if err != nil {
		return identitymodel.IdentitySubject{}, false, fmt.Errorf("build installation subject login lookup: %w", err)
	}
	return scanIdentitySubjectResult(s.reader(ctx).QueryRowContext(ctx, statement, arguments...))
}

func (s *SQLIdentityStore) CreateIdentityTenantMembership(ctx context.Context, membership identitymodel.IdentityTenantMembership) error {
	tenantID, err := identityTenantID(membership.TenantID)
	if err != nil {
		return err
	}
	membership.SubjectID = strings.TrimSpace(membership.SubjectID)
	membership.UserID = strings.TrimSpace(membership.UserID)
	if membership.SubjectID == "" || membership.UserID == "" || membership.SubjectID != membership.UserID || !identityMembershipStatusValid(membership.Status) {
		return fmt.Errorf("valid Identity Tenant membership is required")
	}
	subject, found, err := s.GetIdentitySubject(ctx, membership.SubjectID)
	if err != nil {
		return err
	}
	if !found || subject.Status != identitymodel.IdentityStatusActive {
		return fmt.Errorf("active installation subject %q not found", membership.SubjectID)
	}
	user, found, err := s.GetIdentityUser(ctx, tenantID, membership.UserID)
	if err != nil {
		return err
	}
	if !found || user.Status == identitymodel.IdentityStatusDeleted {
		return fmt.Errorf("Identity Tenant user %q not found", membership.UserID)
	}
	now := time.Now().UTC()
	createdAt := timeMillis(membership.CreatedAt)
	if createdAt == 0 {
		createdAt = now.UnixMilli()
	}
	updatedAt := timeMillis(membership.UpdatedAt)
	if updatedAt == 0 {
		updatedAt = createdAt
	}
	statement, arguments, err := query.NewTenantInsertBuilder(s.sqlRenderer(), identityTenantMembershipTable, tenantID).
		Columns("subject_id", "user_id", "status", "created_at", "updated_at").
		Values(membership.SubjectID, membership.UserID, string(membership.Status), createdAt, updatedAt).Build()
	if err != nil {
		return fmt.Errorf("build Identity Tenant membership insert: %w", err)
	}
	_, err = s.db.ExecContext(ctx, statement, arguments...)
	return err
}

func (s *SQLIdentityStore) GetActiveIdentityTenantMembership(ctx context.Context, tenantID, subjectID string) (identitymodel.IdentityTenantMembership, bool, error) {
	tenantID, err := identityTenantID(tenantID)
	if err != nil {
		return identitymodel.IdentityTenantMembership{}, false, err
	}
	statement, arguments, err := identityTenantMembershipSelect(s).
		Where(query.And(query.Equal("tenant_id", tenantID), query.Equal("subject_id", strings.TrimSpace(subjectID)), query.Equal("status", string(identitymodel.IdentityStatusActive)))).
		Limit(1).Build()
	if err != nil {
		return identitymodel.IdentityTenantMembership{}, false, fmt.Errorf("build active Identity Tenant membership lookup: %w", err)
	}
	return scanIdentityTenantMembershipResult(s.reader(ctx).QueryRowContext(ctx, statement, arguments...))
}

func (s *SQLIdentityStore) ListActiveIdentityTenantMemberships(ctx context.Context, subjectID string) ([]identitymodel.IdentityTenantMembership, error) {
	statement, arguments, err := identityTenantMembershipSelect(s).
		Where(query.And(query.Equal("subject_id", strings.TrimSpace(subjectID)), query.Equal("status", string(identitymodel.IdentityStatusActive)))).
		OrderBy(query.Ascending("tenant_id")).Build()
	if err != nil {
		return nil, fmt.Errorf("build active Identity Tenant membership list: %w", err)
	}
	rows, err := s.reader(ctx).QueryContext(ctx, statement, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []identitymodel.IdentityTenantMembership{}
	for rows.Next() {
		membership, scanErr := scanIdentityTenantMembership(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, membership)
	}
	return result, rows.Err()
}

func identitySubjectSelect(s *SQLIdentityStore) *query.SelectBuilder {
	return query.NewSelectBuilder(s.sqlRenderer(), identitySubjectTable).
		Columns("id", "subject_id", "login_name", "login_name_key", "status", "version", "created_at", "updated_at")
}

func identityTenantMembershipSelect(s *SQLIdentityStore) *query.SelectBuilder {
	return query.NewSelectBuilder(s.sqlRenderer(), identityTenantMembershipTable).
		Columns("id", "subject_id", "tenant_id", "user_id", "status", "created_at", "updated_at")
}

type identitySubjectScanner interface{ Scan(...any) error }

func scanIdentitySubject(scanner identitySubjectScanner) (identitymodel.IdentitySubject, error) {
	var subject identitymodel.IdentitySubject
	var createdAt, updatedAt int64
	err := scanner.Scan(&subject.ID, &subject.SubjectID, &subject.LoginName, &subject.LoginNameKey, &subject.Status, &subject.Version, &createdAt, &updatedAt)
	if err != nil {
		return identitymodel.IdentitySubject{}, err
	}
	subject.CreatedAt, subject.UpdatedAt = timeString(createdAt), timeString(updatedAt)
	return subject, nil
}

func scanIdentitySubjectResult(scanner identitySubjectScanner) (identitymodel.IdentitySubject, bool, error) {
	subject, err := scanIdentitySubject(scanner)
	if err == sql.ErrNoRows {
		return identitymodel.IdentitySubject{}, false, nil
	}
	return subject, err == nil, err
}

func scanIdentityTenantMembership(scanner identitySubjectScanner) (identitymodel.IdentityTenantMembership, error) {
	var membership identitymodel.IdentityTenantMembership
	var createdAt, updatedAt int64
	err := scanner.Scan(&membership.ID, &membership.SubjectID, &membership.TenantID, &membership.UserID, &membership.Status, &createdAt, &updatedAt)
	if err != nil {
		return identitymodel.IdentityTenantMembership{}, err
	}
	membership.CreatedAt, membership.UpdatedAt = timeString(createdAt), timeString(updatedAt)
	return membership, nil
}

func scanIdentityTenantMembershipResult(scanner identitySubjectScanner) (identitymodel.IdentityTenantMembership, bool, error) {
	membership, err := scanIdentityTenantMembership(scanner)
	if err == sql.ErrNoRows {
		return identitymodel.IdentityTenantMembership{}, false, nil
	}
	return membership, err == nil, err
}

func identitySubjectStatusValid(status identitymodel.IdentityStatus) bool {
	return status == identitymodel.IdentityStatusActive || status == identitymodel.IdentityStatusDisabled
}

func identityMembershipStatusValid(status identitymodel.IdentityStatus) bool {
	return status == identitymodel.IdentityStatusActive || status == identitymodel.IdentityStatusDisabled
}

func identitySubjectWriteError(err error) error {
	if err == nil {
		return nil
	}
	text := strings.ToLower(err.Error())
	if strings.Contains(text, "uniq_identity_subject_login") || strings.Contains(text, "_identity_subjects.login_name_key") {
		return fmt.Errorf("installation login already belongs to another subject: %w", err)
	}
	return err
}
