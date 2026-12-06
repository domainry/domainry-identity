package subject

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	sharedsubject "github.com/domainry/domainry-foundation/subjectlifecycle"
	identitypolicy "github.com/domainry/domainry-identity/internal/domain/identity/policy"
	privacy "github.com/domainry/domainry-identity/internal/domain/privacy"
	"github.com/domainry/domainry-orm/query"
)

const (
	sharedSubjectRequestsTable       = sharedsubject.RequestTableName
	sharedSubjectExecutionStepsTable = sharedsubject.StepTableName
	lifecycleSubjectOwner            = "lifecycle"
	subjectEraseFenceOperation       = "erase_fence"
	identitySubjectOwner             = "identity"
	subjectEraseOperation            = "erase"
)

func (s *Store) sharedSubjectFenceRequests(tenantID, requestID, subjectID string) *query.SelectBuilder {
	requestIDs := query.NewTenantSelectBuilder(s.store.SQLRenderer(), sharedSubjectRequestsTable, tenantID).Columns("request_id").Where(query.And(
		query.NotEqual("request_type", "external_erasure"),
		query.Equal("kind", "erase"),
		query.Equal("resolved_identity", subjectID),
	))
	return query.NewTenantSelectBuilder(s.store.SQLRenderer(), sharedSubjectExecutionStepsTable, tenantID).
		Columns("request_id").Where(query.And(
		query.Equal("request_id", requestID),
		query.Equal("owner", lifecycleSubjectOwner),
		query.Equal("operation", subjectEraseFenceOperation),
		query.InSubquery("request_id", requestIDs),
	))
}

type subjectErasureResult struct {
	SubjectID string `json:"subject_id"`
	RequestID string `json:"request_id"`
}

type subjectStepReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type subjectStepWriter interface {
	subjectStepReader
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type persistedSubjectStep struct {
	TenantID    string          `json:"tenant_id"`
	RequestID   string          `json:"request_id"`
	Owner       string          `json:"owner"`
	Operation   string          `json:"operation"`
	Payload     json.RawMessage `json:"payload"`
	CompletedAt int64           `json:"completed_at"`
}

func (s *Store) sharedSubjectStep(ctx context.Context, reader subjectStepReader, tenantID, requestID, operation string) (json.RawMessage, bool, error) {
	statement, args, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), sharedSubjectExecutionStepsTable, tenantID).
		Columns("payload_json").Where(query.And(
		query.Equal("request_id", requestID),
		query.Equal("owner", identitySubjectOwner),
		query.Equal("operation", operation),
	)).Build()
	if err != nil {
		return nil, false, err
	}
	var raw string
	if err = reader.QueryRowContext(ctx, statement, args...).Scan(&raw); errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	} else if err != nil {
		return nil, false, err
	}
	var step persistedSubjectStep
	if json.Unmarshal([]byte(raw), &step) != nil || step.TenantID != tenantID || step.RequestID != requestID || step.Owner != identitySubjectOwner || step.Operation != operation || !json.Valid(step.Payload) {
		return nil, false, fmt.Errorf("identity shared subject execution step invalid")
	}
	return append(json.RawMessage(nil), step.Payload...), true, nil
}

func (s *Store) saveSharedSubjectStep(ctx context.Context, writer subjectStepWriter, tenantID, requestID, operation string, payload json.RawMessage) error {
	if !json.Valid(payload) {
		return fmt.Errorf("identity shared subject execution payload invalid")
	}
	if previous, found, err := s.sharedSubjectStep(ctx, writer, tenantID, requestID, operation); err != nil {
		return err
	} else if found {
		if !bytes.Equal(previous, payload) {
			return fmt.Errorf("identity shared subject execution step payload conflict")
		}
		return nil
	}
	completedAt := time.Now().UTC()
	step := persistedSubjectStep{
		TenantID:    tenantID,
		RequestID:   requestID,
		Owner:       identitySubjectOwner,
		Operation:   operation,
		Payload:     append(json.RawMessage(nil), payload...),
		CompletedAt: completedAt.UnixMilli(),
	}
	raw, err := json.Marshal(step)
	if err != nil {
		return err
	}
	statement, args, err := query.NewTenantInsertBuilder(s.store.SQLRenderer(), sharedSubjectExecutionStepsTable, tenantID).
		Columns("request_id", "owner", "operation", "payload_json", "completed_at").
		Values(requestID, identitySubjectOwner, operation, string(raw), completedAt.UTC().UnixMilli()).Build()
	if err != nil {
		return err
	}
	_, err = writer.ExecContext(ctx, statement, args...)
	return err
}

func (s *Store) requireSharedSubjectFence(ctx context.Context, reader subjectStepReader, tenantID, requestID, subjectID string) error {
	statement, args, err := s.sharedSubjectFenceRequests(tenantID, requestID, subjectID).Build()
	if err != nil {
		return err
	}
	var fencedRequest string
	if err = reader.QueryRowContext(ctx, statement, args...).Scan(&fencedRequest); errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("identity subject erasure requires Lifecycle fence")
	} else if err != nil {
		return err
	}
	return nil
}

func validateSubjectErasureResult(payload json.RawMessage, requestID, subjectID string) error {
	var result subjectErasureResult
	if json.Unmarshal(payload, &result) != nil || result.RequestID != requestID || result.SubjectID != subjectID {
		return fmt.Errorf("identity shared subject erasure result scope mismatch")
	}
	return nil
}

// EraseSubject has one stable request identity even when called without a
// Lifecycle request. All destructive entry points use the same transaction.
func (s *Store) EraseSubject(ctx context.Context, tenantID, userID string, holds []privacy.LegalHold) (json.RawMessage, error) {
	return s.EraseSubjectForRequest(ctx, "subject:"+userID, tenantID, userID, holds)
}

func (s *Store) EraseSubjectForRequest(ctx context.Context, requestID, tenantID, userID string, holds []privacy.LegalHold) (json.RawMessage, error) {
	if strings.TrimSpace(requestID) == "" || strings.TrimSpace(tenantID) == "" || strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("identity subject erasure request and scope are required")
	}
	if len(holds) != 0 {
		return nil, fmt.Errorf("identity subject erasure is blocked by legal holds")
	}
	if s.eraseAuthentication == nil {
		return nil, fmt.Errorf("identity authentication erasure is unavailable")
	}
	if !s.store.SubjectLifecyclePersistenceBound() {
		return nil, fmt.Errorf("identity shared subject lifecycle persistence is not bound")
	}
	tx, err := s.store.DB().BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if saved, found, err := s.sharedSubjectStep(ctx, tx, tenantID, requestID, subjectEraseOperation); err != nil {
		return nil, err
	} else if found {
		if err := validateSubjectErasureResult(saved, requestID, userID); err != nil {
			return nil, err
		}
		return saved, nil
	}
	if err = s.requireSharedSubjectFence(ctx, tx, tenantID, requestID, userID); err != nil {
		return nil, err
	}
	statement, args, err := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_users", tenantID).
		Projections(coalescedIdentityProjections("phone", "status")...).Where(query.Equal("user_id", userID)).Build()
	if err != nil {
		return nil, err
	}
	var phone, status string
	if err = tx.QueryRowContext(ctx, statement, args...).Scan(&phone, &status); err != nil {
		return nil, err
	}
	if err = s.eraseAuthentication(ctx, tx, tenantID, userID, phone); err != nil {
		return nil, err
	}
	// A SCIM membership changes the Group representation and therefore its ETag.
	// Advance affected groups before removing the membership rows as part of the
	// same subject-erasure transaction.
	scimGroupIDs := query.NewTenantSelectBuilder(s.store.SQLRenderer(), "_identity_scim_group_members", tenantID).
		Columns("group_id").Where(query.Equal("user_id", userID))
	statement, args, err = query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_scim_groups", tenantID).
		SetExpression("version", query.Add(query.Column("version"), query.Value(int64(1)))).Set("updated_at", time.Now().UTC().UnixMilli()).
		Where(query.And(query.Equal("deleted_at", int64(0)), query.InSubquery("group_id", scimGroupIDs))).Build()
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, statement, args...); err != nil {
		return nil, err
	}
	for _, table := range []string{"_identity_auth_refresh_tokens", "_identity_external_accounts", "_identity_mfa_factors", "_identity_service_credentials", "_identity_user_role_assignments", "_identity_role_requests", "_identity_scim_group_members", "_identity_scim_users", "_identity_tenant_memberships"} {
		statement, args, err = query.NewTenantDeleteBuilder(s.store.SQLRenderer(), table, tenantID).Where(query.Equal("user_id", userID)).Build()
		if err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, statement, args...); err != nil {
			return nil, err
		}
	}
	credentialsDeleted, err := s.eraseInstallationSubjectIfOrphaned(ctx, tx, userID)
	if err != nil {
		return nil, err
	}
	anonymized := identitypolicy.IdentityAnonymizedSubject(tenantID, userID)
	now := time.Now().UTC().UnixMilli()
	if status != "erased" {
		update := query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_users", tenantID).
			Set("name", anonymized.Name).Set("email", anonymized.Email).Set("status", "erased").
			SetExpression("version", query.Add(query.Column("version"), query.Value(1))).Set("updated_at", now)
		for _, column := range []string{"given_name", "middle_name", "family_name", "name_prefix", "name_suffix", "native_name", "name_locale", "phone", "locale", "timezone", "reporting_path", "worker_no", "worker_type", "work_status"} {
			update.Set(column, "")
		}
		for _, column := range []string{"login_name_key", "org_id", "support_org_id", "manager_user_id", "start_date", "end_date"} {
			update.Set(column, nil)
		}
		statement, args, err = update.Where(query.Equal("user_id", userID)).Build()
		if err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, statement, args...); err != nil {
			return nil, err
		}
	}
	// Preserve idempotency keys so replaying an earlier create cannot resurrect
	// the account. Only their source-owned result data is redacted.
	if err = s.redactSubjectReceipts(ctx, tx, tenantID, userID); err != nil {
		return nil, err
	}
	updates := []*query.UpdateBuilder{
		query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_identity_profile_bindings", tenantID).
			Set("status", "unlinked").Set("identity_user_id", nil).Set("invitation_channel", "").Set("claim_proof_type", "").Set("updated_at", now).
			SetExpression("version", query.Add(query.Column("version"), query.Value(1))).Where(query.Equal("identity_user_id", userID)),
	}
	if s.store.OperationsPersistenceBound() {
		updates = append(updates, query.NewTenantUpdateBuilder(s.store.SQLRenderer(), "_operations", tenantID).
			Set("result_json", "{}").Set("status", "failed").Set("failure_class", "terminal").
			Set("error_code", "identity.subject_erased").Set("finished_at", now).Set("updated_at", now).
			Where(query.And(query.Equal("owner", "identity"), query.Equal("kind", "identity.auth_mutation"), query.Equal("resource_id", userID))))
	}
	for _, update := range updates {
		statement, args, err = update.Build()
		if err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, statement, args...); err != nil {
			return nil, err
		}
	}
	result, err := json.Marshal(map[string]any{"subject_id": userID, "request_id": requestID, "anonymized": 1, "credentials_deleted": credentialsDeleted})
	if err != nil {
		return nil, err
	}
	if err = s.saveSharedSubjectStep(ctx, tx, tenantID, requestID, subjectEraseOperation, result); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Store) eraseInstallationSubjectIfOrphaned(ctx context.Context, tx *sql.Tx, subjectID string) (bool, error) {
	statement, args, err := query.NewSelectBuilder(s.store.SQLRenderer(), "_identity_tenant_memberships").
		Projections(query.Project(query.CountAll())).Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return false, err
	}
	var memberships int64
	if err := tx.QueryRowContext(ctx, statement, args...).Scan(&memberships); err != nil {
		return false, err
	}
	if memberships != 0 {
		return false, nil
	}
	statement, args, err = query.NewDeleteBuilder(s.store.SQLRenderer(), "_identity_auth_tenant_selection_credentials").
		Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
		return false, err
	}
	statement, args, err = query.NewDeleteBuilder(s.store.SQLRenderer(), "_identity_credentials").
		Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return false, err
	}
	deleted, err := tx.ExecContext(ctx, statement, args...)
	if err != nil {
		return false, err
	}
	credentialCount, err := deleted.RowsAffected()
	if err != nil {
		return false, err
	}
	statement, args, err = query.NewDeleteBuilder(s.store.SQLRenderer(), "_identity_subjects").
		Where(query.Equal("subject_id", subjectID)).Build()
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
		return false, err
	}
	return credentialCount != 0, nil
}

func (s *Store) redactSubjectReceipts(ctx context.Context, tx *sql.Tx, tenantID, userID string) error {
	type definition struct {
		table, column, owner string
		predicate            query.Predicate
	}
	definitions := []definition{}
	if s.store.OperationsPersistenceBound() {
		definitions = append(definitions, definition{table: "_operations", column: "result_json", owner: "identity"})
	}
	for _, definition := range definitions {
		builder := query.NewTenantSelectBuilder(s.store.SQLRenderer(), definition.table, tenantID).Columns("id", definition.column)
		predicates := []query.Predicate{}
		if definition.owner != "" {
			predicates = append(predicates, query.Equal("owner", definition.owner))
		}
		if definition.predicate != nil {
			predicates = append(predicates, definition.predicate)
		}
		if len(predicates) != 0 {
			builder.Where(query.And(predicates...))
		}
		statement, args, err := builder.Build()
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, statement, args...)
		if err != nil {
			return err
		}
		type replacement struct {
			id  int64
			raw string
		}
		var replacements []replacement
		for rows.Next() {
			var id int64
			var raw string
			if err = rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return err
			}
			var value any
			decoder := json.NewDecoder(strings.NewReader(raw))
			decoder.UseNumber()
			if err = decoder.Decode(&value); err != nil {
				rows.Close()
				return err
			}
			if redactSubjectResult(value, tenantID, userID) {
				encoded, err := json.Marshal(value)
				if err != nil {
					rows.Close()
					return err
				}
				replacements = append(replacements, replacement{id, string(encoded)})
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, replacement := range replacements {
			statement, args, err = query.NewTenantUpdateBuilder(s.store.SQLRenderer(), definition.table, tenantID).
				Set(definition.column, replacement.raw).Where(query.Equal("id", replacement.id)).Build()
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, statement, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

func redactSubjectResult(value any, tenantID, userID string) bool {
	changed := false
	switch item := value.(type) {
	case []any:
		for _, child := range item {
			if redactSubjectResult(child, tenantID, userID) {
				changed = true
			}
		}
	case map[string]any:
		if item["user_id"] == userID {
			// A source-owned user snapshot is reduced to its tombstone. Preserve
			// version and business ID for callers checking the original delivery receipt.
			version := item["version"]
			for key := range item {
				delete(item, key)
			}
			anon := identitypolicy.IdentityAnonymizedSubject(tenantID, userID)
			item["user_id"], item["name"], item["email"], item["status"] = userID, anon.Name, anon.Email, "erased"
			if version != nil {
				item["version"] = version
			}
			return true
		}
		if item["user_id"] == userID || item["identity_user_id"] == userID {
			for _, key := range []string{"reason", "grant_reason", "revoke_reason", "invitation_channel", "claim_proof_type"} {
				if _, exists := item[key]; exists {
					item[key] = ""
					changed = true
				}
			}
			if item["identity_user_id"] == userID {
				item["identity_user_id"] = nil
				if _, event := item["binding_version"]; !event {
					item["status"] = "unlinked"
				}
				changed = true
			}
			if item["user_id"] == userID {
				if _, exists := item["login_id"]; exists {
					item["login_id"] = identitypolicy.IdentityAnonymizedSubject(tenantID, userID).Email
					changed = true
				}
			}
		}
		if item["initial_admin_user_id"] == userID {
			if _, exists := item["initial_admin_login_id"]; exists {
				item["initial_admin_login_id"] = identitypolicy.IdentityAnonymizedSubject(tenantID, userID).Email
				changed = true
			}
		}
		if item["previous_user_id"] == userID {
			item["previous_user_id"] = nil
			if _, exists := item["reason"]; exists {
				item["reason"] = ""
			}
			changed = true
		}
		if item["actor_id"] == userID {
			item["actor_id"] = "erased-" + identitypolicy.IdentityAnonymizedSubject(tenantID, userID).Token
			changed = true
		}
		for _, child := range item {
			if redactSubjectResult(child, tenantID, userID) {
				changed = true
			}
		}
	}
	return changed
}
