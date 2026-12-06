package portability

type datasetSpec struct {
	name                 string
	table                string
	columns              []string
	orderBy              []string
	tenant               string
	installationSubjects bool
}

var portableDatasetSpecs = []datasetSpec{
	{
		name: "subjects", table: "_identity_subjects", orderBy: []string{"subject_id"}, installationSubjects: true,
		columns: []string{"subject_id", "login_name", "login_name_key", "status", "version", "created_at", "updated_at"},
	},
	{
		name: "applications", table: "_identity_applications", tenant: "tenant_id", orderBy: []string{"application_key", "application_id"},
		columns: []string{"application_id", "tenant_id", "application_key", "redirect_urls_json", "status", "created_at", "updated_at"},
	},
	{
		name: "organization_units", table: "_identity_organization_units", tenant: "tenant_id", orderBy: []string{"path", "organization_unit_id"},
		columns: []string{"organization_unit_id", "tenant_id", "code", "name", "sibling_key", "node_type", "parent_id", "path", "ancestor_ids", "depth", "sort_order", "status", "created_at", "updated_at"},
	},
	{
		name: "external_accounts", table: "_identity_external_accounts", tenant: "tenant_id", orderBy: []string{"provider", "provider_subject", "external_account_id"},
		columns: []string{"external_account_id", "tenant_id", "user_id", "provider", "provider_subject", "email", "phone", "display_name", "avatar_url", "metadata", "linked_at", "created_at", "updated_at"},
	},
	{
		name: "profile_bindings", table: "_identity_profile_bindings", tenant: "tenant_id", orderBy: []string{"binding_key", "object_key", "profile_id"},
		columns: []string{"tenant_id", "binding_key", "object_key", "profile_id", "identity_user_id", "status", "invitation_channel", "claim_proof_type", "version", "created_at", "updated_at"},
	},
	{
		name: "roles", table: "_identity_roles", tenant: "tenant_id", orderBy: []string{"role_key", "role_id"},
		columns: []string{"role_id", "tenant_id", "scope_type", "source_owner", "role_key", "label", "description", "definition_json", "status", "created_at", "updated_at"},
	},
	{
		name: "user_role_assignments", table: "_identity_user_role_assignments", tenant: "tenant_id", orderBy: []string{"user_id", "role_id"},
		columns: []string{"tenant_id", "user_id", "role_id", "binding_key", "profile_id", "source", "status", "valid_from", "valid_until", "granted_by", "grant_reason", "revoked_by", "revoked_at", "revoke_reason", "expires_at", "created_at", "updated_at"},
	},
	{
		name: "users", table: "_identity_users", tenant: "tenant_id", orderBy: []string{"user_id"},
		columns: []string{"user_id", "tenant_id", "name", "given_name", "middle_name", "family_name", "name_prefix", "name_suffix", "native_name", "name_locale", "email", "phone", "account_type", "locale", "timezone", "org_id", "support_org_id", "manager_user_id", "reporting_path", "worker_no", "worker_type", "work_status", "start_date", "end_date", "status", "version", "created_at", "updated_at"},
	},
	{
		name: "tenant_memberships", table: "_identity_tenant_memberships", tenant: "tenant_id", orderBy: []string{"subject_id", "user_id"},
		columns: []string{"subject_id", "tenant_id", "user_id", "status", "created_at", "updated_at"},
	},
	{
		name: "scim_users", table: "_identity_scim_users", tenant: "tenant_id", orderBy: []string{"user_id"},
		columns: []string{"tenant_id", "user_id", "external_id", "user_name", "user_name_key", "department", "version", "created_at", "updated_at", "deleted_at"},
	},
	{
		name: "scim_groups", table: "_identity_scim_groups", tenant: "tenant_id", orderBy: []string{"group_id"},
		columns: []string{"tenant_id", "group_id", "external_id", "display_name", "version", "created_at", "updated_at", "deleted_at"},
	},
	{
		name: "scim_group_members", table: "_identity_scim_group_members", tenant: "tenant_id", orderBy: []string{"group_id", "user_id"},
		columns: []string{"tenant_id", "group_id", "user_id", "created_at"},
	},
	{
		name: "workflow_workload_bindings", table: "_identity_workflow_workload_bindings", tenant: "tenant_id", orderBy: []string{"application_key", "workflow_key"},
		columns: []string{"tenant_id", "application_key", "subject_id", "workflow_key", "definition_version_id", "definition_version", "role_key", "action_keys_json", "release_id", "release_digest", "source_kind", "source_id", "status", "created_at", "updated_at", "deactivated_at"},
	},
}

var excludedTenantTables = map[string]string{
	"authorization_codes": "_identity_auth_authorization_codes",
	"credentials":         "_identity_credentials",
	"login_transactions":  "_identity_auth_login_transactions",
	"mfa_factors":         "_identity_mfa_factors",
	"otp_delivery_limits": "_identity_auth_otp_delivery_limits",
	"provider_secrets":    "_identity_auth_provider_credentials",
	"refresh_sessions":    "_identity_auth_refresh_tokens",
	"saml_replay_claims":  "_identity_auth_assertion_replays",
}

func datasetSpecNamed(name string) (datasetSpec, bool) {
	for _, spec := range portableDatasetSpecs {
		if spec.name == name {
			return spec, true
		}
	}
	return datasetSpec{}, false
}
