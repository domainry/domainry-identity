package identitymodel

type IdentityUserScopeContextInput struct {
	OrgID         string `json:"org_id"`
	SupportOrgID  string `json:"support_org_id,omitempty"`
	ManagerUserID string `json:"manager_user_id,omitempty"`
}

type IdentityUserScopeContextUpdateRequest struct {
	OrgID          string `json:"org_id"`
	SupportOrgID   string `json:"support_org_id,omitempty"`
	ManagerUserID  string `json:"manager_user_id,omitempty"`
	BusinessReason string `json:"business_reason"`
}

func (request IdentityUserScopeContextUpdateRequest) ScopeContext() IdentityUserScopeContextInput {
	return IdentityUserScopeContextInput{
		OrgID: request.OrgID, SupportOrgID: request.SupportOrgID, ManagerUserID: request.ManagerUserID,
	}
}

type IdentityUserScopeContextImpact struct {
	UserID                         string                        `json:"user_id"`
	Current                        IdentityUserScopeContextInput `json:"current"`
	Proposed                       IdentityUserScopeContextInput `json:"proposed"`
	ScopeRevisionWillChange        bool                          `json:"scope_revision_will_change"`
	SessionsRequireReauthorization bool                          `json:"sessions_require_reauthorization"`
	AffectedReportingUserCount     int                           `json:"affected_reporting_user_count"`
}
