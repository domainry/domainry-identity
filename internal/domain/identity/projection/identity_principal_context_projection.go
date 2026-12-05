package projection

import (
	"sort"
	"strings"

	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func IdentityBuildPrincipalContext(principal identitymodel.Principal) identitymodel.IdentityPrincipalContext {
	context := identitymodel.IdentityPrincipalContext{
		ContractVersion:       identitymodel.IdentityPrincipalContextContractV1,
		Known:                 principal.Known,
		TenantID:              strings.TrimSpace(principal.TenantID),
		UserID:                strings.TrimSpace(principal.UserID),
		RoleKey:               strings.TrimSpace(principal.Role.Key),
		AuthorizationRevision: strings.TrimSpace(principal.AuthorizationRevision),
		OrgID:                 strings.TrimSpace(principal.OrgID),
		OrganizationPath:      strings.TrimSpace(principal.OrganizationPath),
		BusinessProfiles:      []identitymodel.IdentityPrincipalBusinessProfileContext{},
		RequestContexts:       []identitymodel.IdentityPrincipalRequestContext{},
	}
	if !principal.Known {
		return context
	}
	baseHeaders := identityPrincipalTenantHeaders(context.TenantID)
	context.RequestContexts = append(context.RequestContexts, identitymodel.IdentityPrincipalRequestContext{
		Key: "identity", SubjectKind: "identity", CanonicalRequestHeader: baseHeaders,
	})
	profiles := append([]identitymodel.BusinessProfileReference(nil), principal.BusinessProfiles...)
	sort.Slice(profiles, func(left, right int) bool {
		return identityPrincipalBusinessProfileKey(profiles[left]) < identityPrincipalBusinessProfileKey(profiles[right])
	})
	for _, profile := range profiles {
		bindingKey := strings.TrimSpace(profile.BindingKey)
		recordID := strings.TrimSpace(profile.RecordID)
		active := principal.ActiveBusinessProfile != nil &&
			strings.TrimSpace(principal.ActiveBusinessProfile.BindingKey) == bindingKey &&
			strings.TrimSpace(principal.ActiveBusinessProfile.RecordID) == recordID
		context.BusinessProfiles = append(context.BusinessProfiles, identitymodel.IdentityPrincipalBusinessProfileContext{
			BindingKey: bindingKey, ObjectKey: strings.TrimSpace(profile.ObjectKey), RecordID: recordID, Active: active,
		})
		headers := identityPrincipalTenantHeaders(context.TenantID)
		headers["X-Business-Profile-Key"] = bindingKey
		headers["X-Business-Profile-ID"] = recordID
		key := strings.Join([]string{"business_profile", bindingKey, recordID}, "/")
		context.RequestContexts = append(context.RequestContexts, identitymodel.IdentityPrincipalRequestContext{
			Key: key, SubjectKind: "business_profile",
			BusinessProfileKey: bindingKey, BusinessProfileID: recordID, CanonicalRequestHeader: headers,
		})
	}
	return context
}

func identityPrincipalTenantHeaders(tenantID string) map[string]string {
	headers := map[string]string{}
	if tenantID != "" {
		headers["X-Tenant-ID"] = tenantID
	}
	return headers
}

func identityPrincipalBusinessProfileKey(profile identitymodel.BusinessProfileReference) string {
	return strings.Join([]string{strings.TrimSpace(profile.BindingKey), strings.TrimSpace(profile.RecordID), strings.TrimSpace(profile.ObjectKey)}, "\x00")
}
