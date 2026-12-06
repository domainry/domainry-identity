package service

import authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/entityid"
	authrepository "github.com/domainry/domainry-identity/internal/domain/auth/repository"
	identitymodel "github.com/domainry/domainry-identity/internal/domain/identity/model"
)

func (s *AuthDomainService) ExternalIdentityTenant(ctx context.Context, provider, subject string) (string, bool, error) {
	provider = normalizeProvider(provider)
	subject = strings.TrimSpace(subject)
	if provider == "" || subject == "" {
		return "", false, nil
	}
	repository, ok := s.identityStore.(authrepository.AuthExternalAccountTenantRepository)
	if !ok {
		return "", false, internalError("external identity tenant resolver unavailable", nil)
	}
	return repository.GlobalExternalAccountTenant(ctx, provider, subject)
}

func (s *AuthDomainService) ExternalLoginTenant(ctx context.Context, login string) (string, bool, error) {
	login = strings.TrimSpace(login)
	if login == "" {
		return "", false, nil
	}
	repository, ok := s.identityStore.(authrepository.AuthLoginTenantRepository)
	if !ok {
		return "", false, internalError("external login tenant resolver unavailable", nil)
	}
	return repository.GlobalLoginTenant(ctx, login)
}

func (s *AuthDomainService) ExternalLogin(ctx context.Context, tenantID string, assertion authmodel.AuthExternalIdentityAssertion, autoCreateUser bool) (authmodel.AuthSession, error) {
	return s.ExternalLoginWithPolicy(ctx, tenantID, assertion, authmodel.AuthExternalLoginPolicy{AutoCreateUsers: autoCreateUser})
}

func (s *AuthDomainService) ExternalLoginWithPolicy(ctx context.Context, tenantID string, assertion authmodel.AuthExternalIdentityAssertion, policy authmodel.AuthExternalLoginPolicy) (authmodel.AuthSession, error) {
	return s.ExternalLoginWithPolicyForApplication(ctx, tenantID, assertion, policy, s.audience)
}

func (s *AuthDomainService) ExternalLoginWithPolicyForApplication(ctx context.Context, tenantID string, assertion authmodel.AuthExternalIdentityAssertion, policy authmodel.AuthExternalLoginPolicy, applicationKey string) (authmodel.AuthSession, error) {
	return s.ExternalLoginWithPolicyForApplicationAndAuthentication(ctx, tenantID, assertion, policy, applicationKey, authmodel.AuthenticationContext{Methods: []string{"federated"}, AssuranceLevel: "urn:domainry:acr:1"})
}

func (s *AuthDomainService) ExternalLoginWithPolicyForApplicationAndAuthentication(ctx context.Context, tenantID string, assertion authmodel.AuthExternalIdentityAssertion, policy authmodel.AuthExternalLoginPolicy, applicationKey string, authentication authmodel.AuthenticationContext) (authmodel.AuthSession, error) {
	assertion.Provider = normalizeProvider(assertion.Provider)
	assertion.Subject = strings.TrimSpace(assertion.Subject)
	if assertion.Provider == "" || assertion.Subject == "" {
		return authmodel.AuthSession{}, forbidden("auth.external_account_unlinked")
	}
	if assertion.Provider == "wechat_mini_program" && assertion.ProviderSubjectVerified {
		authentication.AuthenticatedProvider = assertion.Provider
		authentication.ProviderSubject = assertion.Subject
		authentication.Methods = append(authentication.Methods, assertion.Provider)
	}
	account, ok, err := s.externalAccountByProviderSubject(ctx, tenantID, assertion.Provider, assertion.Subject)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	if ok {
		user, ok, err := s.identity.UserByID(ctx, account.UserID)
		if err != nil {
			return authmodel.AuthSession{}, err
		}
		if !ok || user.Status != identitymodel.IdentityStatusActive {
			return authmodel.AuthSession{}, forbidden("auth.user_disabled")
		}
		if err := s.ensureExternalDefaultRole(ctx, user.UserID, policy.DefaultRoleKey); err != nil {
			return authmodel.AuthSession{}, err
		}
		return s.issueSessionForAudienceWithAuthentication(ctx, tenantID, user, applicationKey, authentication)
	}
	if user, ok, err := s.externalLoginUserByVerifiedEmail(ctx, assertion); err != nil {
		return authmodel.AuthSession{}, err
	} else if ok {
		accountID, err := entityid.New("extacct")
		if err != nil {
			return authmodel.AuthSession{}, internalError("generate external account identifier", err)
		}
		account = identitymodel.IdentityExternalAccount{
			ExternalAccountID: accountID,
			UserID:            user.UserID,
			Provider:          assertion.Provider,
			ProviderSubject:   assertion.Subject,
			Email:             strings.TrimSpace(assertion.Email),
			Phone:             strings.TrimSpace(assertion.Phone),
			DisplayName:       strings.TrimSpace(assertion.DisplayName),
			AvatarURL:         strings.TrimSpace(assertion.AvatarURL),
			Metadata:          strings.TrimSpace(assertion.Metadata),
			LinkedAt:          time.Now().UTC().Format(time.RFC3339),
		}
		if err := s.identityStore.UpsertIdentityExternalAccount(ctx, tenantID, account); err != nil {
			return authmodel.AuthSession{}, err
		}
		if err := s.ensureExternalDefaultRole(ctx, user.UserID, policy.DefaultRoleKey); err != nil {
			return authmodel.AuthSession{}, err
		}
		return s.issueSessionForAudienceWithAuthentication(ctx, tenantID, user, applicationKey, authentication)
	}
	if !policy.AutoCreateUsers {
		return authmodel.AuthSession{}, forbidden("auth.external_account_unlinked")
	}
	user, err := s.createExternalIdentityUser(ctx, tenantID, assertion, policy)
	if err != nil {
		return authmodel.AuthSession{}, err
	}
	accountID, err := entityid.New("extacct")
	if err != nil {
		return authmodel.AuthSession{}, internalError("generate external account identifier", err)
	}
	account = identitymodel.IdentityExternalAccount{
		ExternalAccountID: accountID,
		UserID:            user.UserID,
		Provider:          assertion.Provider,
		ProviderSubject:   assertion.Subject,
		Email:             strings.TrimSpace(assertion.Email),
		Phone:             strings.TrimSpace(assertion.Phone),
		DisplayName:       strings.TrimSpace(assertion.DisplayName),
		AvatarURL:         strings.TrimSpace(assertion.AvatarURL),
		Metadata:          strings.TrimSpace(assertion.Metadata),
		LinkedAt:          time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.identityStore.UpsertIdentityExternalAccount(ctx, tenantID, account); err != nil {
		return authmodel.AuthSession{}, err
	}
	return s.issueSessionForAudienceWithAuthentication(ctx, tenantID, user, applicationKey, authentication)
}

func (s *AuthDomainService) externalLoginUserByVerifiedEmail(ctx context.Context, assertion authmodel.AuthExternalIdentityAssertion) (identitymodel.IdentityUser, bool, error) {
	email := strings.TrimSpace(assertion.Email)
	if email == "" && verifiedSubjectOnlyIdentity(assertion) {
		email = verifiedSubjectPlaceholderEmail(assertion.Provider, assertion.Subject)
	}
	if email == "" {
		return identitymodel.IdentityUser{}, false, nil
	}
	user, ok, err := s.identity.UserByLogin(ctx, email)
	if err != nil || !ok {
		return identitymodel.IdentityUser{}, ok, err
	}
	if user.Status != identitymodel.IdentityStatusActive {
		return identitymodel.IdentityUser{}, false, forbidden("auth.user_disabled")
	}
	return user, true, nil
}

func (s *AuthDomainService) ListExternalAccounts(ctx context.Context, tenantID, userID string) ([]identitymodel.IdentityExternalAccount, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, forbidden("auth.token_required")
	}
	return s.identityStore.ListIdentityExternalAccounts(ctx, tenantID, userID)
}

func (s *AuthDomainService) BindExternalAccount(ctx context.Context, tenantID, userID string, assertion authmodel.AuthExternalIdentityAssertion) (identitymodel.IdentityExternalAccount, error) {
	userID = strings.TrimSpace(userID)
	assertion.Provider = normalizeProvider(assertion.Provider)
	assertion.Subject = strings.TrimSpace(assertion.Subject)
	if userID == "" || assertion.Provider == "" || assertion.Subject == "" {
		return identitymodel.IdentityExternalAccount{}, badRequest("auth.external_account_invalid")
	}
	if _, ok, err := s.identity.UserByID(ctx, userID); err != nil {
		return identitymodel.IdentityExternalAccount{}, err
	} else if !ok {
		return identitymodel.IdentityExternalAccount{}, forbidden("auth.user_disabled")
	}
	if existing, ok, err := s.externalAccountByProviderSubject(ctx, tenantID, assertion.Provider, assertion.Subject); err != nil {
		return identitymodel.IdentityExternalAccount{}, err
	} else if ok {
		if existing.UserID != userID {
			return identitymodel.IdentityExternalAccount{}, forbidden("auth.external_account_already_bound")
		}
		return existing, nil
	}
	accountID, err := entityid.New("extacct")
	if err != nil {
		return identitymodel.IdentityExternalAccount{}, internalError("generate external account identifier", err)
	}
	account := identitymodel.IdentityExternalAccount{
		ExternalAccountID: accountID,
		UserID:            userID,
		Provider:          assertion.Provider,
		ProviderSubject:   assertion.Subject,
		Email:             strings.TrimSpace(assertion.Email),
		Phone:             strings.TrimSpace(assertion.Phone),
		DisplayName:       strings.TrimSpace(assertion.DisplayName),
		AvatarURL:         strings.TrimSpace(assertion.AvatarURL),
		Metadata:          strings.TrimSpace(assertion.Metadata),
		LinkedAt:          time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.identityStore.UpsertIdentityExternalAccount(ctx, tenantID, account); err != nil {
		return identitymodel.IdentityExternalAccount{}, err
	}
	return account, nil
}

func (s *AuthDomainService) BindVerifiedExternalAccount(ctx context.Context, tenantID, userID string, assertion authmodel.AuthExternalIdentityAssertion) (identitymodel.IdentityExternalAccount, error) {
	if !assertion.ProviderSubjectVerified {
		return identitymodel.IdentityExternalAccount{}, forbidden("auth.external_account_unverified")
	}
	user, ok, err := s.identity.UserByID(ctx, strings.TrimSpace(userID))
	if err != nil {
		return identitymodel.IdentityExternalAccount{}, err
	}
	if !ok || user.Status != identitymodel.IdentityStatusActive {
		return identitymodel.IdentityExternalAccount{}, forbidden("auth.user_disabled")
	}
	return s.BindExternalAccount(ctx, tenantID, userID, assertion)
}

// LinkedExternalIdentityUser is an internal trusted-provider lookup, not an HTTP
// enumeration API. It performs no email matching or provisioning.
func (s *AuthDomainService) LinkedExternalIdentityUser(ctx context.Context, tenantID, provider, subject string) (string, bool, error) {
	provider, subject = normalizeProvider(provider), strings.TrimSpace(subject)
	if provider == "" || subject == "" {
		return "", false, nil
	}
	accounts, err := s.identityStore.ListIdentityExternalAccounts(ctx, tenantID, "")
	if err != nil {
		return "", false, err
	}
	userID := ""
	for _, account := range accounts {
		if normalizeProvider(account.Provider) != provider || strings.TrimSpace(account.ProviderSubject) != subject {
			continue
		}
		if userID != "" && userID != account.UserID {
			return "", false, forbidden("auth.external_account_ambiguous")
		}
		userID = account.UserID
	}
	return userID, userID != "", nil
}

func (s *AuthDomainService) UnbindExternalAccount(ctx context.Context, tenantID, userID string, provider string, accountID string) error {
	userID = strings.TrimSpace(userID)
	provider = normalizeProvider(provider)
	accountID = strings.TrimSpace(accountID)
	if userID == "" || provider == "" || accountID == "" {
		return badRequest("auth.external_account_invalid")
	}
	accounts, err := s.identityStore.ListIdentityExternalAccounts(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	for _, account := range accounts {
		if account.ExternalAccountID == accountID && normalizeProvider(account.Provider) == provider {
			return s.identityStore.RemoveIdentityExternalAccount(ctx, tenantID, accountID)
		}
	}
	return forbidden("auth.external_account_not_found")
}

func (s *AuthDomainService) externalAccountByProviderSubject(ctx context.Context, tenantID, provider string, subject string) (identitymodel.IdentityExternalAccount, bool, error) {
	provider = normalizeProvider(provider)
	subject = strings.TrimSpace(subject)
	accounts, err := s.identityStore.ListIdentityExternalAccounts(ctx, tenantID, "")
	if err != nil {
		return identitymodel.IdentityExternalAccount{}, false, err
	}
	for _, account := range accounts {
		if normalizeProvider(account.Provider) == provider && strings.TrimSpace(account.ProviderSubject) == subject {
			return account, true, nil
		}
	}
	return identitymodel.IdentityExternalAccount{}, false, nil
}

func (s *AuthDomainService) createExternalIdentityUser(ctx context.Context, tenantID string, assertion authmodel.AuthExternalIdentityAssertion, policy authmodel.AuthExternalLoginPolicy) (identitymodel.IdentityUser, error) {
	email := strings.TrimSpace(assertion.Email)
	subjectOnlyIdentity := false
	if email == "" {
		if !verifiedSubjectOnlyIdentity(assertion) {
			return identitymodel.IdentityUser{}, badRequest("auth.external_email_required")
		}
		subjectOnlyIdentity = true
		email = verifiedSubjectPlaceholderEmail(assertion.Provider, assertion.Subject)
	}
	if !subjectOnlyIdentity {
		separator := strings.LastIndexByte(email, '@')
		if separator <= 0 || separator == len(email)-1 {
			return identitymodel.IdentityUser{}, badRequest("auth.external_email_invalid")
		}
		domain, err := authmodel.NormalizeAuthEnterpriseDomain(email[separator+1:])
		if err != nil {
			return identitymodel.IdentityUser{}, badRequest("auth.external_email_invalid")
		}
		repository, ok := s.identityStore.(authrepository.AuthEnterpriseDomainRepository)
		if !ok {
			return identitymodel.IdentityUser{}, internalError("enterprise domain repository unavailable", nil)
		}
		configured, err := repository.TenantEnterpriseDomainPolicyConfigured(ctx, tenantID)
		if err != nil {
			return identitymodel.IdentityUser{}, internalError("load enterprise domain admission policy", err)
		}
		if configured {
			verified, err := repository.TenantDomainVerified(ctx, tenantID, domain, time.Now().UTC())
			if err != nil {
				return identitymodel.IdentityUser{}, internalError("verify enterprise domain admission", err)
			}
			if !verified {
				return identitymodel.IdentityUser{}, forbidden("auth.external_domain_not_verified")
			}
		}
	}
	userID, err := entityid.New("user")
	if err != nil {
		return identitymodel.IdentityUser{}, internalError("generate identity user identifier", err)
	}
	name := strings.TrimSpace(assertion.DisplayName)
	if name == "" {
		name = email
	}
	user := identitymodel.IdentityUser{
		UserID: userID, Name: name, Email: email, Phone: strings.TrimSpace(assertion.Phone), Status: identitymodel.IdentityStatusActive,
	}
	if err := s.identity.UpsertUser(ctx, user); err != nil {
		return identitymodel.IdentityUser{}, err
	}
	role, ok, err := s.roleForExternalAssertion(ctx, assertion, policy)
	if err != nil {
		return identitymodel.IdentityUser{}, err
	}
	if ok {
		if err := s.identity.AssignUserRole(ctx, identitymodel.IdentityUserRoleAssignment{UserID: user.UserID, RoleID: role.RoleID}); err != nil {
			return identitymodel.IdentityUser{}, err
		}
	}
	return user, nil
}

func verifiedSubjectOnlyIdentity(assertion authmodel.AuthExternalIdentityAssertion) bool {
	provider := normalizeProvider(assertion.Provider)
	return assertion.ProviderSubjectVerified && (provider == "wechat_mini_program" || provider == "line") && strings.TrimSpace(assertion.Subject) != ""
}

func verifiedSubjectPlaceholderEmail(provider, subject string) string {
	provider = normalizeProvider(provider)
	digest := sha256.Sum256([]byte(provider + "\x00" + strings.TrimSpace(subject)))
	prefix := "line-liff"
	if provider == "wechat_mini_program" {
		prefix = "wechat-mini"
	}
	return fmt.Sprintf("%s-%x@external.invalid", prefix, digest[:16])
}

func (s *AuthDomainService) roleForExternalAssertion(ctx context.Context, assertion authmodel.AuthExternalIdentityAssertion, policy authmodel.AuthExternalLoginPolicy) (identitymodel.IdentityRole, bool, error) {
	roles, err := s.identity.ListRoles(ctx)
	if err != nil {
		return identitymodel.IdentityRole{}, false, err
	}
	byKey := map[string]identitymodel.IdentityRole{}
	for _, role := range roles {
		definition, published := s.identity.PublishedRoleDefinition(ctx, valueOrDefault(role.Key, role.RoleID))
		if !published || !externalAutoAssignableRole(definition) {
			continue
		}
		byKey[strings.ToLower(strings.TrimSpace(role.Key))] = role
		byKey[strings.ToLower(strings.TrimSpace(role.RoleID))] = role
	}
	for _, mapping := range policy.RoleMappings {
		role, ok := byKey[strings.ToLower(strings.TrimSpace(mapping.RoleKey))]
		if !ok {
			continue
		}
		if externalAssertionMappingMatches(assertion, mapping) {
			return role, true, nil
		}
	}
	if role, ok := byKey[strings.ToLower(strings.TrimSpace(policy.DefaultRoleKey))]; ok {
		return role, true, nil
	}
	return identitymodel.IdentityRole{}, false, nil
}

func externalAutoAssignableRole(role identitymodel.RoleSchema) bool {
	mode := role.AssignmentMode
	if mode == "" {
		mode = identitymodel.IdentityRoleAssignmentManual
	}
	audience := role.Audience
	if audience == "" {
		audience = identitymodel.IdentityRoleAudienceAny
	}
	risk := role.RiskLevel
	if risk == "" {
		risk = identitymodel.IdentityRoleRiskNormal
	}
	return mode == identitymodel.IdentityRoleAssignmentManual &&
		(audience == identitymodel.IdentityRoleAudienceAny || audience == identitymodel.IdentityRoleAudienceUser) &&
		risk == identitymodel.IdentityRoleRiskNormal
}

func (s *AuthDomainService) ensureExternalDefaultRole(ctx context.Context, userID, defaultRoleKey string) error {
	if strings.TrimSpace(defaultRoleKey) == "" {
		return nil
	}
	roles, err := s.identity.ActiveRolesForUser(ctx, userID)
	if err != nil || len(roles) > 0 {
		return err
	}
	role, ok, err := s.roleForExternalAssertion(ctx, authmodel.AuthExternalIdentityAssertion{}, authmodel.AuthExternalLoginPolicy{DefaultRoleKey: defaultRoleKey})
	if err != nil || !ok {
		return err
	}
	return s.identity.AssignUserRole(ctx, identitymodel.IdentityUserRoleAssignment{UserID: userID, RoleID: role.RoleID})
}

func externalAssertionMappingMatches(assertion authmodel.AuthExternalIdentityAssertion, mapping authmodel.AuthExternalRoleMapping) bool {
	claim := strings.ToLower(strings.TrimSpace(mapping.Claim))
	expected := strings.ToLower(strings.TrimSpace(mapping.Match))
	if claim == "" || expected == "" {
		return false
	}
	actual := strings.ToLower(normalizedAssertionClaim(assertion, claim))
	if claim == "email_domain" {
		email := strings.ToLower(strings.TrimSpace(assertion.Email))
		if at := strings.LastIndex(email, "@"); at >= 0 && at < len(email)-1 {
			actual = email[at+1:]
		}
	}
	return actual == expected
}

func normalizedAssertionClaim(assertion authmodel.AuthExternalIdentityAssertion, claim string) string {
	claim = strings.ToLower(strings.TrimSpace(claim))
	switch claim {
	case "provider":
		return normalizeProvider(assertion.Provider)
	case "subject", "provider_subject":
		return strings.TrimSpace(assertion.Subject)
	case "email":
		return strings.TrimSpace(assertion.Email)
	case "phone", "mobile":
		return strings.TrimSpace(assertion.Phone)
	case "display_name", "name":
		return strings.TrimSpace(assertion.DisplayName)
	}
	if assertion.Claims == nil {
		return ""
	}
	return strings.TrimSpace(assertion.Claims[claim])
}
