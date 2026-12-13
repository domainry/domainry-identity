package identityprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/telemetry"
	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
	"golang.org/x/oauth2"
)

var callbackHTTPClient = telemetry.InstrumentHTTPClientWithOptions(newProviderHTTPClient(), "domainry.identity.provider", telemetry.HTTPClientInstrumentationOptions{DisableDiagnosticContent: true})

// ExchangeOIDCCallback performs the provider-specific token and user-info
// exchange without depending on HTTP transport request types.
func ExchangeOIDCCallback(ctx context.Context, provider, code string, config authmodel.AuthProviderConfig, challenge authmodel.AuthProviderChallenge) (authmodel.AuthExternalIdentityAssertion, error) {
	if strings.TrimSpace(code) == "" || strings.TrimSpace(challenge.State) == "" {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("provider callback code or state missing")
	}
	if isFeishu(provider) {
		if strings.TrimSpace(challenge.CodeVerifier) == "" {
			return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("feishu PKCE verifier is required")
		}
		token, err := exchangeFeishuToken(ctx, code, challenge.CodeVerifier, config)
		if err != nil {
			return authmodel.AuthExternalIdentityAssertion{}, err
		}
		assertion, err := fetchFeishuUserInfo(ctx, token, config)
		assertion.Provider = strings.ToLower(strings.TrimSpace(provider))
		assertion.ProviderSubjectVerified = err == nil && strings.TrimSpace(assertion.Subject) != ""
		return assertion, err
	}
	return exchangeStandardOIDC(ctx, provider, code, config, challenge)
}

func exchangeStandardOIDC(ctx context.Context, providerKey, code string, config authmodel.AuthProviderConfig, challenge authmodel.AuthProviderChallenge) (authmodel.AuthExternalIdentityAssertion, error) {
	issuer := strings.TrimSpace(config.Issuer)
	if issuer == "" || strings.TrimSpace(config.ClientID) == "" || strings.TrimSpace(config.RedirectURL) == "" || strings.TrimSpace(challenge.Nonce) == "" || strings.TrimSpace(challenge.CodeVerifier) == "" {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc issuer, client, redirect, nonce and PKCE verifier are required")
	}
	parsedIssuer, err := url.Parse(issuer)
	if err != nil || parsedIssuer.Scheme != "https" || parsedIssuer.Host == "" || parsedIssuer.User != nil || parsedIssuer.ForceQuery || parsedIssuer.RawQuery != "" || parsedIssuer.Fragment != "" {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc issuer must be a canonical HTTPS URL")
	}
	providerClient := *callbackHTTPClient
	transport := &oidcCallbackTransport{next: providerClient.Transport}
	if transport.next == nil {
		transport.next = http.DefaultTransport
	}
	providerClient.Transport = transport
	providerContext := oidc.ClientContext(telemetry.WithHTTPClientOperation(ctx, "identity.oidc.exchange"), &providerClient)
	discovered, err := oidc.NewProvider(providerContext, issuer)
	if err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, transport.callbackError()
	}
	endpoint := discovered.Endpoint()
	userInfoURL := discovered.UserInfoEndpoint()
	if config.AuthURL != "" && strings.TrimSpace(config.AuthURL) != endpoint.AuthURL ||
		config.TokenURL != "" && strings.TrimSpace(config.TokenURL) != endpoint.TokenURL ||
		config.UserInfoURL != "" && strings.TrimSpace(config.UserInfoURL) != userInfoURL {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc configured endpoints do not exactly match discovery")
	}
	oauthConfig := oauth2.Config{ClientID: strings.TrimSpace(config.ClientID), ClientSecret: config.ClientSecret, Endpoint: endpoint, RedirectURL: strings.TrimSpace(config.RedirectURL), Scopes: strings.Fields(config.Scope)}
	token, err := oauthConfig.Exchange(providerContext, strings.TrimSpace(code), oauth2.SetAuthURLParam("code_verifier", strings.TrimSpace(challenge.CodeVerifier)))
	if err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, transport.callbackError()
	}
	transport.unavailable.Store(false)
	rawIDToken, _ := token.Extra("id_token").(string)
	if strings.TrimSpace(rawIDToken) == "" {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc token response missing id_token")
	}
	verified, err := discovered.Verifier(&oidc.Config{ClientID: strings.TrimSpace(config.ClientID)}).Verify(providerContext, rawIDToken)
	if err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, transport.callbackError()
	}
	transport.unavailable.Store(false)
	var standard struct {
		Nonce           string `json:"nonce"`
		AuthorizedParty string `json:"azp"`
		IssuedAt        int64  `json:"iat"`
	}
	if err := verified.Claims(&standard); err != nil || standard.Nonce != challenge.Nonce || standard.IssuedAt > time.Now().Add(time.Minute).Unix() || (standard.AuthorizedParty != "" || len(verified.Audience) > 1) && standard.AuthorizedParty != config.ClientID {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc id_token claims invalid")
	}
	if verified.AccessTokenHash != "" && verified.VerifyAccessToken(token.AccessToken) != nil {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc access token binding invalid")
	}
	var raw map[string]any
	if err := verified.Claims(&raw); err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc id_token claim projection invalid")
	}
	claims := claimsFromMap(raw)
	email := verifiedOIDCEmail(raw)
	if userInfoURL != "" {
		userInfo, userInfoErr := discovered.UserInfo(providerContext, oauth2.StaticTokenSource(token))
		if userInfoErr != nil {
			return authmodel.AuthExternalIdentityAssertion{}, transport.callbackError()
		}
		if userInfo.Subject != verified.Subject {
			return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc userinfo subject mismatch")
		}
		var userInfoClaims map[string]any
		if err := userInfo.Claims(&userInfoClaims); err != nil {
			return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc userinfo claims invalid")
		}
		if email == "" {
			email = verifiedOIDCEmail(userInfoClaims)
		}
		for key, value := range claimsFromMap(userInfoClaims) {
			claims[key] = value
		}
	}
	for _, claim := range []string{"email", "mail", "emailaddress", "email_verified", "email_domain"} {
		delete(claims, claim)
	}
	if email != "" {
		claims["email"], claims["email_verified"] = email, "true"
	}
	claims["issuer"] = verified.Issuer
	return authmodel.AuthExternalIdentityAssertion{
		Provider: strings.ToLower(strings.TrimSpace(providerKey)), Subject: verified.Subject,
		Email: email, DisplayName: FirstNonEmptyClaim(claims, "name", "preferred_username", "email"),
		AvatarURL: FirstNonEmptyClaim(claims, "picture"), Claims: claims, Metadata: `{"source":"verified_oidc_id_token"}`,
		ProviderSubjectVerified: true,
	}, nil
}

// Some OIDC library errors lose their cause or include the remote response body.
// Keep the classification on this callback's transport, including asynchronous JWKS requests.
type oidcCallbackTransport struct {
	next        http.RoundTripper
	unavailable atomic.Bool
}

func (transport *oidcCallbackTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := transport.next.RoundTrip(request)
	if err != nil {
		if request.Context().Err() != context.Canceled {
			transport.unavailable.Store(true)
		}
		return nil, err
	}
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError {
		transport.unavailable.Store(true)
	}
	return response, nil
}

func (transport *oidcCallbackTransport) callbackError() error {
	if transport.unavailable.Load() {
		return apperror.New(apperror.KindUnavailable, "auth.provider_unavailable", nil, nil)
	}
	return apperror.New(apperror.KindForbidden, "auth.external_account_unlinked", nil, nil)
}

func verifiedOIDCEmail(claims map[string]any) string {
	email, hasEmail := claims["email"].(string)
	verified, _ := claims["email_verified"].(bool)
	if !hasEmail || !verified {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(email))
}

func isFeishu(provider string) bool {
	return strings.EqualFold(provider, "feishu") || strings.EqualFold(provider, "lark")
}

func exchangeGenericToken(ctx context.Context, code string, config authmodel.AuthProviderConfig) (string, map[string]string, error) {
	if config.TokenURL == "" {
		return "", nil, fmt.Errorf("oidc token_url missing")
	}
	values := url.Values{"grant_type": {"authorization_code"}, "client_id": {config.ClientID}, "client_secret": {config.ClientSecret}, "code": {strings.TrimSpace(code)}, "redirect_uri": {config.RedirectURL}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, config.TokenURL, strings.NewReader(values.Encode()))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	parsed, err := executeJSON(req, "oidc token")
	if err != nil {
		return "", nil, err
	}
	if providerError := FirstNonEmptyString(parsed, "error", "error_description"); providerError != "" {
		return "", nil, fmt.Errorf("oidc token error %s", providerError)
	}
	token := FirstNonEmptyString(parsed, "access_token", "token")
	if token == "" {
		return "", nil, fmt.Errorf("oidc token missing access_token")
	}
	return token, claimsFromMap(parsed), nil
}

func fetchGenericUserInfo(ctx context.Context, token, provider string, config authmodel.AuthProviderConfig, tokenClaims map[string]string) (authmodel.AuthExternalIdentityAssertion, error) {
	if config.UserInfoURL == "" {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("oidc userinfo_url missing")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, config.UserInfoURL, nil)
	if err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	parsed, err := executeJSON(req, "oidc userinfo")
	if err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, err
	}
	claims := claimsFromMap(parsed)
	for key, value := range tokenClaims {
		if claims[key] == "" && strings.TrimSpace(value) != "" {
			claims[key] = value
		}
	}
	if config.Issuer != "" {
		claims["issuer"] = config.Issuer
	}
	return authmodel.AuthExternalIdentityAssertion{Provider: strings.ToLower(strings.TrimSpace(provider)), Subject: FirstNonEmptyClaim(claims, "sub", "id", "user_id", "open_id", "union_id", "account_id", "login"), Email: FirstNonEmptyClaim(claims, "email", "mail", "emailaddress"), DisplayName: FirstNonEmptyClaim(claims, "name", "display_name", "displayname", "login", "preferred_username"), AvatarURL: FirstNonEmptyClaim(claims, "picture", "avatar_url", "avatar", "avatarUrl"), Claims: claims, Metadata: `{"source":"generic_oidc_userinfo"}`}, nil
}

func exchangeFeishuToken(ctx context.Context, code, codeVerifier string, config authmodel.AuthProviderConfig) (string, error) {
	if strings.TrimSpace(codeVerifier) == "" {
		return "", fmt.Errorf("feishu PKCE verifier is required")
	}
	payload, _ := json.Marshal(map[string]string{"grant_type": "authorization_code", "client_id": config.ClientID, "client_secret": config.ClientSecret, "code": strings.TrimSpace(code), "redirect_uri": config.RedirectURL, "code_verifier": codeVerifier})
	tokenURL := config.TokenURL
	if tokenURL == "" {
		tokenURL = "https://open.feishu.cn/open-apis/authen/v2/oauth/token"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	parsed, err := executeJSON(req, "feishu token")
	if err != nil {
		return "", err
	}
	if codeValue := stringFromAny(parsed["code"]); codeValue != "" && codeValue != "0" {
		return "", fmt.Errorf("feishu token code %s", codeValue)
	}
	data, _ := parsed["data"].(map[string]any)
	for _, key := range []string{"access_token", "user_access_token"} {
		if token := strings.TrimSpace(stringFromAny(data[key])); token != "" {
			return token, nil
		}
		if token := strings.TrimSpace(stringFromAny(parsed[key])); token != "" {
			return token, nil
		}
	}
	return "", fmt.Errorf("feishu token missing access_token")
}

func fetchFeishuUserInfo(ctx context.Context, token string, config authmodel.AuthProviderConfig) (authmodel.AuthExternalIdentityAssertion, error) {
	endpoint := config.UserInfoURL
	if endpoint == "" {
		endpoint = "https://open.feishu.cn/open-apis/authen/v1/user_info"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	parsed, err := executeJSON(req, "feishu user_info")
	if err != nil {
		return authmodel.AuthExternalIdentityAssertion{}, err
	}
	if codeValue := stringFromAny(parsed["code"]); codeValue != "" && codeValue != "0" {
		return authmodel.AuthExternalIdentityAssertion{}, fmt.Errorf("feishu user_info code %s", codeValue)
	}
	data, _ := parsed["data"].(map[string]any)
	if len(data) == 0 {
		data = parsed
	}
	claims := claimsFromMap(data)
	return authmodel.AuthExternalIdentityAssertion{Subject: FirstNonEmptyString(data, "union_id", "open_id", "user_id", "employee_id", "sub", "id"), Email: FirstNonEmptyString(data, "email", "enterprise_email"), DisplayName: FirstNonEmptyString(data, "name", "en_name", "display_name"), AvatarURL: FirstNonEmptyString(data, "avatar_url", "avatar_big", "avatar_middle", "avatar_thumb"), Claims: claims, Metadata: `{"source":"feishu_user_info"}`}, nil
}

func executeJSON(req *http.Request, label string) (map[string]any, error) {
	req = req.WithContext(telemetry.WithHTTPClientOperation(req.Context(), identityProviderHTTPOperation(label)))
	resp, err := callbackHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s status %d", label, resp.StatusCode)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var parsed map[string]any
	if err := decoder.Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

func identityProviderHTTPOperation(label string) string {
	switch label {
	case "oidc token":
		return "identity.oidc.token"
	case "oidc userinfo":
		return "identity.oidc.userinfo"
	case "feishu token":
		return "identity.feishu.token"
	case "feishu user_info":
		return "identity.feishu.userinfo"
	default:
		return "identity.provider.request"
	}
}

func claimsFromMap(values map[string]any) map[string]string {
	claims := map[string]string{}
	for key, value := range values {
		normalized := strings.ToLower(strings.TrimSpace(key))
		text := stringFromAny(value)
		if normalized != "" && text != "" {
			claims[normalized] = text
		}
	}
	if email := strings.ToLower(strings.TrimSpace(FirstNonEmptyClaim(claims, "email", "mail", "emailaddress"))); email != "" {
		if at := strings.LastIndex(email, "@"); at >= 0 && at < len(email)-1 {
			claims["email_domain"] = email[at+1:]
		}
	}
	return claims
}
