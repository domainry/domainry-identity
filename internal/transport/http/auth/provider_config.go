package auth

import authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/domainry/domainry-foundation/apperror"
	"github.com/domainry/domainry-foundation/requestcontext"
	"github.com/domainry/domainry-foundation/telemetry"
)

var (
	buildAuthProviderProbeRequest = func(method, url string, body io.Reader) (*http.Request, error) {
		return http.NewRequest(method, url, body)
	}
	executeAuthProviderProbeRequest = telemetry.InstrumentHTTPClientWithOptions(&http.Client{Timeout: 5 * time.Second}, "domainry.identity.provider_probe", telemetry.HTTPClientInstrumentationOptions{DisableDiagnosticContent: true}).Do
)

func (h *AuthHandler) authProviders(w http.ResponseWriter, r *http.Request) {
	// Browser discovery supplies a query parameter. The tenant-bound SDK
	// supplies both tenant headers. Never fall back to the host's default.
	var requested string
	for _, values := range [][]string{r.URL.Query()["tenant_id"], r.Header.Values("X-Tenant-ID"), r.Header.Values("X-Domainry-Tenant-ID")} {
		for _, value := range values {
			value = strings.TrimSpace(value)
			if requested != "" && value != "" && value != requested {
				h.writeError(w, r, http.StatusForbidden, "auth.tenant_mismatch")
				return
			}
			if value != "" {
				requested = value
			}
		}
	}
	tenantID, ok := h.requireTenant(w, r, requested)
	if !ok {
		return
	}
	values, err := h.providerConfiguration.ListPublic(requestcontext.WithTenantID(r.Context(), tenantID))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, values)
}

func (h *AuthHandler) authProviderManagementList(w http.ResponseWriter, r *http.Request) {
	values, err := h.providerConfiguration.ListManagement(r.Context(), h.principal(r))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, values)
}

func (h *AuthHandler) authProviderSetupCheck(w http.ResponseWriter, r *http.Request) {
	provider := strings.TrimSpace(r.PathValue("provider"))
	principal := h.principal(r)
	ctx := requestcontext.WithTenantID(r.Context(), principal.TenantID)
	config, ok, err := h.providerConfiguration.ResolveFind(ctx, provider)
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	if !ok {
		h.writeError(w, r, http.StatusNotFound, "auth.provider_unknown")
		return
	}
	h.writeJSON(w, http.StatusOK, h.authProviderSetupResult(r.Context(), config))
}

func (h *AuthHandler) authProviderSetupSave(w http.ResponseWriter, r *http.Request) {
	provider := strings.TrimSpace(r.PathValue("provider"))
	var req authmodel.AuthProviderCredentialUpsertRequest
	if !h.decodeJSON(w, r, &req) {
		return
	}
	nextConfig, replayed, err := h.providerConfiguration.SaveSetup(r.Context(), provider, r.Header.Get("Idempotency-Key"), req, h.principal(r))
	if err != nil {
		h.writeServiceError(w, r, err)
		return
	}
	if replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"provider":    nextConfig.SafeMap(),
		"setup_check": h.authProviderSetupResult(r.Context(), nextConfig),
		"effective":   true,
	})
}

func (h *AuthHandler) authProviderSetupResult(ctx context.Context, config authmodel.AuthProviderConfig) map[string]any {
	raw := config.Map()
	providerType, enabled := config.Type, config.Enabled
	result := map[string]any{
		"provider":                 config.Key,
		"label":                    config.Label,
		"type":                     providerType,
		"enabled":                  enabled,
		"client_id":                config.ClientID,
		"client_secret_configured": config.ClientSecretConfigured,
		"auto_create_users":        config.AutoCreateUsers,
		"default_role_key":         config.DefaultRoleKey,
		"configured_from":          config.ConfiguredFrom,
		"updated_at":               config.UpdatedAt,
		"checks":                   authProviderSetupChecks(raw),
		"can_auto_fetch":           false,
		"next_steps":               authProviderSetupNextSteps(raw),
	}
	if providerType == "oidc" {
		result["redirect_url"] = config.RedirectURL
		result["scope"] = config.Scope
	}
	if providerType == "ldap" {
		result["ldap_url"] = config.LDAPURL
		result["ldap_start_tls"] = config.LDAPStartTLS
		result["ldap_bind_dn"] = config.LDAPBindDN
		result["ldap_bind_password_configured"] = config.ClientSecretConfigured
		result["ldap_users_dn"] = config.LDAPUsersDN
		result["ldap_user_search_filter"] = config.LDAPUserSearchFilter
		result["ldap_username_attribute"] = config.LDAPUsernameAttribute
		result["ldap_uuid_attribute"] = config.LDAPUUIDAttribute
		result["ldap_email_attribute"] = config.LDAPEmailAttribute
		result["ldap_first_name_attribute"] = config.LDAPFirstNameAttribute
		result["ldap_last_name_attribute"] = config.LDAPLastNameAttribute
		result["ldap_ca_certificate_configured"] = config.VerificationKeyConfigured
	}
	if !enabled {
		result["status"] = "blocked_missing_configuration"
		return result
	}
	switch strings.ToLower(config.Key) {
	case "feishu", "lark":
		result["can_auto_fetch"] = true
		result["remote_check"] = h.checkFeishuProviderConfig(raw)
	default:
		if strings.EqualFold(config.Type, "ldap") {
			if h.providerPassword == nil {
				result["status"] = "provider_adapter_unavailable"
				result["remote_check"] = map[string]any{"status": "failed", "reason": "provider_adapter_unavailable"}
				return result
			}
			if err := h.providerPassword.Probe(ctx, config); err != nil {
				result["status"] = "remote_check_failed"
				result["remote_check"] = map[string]any{"status": "failed", "reason": "directory_probe_failed"}
				return result
			}
			result["status"] = "configured"
			result["remote_check"] = map[string]any{"status": "ok", "can_login": true}
			return result
		}
		result["status"] = "configured_manual_provider_review_required"
		result["remote_check"] = map[string]any{
			"status": "not_implemented_for_provider",
			"reason": "provider_specific_metadata_probe_not_bound_yet",
		}
	}
	return result
}

func (h *AuthHandler) enabledAuthProvider(ctx context.Context, provider string) (authmodel.AuthProviderConfig, bool) {
	config, found, _ := h.providerConfiguration.ResolveEnabled(ctx, provider)
	return config, found
}

func (h *AuthHandler) authProviderConfig(ctx context.Context, provider string) (authmodel.AuthProviderConfig, bool) {
	config, found, _ := h.providerConfiguration.ResolveFind(ctx, provider)
	return config, found
}

func (h *AuthHandler) externalLoginPolicy(ctx context.Context, config authmodel.AuthProviderConfig) authmodel.AuthExternalLoginPolicy {
	return h.providerConfiguration.AuthExternalLoginPolicy(ctx, config)
}

func authProviderSetupChecks(config map[string]any) []map[string]any {
	providerType := stringFromProviderConfig(config, "type")
	switch providerType {
	case "ldap":
		return []map[string]any{
			{"key": "ldap_url", "ok": stringFromProviderConfig(config, "ldap_url") != "", "label": "LDAP URL"},
			{"key": "ldap_bind_dn", "ok": stringFromProviderConfig(config, "ldap_bind_dn") != "", "label": "Bind DN"},
			{"key": "ldap_bind_password", "ok": boolFromProviderConfig(config, "client_secret_configured"), "label": "Bind password"},
			{"key": "ldap_users_dn", "ok": stringFromProviderConfig(config, "ldap_users_dn") != "", "label": "Users DN"},
			{"key": "ldap_user_search_filter", "ok": stringFromProviderConfig(config, "ldap_user_search_filter") != "", "label": "User search filter"},
			{"key": "ldap_username_attribute", "ok": stringFromProviderConfig(config, "ldap_username_attribute") != "", "label": "Username attribute"},
			{"key": "ldap_uuid_attribute", "ok": stringFromProviderConfig(config, "ldap_uuid_attribute") != "", "label": "UUID attribute"},
			{"key": "ldap_email_attribute", "ok": stringFromProviderConfig(config, "ldap_email_attribute") != "", "label": "Email attribute"},
		}
	case "otp":
		return []map[string]any{
			{"key": "provider", "ok": stringFromProviderConfig(config, "otp_provider") != "", "label": "OTP provider"},
			{"key": "connection_key", "ok": stringFromProviderConfig(config, "connection_key") != "", "label": "Integration connection"},
		}
	case "code_exchange", "wechat_mini_program":
		checks := []map[string]any{
			{"key": "client_id", "ok": stringFromProviderConfig(config, "client_id") != "", "label": "App ID"},
			{"key": "client_secret", "ok": boolFromProviderConfig(config, "client_secret_configured"), "label": "App Secret"},
		}
		if strings.EqualFold(stringFromProviderConfig(config, "adapter"), "line_liff") {
			return checks[:1]
		}
		if strings.EqualFold(stringFromProviderConfig(config, "adapter"), "alipay_mini_program") {
			checks[1]["label"] = "Application private key"
			checks = append(checks, map[string]any{"key": "verification_key", "ok": boolFromProviderConfig(config, "verification_key_configured"), "label": "Alipay public key"})
		}
		return checks
	default:
		return []map[string]any{
			{"key": "client_id", "ok": stringFromProviderConfig(config, "client_id") != "", "label": "Client ID / App ID"},
			{"key": "client_secret", "ok": boolFromProviderConfig(config, "client_secret_configured"), "label": "Client Secret / App Secret"},
			{"key": "redirect_url", "ok": stringFromProviderConfig(config, "redirect_url") != "", "label": "Redirect URL"},
		}
	}
}

func authProviderSetupNextSteps(config map[string]any) []string {
	steps := []string{}
	for _, check := range authProviderSetupChecks(config) {
		ok, _ := check["ok"].(bool)
		if ok {
			continue
		}
		steps = append(steps, "configure_"+stringFromAny(check["key"]))
	}
	if len(steps) == 0 {
		steps = append(steps, "run_provider_remote_check")
	}
	return steps
}

func (h *AuthHandler) checkFeishuProviderConfig(config map[string]any) map[string]any {
	appID := stringFromProviderConfig(config, "client_id")
	appSecret := stringFromProviderConfig(config, "client_secret")
	if strings.HasPrefix(appID, "mock") || strings.HasPrefix(appSecret, "mock") {
		return map[string]any{
			"status":    "ok",
			"mode":      "mock",
			"app_id":    appID,
			"can_login": true,
			"checks": []map[string]any{
				{"key": "app_token", "ok": true, "label": "Feishu app_access_token"},
				{"key": "redirect_url", "ok": stringFromProviderConfig(config, "redirect_url") != "", "label": "Redirect URL configured locally"},
			},
		}
	}
	payload, _ := json.Marshal(map[string]string{"app_id": appID, "app_secret": appSecret})
	probeURL := "https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal"
	if strings.EqualFold(stringFromProviderConfig(config, "key"), "lark") {
		probeURL = "https://open.larksuite.com/open-apis/auth/v3/app_access_token/internal"
	}
	req, err := buildAuthProviderProbeRequest(http.MethodPost, probeURL, bytes.NewReader(payload))
	if err != nil {
		return map[string]any{"status": "failed", "reason": "build_request_failed"}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req = req.WithContext(telemetry.WithHTTPClientOperation(req.Context(), "identity.feishu.configuration_probe"))
	resp, err := executeAuthProviderProbeRequest(req)
	if err != nil {
		return map[string]any{"status": "failed", "reason": "request_failed", "error_code": apperror.CodeOf(err)}
	}
	defer resp.Body.Close()
	var parsed struct {
		Code           int    `json:"code"`
		Msg            string `json:"msg"`
		AppAccessToken string `json:"app_access_token"`
		Expire         int    `json:"expire"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return map[string]any{"status": "failed", "reason": "decode_failed", "http_status": resp.StatusCode}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || parsed.Code != 0 || strings.TrimSpace(parsed.AppAccessToken) == "" {
		return map[string]any{"status": "failed", "reason": "provider_rejected_credentials", "http_status": resp.StatusCode, "provider_code": parsed.Code, "provider_message": parsed.Msg}
	}
	return map[string]any{
		"status":               "ok",
		"mode":                 "live",
		"app_id":               appID,
		"app_token_expires_in": parsed.Expire,
		"can_login":            true,
		"checks": []map[string]any{
			{"key": "app_token", "ok": true, "label": "Feishu app_access_token"},
			{"key": "redirect_url", "ok": stringFromProviderConfig(config, "redirect_url") != "", "label": "Redirect URL configured locally"},
		},
	}
}

func stringFromProviderConfig(config map[string]any, key string) string {
	value, _ := config[key].(string)
	return strings.TrimSpace(value)
}

func boolFromProviderConfig(config map[string]any, key string) bool {
	value, _ := config[key].(bool)
	return value
}

func stringFromAny(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case json.Number:
		return strings.TrimSpace(typed.String())
	case float64:
		if typed == float64(int64(typed)) {
			return fmt.Sprintf("%d", int64(typed))
		}
		return strings.TrimSpace(fmt.Sprintf("%v", typed))
	case bool:
		if typed {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}
