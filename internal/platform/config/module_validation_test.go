package config

import (
	"strings"
	"testing"
)

func TestProductionModuleValidationLeavesHTTPToHost(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("AUTH_JWT_SECRET", "module-jwt-secret")
	t.Setenv("AUTH_JWT_ACTIVE_KID", "module-jwt-v1")
	t.Setenv("AUTH_DEFAULT_PASSWORD", "ModulePassword!123")
	t.Setenv("AUTH_INITIAL_CREDENTIAL_ROTATION_REQUIRED", "true")
	t.Setenv("IDENTITY_DATA_SECRET_KEY", "module-data-secret")
	t.Setenv("IDENTITY_DATA_ACTIVE_KEY_ID", "module-data-v1")
	t.Setenv("IDENTITY_OPERATIONS_ACCESS_TOKEN", "module-operations-token")

	cfg := FromEnv()
	cfg.Port = ""
	cfg.HTTPPublicAddr = ""
	cfg.HTTPManagementAddr = ""
	cfg.HTTPOpsAddr = ""
	cfg.CORSAllowedOrigins = []string{"*"}
	cfg.HTTPPublicMaxJSONBodyBytes = 0
	cfg.HTTPManagementMaxJSONBodyBytes = 0
	cfg.HTTPOpsMaxJSONBodyBytes = 0
	cfg.HTTPPublicRequestTimeout = 0
	cfg.HTTPManagementRequestTimeout = 0
	cfg.HTTPOpsRequestTimeout = 0
	cfg.HTTPPublicRateLimitPerMinute = 0
	cfg.HTTPManagementRateLimitPerMinute = 0
	cfg.HTTPOpsRateLimitPerMinute = 0

	if err := cfg.ValidateModule(); err != nil {
		t.Fatalf("module validation rejected host-owned HTTP configuration: %v", err)
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("standalone validation accepted missing HTTP configuration")
	}

	cfg.AuthJWTSecret = DevJWTSecret
	if err := cfg.ValidateModule(); err == nil || !strings.Contains(err.Error(), "AUTH_JWT_SECRET") {
		t.Fatalf("module validation skipped production application security: %v", err)
	}
}
