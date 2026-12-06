package service

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	authmodel "github.com/domainry/domainry-identity/internal/domain/auth/model"
)

func TestTenantTokenIssuanceRequiresTenant(t *testing.T) {
	auth, _, _ := newFaultAuthDomainService()
	token := mustSignClaims(t, auth, authmodel.AuthClaims{Subject: "user", TenantID: "tenant-primary", SessionID: "session", ActiveRole: "sales", ExpiresAt: time.Now().Add(time.Hour).Unix()})
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["tenant_id"] != "tenant-primary" {
		t.Fatalf("new token tenant_id=%v", claims["tenant_id"])
	}
	if _, found := claims["workspace_id"]; found {
		t.Fatal("new token exposed workspace_id as an isolation boundary")
	}
	if _, err := auth.VerifySignedAccessToken(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, tenant string
		allowed      bool
	}{
		{"valid tenant", "tenant-primary", true},
		{"missing tenant", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims["tenant_id"] = tc.tenant
			payload, _ := json.Marshal(claims)
			signed := parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload)
			token := signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(auth.activePrivateKey, []byte(signed)))
			_, err := auth.VerifySignedAccessToken(t.Context(), token)
			if (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v error=%v", tc.allowed, err)
			}
		})
	}
	delete(claims, "tenant_id")
	claims["workspace_id"] = "tenant-primary"
	payload, _ := json.Marshal(claims)
	signed := parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload)
	legacyToken := signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(auth.activePrivateKey, []byte(signed)))
	if _, err := auth.VerifySignedAccessToken(t.Context(), legacyToken); err == nil {
		t.Fatal("workspace_id was accepted as a Tenant claim")
	}
}
