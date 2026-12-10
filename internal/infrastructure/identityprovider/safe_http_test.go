package identityprovider

import (
	"context"
	"net/http"
	"net/netip"
	"testing"
)

func TestProviderHTTPClientRejectsRestrictedEndpoints(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.169.254", "192.0.2.1", "::1", "fc00::1", "fe80::1"} {
		address := netip.MustParseAddr(value)
		if !unsafeProviderAddress(address) {
			t.Fatalf("restricted provider address accepted: %s", value)
		}
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newProviderHTTPClient().Do(request); err == nil {
		t.Fatal("plaintext provider endpoint accepted")
	}
	privateRequest, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://169.254.169.254/latest/meta-data", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newProviderHTTPClient().Do(privateRequest); err == nil {
		t.Fatal("cloud metadata endpoint accepted")
	}
}

func TestProviderHTTPClientAllowsPublicAddresses(t *testing.T) {
	for _, value := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if unsafeProviderAddress(netip.MustParseAddr(value)) {
			t.Fatalf("public provider address rejected: %s", value)
		}
	}
}
