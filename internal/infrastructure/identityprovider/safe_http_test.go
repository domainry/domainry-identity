package identityprovider

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
)

func TestLocalProviderIsBoundToRequestAndReservedOrigin(t *testing.T) {
	network, local := errors.New("network"), errors.New("local")
	transport := providerSafeTransport{next: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, network
	})}
	ctx := WithLocalProvider(t.Context(), roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, local
	}))
	for _, check := range []struct {
		ctx  context.Context
		url  string
		want error
	}{
		{ctx, "https://provider.test/token", local},
		{t.Context(), "https://provider.test/token", network},
		{ctx, "https://provider.test.example/token", network},
		{ctx, "https://provider.test:8443/token", network},
	} {
		request, err := http.NewRequestWithContext(check.ctx, http.MethodGet, check.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transport.RoundTrip(request); !errors.Is(err, check.want) {
			t.Fatalf("%s routed to %v, want %v", check.url, err, check.want)
		}
	}
}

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
