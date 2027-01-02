package identityprovider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

const providerResponseLimit = 2 << 20

var blockedProviderNetworkPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001:10::/28"),
}

func newProviderHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:                 nil,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		ExpectContinueTimeout: time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("provider endpoint address invalid: %w", err)
			}
			addresses, err := resolveProviderAddresses(ctx, host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, address := range addresses {
				connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(address.String(), port))
				if dialErr == nil {
					return connection, nil
				}
				lastErr = dialErr
			}
			return nil, fmt.Errorf("provider endpoint connection failed: %w", lastErr)
		},
	}
	return &http.Client{
		Transport: providerSafeTransport{next: transport},
		Timeout:   8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("provider endpoint redirects are not allowed")
		},
	}
}

type providerSafeTransport struct {
	next http.RoundTripper
}

type localProviderKey struct{}

// WithLocalProvider binds an in-process transport to one request and one
// reserved .test origin. Provider configuration alone cannot install it.
func WithLocalProvider(ctx context.Context, transport http.RoundTripper) context.Context {
	return context.WithValue(ctx, localProviderKey{}, transport)
}

func (t providerSafeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || request.URL.Scheme != "https" || request.URL.Host == "" || request.URL.User != nil {
		return nil, errors.New("provider endpoint must be an HTTPS URL without user information")
	}
	next := t.next
	if request.URL.Host == "provider.test" {
		if local, ok := request.Context().Value(localProviderKey{}).(http.RoundTripper); ok {
			next = local
		}
	}
	response, err := next.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	if response.ContentLength > providerResponseLimit {
		_ = response.Body.Close()
		return nil, errors.New("provider response exceeds size limit")
	}
	response.Body = &boundedProviderResponseBody{body: response.Body, remaining: providerResponseLimit}
	return response, nil
}

type boundedProviderResponseBody struct {
	body      io.ReadCloser
	remaining int64
}

func (b *boundedProviderResponseBody) Read(target []byte) (int, error) {
	if len(target) == 0 {
		return 0, nil
	}
	if b.remaining <= 0 {
		var probe [1]byte
		read, err := b.body.Read(probe[:])
		if read > 0 {
			return 0, errors.New("provider response exceeds size limit")
		}
		return 0, err
	}
	if int64(len(target)) > b.remaining {
		target = target[:b.remaining]
	}
	read, err := b.body.Read(target)
	b.remaining -= int64(read)
	return read, err
}

func (b *boundedProviderResponseBody) Close() error {
	return b.body.Close()
}

func resolveProviderAddresses(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil, errors.New("provider endpoint host is required")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		if unsafeProviderAddress(address) {
			return nil, errors.New("provider endpoint resolves to a restricted network")
		}
		return []netip.Addr{address}, nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("provider endpoint DNS lookup failed: %w", err)
	}
	resolved := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		address = address.Unmap()
		if unsafeProviderAddress(address) {
			return nil, errors.New("provider endpoint resolves to a restricted network")
		}
		resolved = append(resolved, address)
	}
	if len(resolved) == 0 {
		return nil, errors.New("provider endpoint DNS lookup returned no addresses")
	}
	return resolved, nil
}

func unsafeProviderAddress(address netip.Addr) bool {
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return true
	}
	for _, prefix := range blockedProviderNetworkPrefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
