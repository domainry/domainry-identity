package authmodel

import (
	"errors"
	"net"
	"strings"

	"golang.org/x/net/idna"
)

const (
	AuthEnterpriseDomainPending  = "pending"
	AuthEnterpriseDomainVerified = "verified"
	AuthEnterpriseDomainExpired  = "expired"
)

type AuthEnterpriseDomain struct {
	DomainID           string `json:"domain_id"`
	TenantID           string `json:"-"`
	Domain             string `json:"domain"`
	Status             string `json:"status"`
	DNSRecordName      string `json:"dns_record_name"`
	DNSRecordValue     string `json:"dns_record_value"`
	ChallengeExpiresAt string `json:"challenge_expires_at,omitempty"`
	VerifiedAt         string `json:"verified_at,omitempty"`
	VerifiedUntil      string `json:"verified_until,omitempty"`
	Revision           int64  `json:"revision"`
	CreatedBy          string `json:"created_by,omitempty"`
	UpdatedBy          string `json:"updated_by,omitempty"`
	CreatedAt          string `json:"created_at"`
	UpdatedAt          string `json:"updated_at"`
}

type AuthEnterpriseDomainCreate struct {
	Domain string `json:"domain"`
}

type AuthEnterpriseDomainVerification struct {
	Snapshot         AuthEnterpriseDomain
	ExpectedRevision int64
}

func NormalizeAuthEnterpriseDomain(value string) (string, error) {
	value = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
	if value == "" || strings.HasPrefix(value, "*.") || strings.ContainsAny(value, "/@:*[]") {
		return "", errors.New("invalid enterprise domain")
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", errors.New("invalid enterprise domain")
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > 253 || !strings.Contains(ascii, ".") || net.ParseIP(ascii) != nil {
		return "", errors.New("invalid enterprise domain")
	}
	for _, label := range strings.Split(ascii, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid enterprise domain")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return "", errors.New("invalid enterprise domain")
			}
		}
	}
	return ascii, nil
}
