package policy

import "testing"

func TestIdentityAnonymizedSubjectIsStableScopedAndNonIdentifying(t *testing.T) {
	first := IdentityAnonymizedSubject("tenant-a", "user-1")
	if first != IdentityAnonymizedSubject("tenant-a", "user-1") {
		t.Fatal("anonymization is not stable")
	}
	if first == IdentityAnonymizedSubject("tenant-b", "user-1") {
		t.Fatal("anonymization token crossed tenant")
	}
	if first.Name == "" || first.Email == "" || first.Token == "user-1" {
		t.Fatalf("invalid anonymization %#v", first)
	}
}
