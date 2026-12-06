package scimhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSCIMListBoundsAreOneBasedAndBounded(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/scim/v2/Users?startIndex=3&count=5000", nil)
	startIndex, count, err := listBounds(request)
	if err != nil || startIndex != 3 || count != 1000 {
		t.Fatalf("start=%d count=%d err=%v", startIndex, count, err)
	}
	request = httptest.NewRequest(http.MethodGet, "/scim/v2/Users?startIndex=0", nil)
	if _, _, err := listBounds(request); err == nil {
		t.Fatal("zero startIndex was accepted")
	}
}
