package identityprovider

import (
	"net/http"
	"os"
	"testing"
)

func TestMain(run *testing.M) {
	callbackHTTPClient = &http.Client{
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	os.Exit(run.Run())
}
