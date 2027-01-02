package module_test

import (
	"net/http"
	"net/http/httptest"

	auditmodule "github.com/domainry/domainry-audit/module"
	"github.com/domainry/domainry-identity/internal/infrastructure/identityprovider"
	identitymodule "github.com/domainry/domainry-identity/module"
	metadatamodule "github.com/domainry/domainry-metadata/module"
)

type localProvider struct{ http.Handler }

func (p localProvider) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		defer request.Body.Close()
	}
	response := httptest.NewRecorder()
	p.ServeHTTP(response, request)
	return response.Result(), nil
}

func (p localProvider) bind(request *http.Request) *http.Request {
	return request.WithContext(identityprovider.WithLocalProvider(request.Context(), p))
}

func testIdentityFactory(options identitymodule.Options) *identitymodule.Factory {
	options.AuditFactory = auditmodule.NewFactory(auditmodule.Options{})
	options.MetadataFactory = metadatamodule.NewFactory()
	return identitymodule.NewFactory(options)
}
