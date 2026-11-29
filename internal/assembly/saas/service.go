// Package saas assembles the standalone Identity service.
package saas

import (
	"context"
	"net/http"
	"strings"

	auditmodule "github.com/domainry/domainry-audit/module"
	identitymonitoring "github.com/domainry/domainry-identity/internal/monitoring"
	"github.com/domainry/domainry-identity/internal/platform/config"
	saashttp "github.com/domainry/domainry-identity/internal/transport/http/saas"
	httpserver "github.com/domainry/domainry-identity/internal/transport/http/server"
	metadatamodule "github.com/domainry/domainry-metadata/module"
	monitoringsdk "github.com/domainry/domainry-monitoring-sdk"
	monitoringcontract "github.com/domainry/domainry-monitoring-sdk/contract"
	monitoringmodulehost "github.com/domainry/domainry-monitoring-sdk/modulehost"
	monitoringtargethttp "github.com/domainry/domainry-monitoring-sdk/targethttp"
)

type Service struct {
	server           *saashttp.Server
	monitoring       *identitymonitoring.Provider
	monitoringRoutes http.Handler
}

func Open(ctx context.Context, cfg config.Config) (*Service, error) {
	server, err := saashttp.New(ctx, cfg, httpserver.ServerAssemblyOptions{
		AuditFactory:    auditmodule.NewFactory(auditmodule.Options{}),
		MetadataFactory: metadatamodule.NewFactory(),
	})
	if err != nil {
		return nil, err
	}
	provider, err := identitymonitoring.NewProvider(server, "saas")
	if err != nil {
		_ = server.CloseContext(context.Background())
		return nil, err
	}
	service := &Service{server: server, monitoring: provider}
	if token := strings.TrimSpace(cfg.IdentityOperationsAccessToken); token != "" {
		host := identityMonitoringHost{
			identity: monitoringcontract.Identity{ServiceName: "domainry-identity", ServiceVersion: cfg.ServiceVersion},
			provider: provider,
		}
		target, targetErr := monitoringtargethttp.New(monitoringtargethttp.Config{
			Application: monitoringsdk.ApplicationRef{RuntimeID: "identity"}, Host: host, Token: token,
		})
		if targetErr != nil {
			_ = server.CloseContext(context.Background())
			return nil, targetErr
		}
		service.monitoringRoutes = target.Routes()
	}
	return service, nil
}

func (service *Service) DevelopmentRoutes() http.Handler {
	if service == nil {
		return nil
	}
	return service.withMonitoringRoutes(saashttp.DevelopmentRoutes(service.server))
}
func (service *Service) PublicRoutes() http.Handler { return saashttp.PublicRoutes(service.server) }
func (service *Service) ManagementRoutes() http.Handler {
	return saashttp.ManagementRoutes(service.server)
}
func (service *Service) OperationsRoutes() http.Handler {
	if service == nil {
		return nil
	}
	return service.withMonitoringRoutes(saashttp.OperationsRoutes(service.server))
}

func (service *Service) MetricsProvider() *identitymonitoring.Provider {
	if service == nil {
		return nil
	}
	return service.monitoring
}

func (service *Service) withMonitoringRoutes(next http.Handler) http.Handler {
	if service == nil || service.monitoringRoutes == nil {
		return next
	}
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case monitoringsdk.InternalDescriptorPath, monitoringsdk.InternalSnapshotPath:
			service.monitoringRoutes.ServeHTTP(response, request)
		default:
			next.ServeHTTP(response, request)
		}
	})
}

type identityMonitoringHost struct {
	identity monitoringcontract.Identity
	provider monitoringmodulehost.Provider
}

func (host identityMonitoringHost) Identity() monitoringcontract.Identity { return host.identity }
func (host identityMonitoringHost) Providers() []monitoringmodulehost.Provider {
	return []monitoringmodulehost.Provider{host.provider}
}

var _ monitoringmodulehost.Host = identityMonitoringHost{}

func (service *Service) Close(ctx context.Context) error {
	if service == nil || service.server == nil {
		return nil
	}
	return service.server.CloseContext(ctx)
}
