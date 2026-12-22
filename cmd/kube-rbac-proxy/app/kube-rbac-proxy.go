/*
Copyright 2022 the kube-rbac-proxy maintainers. All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ghodss/yaml"
	"github.com/oklog/run"
	"github.com/spf13/cobra"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"k8s.io/apiserver/pkg/authentication/authenticator"
	authorizationauthorizer "k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/authorization/union"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	certutil "k8s.io/client-go/util/cert"
	k8sapiflag "k8s.io/component-base/cli/flag"
	"k8s.io/component-base/cli/globalflag"
	"k8s.io/component-base/logs"
	"k8s.io/component-base/term"
	"k8s.io/component-base/version"
	"k8s.io/component-base/version/verflag"
	"k8s.io/klog/v2"

	"github.com/brancz/kube-rbac-proxy/cmd/kube-rbac-proxy/app/options"
	"github.com/brancz/kube-rbac-proxy/pkg/audit"
	"github.com/brancz/kube-rbac-proxy/pkg/authn"
	"github.com/brancz/kube-rbac-proxy/pkg/authz"
	"github.com/brancz/kube-rbac-proxy/pkg/filters"
	"github.com/brancz/kube-rbac-proxy/pkg/proxy"
	rbac_proxy_tls "github.com/brancz/kube-rbac-proxy/pkg/tls"
)

const auditShutdownTimeout = 5 * time.Second

// maxUploadBufferPerConnection caps the total HTTP/2 connection-level
// receive window per connection across all streams. Without this cap,
// --http2-max-size x --http2-max-concurrent-streams (default 256 KiB x 100
// = 25.6 MiB) is committed per connection, and an unauthenticated client
// can open many connections to commit unbounded aggregate memory.
const maxUploadBufferPerConnection = 4 << 20

func NewKubeRBACProxyCommand() *cobra.Command {
	o := options.NewProxyRunOptions()
	cmd := &cobra.Command{
		Use: "kube-rbac-proxy",
		Long: `The kube-rbac-proxy is a small HTTP proxy for a single upstream
that can perform RBAC authorization against the Kubernetes API using SubjectAccessReview.`,

		// stop printing usage when the command errors
		SilenceUsage: true,
		PersistentPreRunE: func(*cobra.Command, []string) error {
			klog.SetLogFilter(&SanitizingFilter{})

			// silence client-go warnings.
			// kube-apiserver loopback clients should not log self-issued warnings.
			rest.SetDefaultWarningHandler(rest.NoWarnings{})
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			verflag.PrintAndExitIfRequested()

			fs := cmd.Flags()

			k8sapiflag.PrintFlags(fs)

			if err := o.Validate(); err != nil {
				return err
			}

			// set default options
			completedOptions, err := Complete(o)
			if err != nil {
				return err
			}

			return Run(completedOptions)
		},
		Args: func(cmd *cobra.Command, args []string) error {
			for _, arg := range args {
				if len(arg) > 0 {
					return fmt.Errorf("%q does not take any arguments, got %q", cmd.CommandPath(), args)
				}
			}
			return nil
		},
	}

	fs := cmd.Flags()
	namedFlagSets := o.Flags()
	verflag.AddFlags(namedFlagSets.FlagSet("global"))
	globalflag.AddGlobalFlags(namedFlagSets.FlagSet("global"), cmd.Name(), logs.SkipLoggingConfigurationFlags())
	for _, f := range namedFlagSets.FlagSets {
		fs.AddFlagSet(f)
	}

	cols, _, _ := term.TerminalSize(cmd.OutOrStdout())
	k8sapiflag.SetUsageAndHelpFunc(cmd, namedFlagSets, cols)

	return cmd
}

type configfile struct {
	AuthorizationConfig *authz.Config `json:"authorization,omitempty"`
}

type completedProxyRunOptions struct {
	insecureListenAddress string // DEPRECATED
	secureListenAddress   string
	proxyEndpointsPort    int

	upstreamURL      *url.URL
	upstreamTimeout  time.Duration
	upstreamForceH2C bool
	upstreamCABundle *x509.CertPool

	readHeaderTimeout time.Duration
	idleTimeout       time.Duration

	http2Options *http2.Server

	auth        *proxy.Config
	authTimeout time.Duration
	tls         *options.TLSConfig

	kubeClient *kubernetes.Clientset

	allowPaths  []string
	ignorePaths []string

	auditLogProfile audit.Profile
	auditOptions    audit.Options
}

func Complete(o *options.ProxyRunOptions) (*completedProxyRunOptions, error) {
	var err error
	completed := &completedProxyRunOptions{
		insecureListenAddress: o.InsecureListenAddress,
		secureListenAddress:   o.SecureListenAddress,
		proxyEndpointsPort:    o.ProxyEndpointsPort,
		upstreamTimeout:       o.UpstreamTimeout,
		upstreamForceH2C:      o.UpstreamForceH2C,
		readHeaderTimeout:     o.ReadHeaderTimeout,
		idleTimeout:           o.IdleTimeout,

		allowPaths:  o.AllowPaths,
		ignorePaths: o.IgnorePaths,
	}

	completed.upstreamURL, err = url.Parse(o.Upstream)
	if err != nil {
		return nil, fmt.Errorf("failed to parse upstream URL: %w", err)
	}

	if upstreamCAPath := o.UpstreamCAFile; len(upstreamCAPath) > 0 {
		upstreamCAPEM, err := os.ReadFile(upstreamCAPath)
		if err != nil {
			return nil, err
		}

		upstreamCACertPool := x509.NewCertPool()
		if ok := upstreamCACertPool.AppendCertsFromPEM(upstreamCAPEM); !ok {
			return nil, errors.New("error parsing upstream CA certificate")
		}
		completed.upstreamCABundle = upstreamCACertPool
	}

	completed.auth = o.Auth
	completed.authTimeout = o.AuthTimeout
	completed.tls = o.TLS

	if completed.auth == nil {
		return nil, errors.New("authentication/authorization configuration is nil")
	}

	if configFileName := o.ConfigFileName; len(configFileName) > 0 {
		completed.auth.Authorization, err = parseAuthorizationConfigFile(configFileName)
		if err != nil {
			return nil, fmt.Errorf("failed to read the config file: %w", err)
		}
	}

	if completed.auth.Authorization == nil {
		return nil, errors.New("authorization configuration is nil; ensure --config-file does not set authorization to null and that defaults are intact")
	}

	completed.auth.Authorization.PrepareEndpoints()

	completed.auditLogProfile = o.AuditLogProfile
	completed.auditOptions = audit.Options{
		Resource: audit.ResourceMetadata{
			Name:      o.AuditResourceName,
			Namespace: o.AuditResourceNamespace,
			Type:      o.AuditResourceType,
		},
		AuthorizationResource: audit.StaticResourceMetadata(completed.auth.Authorization.ResourceAttributes),
		AIProvider:            o.AuditAIProvider,
		UseForwardedFor:       o.AuditUseForwardedFor,
		UpstreamURL:           completed.upstreamURL,
		ProductVersion:        version.Get().GitVersion,
	}

	kubeconfig, err := initKubeConfig(o.KubeconfigLocation)
	if err != nil {
		return nil, fmt.Errorf("failed to load kubeconfig: %w", err)
	}

	if o.QPS > 0 {
		kubeconfig.QPS = o.QPS
	}
	if o.Burst > 0 {
		kubeconfig.Burst = o.Burst
	}

	completed.kubeClient, err = kubernetes.NewForConfig(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("failed to instantiate Kubernetes client: %w", err)
	}

	// --idle-timeout <= 0 means disabled. A negative sentinel is used
	// instead of zero because http2.ConfigureServer replaces a zero
	// HTTP/2 IdleTimeout with the HTTP/1 server's IdleTimeout (falling
	// back to its ReadTimeout), which would silently re-enable a bound
	// the caller explicitly opted out of.
	idleTimeout := o.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = -1
	}
	completed.http2Options = &http2.Server{
		IdleTimeout:                  idleTimeout,
		MaxConcurrentStreams:         o.HTTP2MaxConcurrentStreams,
		MaxReadFrameSize:             o.HTTP2MaxSize,
		MaxUploadBufferPerStream:     int32(o.HTTP2MaxSize),
		MaxUploadBufferPerConnection: int32(o.HTTP2MaxSize) * int32(o.HTTP2MaxConcurrentStreams),
	}
	// Cap the per-connection upload buffer to 4 MiB so unauthenticated
	// clients cannot commit 25.6 MiB (256 KiB x 100 streams) of memory
	// per connection before authentication runs. Individual stream
	// buffers remain at --http2-max-size.
	if completed.http2Options.MaxUploadBufferPerConnection > maxUploadBufferPerConnection {
		completed.http2Options.MaxUploadBufferPerConnection = maxUploadBufferPerConnection
	}

	// HTTP/2 health check: bounds slow-client stalls (including the request
	// header phase, which no other timeout covers) by closing connections on
	// which no frame arrives for ReadIdleTimeout and a PING goes unanswered
	// for PingTimeout. Enabled by default; ReadIdleTimeout <= 0 disables it.
	if o.HTTP2ReadIdleTimeout > 0 {
		completed.http2Options.ReadIdleTimeout = o.HTTP2ReadIdleTimeout
		pingTimeout := o.HTTP2PingTimeout
		if pingTimeout <= 0 {
			pingTimeout = options.DefaultHTTP2PingTimeout
		}
		completed.http2Options.PingTimeout = pingTimeout
	}

	return completed, nil
}

func configureHTTP2Server(srv *http.Server, http2Options *http2.Server) (*http2.Server, error) {
	// Build a fresh x/net Server per call. On Go 1.27+ the x/net
	// implementation is a wrapper around the standard library that allows
	// only one ConfigureServer call per http2.Server (it panics on a second
	// call with the same Server, which is what the pre-#44 shared-pointer
	// pattern hit). Constructing a new Server per call satisfies that
	// constraint explicitly.
	serverOptions := &http2.Server{
		IdleTimeout:                  http2Options.IdleTimeout,
		MaxConcurrentStreams:         http2Options.MaxConcurrentStreams,
		MaxDecoderHeaderTableSize:    http2Options.MaxDecoderHeaderTableSize,
		MaxEncoderHeaderTableSize:    http2Options.MaxEncoderHeaderTableSize,
		MaxReadFrameSize:             http2Options.MaxReadFrameSize,
		MaxUploadBufferPerStream:     http2Options.MaxUploadBufferPerStream,
		MaxUploadBufferPerConnection: http2Options.MaxUploadBufferPerConnection,
		ReadIdleTimeout:              http2Options.ReadIdleTimeout,
		PingTimeout:                  http2Options.PingTimeout,
	}
	if err := http2.ConfigureServer(srv, serverOptions); err != nil {
		return nil, err
	}
	// Also map the options into http.Server.HTTP2, the standard library's
	// documented native HTTP/2 configuration. The x/net wrapper forwards
	// these options itself on Go 1.27+, and on Go 1.26 the x/net options
	// govern via TLSNextProto, so the mapping is redundant defense in depth:
	// it pins the same values through the documented native config in case
	// the wrapper's forwarding changes.
	h2 := &http.HTTP2Config{}
	if serverOptions.MaxConcurrentStreams > 0 {
		h2.MaxConcurrentStreams = int(serverOptions.MaxConcurrentStreams)
	}
	if serverOptions.MaxReadFrameSize > 0 {
		h2.MaxReadFrameSize = int(serverOptions.MaxReadFrameSize)
	}
	if serverOptions.MaxUploadBufferPerConnection > 0 {
		h2.MaxReceiveBufferPerConnection = int(serverOptions.MaxUploadBufferPerConnection)
	}
	if serverOptions.MaxUploadBufferPerStream > 0 {
		h2.MaxReceiveBufferPerStream = int(serverOptions.MaxUploadBufferPerStream)
	}
	h2.SendPingTimeout = serverOptions.ReadIdleTimeout
	h2.PingTimeout = serverOptions.PingTimeout
	srv.HTTP2 = h2
	return serverOptions, nil
}

func Run(cfg *completedProxyRunOptions) error {
	var authenticator authenticator.Request
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// If OIDC configuration provided, use oidc authenticator
	if cfg.auth.Authentication.OIDC.IssuerURL != "" {
		oidcAuthenticator, err := authn.NewOIDCAuthenticator(ctx, cfg.auth.Authentication.OIDC)
		if err != nil {
			return fmt.Errorf("failed to instantiate OIDC authenticator: %w", err)
		}

		go oidcAuthenticator.Run(ctx)
		authenticator = oidcAuthenticator
	} else {
		//Use Delegating authenticator
		klog.Infof("Valid token audiences: %s", strings.Join(cfg.auth.Authentication.Token.Audiences, ", "))

		tokenClient := cfg.kubeClient.AuthenticationV1()
		delegatingAuthenticator, err := authn.NewDelegatingAuthenticator(tokenClient, cfg.auth.Authentication)
		if err != nil {
			return fmt.Errorf("failed to instantiate delegating authenticator: %w", err)
		}

		go delegatingAuthenticator.Run(ctx)
		authenticator = delegatingAuthenticator
	}

	sarClient := cfg.kubeClient.AuthorizationV1()
	sarAuthorizer, err := authz.NewSarAuthorizer(sarClient)
	if err != nil {
		return fmt.Errorf("failed to create sar authorizer: %w", err)
	}

	staticAuthorizer, err := authz.NewStaticAuthorizer(cfg.auth.Authorization.Static)
	if err != nil {
		return fmt.Errorf("failed to create static authorizer: %w", err)
	}

	authorizer, err := union.New(
		union.NamedAuthorizer{AuthorizerName: "static", Authorizer: staticAuthorizer},
		union.NamedAuthorizer{AuthorizerName: "sar", Authorizer: sarAuthorizer},
	)
	if err != nil {
		return fmt.Errorf("failed to create union authorizer: %w", err)
	}

	upstreamTransport, err := initTransport(cfg.upstreamCABundle, cfg.tls.UpstreamClientCertFile, cfg.tls.UpstreamClientKeyFile, cfg.upstreamTimeout)
	if err != nil {
		return fmt.Errorf("failed to set up upstream TLS connection: %w", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(cfg.upstreamURL)
	proxy.Transport = upstreamTransport

	if cfg.upstreamForceH2C {
		// Force http/2 for connections to the upstream i.e. do not start with HTTP1.1 UPGRADE req to
		// initialize http/2 session.
		// See https://github.com/golang/go/issues/14141#issuecomment-219212895 for more context
		h2cTransport := &http2.Transport{
			// Allow http schema. This doesn't automatically disable TLS
			AllowHTTP: true,
			// Do disable TLS.
			// In combination with the schema check above. We could enforce h2c against the upstream server
			DialTLSContext: func(ctx context.Context, netw, addr string, cfg *tls.Config) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, netw, addr)
			},
		}
		proxy.Transport = h2cTransport
	}
	proxy.Transport = withUpstreamTimeout(proxy.Transport, cfg.upstreamTimeout)

	auditLogger, err := newAuditLogger(cfg.auditLogProfile, os.Stdout, cfg.auditOptions)
	if err != nil {
		return fmt.Errorf("failed to configure audit logger: %w", err)
	}
	configureAuditResponseCapture(proxy, auditLogger)
	if auditLogger != nil {
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), auditShutdownTimeout)
			defer cancel()
			if err := auditLogger.Close(ctx); err != nil {
				klog.Errorf("failed to flush audit log during shutdown: %+v", err)
			}
		}()
	}
	protectedHandler := buildProtectedHandler(proxy.ServeHTTP, cfg.auth, authenticator, authorizer, cfg.authTimeout, auditLogger)

	handler := buildRequestHandler(proxy.ServeHTTP, protectedHandler, cfg.allowPaths, cfg.ignorePaths)
	handler = filters.StripIdentityHeaders(cfg.auth.Authentication.Header, handler)
	handler = withRequestTimeouts(handler, cfg.upstreamTimeout, cfg.authTimeout)

	mux := http.NewServeMux()
	mux.Handle("/", handler)

	var gr run.Group
	{
		if cfg.secureListenAddress != "" {
			// TLS settings are projected by the caller (the component operator)
			// from the resolved cluster TLS profile via --tls-min-version,
			// --tls-cipher-suites and --tls-curve-preferences. The config
			// passed here is empty and fully populated by applyTLSConfig
			// before any listener starts.
			srv := newTLSServer(mux, &tls.Config{}, cfg.readHeaderTimeout, cfg.idleTimeout, false)

			if cfg.tls.CertFile == "" && cfg.tls.KeyFile == "" {
				klog.Info("Generating self signed cert as no cert is provided")
				host, err := os.Hostname()
				if err != nil {
					return fmt.Errorf("failed to retrieve hostname for self-signed cert: %w", err)
				}
				certBytes, keyBytes, err := certutil.GenerateSelfSignedCertKey(host, nil, nil)
				if err != nil {
					return fmt.Errorf("failed to generate self signed cert and key: %w", err)
				}
				cert, err := tls.X509KeyPair(certBytes, keyBytes)
				if err != nil {
					return fmt.Errorf("failed to load generated self signed cert and key: %w", err)
				}

				srv.TLSConfig.Certificates = []tls.Certificate{cert}
			} else {
				klog.Info("Reading certificate files")
				r, err := rbac_proxy_tls.NewCertReloader(cfg.tls.CertFile, cfg.tls.KeyFile, cfg.tls.ReloadInterval)
				if err != nil {
					return fmt.Errorf("failed to initialize certificate reloader: %w", err)
				}

				srv.TLSConfig.GetCertificate = r.GetCertificate

				ctx, cancel := context.WithCancel(context.Background())
				gr.Add(func() error {
					return r.Watch(ctx)
				}, func(error) {
					cancel()
				})
			}

			if err := applyTLSConfig(srv.TLSConfig, cfg.tls); err != nil {
				return err
			}
			srv.TLSConfig.ClientAuth = tls.RequestClientCert

			if _, err := configureHTTP2Server(srv, cfg.http2Options); err != nil {
				return fmt.Errorf("failed to configure http2 server: %w", err)
			}
			srv.TLSConfig.NextProtos = []string{"h2", "http/1.1"}

			gr.Add(func() error {
				klog.Infof("Starting TCP socket on %v", cfg.secureListenAddress)
				l, err := net.Listen("tcp", cfg.secureListenAddress)
				if err != nil {
					return fmt.Errorf("failed to listen on secure address: %w", err)
				}
				defer l.Close()

				klog.Infof("Listening securely on %v", cfg.secureListenAddress)
				tlsListener := tls.NewListener(l, srv.TLSConfig)
				return srv.Serve(tlsListener)
			}, func(err error) {
				if err := srv.Shutdown(context.Background()); err != nil {
					klog.Errorf("failed to gracefully shutdown server: %+v", err)
				}
			})

			if cfg.proxyEndpointsPort != 0 {
				proxyEndpointsMux := http.NewServeMux()
				proxyEndpointsMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })

				// Serves /healthz with a clone of the fully populated main
				// server config (see applyTLSConfig above): same minimum
				// version, cipher suites and curve preferences. Bounded
				// reads are safe here: only bodyless probes.
				proxyEndpointsSrv := newTLSServer(proxyEndpointsMux, srv.TLSConfig.Clone(), cfg.readHeaderTimeout, cfg.idleTimeout, true)

				if _, err := configureHTTP2Server(proxyEndpointsSrv, cfg.http2Options); err != nil {
					return fmt.Errorf("failed to configure http2 server: %w", err)
				}
				proxyEndpointsSrv.TLSConfig.NextProtos = []string{"h2", "http/1.1"}

				gr.Add(func() error {
					host, _, err := net.SplitHostPort(cfg.secureListenAddress)
					if err != nil {
						return fmt.Errorf("failed to split %q into host and port: %w", cfg.secureListenAddress, err)
					}
					endpointsAddr := net.JoinHostPort(host, strconv.Itoa(cfg.proxyEndpointsPort))

					klog.Infof("Starting TCP socket on %v", endpointsAddr)
					proxyListener, err := net.Listen("tcp", endpointsAddr)
					if err != nil {
						return fmt.Errorf("failed to listen on secure address: %w", err)
					}
					defer proxyListener.Close()

					klog.Infof("Listening securely on %v for proxy endpoints", endpointsAddr)
					tlsListener := tls.NewListener(proxyListener, proxyEndpointsSrv.TLSConfig)
					return proxyEndpointsSrv.Serve(tlsListener)
				}, func(err error) {
					if err := proxyEndpointsSrv.Shutdown(context.Background()); err != nil {
						klog.Errorf("failed to gracefully shutdown proxy endpoints server: %+v", err)
					}
				})
			}
		}
	}
	{
		if cfg.insecureListenAddress != "" {
			// Same read bounds as the main proxy: header and idle
			// timeouts are the caller's flags; the request-body phase is
			// bounded by the enforced --upstream-timeout, so no blanket
			// ReadTimeout.
			srv := &http.Server{
				ReadHeaderTimeout: cfg.readHeaderTimeout,
				IdleTimeout:       cfg.idleTimeout,
			}
			h2cOptions, err := configureHTTP2Server(srv, cfg.http2Options)
			if err != nil {
				return fmt.Errorf("failed to configure http2 server: %w", err)
			}
			srv.Handler = h2c.NewHandler(mux, h2cOptions)

			l, err := net.Listen("tcp", cfg.insecureListenAddress)
			if err != nil {
				return fmt.Errorf("failed to listen on insecure address: %w", err)
			}

			gr.Add(func() error {
				klog.Infof("Listening insecurely on %v", cfg.insecureListenAddress)
				return srv.Serve(l)
			}, func(err error) {
				if err := srv.Shutdown(context.Background()); err != nil {
					klog.Errorf("failed to gracefully shutdown server: %+v", err)
				}
				if err := l.Close(); err != nil {
					klog.Errorf("failed to gracefully close listener: %+v", err)
				}
			})
		}
	}
	{
		sig := make(chan os.Signal, 1)
		gr.Add(func() error {
			signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
			<-sig
			klog.Info("received interrupt, shutting down")
			return nil
		}, func(err error) {
			close(sig)
		})
	}

	if len(cfg.secureListenAddress) == 0 && len(cfg.insecureListenAddress) == 0 {
		return fmt.Errorf("no listen address provided")
	}

	if err := gr.Run(); err != nil {
		return fmt.Errorf("failed to run groups: %w", err)
	}

	return nil
}

func newAuditLogger(profile audit.Profile, output io.Writer, options audit.Options) (*audit.Logger, error) {
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	switch profile {
	case audit.ProfileNone:
		return nil, nil
	case audit.ProfileMetadata:
		return audit.NewLogger(output, options), nil
	default:
		return nil, fmt.Errorf("audit log profile %q has no logger implementation", profile)
	}
}

func configureAuditResponseCapture(reverseProxy *httputil.ReverseProxy, auditLogger *audit.Logger) {
	if auditLogger == nil {
		return
	}

	next := reverseProxy.ModifyResponse
	reverseProxy.ModifyResponse = func(response *http.Response) error {
		if err := auditLogger.CaptureUpstreamResponse(response); err != nil {
			return err
		}
		if next != nil {
			return next(response)
		}
		return nil
	}
}

func buildProtectedHandler(
	proxyHandler http.HandlerFunc,
	authConfig *proxy.Config,
	requestAuthenticator authenticator.Request,
	requestAuthorizer authorizationauthorizer.Authorizer,
	authTimeout time.Duration,
	auditLogger *audit.Logger,
) http.HandlerFunc {
	requestAuthenticator = withAuthenticationTimeout(requestAuthenticator, authTimeout)
	requestAuthorizer = withAuthorizationTimeout(requestAuthorizer, authTimeout)

	protectedHandler := filters.WithAuthHeaders(authConfig.Authentication.Header, proxyHandler)
	if auditLogger == nil {
		protectedHandler = filters.WithAuthorization(requestAuthorizer, authConfig.Authorization, protectedHandler)
		protectedHandler = filters.WithAuthentication(requestAuthenticator, authConfig.Authentication.Token.Audiences, protectedHandler)
		return withSharedAuthTimeout(protectedHandler, authTimeout)
	}

	protectedHandler = filters.WithAuthorizationAttributesObserver(
		requestAuthorizer,
		authConfig.Authorization,
		auditLogger.CaptureAuthorizationAttributes,
		protectedHandler,
	)
	protectedHandler = auditLogger.CaptureUser(protectedHandler)
	protectedHandler = filters.WithAuthentication(requestAuthenticator, authConfig.Authentication.Token.Audiences, protectedHandler)
	protectedHandler = auditLogger.CaptureAuthorizationEndpointMatch(authConfig.Authorization, protectedHandler)
	protectedHandler = auditLogger.WithAuditLog(protectedHandler)
	return withSharedAuthTimeout(protectedHandler, authTimeout)
}

func buildRequestHandler(proxyHandler, protectedHandler http.HandlerFunc, allowPaths, ignorePaths []string) http.HandlerFunc {
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ignorePathFound := false
		for _, pathIgnored := range ignorePaths {
			var err error
			ignorePathFound, err = path.Match(pathIgnored, req.URL.Path)
			if err != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			if ignorePathFound {
				break
			}
		}

		if !ignorePathFound {
			protectedHandler(w, req)
			return
		}

		proxyHandler.ServeHTTP(w, req)
	})

	return filters.WithAllowPaths(allowPaths, handler)
}

// newTLSServer builds the TLS servers used by the proxy. TLS settings are
// projected by the caller (the component operator) from the resolved cluster
// TLS profile via --tls-min-version, --tls-cipher-suites and
// --tls-curve-preferences; tlsCfg must be fully populated (see applyTLSConfig)
// before any listener starts.
//
// Read bounds are caller-configurable flags: readHeader bounds header reads
// and idle bounds keep-alive idleness; a value of 0 or negative disables
// either. boundedRead additionally applies readHeader as a full ReadTimeout
// for servers that only serve bodyless probes. The main proxy deliberately
// has no blanket ReadTimeout: its request-body phase is bounded by the
// enforced --upstream-timeout (see upstreamTimeoutRoundTripper in
// transport.go), which is the caller's policy decision, and a fixed read
// deadline would cut off legitimate large or slow request bodies.
func newTLSServer(handler http.Handler, tlsCfg *tls.Config, readHeader, idle time.Duration, boundedRead bool) *http.Server {
	// --idle-timeout <= 0 means disabled. A negative sentinel is used
	// instead of zero because net/http falls back to ReadTimeout when
	// IdleTimeout is zero, which would give the probe server an implicit
	// idle bound equal to its full-read bound; negative values disable
	// the idle bound in both HTTP/1 and HTTP/2 (via ConfigureServer).
	if idle <= 0 {
		idle = -1
	}
	srv := &http.Server{ // nosemgrep: go-http-server-tls-override
		Handler:   handler,
		TLSConfig: tlsCfg,
		// Bounds header reads to mitigate slowloris-style resource
		// exhaustion; the default matches the upstream client's
		// TLSHandshakeTimeout in transport.go.
		ReadHeaderTimeout: readHeader,
		IdleTimeout:       idle,
	}
	if boundedRead {
		srv.ReadTimeout = readHeader
	}
	return srv
}

func applyTLSConfig(config *tls.Config, options *options.TLSConfig) error {
	version, err := k8sapiflag.TLSVersion(normalizeTLSVersion(options.MinVersion))
	if err != nil {
		return fmt.Errorf("TLS version invalid: %w", err)
	}

	cipherSuiteIDs, err := k8sapiflag.TLSCipherSuites(options.CipherSuites)
	if err != nil {
		return fmt.Errorf("failed to convert TLS cipher suite name to ID: %w", err)
	}

	curvePreferences, err := rbac_proxy_tls.ParseCurvePreferences(options.CurvePreferences)
	if err != nil {
		return fmt.Errorf("failed to convert TLS curve preferences: %w", err)
	}

	// Warn when all configured curves are non-FIPS-approved: under FIPS mode
	// crypto/tls silently drops them from the effective preference list,
	// leaving an empty set that aborts every TLS handshake with a confusing
	// error that does not point at the configuration.
	if len(curvePreferences) > 0 {
		hasFIPSApproved := false
		for _, curve := range curvePreferences {
			switch curve {
			case tls.CurveP256, tls.CurveP384, tls.CurveP521,
				tls.X25519MLKEM768, tls.SecP256r1MLKEM768,
				tls.SecP384r1MLKEM1024, tls.MLKEM1024:
				hasFIPSApproved = true
			}
		}
		if !hasFIPSApproved {
			klog.Warningf("TLS curve preferences contain no FIPS-approved curves; under FIPS mode all configured curves would be dropped and every TLS handshake would fail: %v", options.CurvePreferences)
		}
	}

	config.CipherSuites = cipherSuiteIDs
	config.CurvePreferences = curvePreferences
	config.MinVersion = version
	return nil
}

// Returns intiliazed config, allows local usage (outside cluster) based on provided kubeconfig or in-cluter
func initKubeConfig(kcLocation string) (*rest.Config, error) {
	if kcLocation != "" {
		kubeConfig, err := clientcmd.BuildConfigFromFlags("", kcLocation)
		if err != nil {
			return nil, fmt.Errorf("unable to build rest config based on provided path to kubeconfig file: %w", err)
		}
		return kubeConfig, nil
	}

	kubeConfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("cannot find Service Account in pod to build in-cluster rest config: %w", err)
	}

	return kubeConfig, nil
}

func parseAuthorizationConfigFile(filePath string) (*authz.Config, error) {
	klog.Infof("Reading config file: %s", filePath)
	b, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read resource-attribute file: %w", err)
	}

	configFile := configfile{}

	if err := yaml.Unmarshal(b, &configFile); err != nil {
		return nil, fmt.Errorf("failed to parse config file content: %w", err)
	}

	if configFile.AuthorizationConfig != nil {
		if err := authz.ValidateAuthorizationConfig(configFile.AuthorizationConfig); err != nil {
			return nil, fmt.Errorf("invalid authorization config: %w", err)
		}
		if err := authz.ValidateFormat1Templates(configFile.AuthorizationConfig); err != nil {
			return nil, fmt.Errorf("invalid authorization config: %w", err)
		}
	}

	return configFile.AuthorizationConfig, nil
}

// normalizeTLSVersion accepts both kube-auth-proxy style ("TLS1.2", "TLS1.3")
// and k8s component-base style ("VersionTLS12", "VersionTLS13") version names.
func normalizeTLSVersion(input string) string {
	switch input {
	case "TLS1.0":
		return "VersionTLS10"
	case "TLS1.1":
		return "VersionTLS11"
	case "TLS1.2":
		return "VersionTLS12"
	case "TLS1.3":
		return "VersionTLS13"
	default:
		return input
	}
}
