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

package options

import (
	"fmt"
	"path"
	"time"

	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	k8sapiflag "k8s.io/component-base/cli/flag"
	"k8s.io/klog/v2"

	"github.com/brancz/kube-rbac-proxy/pkg/audit"
	"github.com/brancz/kube-rbac-proxy/pkg/authn"
	"github.com/brancz/kube-rbac-proxy/pkg/authz"
	"github.com/brancz/kube-rbac-proxy/pkg/proxy"
	"github.com/spf13/pflag"
)

const (
	defaultUpstreamTimeout   = 30 * time.Second
	defaultAuthTimeout       = 30 * time.Second
	defaultReadHeaderTimeout = 10 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	// The HTTP/2 health check bounds slow-client (slowloris-style) stalls on
	// HTTP/2 connections, including the request header phase, which no other
	// timeout covers: http.Server.ReadHeaderTimeout is not applied to
	// HTTP/2 request headers, and the idle timer is stopped while any stream
	// is open. The health check closes the whole connection when no frame has
	// been received for HTTP2ReadIdleTimeout and a PING is not answered within
	// HTTP2PingTimeout. Live clients answer PINGs, so keep-alive connections
	// with quiet but responsive peers are unaffected.
	DefaultHTTP2ReadIdleTimeout = 30 * time.Second
	DefaultHTTP2PingTimeout     = 30 * time.Second
)

type ProxyRunOptions struct {
	ConfigFileName string

	InsecureListenAddress string
	SecureListenAddress   string
	ProxyEndpointsPort    int

	Upstream           string
	UpstreamTimeout    time.Duration
	ReadHeaderTimeout  time.Duration
	IdleTimeout        time.Duration
	UpstreamForceH2C   bool
	UpstreamCAFile     string
	AuthTimeout        time.Duration
	Auth               *proxy.Config
	TLS                *TLSConfig
	KubeconfigLocation string
	AllowPaths         []string
	IgnorePaths        []string

	HTTP2MaxConcurrentStreams uint32
	HTTP2MaxSize              uint32

	HTTP2ReadIdleTimeout time.Duration
	HTTP2PingTimeout     time.Duration

	QPS   float32
	Burst int

	AuditLogProfile        audit.Profile
	AuditResourceName      string
	AuditResourceNamespace string
	AuditResourceType      string
	AuditAIProvider        string
	AuditUseForwardedFor   bool

	flagSet *pflag.FlagSet
}

type TLSConfig struct {
	CertFile         string
	KeyFile          string
	MinVersion       string
	CipherSuites     []string
	CurvePreferences []int32
	ReloadInterval   time.Duration

	UpstreamClientCertFile string
	UpstreamClientKeyFile  string
}

func NewProxyRunOptions() *ProxyRunOptions {
	return &ProxyRunOptions{
		UpstreamTimeout:      defaultUpstreamTimeout,
		ReadHeaderTimeout:    defaultReadHeaderTimeout,
		IdleTimeout:          defaultIdleTimeout,
		AuthTimeout:          defaultAuthTimeout,
		HTTP2ReadIdleTimeout: DefaultHTTP2ReadIdleTimeout,
		HTTP2PingTimeout:     DefaultHTTP2PingTimeout,
		Auth: &proxy.Config{
			Authentication: &authn.AuthnConfig{
				X509:   &authn.X509Config{},
				Header: &authn.AuthnHeaderConfig{},
				OIDC:   &authn.OIDCConfig{},
				Token:  &authn.TokenConfig{},
			},
			Authorization: &authz.Config{},
		},
		TLS:             &TLSConfig{},
		AuditLogProfile: audit.ProfileNone,
	}
}

func (o *ProxyRunOptions) Flags() k8sapiflag.NamedFlagSets {
	namedFlagSets := k8sapiflag.NamedFlagSets{}
	flagset := namedFlagSets.FlagSet("kube-rbac-proxy")

	// kube-rbac-proxy flags
	flagset.StringVar(&o.InsecureListenAddress, "insecure-listen-address", "", "[DEPRECATED] The address the kube-rbac-proxy HTTP server should listen on.")
	flagset.StringVar(&o.SecureListenAddress, "secure-listen-address", "", "The address the kube-rbac-proxy HTTPs server should listen on.")
	flagset.StringVar(&o.Upstream, "upstream", "", "The upstream URL to proxy to once requests have successfully been authenticated and authorized.")
	flagset.DurationVar(&o.UpstreamTimeout, "upstream-timeout", defaultUpstreamTimeout, "Maximum total time from request start through authentication, authorization, writing the upstream request, and receiving upstream response headers. A value of 0 disables the overall timeout; response-body streaming is not limited.")
	flagset.DurationVar(&o.ReadHeaderTimeout, "read-header-timeout", defaultReadHeaderTimeout, "Maximum duration the servers wait for a request's headers on HTTP/1.1 connections. A value of 0 disables the bound. The proxy listeners set no fixed request-body read deadline: --upstream-timeout cancels the upstream request only when non-zero, and does not guarantee that a stalled inbound body read ends. The /healthz probe listener also applies this value as a full read deadline since it serves only bodyless probes. HTTP/2 request headers are not bounded by this flag (golang.org/x/net/http2 applies no header-only deadline); the HTTP/2 health check (--http2-read-idle-timeout, --http2-ping-timeout) bounds unresponsive HTTP/2 connections by closing the connection instead.")
	flagset.DurationVar(&o.IdleTimeout, "idle-timeout", defaultIdleTimeout, "Maximum duration the servers wait for the next request on a keep-alive connection. A value of 0 disables the bound.")
	flagset.BoolVar(&o.UpstreamForceH2C, "upstream-force-h2c", false, "Force h2c to communicate with the upstream. This is required when the upstream speaks h2c(http/2 cleartext - insecure variant of http/2) only. For example, go-grpc server in the insecure mode, such as helm's tiller w/o TLS, speaks h2c only")
	flagset.StringVar(&o.UpstreamCAFile, "upstream-ca-file", "", "The CA the upstream uses for TLS connection. This is required when the upstream uses TLS and its own CA certificate")
	flagset.StringVar(&o.ConfigFileName, "config-file", "", "Configuration file to configure kube-rbac-proxy.")
	flagset.StringSliceVar(&o.AllowPaths, "allow-paths", nil, "Comma-separated list of paths against which kube-rbac-proxy pattern-matches the incoming request. If the request doesn't match, kube-rbac-proxy responds with a 404 status code. If omitted, the incoming request path isn't checked. Cannot be used with --ignore-paths.")
	flagset.StringSliceVar(&o.IgnorePaths, "ignore-paths", nil, "Comma-separated list of paths against which kube-rbac-proxy pattern-matches the incoming request. If the requst matches, it will proxy the request without performing an authentication or authorization check. Cannot be used with --allow-paths.")
	flagset.IntVar(&o.ProxyEndpointsPort, "proxy-endpoints-port", 0, "The port to securely serve proxy-specific endpoints (such as '/healthz'). Uses the host from the '--secure-listen-address'.")

	// TLS flags
	flagset.StringVar(&o.TLS.CertFile, "tls-cert-file", "", "File containing the default x509 Certificate for HTTPS. (CA cert, if any, concatenated after server cert)")
	flagset.StringVar(&o.TLS.KeyFile, "tls-private-key-file", "", "File containing the default x509 private key matching --tls-cert-file.")
	flagset.StringVar(&o.TLS.MinVersion, "tls-min-version", "VersionTLS12", "Minimum TLS version supported. Accepts both Go constant names (VersionTLS12, VersionTLS13) and short names (TLS1.2, TLS1.3).")
	flagset.StringSliceVar(&o.TLS.CipherSuites, "tls-cipher-suites", nil, "Comma-separated list of cipher suites for the server. Values are from tls package constants (https://golang.org/pkg/crypto/tls/#pkg-constants). If omitted, the default Go cipher suites will be used")
	flagset.Int32SliceVar(&o.TLS.CurvePreferences, "tls-curve-preferences", nil, "Comma-separated set of enabled numeric Go crypto/tls CurveID values for the server. Order is ignored. See https://pkg.go.dev/crypto/tls#CurveID for values supported by the current Go version. If omitted, Go defaults are used")
	flagset.DurationVar(&o.TLS.ReloadInterval, "tls-reload-interval", time.Minute, "[DEPRECATED] The interval at which to watch for TLS certificate changes, by default set to 1 minute.")
	flagset.StringVar(&o.TLS.UpstreamClientCertFile, "upstream-client-cert-file", "", "If set, the client certificate is used to authenticate the proxy to the upstream. Requires --upstream-client-key-file. Works with or without --upstream-ca-file.")
	flagset.StringVar(&o.TLS.UpstreamClientKeyFile, "upstream-client-key-file", "", "The key matching the certificate from --upstream-client-cert-file. Requires --upstream-client-cert-file.")

	// Auth flags
	flagset.StringVar(&o.Auth.Authentication.X509.ClientCAFile, "client-ca-file", "", "If set, any request presenting a client certificate signed by one of the authorities in the client-ca-file is authenticated with an identity corresponding to the CommonName of the client certificate.")
	flagset.BoolVar(&o.Auth.Authentication.Header.Enabled, "auth-header-fields-enabled", false, "When set to true, kube-rbac-proxy adds auth-related fields to the headers of http requests sent to the upstream")
	flagset.StringVar(&o.Auth.Authentication.Header.UserFieldName, "auth-header-user-field-name", "x-remote-user", "The name of the field inside a http(2) request header to tell the upstream server about the user's name")
	flagset.StringVar(&o.Auth.Authentication.Header.GroupsFieldName, "auth-header-groups-field-name", "x-remote-groups", "The name of the field inside a http(2) request header to tell the upstream server about the user's groups")
	flagset.StringVar(&o.Auth.Authentication.Header.GroupSeparator, "auth-header-groups-field-separator", "|", "The separator string used for concatenating multiple group names in a groups header field's value")
	flagset.StringSliceVar(&o.Auth.Authentication.Token.Audiences, "auth-token-audiences", []string{}, "Comma-separated list of token audiences to accept. By default a token does not have to have any specific audience. It is recommended to set a specific audience.")
	flagset.DurationVar(&o.AuthTimeout, "auth-timeout", defaultAuthTimeout, "Maximum amount of time allowed for authentication and authorization together. The earlier of this limit and --upstream-timeout applies. A value of 0 disables only the auth-specific limit.")

	//Authn OIDC flags
	flagset.StringVar(&o.Auth.Authentication.OIDC.IssuerURL, "oidc-issuer", "", "The URL of the OpenID issuer, only HTTPS scheme will be accepted. If set, it will be used to verify the OIDC JSON Web Token (JWT).")
	flagset.StringVar(&o.Auth.Authentication.OIDC.ClientID, "oidc-clientID", "", "The client ID for the OpenID Connect client, must be set if oidc-issuer-url is set.")
	flagset.StringVar(&o.Auth.Authentication.OIDC.GroupsClaim, "oidc-groups-claim", "groups", "Identifier of groups in JWT claim, by default set to 'groups'")
	flagset.StringVar(&o.Auth.Authentication.OIDC.UsernameClaim, "oidc-username-claim", "email", "Identifier of the user in JWT claim, by default set to 'email'")
	flagset.StringVar(&o.Auth.Authentication.OIDC.UsernamePrefix, "oidc-username-prefix", "", "If provided, the username will be prefixed with this value to prevent conflicts with other authentication strategies.")
	flagset.StringVar(&o.Auth.Authentication.OIDC.GroupsPrefix, "oidc-groups-prefix", "", "If provided, all groups will be prefixed with this value to prevent conflicts with other authentication strategies.")
	flagset.StringArrayVar(&o.Auth.Authentication.OIDC.SupportedSigningAlgs, "oidc-sign-alg", []string{"RS256"}, "Supported signing algorithms, default RS256")
	flagset.StringVar(&o.Auth.Authentication.OIDC.CAFile, "oidc-ca-file", "", "If set, the OpenID server's certificate will be verified by one of the authorities in the oidc-ca-file, otherwise the host's root CA set will be used.")

	//Kubeconfig flag
	flagset.StringVar(&o.KubeconfigLocation, "kubeconfig", "", "Path to a kubeconfig file, specifying how to connect to the API server. If unset, in-cluster configuration will be used")
	flagset.Float32Var(&o.QPS, "kube-api-qps", 0, "queries per second to the api, kube-client starts client-side throttling, when breached")
	flagset.IntVar(&o.Burst, "kube-api-burst", 0, "kube-api burst value; needed when kube-api-qps is set")

	// HTTP2 flags
	flagset.Uint32Var(&o.HTTP2MaxConcurrentStreams, "http2-max-concurrent-streams", 100, "The maximum number of concurrent streams per HTTP/2 connection.")
	flagset.Uint32Var(&o.HTTP2MaxSize, "http2-max-size", 256*1024, "The maximum number of bytes that the server will accept for frame size and buffer per stream in a HTTP/2 request.")
	flagset.DurationVar(&o.HTTP2ReadIdleTimeout, "http2-read-idle-timeout", DefaultHTTP2ReadIdleTimeout, "HTTP/2 health check interval: if no frame is received from the client for this duration, the server sends a PING, and with --http2-ping-timeout closes the connection if it is not answered. This bounds HTTP/2 connections that stop responding, including a request whose headers are never completed, which no other timeout covers: --read-header-timeout does not apply to HTTP/2 request headers, and --idle-timeout is stopped while any stream is open. Two limits: a single frame, or a HEADERS/CONTINUATION block (which the server delivers as one unit once complete), whose total transfer takes longer than the combined read-idle and ping timeouts closes the connection even for an active client, so raise these timeouts (or lower --http2-max-size, for large DATA frames) for slow links; and a client that answers PINGs is not bounded, so a slowly dribbled request body can still hold the connection indefinitely. A value of 0 or less disables the health check and removes the unresponsive-connection bound.")
	flagset.DurationVar(&o.HTTP2PingTimeout, "http2-ping-timeout", DefaultHTTP2PingTimeout, "HTTP/2 health check timeout: the connection is closed if a PING sent after --http2-read-idle-timeout is not answered within this duration. Only used when --http2-read-idle-timeout is greater than zero; a value of 0 or less falls back to 30s when the health check is enabled.")

	// Audit flags
	auditFlagSet := namedFlagSets.FlagSet("audit logging")
	auditFlagSet.Var(&o.AuditLogProfile, "audit-log-profile", `Audit logging profile. Supported values are "none" (disabled) and "metadata" (request and response metadata without bodies).`)
	auditFlagSet.StringVar(&o.AuditResourceName, "audit-resource-name", "", "Resource name to include in audit events. Falls back to authorization resourceAttributes.name.")
	auditFlagSet.StringVar(&o.AuditResourceNamespace, "audit-resource-namespace", "", "Resource namespace to include in audit events. Falls back to authorization resourceAttributes.namespace.")
	auditFlagSet.StringVar(&o.AuditResourceType, "audit-resource-type", "", "OCSF resource type to include in audit events.")
	auditFlagSet.StringVar(&o.AuditAIProvider, "audit-ai-provider", "", "AI provider to include in audit events when a resource name is resolved.")
	auditFlagSet.BoolVar(&o.AuditUseForwardedFor, "audit-use-forwarded-for", false, "Trust X-Forwarded-For for audit source addresses. Enable only when the listener is reached through a trusted router.")

	// disabled flags
	o.addDisabledFlags(flagset)

	return namedFlagSets
}

func (o *ProxyRunOptions) Validate() error {
	var errs []error

	hasCerts := o.TLS.CertFile != "" && o.TLS.KeyFile != ""
	hasInsecureListenAddress := o.InsecureListenAddress != ""
	if !hasCerts || hasInsecureListenAddress {
		klog.Warning(`
==== Deprecation Warning ======================

Insecure listen address will be removed.
Using --insecure-listen-address won't be possible!

The ability to run kube-rbac-proxy without TLS certificates will be removed.
Not using --tls-cert-file and --tls-private-key-file won't be possible!

For more information, please go to https://github.com/brancz/kube-rbac-proxy/issues/187

===============================================

		`)
	}

	if o.TLS.ReloadInterval != time.Minute {
		klog.Warning(`
==== Deprecation Warning ======================

tls-reload-interval will be removed.
Using --tls-reload-interval won't be possible!

For more information, please go to https://github.com/brancz/kube-rbac-proxy/issues/196

===============================================
		`)

	}

	if len(o.AllowPaths) > 0 && len(o.IgnorePaths) > 0 {
		errs = append(errs, fmt.Errorf("cannot use --allow-paths and --ignore-paths together"))
	}

	// Reject incomplete upstream client cert/key pairs: one without the
	// other is a misconfiguration that would fail at TLS handshake time
	// with a confusing error, or silently present no certificate.
	if (o.TLS.UpstreamClientCertFile != "") != (o.TLS.UpstreamClientKeyFile != "") {
		errs = append(errs, fmt.Errorf("--upstream-client-cert-file and --upstream-client-key-file must be set together"))
	}

	if err := o.AuditLogProfile.Validate(); err != nil {
		errs = append(errs, err)
	}

	if o.AuthTimeout < 0 {
		errs = append(errs, fmt.Errorf("--auth-timeout cannot be negative"))
	}
	if o.UpstreamTimeout < 0 {
		errs = append(errs, fmt.Errorf("--upstream-timeout cannot be negative"))
	}
	if o.ReadHeaderTimeout < 0 {
		errs = append(errs, fmt.Errorf("--read-header-timeout cannot be negative"))
	}
	if o.IdleTimeout < 0 {
		errs = append(errs, fmt.Errorf("--idle-timeout cannot be negative"))
	}

	for _, pathAllowed := range o.AllowPaths {
		_, err := path.Match(pathAllowed, "")
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to verify allow path: %s", pathAllowed))
		}
	}

	for _, pathIgnored := range o.IgnorePaths {
		_, err := path.Match(pathIgnored, "")
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to verify ignored path: %s", pathIgnored))
		}
	}

	// Removed upstream flags shouldn't be use
	if err := o.validateDisabledFlags(); err != nil {
		errs = append(errs, err)
	}

	return utilerrors.NewAggregate(errs)
}
