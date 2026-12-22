# kube-rbac-proxy

[![Docker Repository on Quay](https://quay.io/repository/brancz/kube-rbac-proxy/status "Docker Repository on Quay")](https://quay.io/repository/brancz/kube-rbac-proxy)

> NOTE: This project is *alpha* stage. Flags, configuration, behavior and design may change significantly in following releases.

The kube-rbac-proxy is a small HTTP proxy for a single upstream, that can perform RBAC authorization against the Kubernetes API using [SubjectAccessReview](https://kubernetes.io/docs/reference/access-authn-authz/authorization/).

In Kubernetes clusters without NetworkPolicies any Pod can perform requests to every other Pod in the cluster. This proxy was developed in order to restrict requests to only those Pods, that present a valid and RBAC authorized token or client TLS certificate.

## Current Future and Deprecation of Flags / Features

The project is seeking to be accepted as a k8s project and therefore we need to align tighter with k8s.
As a result, we use more of the k8s code and need to deprecate features, while introducing others.

The reasons for deprecation are that k8s doesn't support them anymore and partially because it is not a best practice.
An example of "not a best practice" is to offer insecure listening and an example of upstream deprecations are some of the logging flags.

The project states above that it is alpha and "flags, configuration, and behavior" can change significantly.
Nevertheless, the project was treated like a production-v1 project: no breaking changes were introduced.

We will introduce a feature branch called sig-auth-acceptance that shows how kube-rbac-proxy will change.

### Maintenance

We try to keep the current release secure by making necessary updates when necessary, but this is best effort.

An update of Kubernetes from v0.25.2 to v0.25.5 was rolled back as it removed the `--logtostderr` flag.

## Usage

The kube-rbac-proxy has all [`glog`](https://github.com/golang/glog) flags for logging purposes. To use the kube-rbac-proxy there are a few flags you may want to set:

* `--upstream`: This is the upstream you want to proxy to.
* `--config-file`: This file specifies details on the SubjectAccessReview you want to be performed on a request. For example, this could contain that an entity performing a request has to be allowed to perform a `get` on the Deployment called `my-frontend-app`, as well as the ability to configure whether SubjectAccessReviews are rewritten based on requests.

See the [`examples/`](examples/) directory for the following examples:

* [non-resource-url example](examples/non-resource-url)
* [resource-attributes example](examples/resource-attributes)
* [oidc example](examples/oidc)
* [rewriting SubjectAccessReviews based on request query parameters](examples/rewrites)

All command line flags:

[embedmd]:# (_output/help.txt)
```txt
$ kube-rbac-proxy -h
The kube-rbac-proxy is a small HTTP proxy for a single upstream
that can perform RBAC authorization against the Kubernetes API using SubjectAccessReview.

Usage:
  kube-rbac-proxy [flags]

Kube-rbac-proxy flags:

      --allow-paths strings                         Comma-separated list of paths against which kube-rbac-proxy pattern-matches the incoming request. If the request doesn't match, kube-rbac-proxy responds with a 404 status code. If omitted, the incoming request path isn't checked. Cannot be used with --ignore-paths.
      --auth-header-fields-enabled                  When set to true, kube-rbac-proxy adds auth-related fields to the headers of http requests sent to the upstream
      --auth-header-groups-field-name string        The name of the field inside a http(2) request header to tell the upstream server about the user's groups (default "x-remote-groups")
      --auth-header-groups-field-separator string   The separator string used for concatenating multiple group names in a groups header field's value (default "|")
      --auth-header-user-field-name string          The name of the field inside a http(2) request header to tell the upstream server about the user's name (default "x-remote-user")
      --auth-timeout duration                       Maximum amount of time allowed for authentication and authorization together. The earlier of this limit and --upstream-timeout applies. A value of 0 disables only the auth-specific limit. (default 30s)
      --auth-token-audiences strings                Comma-separated list of token audiences to accept. By default a token does not have to have any specific audience. It is recommended to set a specific audience.
      --client-ca-file string                       If set, any request presenting a client certificate signed by one of the authorities in the client-ca-file is authenticated with an identity corresponding to the CommonName of the client certificate.
      --config-file string                          Configuration file to configure kube-rbac-proxy.
      --http2-max-concurrent-streams uint32         The maximum number of concurrent streams per HTTP/2 connection. (default 100)
      --http2-max-size uint32                       The maximum number of bytes that the server will accept for frame size and buffer per stream in a HTTP/2 request. (default 262144)
      --http2-ping-timeout duration                 HTTP/2 health check timeout: the connection is closed if a PING sent after --http2-read-idle-timeout is not answered within this duration. Only used when --http2-read-idle-timeout is greater than zero; a value of 0 or less falls back to 30s when the health check is enabled. (default 30s)
      --http2-read-idle-timeout duration            HTTP/2 health check interval: if no frame is received from the client for this duration, the server sends a PING, and with --http2-ping-timeout closes the connection if it is not answered. This bounds HTTP/2 connections that stop responding, including a request whose headers are never completed, which no other timeout covers: --read-header-timeout does not apply to HTTP/2 request headers, and --idle-timeout is stopped while any stream is open. Two limits: a single frame, or a HEADERS/CONTINUATION block (which the server delivers as one unit once complete), whose total transfer takes longer than the combined read-idle and ping timeouts closes the connection even for an active client, so raise these timeouts (or lower --http2-max-size, for large DATA frames) for slow links; and a client that answers PINGs is not bounded, so a slowly dribbled request body can still hold the connection indefinitely. A value of 0 or less disables the health check and removes the unresponsive-connection bound. (default 30s)
      --idle-timeout duration                       Maximum duration the servers wait for the next request on a keep-alive connection. A value of 0 disables the bound. (default 1m0s)
      --ignore-paths strings                        Comma-separated list of paths against which kube-rbac-proxy pattern-matches the incoming request. If the requst matches, it will proxy the request without performing an authentication or authorization check. Cannot be used with --allow-paths.
      --insecure-listen-address string              [DEPRECATED] The address the kube-rbac-proxy HTTP server should listen on.
      --kube-api-burst int                          kube-api burst value; needed when kube-api-qps is set
      --kube-api-qps float32                        queries per second to the api, kube-client starts client-side throttling, when breached
      --kubeconfig string                           Path to a kubeconfig file, specifying how to connect to the API server. If unset, in-cluster configuration will be used
      --oidc-ca-file string                         If set, the OpenID server's certificate will be verified by one of the authorities in the oidc-ca-file, otherwise the host's root CA set will be used.
      --oidc-clientID string                        The client ID for the OpenID Connect client, must be set if oidc-issuer-url is set.
      --oidc-groups-claim string                    Identifier of groups in JWT claim, by default set to 'groups' (default "groups")
      --oidc-groups-prefix string                   If provided, all groups will be prefixed with this value to prevent conflicts with other authentication strategies.
      --oidc-issuer string                          The URL of the OpenID issuer, only HTTPS scheme will be accepted. If set, it will be used to verify the OIDC JSON Web Token (JWT).
      --oidc-sign-alg stringArray                   Supported signing algorithms, default RS256 (default [RS256])
      --oidc-username-claim string                  Identifier of the user in JWT claim, by default set to 'email' (default "email")
      --oidc-username-prefix string                 If provided, the username will be prefixed with this value to prevent conflicts with other authentication strategies.
      --proxy-endpoints-port int                    The port to securely serve proxy-specific endpoints (such as '/healthz'). Uses the host from the '--secure-listen-address'.
      --read-header-timeout duration                Maximum duration the servers wait for a request's headers on HTTP/1.1 connections. A value of 0 disables the bound. The proxy listeners set no fixed request-body read deadline: --upstream-timeout cancels the upstream request only when non-zero, and does not guarantee that a stalled inbound body read ends. The /healthz probe listener also applies this value as a full read deadline since it serves only bodyless probes. HTTP/2 request headers are not bounded by this flag (golang.org/x/net/http2 applies no header-only deadline); the HTTP/2 health check (--http2-read-idle-timeout, --http2-ping-timeout) bounds unresponsive HTTP/2 connections by closing the connection instead. (default 10s)
      --secure-listen-address string                The address the kube-rbac-proxy HTTPs server should listen on.
      --tls-cert-file string                        File containing the default x509 Certificate for HTTPS. (CA cert, if any, concatenated after server cert)
      --tls-cipher-suites strings                   Comma-separated list of cipher suites for the server. Values are from tls package constants (https://golang.org/pkg/crypto/tls/#pkg-constants). If omitted, the default Go cipher suites will be used
      --tls-curve-preferences int32Slice            Comma-separated set of enabled numeric Go crypto/tls CurveID values for the server. Order is ignored. See https://pkg.go.dev/crypto/tls#CurveID for values supported by the current Go version. If omitted, Go defaults are used (default [])
      --tls-min-version string                      Minimum TLS version supported. Accepts both Go constant names (VersionTLS12, VersionTLS13) and short names (TLS1.2, TLS1.3). (default "VersionTLS12")
      --tls-private-key-file string                 File containing the default x509 private key matching --tls-cert-file.
      --tls-reload-interval duration                [DEPRECATED] The interval at which to watch for TLS certificate changes, by default set to 1 minute. (default 1m0s)
      --upstream string                             The upstream URL to proxy to once requests have successfully been authenticated and authorized.
      --upstream-ca-file string                     The CA the upstream uses for TLS connection. This is required when the upstream uses TLS and its own CA certificate
      --upstream-client-cert-file string            If set, the client certificate is used to authenticate the proxy to the upstream. Requires --upstream-client-key-file. Works with or without --upstream-ca-file.
      --upstream-client-key-file string             The key matching the certificate from --upstream-client-cert-file. Requires --upstream-client-cert-file.
      --upstream-force-h2c                          Force h2c to communicate with the upstream. This is required when the upstream speaks h2c(http/2 cleartext - insecure variant of http/2) only. For example, go-grpc server in the insecure mode, such as helm's tiller w/o TLS, speaks h2c only
      --upstream-timeout duration                   Maximum total time from request start through authentication, authorization, writing the upstream request, and receiving upstream response headers. A value of 0 disables the overall timeout; response-body streaming is not limited. (default 30s)

Audit logging flags:

      --audit-ai-provider string          AI provider to include in audit events when a resource name is resolved.
      --audit-log-profile string          Audit logging profile. Supported values are "none" (disabled) and "metadata" (request and response metadata without bodies). (default "none")
      --audit-resource-name string        Resource name to include in audit events. Falls back to authorization resourceAttributes.name.
      --audit-resource-namespace string   Resource namespace to include in audit events. Falls back to authorization resourceAttributes.namespace.
      --audit-resource-type string        OCSF resource type to include in audit events.
      --audit-use-forwarded-for           Trust X-Forwarded-For for audit source addresses. Enable only when the listener is reached through a trusted router.

Global flags:

  -h, --help                     help for kube-rbac-proxy
      --version version[=true]   --version, --version=raw prints version information and quits; --version=vX.Y.Z... sets the reported version
```

### Upgrading authorization configuration

* **Format2 endpoint paths (`authorization.endpoints`):** Patterns with a missing leading slash, repeated slashes, or a trailing slash now match their normalized path. `.` and `..` segments are rejected at startup. The first matching path still owns the request, so place specific endpoints before overlapping wildcard or capture patterns. Startup rejects conflicting patterns that match the same paths and overlaps where normalization would give an earlier pattern precedence over a later canonical endpoint with different rules. Use canonical paths and check endpoint order before upgrading.
* **Format2 templates:** Invalid template syntax and direct references to unknown path captures are rejected at startup. A configured namespace template that resolves to an empty value returns HTTP 400. Omit `namespace` for an intentionally cluster-scoped rule.
* **Request rewrites (Format1 and Format2):** Empty rewrite header or query values now return HTTP 400, including when other values are nonempty. Send only nonempty values. Every generated authorization record must be allowed; a Format2 rule with both sources checks every header–query combination.
* **Authorization budget:** Both formats allow at most 64 authorization records per request. Format1 counts collected rewrite values; Format2 counts records across all resource rules in the selected mapping. Over-budget requests return HTTP 400, and Format2 mappings with more than 64 resource rules are rejected at startup. Reduce repeated rewrite values or consolidate rules before upgrading.

### AI inference audit logging

Set `--audit-log-profile=metadata` to attempt to emit one [OCSF 1.9.0 API Activity](https://github.com/ocsf/ocsf-schema/blob/v1.9.0/events/application/api_activity.json) event with the OCSF `ai_operation` profile per authentication-protected request. The default `--audit-log-profile=none` emits no audit events. These logging-profile values are kube-rbac-proxy configuration and do not replace the OCSF profile recorded inside each event. Audit records are written as JSON lines to stdout; operational logs remain on stderr. Requests matching `--ignore-paths`, requests rejected by `--allow-paths`, and the separate proxy health endpoint are not audited.

The metadata profile is availability-first and best-effort. Request records larger than 64 KiB are replaced with bounded API Activity records that preserve core identity, target, request, response, and outcome data. These records set the OCSF `metadata.is_truncated` flag and record the original serialized size, in whole kilobytes rounded up, in `metadata.untruncated_size`. Audit output uses a bounded, non-blocking queue so a slow sink cannot stall requests. Records lost because the queue is full or an ordinary sink write fails are aggregated, and the writer emits an OCSF 1.9.0 [Base Event](https://github.com/ocsf/ocsf-schema/blob/v1.9.0/events/base_event.json) named `Audit Event Loss` before the next queued request record once output recovers. A failed loss-summary write retains the snapshot for the next attempt. Graceful shutdown drains the queue and attempts a final loss summary; abrupt termination can still lose queued records or an in-memory pending summary.

Resource name and namespace are resolved independently. For each field, an explicit `--audit-resource-name` or `--audit-resource-namespace` value takes precedence, followed by the request-specific value resolved from `authorization.resourceAttributes`, and finally by the corresponding static Format1 `authorization.resourceAttributes` value when it does not contain a template delimiter. A matched Format2 endpoint owns the request, so a Format2 resolution error does not fall back to unrelated Format1 metadata; explicit audit resource flags remain available. Missing metadata does not prevent the proxy from starting or emitting a request event. `--audit-resource-type` is optional and is included only when configured; it is not inferred from the Kubernetes resource attribute.

For example, a KServe sidecar can use `--audit-log-profile=metadata` and identify its target with `--audit-resource-name=<name>`, `--audit-resource-namespace=<namespace>`, `--audit-resource-type=InferenceService`, and `--audit-ai-provider=KServe`. The OCSF `ai_model` field is emitted only when a resource name is resolved and `--audit-ai-provider` is nonempty.

The event records the authenticated Kubernetes principal name, UID, and groups literally. Treat audit output as sensitive identity data and restrict access to stdout collection, storage, and downstream audit systems with appropriate access controls.

By default, the TCP peer is recorded as the source. `--audit-use-forwarded-for` makes the rightmost syntactically valid `X-Forwarded-For` address the source and records the validated address chain. Enabling the flag is an explicit contract that traffic reaches the listener exclusively through a trusted router that appends the peer address; kube-rbac-proxy does not configure or discover trusted CIDRs. Without that deployment guarantee, clients can spoof forwarded headers. This contract matches OpenShift's default [Append forwarded-header policy](https://docs.redhat.com/en/documentation/openshift_container_platform/4.22/html/ingress_and_load_balancing/routes).

Audit records contain request metadata and response metrics only. Bearer tokens, request and response bodies, query strings, cookies, and arbitrary headers are never recorded. For a protocol upgrade, the captured upstream `101 Switching Protocols` status is recorded, but bytes transferred through the hijacked tunnel are unavailable and `http_response.body_length` remains `0`.

`--auth-timeout` limits authentication and authorization together to 30 seconds by default. Both stages share one deadline and do not receive fresh timeouts. The earlier of the auth deadline and the overall `--upstream-timeout` deadline applies; `--auth-timeout=0` disables only the auth-specific limit.

`--upstream-timeout` is one total budget from request arrival through authentication, authorization, upstream connection setup and request upload, and receipt of upstream response headers. Time spent authenticating and authorizing consumes that budget instead of resetting it. After headers arrive, the timeout is disarmed and response-body streaming continues until the stream completes, fails, or is canceled.

### How to update Go dependencies

To update the Go dependencies run `make update-go-deps`.

This might be useful to do during a release.

## Why?

You may ask yourself, why not just use the Kubernetes apiserver proxy functionality? There are two reasons why this makes sense, the first is to take load off of the Kubernetes API, so it can be used for actual requests serving the cluster components, rather than in order to serve client requests. The second and more important reason is, this proxy is intended to be a sidecar that accepts incoming HTTP requests. This way, one can ensure that a request is truly authorized, instead of being able to access an application simply because an entity has network access to it.

## Motivation

I developed this proxy in order to be able to protect [Prometheus](https://prometheus.io/) metrics endpoints. In a scenario, where an attacker might obtain full control over a Pod, that attacker would have the ability to discover a lot of information about the workload as well as the current load of the respective workload. This information could originate for example from the [node-exporter](https://github.com/prometheus/node_exporter) and [kube-state-metrics](https://github.com/kubernetes/kube-state-metrics). Both of those metric sources can commonly be found in Prometheus monitoring stacks on [Kubernetes](https://kubernetes.io/).

This project was created to specifically solve the above problem, however, I felt there is a larger need for such a proxy in general.

## How does it work?

On an incoming request, kube-rbac-proxy first figures out which user is performing the request. The kube-rbac-proxy supports using client TLS certificates, as well as tokens. In case of a client certificates, the certificate is simply validated against the configured CA. In case of a bearer token being presented, the `authentication.k8s.io` is used to perform a `TokenReview`.

Once a user has been authenticated, again the `authentication.k8s.io` is used to perform a `SubjectAccessReview`, in order to authorize the respective request, to ensure the authenticated user has the required RBAC roles.

## Notes on ServiceAccount token security

Note that when using tokens for authentication, the receiving side can use the token to impersonate the client. Only use token authentication, when the receiving side is already higher privileged or the token itself is super low privileged, such as when the only roles bound to it are for authorization purposes with this project. Passing around highly privileged tokens is a security risk, and is not recommended.

This project was built to be used to protect metrics of cluster components. These cluster components are much higher privileged than the Prometheus Pod, so if those Pods were to use the token provided by Prometheus it would actually be lower privileged. It is not recommended to use this method for non infrastructure components.

For better security properties use mTLS for authentication instead, and for user authentication, other methods have yet to be added.

## Why are NetworkPolicies not enough?

There are a couple of reasons why the existence of NetworkPolicies may not cover the same use case(s):

* NetworkPolicies are not available in all providers, installers and distros.
* NetworkPolicies do not apply to Pods with HostNetworking enabled, the use case I created this project with the Prometheus node-exporter requires this.
* Once TLS/OIDC is supported, the kube-rbac-proxy can be used to perform AuthN/AuthZ on users.

## Differentiation to [Envoy](https://www.envoyproxy.io/)/[Istio](https://istio.io/)

This projects is not intended to compete with Envoy or IstioMesh. Although on the surface they seem similar, the goals and usage complement each other. It's perfectly ok to use Envoy as the ingress point of traffic of a Pod, which then forwards traffic to the kube-rbac-proxy, which in turn then proxies to the actually serving application.

Additionally, to my knowledge Envoy neither has nor plans Kubernetes specific RBAC/AuthZ support (maybe it shouldn’t even). My knowledge may very well be incomplete, please point out if it is. After all I'm happy if I don't have to maintain more code, but as long as this serves a purpose to me and no other project can provide it, I'll maintain this.

## Testing

To run tests locally, you need to have [kind](https://kind.sigs.k8s.io/) installed.
By default it uses the default cluster, so be aware that **it overrides your default kind cluster**.

The command to execute the tests is: `make test-local`.

## Roadmap

PRs are more than welcome!

* Tests
