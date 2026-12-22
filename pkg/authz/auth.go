/*
Copyright 2017 Frederic Branczyk Authors.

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

package authz

import (
	"context"
	"errors"
	"fmt"
	"text/template"
	"time"

	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/authorization/authorizerfactory"
	"k8s.io/apiserver/pkg/server/options"
	authorizationclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
)

// Config holds configuration enabling request authorization
type Config struct {
	// Format1: query/header values for templated resourceAttributes (endpoint rules use their own rewrites).
	Rewrites *SubjectAccessReviewRewrites `json:"rewrites,omitempty"`
	// Format1: SAR resource fields; nil authorizes the request URL as a non-resource path.
	ResourceAttributes *ResourceAttributes `json:"resourceAttributes,omitempty"`
	// Not loaded from YAML (json:"-"); unused by kube-rbac-proxy.
	ResourceAttributesFile string `json:"-"`
	// Optional allow-list checked before SubjectAccessReview.
	Static []StaticAuthorizationConfig `json:"static,omitempty"`
	// Format2: path/method-scoped SAR rules; when the path matches, these replace Format1 for that request.
	Endpoints []Endpoint `json:"endpoints,omitempty"`
}

// SubjectAccessReviewRewrites describes how SubjectAccessReview may be
// rewritten on a given request.
type SubjectAccessReviewRewrites struct {
	ByQueryParameter *QueryParameterRewriteConfig `json:"byQueryParameter,omitempty"`
	ByHTTPHeader     *HTTPHeaderRewriteConfig     `json:"byHttpHeader,omitempty"`
}

// QueryParameterRewriteConfig describes which HTTP URL query parameter is to
// be used to rewrite a SubjectAccessReview on a given request.
type QueryParameterRewriteConfig struct {
	Name string `json:"name,omitempty"`
}

// HTTPHeaderRewriteConfig describes which HTTP header is to
// be used to rewrite a SubjectAccessReview on a given request.
type HTTPHeaderRewriteConfig struct {
	Name string `json:"name,omitempty"`
}

// ResourceAttributes describes attributes available for resource request authorization
type ResourceAttributes struct {
	Namespace   string `json:"namespace,omitempty"`
	APIGroup    string `json:"apiGroup,omitempty"`
	APIVersion  string `json:"apiVersion,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Subresource string `json:"subresource,omitempty"`
	Name        string `json:"name,omitempty"`
	Verb        string `json:"verb,omitempty"`

	// CachedTemplates stores parsed templates keyed by the original template
	// string. Populated by ValidateFormat1Templates. json:"-" prevents serialization.
	CachedTemplates map[string]*template.Template `json:"-"`
}

// StaticAuthorizationConfig describes what is needed to specify a static
// authorization.
type StaticAuthorizationConfig struct {
	User            UserConfig
	Verb            string `json:"verb,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	APIGroup        string `json:"apiGroup,omitempty"`
	Resource        string `json:"resource,omitempty"`
	Subresource     string `json:"subresource,omitempty"`
	Name            string `json:"name,omitempty"`
	ResourceRequest bool   `json:"resourceRequest,omitempty"`
	Path            string `json:"path,omitempty"`
}

type UserConfig struct {
	Name   string   `json:"name,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// NewSarAuthorizer creates an authorizer compatible with the kubelet's needs
func NewSarAuthorizer(client authorizationclient.AuthorizationV1Interface) (authorizer.Authorizer, error) {
	if client == nil {
		return nil, errors.New("no client provided, cannot use webhook authorization")
	}
	authorizerConfig := authorizerfactory.DelegatingAuthorizerConfig{
		SubjectAccessReviewClient: client,
		// Defaults are most probably taken from: kubernetes/pkg/kubelet/apis/config/v1beta1/defaults.go
		// Defaults that are more reasonable: apiserver/pkg/server/options/authorization.go
		AllowCacheTTL:       5 * time.Minute,
		DenyCacheTTL:        30 * time.Second,
		WebhookRetryBackoff: options.DefaultAuthWebhookRetryBackoff(),
	}
	return authorizerConfig.New()
}

type staticAuthorizer struct {
	config []StaticAuthorizationConfig
}

func (saConfig StaticAuthorizationConfig) Matches(a authorizer.Attributes) bool {
	isAllowed := func(staticConf string, requestVal string) bool {
		if staticConf == "" {
			return true
		} else {
			return staticConf == requestVal
		}
	}

	// isAllowedInList reports whether the request value is contained in the
	// configured list. An empty configured list matches any value (the
	// field is not restricted).
	isAllowedInList := func(staticConf []string, requestVal string) bool {
		if len(staticConf) == 0 {
			return true
		}
		for _, v := range staticConf {
			if v == requestVal {
				return true
			}
		}
		return false
	}

	user := a.GetUser()
	userName := ""
	if user != nil {
		userName = user.GetName()
	}

	// When groups are configured, the request user must be a member of at
	// least one of them. A group-only rule (name empty, groups non-empty)
	// previously matched every authenticated user because Groups was never
	// compared (RHAI-22813).
	groupsMatch := true
	if len(saConfig.User.Groups) > 0 {
		groupsMatch = false
		if user != nil {
			for _, g := range user.GetGroups() {
				if isAllowedInList(saConfig.User.Groups, g) {
					groupsMatch = true
					break
				}
			}
		}
	}

	if isAllowed(saConfig.User.Name, userName) &&
		groupsMatch &&
		isAllowed(saConfig.Verb, a.GetVerb()) &&
		isAllowed(saConfig.Namespace, a.GetNamespace()) &&
		isAllowed(saConfig.APIGroup, a.GetAPIGroup()) &&
		isAllowed(saConfig.Resource, a.GetResource()) &&
		isAllowed(saConfig.Subresource, a.GetSubresource()) &&
		isAllowed(saConfig.Name, a.GetName()) &&
		isAllowed(saConfig.Path, a.GetPath()) &&
		saConfig.ResourceRequest == a.IsResourceRequest() {
		return true
	}
	return false
}

func (sa staticAuthorizer) Authorize(ctx context.Context, a authorizer.Attributes) (authorized authorizer.Decision, reason string, err error) {
	// compare a against the configured static auths
	for _, saConfig := range sa.config {
		if saConfig.Matches(a) {
			return authorizer.DecisionAllow, "found corresponding static auth config", nil
		}
	}

	return authorizer.DecisionNoOpinion, "", nil
}

// ConditionsAwareAuthorize is not conditions-aware, converts the Authorize decision.
func (sa staticAuthorizer) ConditionsAwareAuthorize(ctx context.Context, a authorizer.Attributes) authorizer.ConditionsAwareDecision {
	return authorizer.ConditionsAwareDecisionFromParts(sa.Authorize(ctx, a))
}

// EvaluateConditions is not supported by this authorizer.
func (staticAuthorizer) EvaluateConditions(_ context.Context, _ authorizer.ConditionsAwareDecision, _ authorizer.ConditionsData) (authorizer.Decision, string, error) {
	return authorizer.DecisionDeny, "", authorizer.ErrorConditionEvaluationNotSupported
}

func NewStaticAuthorizer(config []StaticAuthorizationConfig) (*staticAuthorizer, error) {
	for _, c := range config {
		if c.ResourceRequest != (c.Path == "") {
			return nil, fmt.Errorf("invalid configuration: resource requests must not include a path: %v", config)
		}
	}
	return &staticAuthorizer{config}, nil
}

// ValidateFormat1Templates parses all Format1 resourceAttributes templates
// and returns an error if any fail to parse. This mirrors the Format2
// validation in ValidateAuthorizationConfig and catches malformed operator
// configuration at startup instead of panicking per request.
func ValidateFormat1Templates(cfg *Config) error {
	if cfg == nil || cfg.ResourceAttributes == nil || cfg.Rewrites == nil {
		// Without rewrites the fields are sent as literals, not templates,
		// so there is nothing to validate.
		return nil
	}
	ra := cfg.ResourceAttributes
	// verb is excluded: the rewrite path uses it as a literal override
	// (proxy.go overrides apiVerb with it before template expansion), not
	// as a template that gets expanded per rewrite value.
	fields := []struct {
		name  string
		value string
	}{
		{"namespace", ra.Namespace},
		{"apiGroup", ra.APIGroup},
		{"apiVersion", ra.APIVersion},
		{"resource", ra.Resource},
		{"subresource", ra.Subresource},
		{"name", ra.Name},
	}
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		tmpl, err := template.New("valueTemplate").Parse(f.value)
		if err != nil {
			return fmt.Errorf("authorization.resourceAttributes.%s: invalid template: %w", f.name, err)
		}
		if ra.CachedTemplates == nil {
			ra.CachedTemplates = make(map[string]*template.Template)
		}
		ra.CachedTemplates[f.value] = tmpl
	}
	return nil
}
