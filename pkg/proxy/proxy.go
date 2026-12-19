/*
Copyright 2017 Frederic Branczyk All rights reserved.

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

package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"text/template"

	"github.com/brancz/kube-rbac-proxy/pkg/authn"
	"github.com/brancz/kube-rbac-proxy/pkg/authz"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/klog/v2"
)

// Config holds proxy authorization and authentication settings
type Config struct {
	Authentication *authn.AuthnConfig
	Authorization  *authz.Config
}

func NewKubeRBACProxyAuthorizerAttributesGetter(authzConfig *authz.Config) *krpAuthorizerAttributesGetter {
	return &krpAuthorizerAttributesGetter{authzConfig}
}

type krpAuthorizerAttributesGetter struct {
	authzConfig *authz.Config
}

// GetRequestAttributes populates authorizer attributes for the requests to kube-rbac-proxy.
// When authorization.endpoints matches the request path, only Format2 endpoint rules apply.
// Otherwise top-level resourceAttributes and rewrites (Format1) are used.
func (n krpAuthorizerAttributesGetter) GetRequestAttributes(u user.Info, r *http.Request) ([]authorizer.Attributes, error) {
	// Non-nil authorization is enforced in Complete before the server starts; this branch is defensive.
	if n.authzConfig == nil {
		klog.Error("GetRequestAttributes: authorization config is nil")
		return nil, fmt.Errorf("error during authorization")
	}

	// Format2 endpoints take precedence over Format1 when the path matches.
	// Attributes are not logged: template fields can carry request header/query values.
	if len(n.authzConfig.Endpoints) > 0 {
		attrs, matched, err := authz.EndpointAttributesFromRequest(u, r, n.authzConfig)
		if err != nil {
			return nil, err
		}
		if matched {
			return attrs, nil
		}
	}

	apiVerb := "*"
	switch r.Method {
	case "POST":
		apiVerb = "create"
	case "GET":
		apiVerb = "get"
	case "PUT":
		apiVerb = "update"
	case "PATCH":
		apiVerb = "patch"
	case "DELETE":
		apiVerb = "delete"
	}

	// If Format1 resourceAttributes supplies an explicit verb, it overrides the verb inferred from HTTP method.
	if n.authzConfig.ResourceAttributes != nil && n.authzConfig.ResourceAttributes.Verb != "" {
		apiVerb = n.authzConfig.ResourceAttributes.Verb
	}

	var allAttrs []authorizer.Attributes

	// Format1 with no resource block: authorize as a non-resource request against the incoming URL path.
	if n.authzConfig.ResourceAttributes == nil {
		allAttrs = append(allAttrs, authorizer.AttributesRecord{
			User:            u,
			Verb:            apiVerb,
			Namespace:       "",
			APIGroup:        "",
			APIVersion:      "",
			Resource:        "",
			Subresource:     "",
			Name:            "",
			ResourceRequest: false,
			Path:            r.URL.Path,
		})
		return allAttrs, nil
	}

	// Format1 with fixed resourceAttributes and no rewrites: emit a single resource SAR with literal fields.
	if n.authzConfig.Rewrites == nil {
		allAttrs = append(allAttrs, authorizer.AttributesRecord{
			User:            u,
			Verb:            apiVerb,
			Namespace:       n.authzConfig.ResourceAttributes.Namespace,
			APIGroup:        n.authzConfig.ResourceAttributes.APIGroup,
			APIVersion:      n.authzConfig.ResourceAttributes.APIVersion,
			Resource:        n.authzConfig.ResourceAttributes.Resource,
			Subresource:     n.authzConfig.ResourceAttributes.Subresource,
			Name:            n.authzConfig.ResourceAttributes.Name,
			ResourceRequest: true,
		})
		return allAttrs, nil
	}

	params := authz.CollectRewriteParams(r, n.authzConfig.Rewrites)

	if len(params) > authz.MaxRewriteAuthorizationRecords {
		return nil, fmt.Errorf("rewrite expansion exceeds %d authorization records for a single request", authz.MaxRewriteAuthorizationRecords)
	}
	if slices.Contains(params, "") {
		return nil, fmt.Errorf("authorization rewrite input has an empty value")
	}

	// Format1 with rewrites: one SAR per collected rewrite value, expanding {{ .Value }} in resource field templates.
	for _, param := range params {
		ra := n.authzConfig.ResourceAttributes
		namespace, err := executeRewriteTemplate(ra.CachedTemplates, ra.Namespace, "namespace", param)
		if err != nil {
			return nil, err
		}
		apiGroup, err := executeRewriteTemplate(ra.CachedTemplates, ra.APIGroup, "apiGroup", param)
		if err != nil {
			return nil, err
		}
		apiVersion, err := executeRewriteTemplate(ra.CachedTemplates, ra.APIVersion, "apiVersion", param)
		if err != nil {
			return nil, err
		}
		resource, err := executeRewriteTemplate(ra.CachedTemplates, ra.Resource, "resource", param)
		if err != nil {
			return nil, err
		}
		subresource, err := executeRewriteTemplate(ra.CachedTemplates, ra.Subresource, "subresource", param)
		if err != nil {
			return nil, err
		}
		name, err := executeRewriteTemplate(ra.CachedTemplates, ra.Name, "name", param)
		if err != nil {
			return nil, err
		}
		attrs := authorizer.AttributesRecord{
			User:            u,
			Verb:            apiVerb,
			Namespace:       namespace,
			APIGroup:        apiGroup,
			APIVersion:      apiVersion,
			Resource:        resource,
			Subresource:     subresource,
			Name:            name,
			ResourceRequest: true,
		}
		allAttrs = append(allAttrs, attrs)
	}
	return allAttrs, nil
}

// executeRewriteTemplate expands a Format1 resourceAttributes template with a
// rewrite value. Templates are parsed once at config load by
// ValidateFormat1Templates and cached; if the cache is empty (validation was
// skipped) the template is parsed here. The rewrite value is deliberately
// excluded from error messages: rewrite sources can carry credentials (e.g.
// Authorization headers), and logging it would leak secrets (CWE-532).
func executeRewriteTemplate(cache map[string]*template.Template, templateString, fieldName, value string) (string, error) {
	tmpl, ok := cache[templateString]
	if !ok {
		var err error
		tmpl, err = template.New("valueTemplate").Parse(templateString)
		if err != nil {
			return "", fmt.Errorf("resourceAttributes.%s: failed to parse template: %w", fieldName, err)
		}
	}
	out := bytes.NewBuffer(nil)
	if err := tmpl.Execute(out, struct{ Value string }{Value: value}); err != nil {
		return "", fmt.Errorf("resourceAttributes.%s: failed to execute template: %w", fieldName, err)
	}
	return out.String(), nil
}
