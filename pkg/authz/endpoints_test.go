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

package authz

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

func testUser(name string) user.Info {
	return &user.DefaultInfo{Name: name}
}

func TestMatchEndpoint(t *testing.T) {
	cases := []struct {
		pattern       string
		path          string
		expectedMatch bool
	}{
		{"/api/v1/jobs", "/api/v1/jobsabc", false},
		{"/api/v1/jobs", "/api/v1/jobs/123", false},
		{"/api/v1/jobs/*", "/api/v1/jobs", false},
		{"/api/v1/jobs/*", "/api/v1/jobs/123", true},
		{"/api/v1/jobs/*", "/api/v1/jobs/123/details", false},
		{"/api/*/jobs/*", "/api/v2/jobs/abc", true},
		{"/api/*/jobs/*", "/api/v2/users/123", false},
		{"/api/v1/evaluations/jobs/*/events", "/api/v1/evaluations/jobs", false},
		{"/api/v1/evaluations/jobs/*/events", "/api/v1/evaluations/jobs/j1/events", true},
		{"/api/v1/evaluations/jobs/*/events", "/api/v1/evaluations/jobs/j1/events/extra", false},
		{"/api/v1/jobs/*", "//api/v1/jobs/99", true},
		{"/api/v1/jobs/*", "/api/v1/jobs/99/", true},
		{"/", "/", true},
		{"/{tenant}", "/", false},
		{"/{tenant}", "/books", true},
		{"/*", "/", false},
		{"/api/v1/{tenant}", "/api/v1/", false},
	}

	for _, c := range cases {
		ep := Endpoint{Path: c.pattern, PathParts: strings.Split(c.pattern, "/")}
		match := MatchEndpoint(c.path, ep)
		if match != c.expectedMatch {
			t.Errorf("MatchEndpoint(%q, pattern %q) = %v, want %v", c.path, c.pattern, match, c.expectedMatch)
		}
	}
}

func testFormat2Config(pattern string, rewrites SubjectAccessReviewRewrites, namespaceTemplate string) *Config {
	return &Config{
		Endpoints: []Endpoint{{
			Path: pattern,
			Mappings: []EndpointMapping{{
				Methods: []string{http.MethodPost},
				Resources: []EndpointResourceRule{{
					Rewrites: rewrites,
					ResourceAttributes: ResourceAttributes{
						Namespace: namespaceTemplate,
						APIGroup:  "trustyai.opendatahub.io",
						Resource:  "status-events",
					},
				}},
			}},
		}},
	}
}

// A non-canonical pattern is normalized at load and must match the requests
// it was intended for; silently never matching is the vulnerability.
func TestMatchEndpoint_NonCanonicalPatterns(t *testing.T) {
	cases := []struct {
		name     string
		pattern  string
		requests []struct {
			path     string
			expected bool
		}
	}{
		{
			name:    "trailing slash",
			pattern: "/api/v1/jobs/",
			requests: []struct {
				path     string
				expected bool
			}{
				{"/api/v1/jobs", true},
				{"/api/v1/jobs/", true},
				{"/api/v1/jobs/extra", false},
			},
		},
		{
			name:    "missing leading slash",
			pattern: "api/v1/jobs",
			requests: []struct {
				path     string
				expected bool
			}{
				{"/api/v1/jobs", true},
				{"/api/v1/jobs/", true},
				{"api/v1/jobs", true},
			},
		},
		{
			name:    "duplicate slashes",
			pattern: "/api//v1/jobs",
			requests: []struct {
				path     string
				expected bool
			}{
				{"/api/v1/jobs", true},
				{"/api//v1/jobs", true},
				{"/api/v1/jobs/extra", false},
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := testFormat2Config(c.pattern, SubjectAccessReviewRewrites{}, "{{.FromHeader}}")

			if err := ValidateAuthorizationConfig(cfg); err != nil {
				t.Fatalf("pattern %q rejected at startup, but normalization must make it valid: %v", c.pattern, err)
			}

			cfg.PrepareEndpoints()
			endpoint := cfg.Endpoints[0]
			for _, r := range c.requests {
				if got := MatchEndpoint(r.path, endpoint); got != r.expected {
					t.Errorf(
						"MatchEndpoint(%q, pattern %q) = %v, want %v: non-canonical pattern was accepted at startup but silently never matches",
						r.path, c.pattern, got, r.expected,
					)
				}
			}
		})
	}
}

func TestHTTPToKubeVerb(t *testing.T) {
	if got, want := HTTPToKubeVerb(http.MethodPost), "create"; got != want {
		t.Fatalf("HTTPToKubeVerb(POST) = %q, want %q", got, want)
	}
}

func TestMatchMethods(t *testing.T) {
	if matchMethods(http.MethodGet, nil) {
		t.Fatal("nil methods slice must not match")
	}
	if matchMethods(http.MethodGet, []string{}) {
		t.Fatal("empty methods slice must not match")
	}
	if !matchMethods(http.MethodGet, []string{"get", "head"}) {
		t.Fatal("GET must match entry")
	}
	if matchMethods(http.MethodPost, []string{"get"}) {
		t.Fatal("POST must not match GET-only list")
	}
	if !matchMethods("GET", []string{"get"}) {
		t.Fatal("method matching must be case-insensitive")
	}
}

func TestValidateAuthorizationConfig_EndpointMappingsMethods(t *testing.T) {
	if err := ValidateAuthorizationConfig(nil); err != nil {
		t.Fatalf("nil config: %v", err)
	}
	if err := ValidateAuthorizationConfig(&Config{}); err != nil {
		t.Fatalf("empty endpoints: %v", err)
	}
	err := ValidateAuthorizationConfig(&Config{
		Endpoints: []Endpoint{{
			Path: "/p",
			Mappings: []EndpointMapping{{
				Methods:   nil,
				Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
			}},
		}},
	})
	if err == nil {
		t.Fatal("expected error for nil methods")
	}
	err = ValidateAuthorizationConfig(&Config{
		Endpoints: []Endpoint{{
			Path: "/p",
			Mappings: []EndpointMapping{{
				Methods:   []string{},
				Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
			}},
		}},
	})
	if err == nil {
		t.Fatal("expected error for empty methods")
	}
	if err := ValidateAuthorizationConfig(&Config{
		Endpoints: []Endpoint{{
			Path: "/p",
			Mappings: []EndpointMapping{{
				Methods:   []string{"get"},
				Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
			}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPathParamsRefs(t *testing.T) {
	cases := []struct {
		template string
		want     []string
	}{
		{`{{ index .PathParams "a" }}`, []string{"a"}},
		{`{{ .PathParams.a }}`, []string{"a"}},
		{`ns-{{ index .PathParams "a" }}`, []string{"a"}},
		{`{{ index .PathParams "a" }}-suffix`, []string{"a"}},
		{`ns-{{ .PathParams.a }}-suffix`, []string{"a"}},
		{`{{ index .PathParams "a" }}-{{ index .PathParams "b" }}`, []string{"a", "b"}},
		{`{{ index .PathParams "a" }}{{ .PathParams.b }}`, []string{"a", "b"}},
		{`{{ .PathParams.a }}{{ .PathParams.b }}`, []string{"a", "b"}},
		{`{{ if .PathParams.a }}x{{ end }}`, []string{"a"}},
		{`{{ with index .PathParams "a" }}{{ . }}{{ end }}`, []string{"a"}},
		{"{{ index\n.PathParams\n\"a\" }}", []string{"a"}},
		{`{{ (index .PathParams "a") }}`, []string{"a"}},
		{"{{ index .PathParams `a` }}", []string{"a"}},
		{"{{ index (.PathParams) `a` }}", []string{"a"}},
		{"{{ index (.PathParams) \"a\" }}", []string{"a"}},
		{`{{ index .OtherMap "a" }}`, nil},
		{`{{ .FromHeader }}`, nil},
		{``, nil},
	}
	for _, c := range cases {
		analysis, err := analyzeCaptureTemplate(c.template)
		if err != nil {
			t.Fatalf("parse %q: %v", c.template, err)
		}
		var got []string
		for _, ref := range analysis.refs {
			got = append(got, *ref.name)
		}
		want := c.want
		slices.Sort(got)
		slices.Sort(want)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("capture references in %q = %v, want %v", c.template, got, want)
		}
	}
}

func TestValidateAuthorizationConfig_pathCaptureReferences(t *testing.T) {
	cfg := func(path, namespaceTemplate string) *Config {
		return &Config{Endpoints: []Endpoint{{
			Path: path,
			Mappings: []EndpointMapping{{
				Methods: []string{"get"},
				Resources: []EndpointResourceRule{{
					ResourceAttributes: ResourceAttributes{Namespace: namespaceTemplate, Verb: "get"},
				}},
			}},
		}}}
	}
	cases := []struct {
		name   string
		cfg    *Config
		substr string
	}{
		{
			name:   "unknown capture via index",
			cfg:    cfg("/api/{a}/x", `{{ index .PathParams "z" }}`),
			substr: "references unknown path capture",
		},
		{
			name: "known capture via index",
			cfg:  cfg("/api/{a}/x", `{{ index .PathParams "a" }}`),
		},
		{
			name:   "unknown capture via field access",
			cfg:    cfg("/api/{a}/x", `{{ .PathParams.z }}`),
			substr: "references unknown path capture",
		},
		{
			name: "known capture via field access",
			cfg:  cfg("/api/{a}/x", `{{ .PathParams.a }}`),
		},
		{
			name:   "unknown capture via backquoted index",
			cfg:    cfg("/api/{a}/x", "{{ index .PathParams `z` }}"),
			substr: "references unknown path capture",
		},
		{
			name:   "unknown capture via parenthesized index",
			cfg:    cfg("/api/{a}/x", `{{ index (.PathParams) "z" }}`),
			substr: "references unknown path capture",
		},
		{
			name:   "unknown capture via root-qualified index",
			cfg:    cfg("/api/{a}/x", `{{ index ($.PathParams) "z" }}`),
			substr: `references unknown path capture "z"`,
		},
		{
			name:   "empty capture key",
			cfg:    cfg("/api/{a}/x", `{{ index .PathParams "" }}`),
			substr: `references unknown path capture ""`,
		},
		{
			name: "capture notation in text, comment and literal",
			cfg:  cfg("/api/{a}/x", `ns-.PathParams.z{{/* .PathParams.z */}}{{ printf "%s" ".PathParams.z" }}`),
		},
		{
			name:   "unknown capture embedded in combined template",
			cfg:    cfg("/api/{a}/x", `ns-{{ index .PathParams "a" }}-{{ .PathParams.z }}`),
			substr: "references unknown path capture",
		},
		{
			name:   "reference is a prefix of a defined capture",
			cfg:    cfg("/api/{a}/x", `{{ index .PathParams "ab" }}`),
			substr: `references unknown path capture "ab"`,
		},
		{
			name:   "defined capture is a prefix of the reference",
			cfg:    cfg("/api/{ab}/x", `{{ index .PathParams "a" }}`),
			substr: `references unknown path capture "a"`,
		},
		{
			name:   "field-form near miss of a defined capture",
			cfg:    cfg("/api/{a}/x", `{{ .PathParams.ab }}`),
			substr: `references unknown path capture "ab"`,
		},
		{
			name:   "case-sensitive capture match",
			cfg:    cfg("/api/{a}/x", `{{ index .PathParams "A" }}`),
			substr: `references unknown path capture "A"`,
		},
		{
			name:   "capture reference without any captures in pattern",
			cfg:    cfg("/api/v1/x", `{{ index .PathParams "tenant" }}`),
			substr: "references unknown path capture",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAuthorizationConfig(tc.cfg)
			if tc.substr == "" {
				if err != nil {
					t.Fatalf("ValidateAuthorizationConfig() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("ValidateAuthorizationConfig() err=%v, want substring %q", err, tc.substr)
			}
		})
	}
}

func TestValidateAuthorizationConfig_invalidEndpointShape(t *testing.T) {
	cases := []struct {
		name   string
		cfg    *Config
		substr string
	}{
		{
			name: "empty path",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: "",
				Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}},
			}}},
			substr: "path must be non-empty",
		},
		{
			name: "whitespace-only path",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: " \t ",
				Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}},
			}}},
			substr: "path must be non-empty",
		},
		{
			name: "no mappings",
			cfg: &Config{Endpoints: []Endpoint{{
				Path:     "/p",
				Mappings: nil,
			}}},
			substr: "mappings must contain",
		},
		{
			name: "empty mappings slice",
			cfg: &Config{Endpoints: []Endpoint{{
				Path:     "/p",
				Mappings: []EndpointMapping{},
			}}},
			substr: "mappings must contain",
		},
		{
			name: "empty resources",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: "/p",
				Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: nil,
				}},
			}}},
			substr: "at least one resource rule",
		},
		{
			name: "empty resources slice",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: "/p",
				Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{},
				}},
			}}},
			substr: "at least one resource rule",
		},
		{
			name: "byHttpHeader with empty name",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: "/p",
				Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						Rewrites:           SubjectAccessReviewRewrites{ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: ""}},
						ResourceAttributes: ResourceAttributes{Verb: "get", Resource: "pods"},
					}},
				}},
			}}},
			substr: "byHttpHeader",
		},
		{
			name: "parent segment collapses captures",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: "/api/v1/{tenant}/../{tenant2}",
				Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}},
			}}},
			substr: "must not contain",
		},
		{
			name: "degenerate dot path",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: ".",
				Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}},
			}}},
			substr: "must not contain",
		},
		{
			name: "degenerate parent path",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: "a/..",
				Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}},
			}}},
			substr: "must not contain",
		},
		{
			name: "byQueryParameter with empty name",
			cfg: &Config{Endpoints: []Endpoint{{
				Path: "/p",
				Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						Rewrites:           SubjectAccessReviewRewrites{ByQueryParameter: &QueryParameterRewriteConfig{Name: ""}},
						ResourceAttributes: ResourceAttributes{Verb: "get", Resource: "pods"},
					}},
				}},
			}}},
			substr: "byQueryParameter",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAuthorizationConfig(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("ValidateAuthorizationConfig() err=%v, want substring %q", err, tc.substr)
			}
		})
	}
}

func TestValidateAuthorizationConfigDoesNotMutateConfig(t *testing.T) {
	namespace := `{{ index .PathParams "a" }}`
	cfg := &Config{Endpoints: []Endpoint{
		{Path: "/api/{a}/x", Mappings: []EndpointMapping{{
			Methods:   []string{"get"},
			Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Namespace: namespace}}},
		}}},
		{Path: "/api/{b}/x", Mappings: []EndpointMapping{{
			Methods:   []string{"get"},
			Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Namespace: `{{ index .PathParams "b" }}`}}},
		}}},
	}}
	if err := ValidateAuthorizationConfig(cfg); err != nil {
		t.Fatalf("ValidateAuthorizationConfig() = %v, want nil (same-position capture duplicates are equivalent)", err)
	}
	if got := cfg.Endpoints[0].Mappings[0].Resources[0].ResourceAttributes.Namespace; got != namespace {
		t.Fatalf("validation mutated the live config: namespace template = %q", got)
	}
	cfg.PrepareEndpoints()
	req := httptest.NewRequest("GET", "/api/seg/x", nil)
	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if err != nil || !matched {
		t.Fatalf("matched=%v err=%v", matched, err)
	}
	if ns := attrs[0].GetNamespace(); ns != "seg" {
		t.Fatalf("namespace=%q, want %q (first rule must still render its capture)", ns, "seg")
	}
}

func TestValidateAuthorizationConfig_mappingResourceBudget(t *testing.T) {
	resources := make([]EndpointResourceRule, MaxRewriteAuthorizationRecords+1)
	for i := range resources {
		resources[i] = EndpointResourceRule{ResourceAttributes: ResourceAttributes{Verb: "get"}}
	}
	cfg := &Config{Endpoints: []Endpoint{{
		Path:     "/api/v1/jobs",
		Mappings: []EndpointMapping{{Methods: []string{"get"}, Resources: resources}},
	}}}
	err := ValidateAuthorizationConfig(cfg)
	if err == nil || !strings.Contains(err.Error(), "resource rules") {
		t.Fatalf("err=%v, want resource-count budget error", err)
	}
}

func TestValidateAuthorizationConfig_NormalizedPathOverlap(t *testing.T) {
	for _, tc := range []struct {
		name              string
		first             string
		second            string
		sameRules         bool
		firstMethod       string
		namespaceTemplate string
		wantError         bool
	}{
		{name: "normalized capture before literal", first: "/reports/{team}/", second: "/reports/books", wantError: true},
		{name: "normalized literal before capture", first: "reports/books", second: "/reports/{team}", wantError: true},
		{name: "partially overlapping patterns", first: "/reports//*/summary", second: "/reports/books/*", wantError: true},
		{name: "existing canonical overlap", first: "/reports/{team}", second: "/reports/books"},
		{name: "canonical endpoint first", first: "/reports/books", second: "/reports/{team}/"},
		{name: "disjoint normalized pattern", first: "/reports/{team}/", second: "/collections/books"},
		{name: "wildcard does not overlap root", first: "/*/", second: "/"},
		{name: "overlap with identical rules and bindings", first: "/reports/*/", second: "/reports/books", sameRules: true},
		{name: "overlap with equivalent method spelling", first: "/reports/*/", second: "/reports/books", sameRules: true, firstMethod: "post"},
		{name: "overlap with unused capture", first: "/reports/{team}/", second: "/reports/books", sameRules: true},
		{name: "overlap with different capture positions", first: "/reports/{team}/summary/", second: "/reports/books/{team}", sameRules: true, namespaceTemplate: "{{ .PathParams.team }}", wantError: true},
		{name: "overlap with different whole-map bindings", first: "/reports/{team}/", second: "/reports/books", sameRules: true, namespaceTemplate: "{{ printf \"%v\" .PathParams }}", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testFormat2Config(tc.first, SubjectAccessReviewRewrites{}, tc.namespaceTemplate)
			if tc.firstMethod != "" {
				cfg.Endpoints[0].Mappings[0].Methods = []string{tc.firstMethod}
			}
			second := testFormat2Config(tc.second, SubjectAccessReviewRewrites{}, tc.namespaceTemplate).Endpoints[0]
			if !tc.sameRules {
				second.Mappings[0].Methods = []string{http.MethodGet}
			}
			cfg.Endpoints = append(cfg.Endpoints, second)

			err := ValidateAuthorizationConfig(cfg)
			if !tc.wantError {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "after normalization") ||
				!strings.Contains(err.Error(), tc.first) || !strings.Contains(err.Error(), tc.second) {
				t.Fatalf("expected overlap error naming %q and %q, got %v", tc.first, tc.second, err)
			}
		})
	}
}

func TestValidateAuthorizationConfig_EquivalentMappings(t *testing.T) {
	rule := func(namespace string) EndpointResourceRule {
		return EndpointResourceRule{ResourceAttributes: ResourceAttributes{Namespace: namespace}}
	}
	mapping := func(method string, resources ...EndpointResourceRule) EndpointMapping {
		return EndpointMapping{Methods: []string{method}, Resources: resources}
	}

	for _, tc := range []struct {
		name      string
		first     []EndpointMapping
		second    []EndpointMapping
		wantError bool
	}{
		{
			name:   "template action spacing",
			first:  []EndpointMapping{mapping(http.MethodGet, rule(`{{.FromHeader}}`))},
			second: []EndpointMapping{mapping(http.MethodGet, rule(`{{ .FromHeader }}`))},
		},
		{
			name:      "template literal spacing",
			first:     []EndpointMapping{mapping(http.MethodGet, rule(`{{ print "one two" }}`))},
			second:    []EndpointMapping{mapping(http.MethodGet, rule(`{{ print "one  two" }}`))},
			wantError: true,
		},
		{
			name:   "disjoint method mappings reordered",
			first:  []EndpointMapping{mapping(http.MethodGet, rule("books")), mapping(http.MethodPost, rule("music"))},
			second: []EndpointMapping{mapping(http.MethodPost, rule("music")), mapping(http.MethodGet, rule("books"))},
		},
		{
			name:      "overlapping method mappings reordered",
			first:     []EndpointMapping{mapping(http.MethodGet, rule("books")), mapping(http.MethodGet, rule("music"))},
			second:    []EndpointMapping{mapping(http.MethodGet, rule("music")), mapping(http.MethodGet, rule("books"))},
			wantError: true,
		},
		{
			name:      "resource rule order differs",
			first:     []EndpointMapping{mapping(http.MethodGet, rule("books"), rule("music"))},
			second:    []EndpointMapping{mapping(http.MethodGet, rule("music"), rule("books"))},
			wantError: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Endpoints: []Endpoint{
				{Path: "/reports", Mappings: tc.first},
				{Path: "/reports/", Mappings: tc.second},
			}}
			err := ValidateAuthorizationConfig(cfg)
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "different rules") {
					t.Fatalf("expected different-rules error, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateAuthorizationConfig_RewriteNameComparison(t *testing.T) {
	const headerName = "x-tenant"
	cfg := testFormat2Config("/reports", SubjectAccessReviewRewrites{
		ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: headerName},
	}, "{{ .FromHeader }}")
	cfg.Endpoints = append(cfg.Endpoints, testFormat2Config("/reports/", SubjectAccessReviewRewrites{
		ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"},
	}, "{{ .FromHeader }}").Endpoints[0])
	if err := ValidateAuthorizationConfig(cfg); err != nil {
		t.Fatalf("header names should compare case-insensitively: %v", err)
	}
	if got := cfg.Endpoints[0].Mappings[0].Resources[0].Rewrites.ByHTTPHeader.Name; got != headerName {
		t.Fatalf("validation changed header name to %q", got)
	}

	cfg = testFormat2Config("/reports", SubjectAccessReviewRewrites{
		ByQueryParameter: &QueryParameterRewriteConfig{Name: "tenant"},
	}, "{{ .FromQueryString }}")
	cfg.Endpoints = append(cfg.Endpoints, testFormat2Config("/reports/", SubjectAccessReviewRewrites{
		ByQueryParameter: &QueryParameterRewriteConfig{Name: "Tenant"},
	}, "{{ .FromQueryString }}").Endpoints[0])
	if err := ValidateAuthorizationConfig(cfg); err == nil || !strings.Contains(err.Error(), "different rules") {
		t.Fatalf("query names should compare case-sensitively: %v", err)
	}
}

func TestValidateAuthorizationConfig_duplicateNormalizedPaths(t *testing.T) {
	rules := func(verb string) []EndpointMapping {
		return []EndpointMapping{{
			Methods:   []string{"get"},
			Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: verb}}},
		}}
	}
	cases := []struct {
		name    string
		entries []Endpoint
		substr  string
	}{
		{
			name: "trailing slash, different rules",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "/api/v1/jobs/", Mappings: rules("list")},
			},
			substr: "different rules",
		},
		{
			name: "missing leading slash, different rules",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "api/v1/jobs", Mappings: rules("list")},
			},
			substr: "different rules",
		},
		{
			name: "duplicate slashes, different rules",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "/api//v1/jobs", Mappings: rules("list")},
			},
			substr: "different rules",
		},
		{
			name: "identical paths, different rules",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "/api/v1/jobs", Mappings: rules("list")},
			},
			substr: "different rules",
		},
		{
			name: "identical paths, identical rules",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "/api/v1/jobs", Mappings: rules("get")},
			},
		},
		{
			name: "trailing slash, identical rules",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "/api/v1/jobs/", Mappings: rules("get")},
			},
		},
		{
			name: "identical paths, methods differ only in case",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: []EndpointMapping{{
					Methods:   []string{"GET"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}}},
				{Path: "/api/v1/jobs", Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}}},
			},
		},
		{
			name: "capture overlap, different rules",
			entries: []Endpoint{
				{Path: "/api/{a}/x", Mappings: rules("get")},
				{Path: "/api/{b}/x", Mappings: rules("list")},
			},
			substr: "different rules",
		},
		{
			name: "identical paths, same method set in different order",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: []EndpointMapping{{
					Methods:   []string{"GET", "post"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}}},
				{Path: "/api/v1/jobs", Mappings: []EndpointMapping{{
					Methods:   []string{"POST", "get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}}},
			},
		},
		{
			name: "identical paths, duplicated methods",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: []EndpointMapping{{
					Methods:   []string{"get", "get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}}},
				{Path: "/api/v1/jobs", Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Verb: "get"}}},
				}}},
			},
		},
		{
			name: "identical rules with same capture at different positions",
			entries: []Endpoint{
				{Path: "/catalog/{collection}/{item}", Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Namespace: `{{ index .PathParams "collection" }}`}}},
				}}},
				{Path: "/catalog/{item}/{collection}", Mappings: []EndpointMapping{{
					Methods:   []string{"get"},
					Resources: []EndpointResourceRule{{ResourceAttributes: ResourceAttributes{Namespace: `{{ index .PathParams "collection" }}`}}},
				}}},
			},
			substr: "different rules",
		},
		{
			name: "capture overlap with whole-map range, renamed captures",
			entries: []Endpoint{
				{Path: "/api/{a}/x", Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						ResourceAttributes: ResourceAttributes{Namespace: `{{ range $k, $v := .PathParams }}{{ $k }}{{ end }}`},
					}},
				}}},
				{Path: "/api/{b}/x", Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						ResourceAttributes: ResourceAttributes{Namespace: `{{ range $k, $v := .PathParams }}{{ $k }}{{ end }}`},
					}},
				}}},
			},
			substr: "different rules",
		},
		{
			name: "capture overlap with whole-map alias",
			entries: []Endpoint{
				testFormat2Config("/api/{a}/x", SubjectAccessReviewRewrites{}, `{{ $params := .PathParams }}{{ printf "%v" $params }}`).Endpoints[0],
				testFormat2Config("/api/{b}/x", SubjectAccessReviewRewrites{}, `{{ $params := .PathParams }}{{ printf "%v" $params }}`).Endpoints[0],
			},
			substr: "different rules",
		},
		{
			name: "capture overlap with different literal text",
			entries: []Endpoint{
				testFormat2Config("/api/{a}/x", SubjectAccessReviewRewrites{}, `{{ .PathParams.a }}{{ printf "%s" ".PathParams.a" }}`).Endpoints[0],
				testFormat2Config("/api/{b}/x", SubjectAccessReviewRewrites{}, `{{ .PathParams.b }}{{ printf "%s" ".PathParams.b" }}`).Endpoints[0],
			},
			substr: "different rules",
		},
		{
			name: "capture overlap, rules reference captures at the same position",
			entries: []Endpoint{
				{Path: "/api/{a}/x", Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						ResourceAttributes: ResourceAttributes{Namespace: `{{ index .PathParams "a" }}`},
					}},
				}}},
				{Path: "/api/{b}/x", Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						ResourceAttributes: ResourceAttributes{Namespace: `{{ index .PathParams "b" }}`},
					}},
				}}},
			},
		},
		{
			name: "capture overlap, rules reference captures at different positions",
			entries: []Endpoint{
				{Path: "/api/{a}/{b}", Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						ResourceAttributes: ResourceAttributes{Namespace: `{{ index .PathParams "a" }}`},
					}},
				}}},
				{Path: "/api/{c}/{d}", Mappings: []EndpointMapping{{
					Methods: []string{"get"},
					Resources: []EndpointResourceRule{{
						ResourceAttributes: ResourceAttributes{Namespace: `{{ index .PathParams "d" }}`},
					}},
				}}},
			},
			substr: "different rules",
		},
		{
			name: "capture overlap, identical rules",
			entries: []Endpoint{
				{Path: "/api/{a}/x", Mappings: rules("get")},
				{Path: "/api/{b}/x", Mappings: rules("get")},
			},
		},
		{
			name: "capture vs wildcard overlap, identical rules",
			entries: []Endpoint{
				{Path: "/api/{a}/x", Mappings: rules("get")},
				{Path: "/api/*/x", Mappings: rules("get")},
			},
		},
		{
			name: "duplicate path with empty mappings reports mappings error",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "/api/v1/jobs/", Mappings: nil},
			},
			substr: "mappings must contain",
		},
		{
			name: "distinct patterns",
			entries: []Endpoint{
				{Path: "/api/v1/jobs", Mappings: rules("get")},
				{Path: "/api/v1/jobs/*", Mappings: rules("list")},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{Endpoints: tc.entries}
			err := ValidateAuthorizationConfig(cfg)
			if tc.substr == "" {
				if err != nil {
					t.Fatalf("ValidateAuthorizationConfig() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("ValidateAuthorizationConfig() err=%v, want substring %q", err, tc.substr)
			}
		})
	}
}

func TestEndpointAttributesFromRequest_wrongHTTPMethodOnMatchedPath(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/evaluations/jobs/*/events",
			Mappings: []EndpointMapping{{
				Methods: []string{"post"},
				Resources: []EndpointResourceRule{{
					ResourceAttributes: ResourceAttributes{Verb: "create", Resource: "status-events"},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/evaluations/jobs/j1/events", nil)
	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if attrs != nil {
		t.Fatalf("expected nil attrs, got %#v", attrs)
	}
	if !matched {
		t.Fatal("expected matched path (Format2 owns the request)")
	}
	if !errors.Is(err, ErrEndpointMethodNotAllowed) {
		t.Fatalf("got err=%v, want ErrEndpointMethodNotAllowed", err)
	}
}

func TestEndpointAttributesFromRequest_StatusEvents(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/evaluations/jobs/*/events",
			Mappings: []EndpointMapping{{
				Methods: []string{"post"},
				Resources: []EndpointResourceRule{{
					Rewrites: SubjectAccessReviewRewrites{
						ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"},
					},
					ResourceAttributes: ResourceAttributes{
						Namespace: "{{.FromHeader}}",
						APIGroup:  "trustyai.opendatahub.io",
						Resource:  "status-events",
						Verb:      "create",
					},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/evaluations/jobs/job-1/events", nil)
	req.Header.Set("X-Tenant", "tenant-ns")

	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected path to match endpoints")
	}
	if len(attrs) != 1 {
		t.Fatalf("len(attrs)=%d, want 1", len(attrs))
	}
	rec := attrs[0].(authorizer.AttributesRecord)
	if rec.Namespace != "tenant-ns" || rec.APIGroup != "trustyai.opendatahub.io" || rec.Resource != "status-events" || rec.Verb != "create" {
		t.Fatalf("unexpected record: %#v", rec)
	}
}

func TestEndpointAttributesFromRequest_MissingHeader(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/evaluations/jobs/*/events",
			Mappings: []EndpointMapping{{
				Methods: []string{"post"},
				Resources: []EndpointResourceRule{{
					Rewrites: SubjectAccessReviewRewrites{
						ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"},
					},
					ResourceAttributes: ResourceAttributes{Namespace: "{{.FromHeader}}", Verb: "create"},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/evaluations/jobs/j1/events", nil)
	_, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if !matched {
		t.Fatal("expected matched path")
	}
	if err == nil {
		t.Fatal("expected error for missing header")
	}
}

func TestEndpointAttributesFromRequest_RejectsUnresolvedTemplateNamespace(t *testing.T) {
	cfg := testFormat2Config("/reports/{team}", SubjectAccessReviewRewrites{}, `{{ $params := .PathParams }}{{ index $params "missing" }}`)
	cfg.PrepareEndpoints()
	req := httptest.NewRequest(http.MethodPost, "/reports/books", nil)
	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if !matched || err == nil || len(attrs) != 0 {
		t.Fatalf("matched=%t, attrs=%v, err=%v; want matched endpoint with an error and no records", matched, attrs, err)
	}
}

func TestEndpointAttributesFromRequest_EmptyNamespace(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rewrites SubjectAccessReviewRewrites
		template string
		wantErr  bool
	}{
		{
			name:     "header template resolves empty",
			rewrites: SubjectAccessReviewRewrites{ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Scope"}},
			template: `{{ if eq .FromHeader "team" }}books{{ end }}`,
			wantErr:  true,
		},
		{
			name:     "query template resolves empty",
			rewrites: SubjectAccessReviewRewrites{ByQueryParameter: &QueryParameterRewriteConfig{Name: "scope"}},
			template: `{{ if eq .FromQueryString "team" }}books{{ end }}`,
			wantErr:  true,
		},
		{name: "namespace omitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testFormat2Config("/reports", tc.rewrites, tc.template)
			cfg.PrepareEndpoints()
			req := httptest.NewRequest(http.MethodPost, "/reports?scope=books", nil)
			req.Header.Set("X-Scope", "books")

			attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
			if !matched {
				t.Fatal("expected endpoint match")
			}
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "resourceAttributes.namespace") || len(attrs) != 0 {
					t.Fatalf("attrs=%v, err=%v; want namespace error and no records", attrs, err)
				}
			} else if err != nil || len(attrs) != 1 || attrs[0].GetNamespace() != "" {
				t.Fatalf("attrs=%v, err=%v; want one record without a namespace", attrs, err)
			}
		})
	}
}

func TestEndpointAttributesFromRequest_InvalidResourceAttributesTemplate(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/x",
			Mappings: []EndpointMapping{{
				Methods: []string{"get"},
				Resources: []EndpointResourceRule{{
					ResourceAttributes: ResourceAttributes{
						Namespace: "ns",
						Resource:  "pods",
						Verb:      "{{", // unclosed template action → parse error
					},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	_, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if !matched {
		t.Fatal("expected matched path")
	}
	if err == nil {
		t.Fatal("expected template parse error")
	}
	if !strings.Contains(err.Error(), "verb") || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEndpointAttributesFromRequest_NoMatchUsesFormat1(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/other",
			Mappings: []EndpointMapping{{
				Methods: []string{"get"},
				Resources: []EndpointResourceRule{{
					ResourceAttributes: ResourceAttributes{Resource: "should-not-use"},
				}},
			}},
		}},
		Rewrites: &SubjectAccessReviewRewrites{
			ByQueryParameter: &QueryParameterRewriteConfig{Name: "namespace"},
		},
		ResourceAttributes: &ResourceAttributes{
			Namespace:   "{{ .Value }}",
			APIVersion:  "v1",
			Resource:    "namespace",
			Subresource: "metrics",
		},
	}
	cfg.PrepareEndpoints()
	// This path does not match /api/v1/other. Format1 applies in pkg/proxy after
	// EndpointAttributesFromRequest returns matched=false. Here we only assert the latter:
	req := httptest.NewRequest(http.MethodGet, "/metrics?namespace=ns1", nil)
	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if matched {
		t.Fatal("did not expect endpoint match")
	}
	if attrs != nil {
		t.Fatalf("expected nil attrs from EndpointAttributesFromRequest, got %#v", attrs)
	}
}

func TestCollectRewriteParams(t *testing.T) {
	rw := &SubjectAccessReviewRewrites{
		ByQueryParameter: &QueryParameterRewriteConfig{Name: "ns"},
		ByHTTPHeader:     &HTTPHeaderRewriteConfig{Name: "X-Org"},
	}
	req := httptest.NewRequest(http.MethodGet, "/x?ns=a&ns=b", nil)
	req.Header.Set("X-Org", "c")
	params := CollectRewriteParams(req, rw)
	if len(params) != 3 {
		t.Fatalf("params=%v want len 3", params)
	}
}

func TestMatchEndpoint_CapturesNamedSegments(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    map[string]string
	}{
		{"/api/v1/tenants/{tenant}/metrics", "/api/v1/tenants/tenant-a/metrics", map[string]string{"tenant": "tenant-a"}},
		{"/api/{version}/tenants/{tenant}/jobs/{job}", "/api/v2/tenants/my-ns/jobs/job-1", map[string]string{"version": "v2", "tenant": "my-ns", "job": "job-1"}},
		{"/api/v1/jobs/*/{id}", "/api/v1/jobs/queue/123", map[string]string{"id": "123"}},
		{"/api/v1/jobs", "/api/v1/jobs", map[string]string{}},
	}
	for _, c := range cases {
		ep := Endpoint{Path: c.pattern, PathParts: strings.Split(c.pattern, "/")}
		if !MatchEndpoint(c.path, ep) {
			t.Errorf("MatchEndpoint(%q, %q): expected match", c.path, c.pattern)
			continue
		}
		captured := extractPathCaptures(c.path, ep)
		if !reflect.DeepEqual(captured, c.want) {
			t.Errorf("extractPathCaptures(%q, %q) captured=%v, want %v", c.path, c.pattern, captured, c.want)
		}
	}
}

func TestEndpointAttributesFromRequest_NamedPathCaptures(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/tenants/{tenant}/reports/{report}",
			Mappings: []EndpointMapping{{
				Methods: []string{"get"},
				Resources: []EndpointResourceRule{{
					ResourceAttributes: ResourceAttributes{
						Namespace: "{{ index .PathParams \"tenant\" }}",
						Name:      "{{ index .PathParams \"report\" }}",
						APIGroup:  "reports.example.io",
						Resource:  "reports",
					},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/tenant-a/reports/report-17", nil)
	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected path to match")
	}
	if len(attrs) != 1 {
		t.Fatalf("len(attrs)=%d, want 1", len(attrs))
	}
	rec := attrs[0].(authorizer.AttributesRecord)
	if rec.Namespace != "tenant-a" || rec.Name != "report-17" {
		t.Fatalf("unexpected resource identity: namespace=%q name=%q", rec.Namespace, rec.Name)
	}
	if rec.APIGroup != "reports.example.io" || rec.Resource != "reports" {
		t.Fatalf("unexpected resource: apiGroup=%q resource=%q", rec.APIGroup, rec.Resource)
	}
}

func TestEndpointAttributesFromRequest_PathDoesNotPopulateValue(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/namespaces/{namespace}/pods",
			Mappings: []EndpointMapping{{
				Methods: []string{"get"},
				Resources: []EndpointResourceRule{{
					ResourceAttributes: ResourceAttributes{
						Name:     "{{.Value}}",
						Resource: "pods",
					},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/namespaces/kube-system/pods", nil)
	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected match")
	}
	rec := attrs[0].(authorizer.AttributesRecord)
	if rec.Name != "" {
		t.Fatalf("Name=%q, want empty because .Value is reserved for rewrites", rec.Name)
	}
}

func TestEndpointAttributesFromRequest_LegacyWildcardHeaderRewrite(t *testing.T) {
	// Legacy '*' segments still match, while the header supplies .Value for the SAR template.
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/tenants/*/events",
			Mappings: []EndpointMapping{{
				Methods: []string{"post"},
				Resources: []EndpointResourceRule{{
					Rewrites: SubjectAccessReviewRewrites{
						ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"},
					},
					ResourceAttributes: ResourceAttributes{
						Namespace: "{{.Value}}",
						Resource:  "events",
						Verb:      "create",
					},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/path-ns/events", nil)
	req.Header.Set("X-Tenant", "header-ns")

	attrs, _, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if err != nil {
		t.Fatal(err)
	}
	rec := attrs[0].(authorizer.AttributesRecord)
	if rec.Namespace != "header-ns" {
		t.Fatalf("Namespace=%q, want %q (legacy wildcard must not replace header .Value)", rec.Namespace, "header-ns")
	}
}

// Every repeated header value is forwarded upstream, so all must be authorized.
func TestEndpointAttributesFromRequest_RepeatedHeaderValues(t *testing.T) {
	cfg := testFormat2Config(
		"/api/v1/tenants/{tenant}/events",
		SubjectAccessReviewRewrites{ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"}},
		"{{.FromHeader}}",
	)
	cfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events", nil)
	req.Header.Add("X-Tenant", "tenant-a")
	req.Header.Add("X-Tenant", "tenant-b")

	attrs, matched, err := EndpointAttributesFromRequest(testUser("alice"), req, cfg)
	if err != nil {
		t.Fatalf("EndpointAttributesFromRequest: %v", err)
	}
	if !matched {
		t.Fatal("endpoint must match the request path")
	}

	authorized := map[string]bool{}
	for _, a := range attrs {
		authorized[a.GetNamespace()] = true
	}
	for _, want := range []string{"tenant-a", "tenant-b"} {
		if !authorized[want] {
			t.Errorf(
				"no SAR attributes authorize namespace %q (covered: %v): request is authorized against the first header value only while the reverse proxy forwards all values upstream",
				want, authorized,
			)
		}
	}
}

func TestEndpointAttributesFromRequest_RepeatedQueryValues(t *testing.T) {
	cfg := testFormat2Config(
		"/api/v1/tenants/{tenant}/events",
		SubjectAccessReviewRewrites{ByQueryParameter: &QueryParameterRewriteConfig{Name: "namespace"}},
		"{{.FromQueryString}}",
	)
	cfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events?namespace=tenant-a&namespace=tenant-b", nil)

	attrs, matched, err := EndpointAttributesFromRequest(testUser("alice"), req, cfg)
	if err != nil {
		t.Fatalf("EndpointAttributesFromRequest: %v", err)
	}
	if !matched {
		t.Fatal("endpoint must match the request path")
	}

	authorized := map[string]bool{}
	for _, a := range attrs {
		authorized[a.GetNamespace()] = true
	}
	for _, want := range []string{"tenant-a", "tenant-b"} {
		if !authorized[want] {
			t.Errorf(
				"no SAR attributes authorize namespace %q (covered: %v): request is authorized against the first query value only while the reverse proxy forwards all values upstream",
				want, authorized,
			)
		}
	}
}

func TestEndpointAttributesFromRequest_EmptyRewriteValues(t *testing.T) {
	headerCfg := testFormat2Config(
		"/api/v1/tenants/{tenant}/events",
		SubjectAccessReviewRewrites{ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"}},
		"{{.FromHeader}}",
	)
	headerCfg.PrepareEndpoints()

	for name, values := range map[string][]string{
		"empty value last":  {"tenant-a", ""},
		"empty value first": {"", "tenant-a"},
	} {
		t.Run("header "+name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events", nil)
			for _, v := range values {
				req.Header.Add("X-Tenant", v)
			}
			_, _, err := EndpointAttributesFromRequest(testUser("u"), req, headerCfg)
			if err == nil || !strings.Contains(err.Error(), "empty value") {
				t.Fatalf("err=%v, want empty-value error", err)
			}
		})
	}

	queryCfg := testFormat2Config(
		"/api/v1/tenants/{tenant}/events",
		SubjectAccessReviewRewrites{ByQueryParameter: &QueryParameterRewriteConfig{Name: "namespace"}},
		"{{.FromQueryString}}",
	)
	queryCfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events?namespace=tenant-a&namespace=", nil)
	_, _, err := EndpointAttributesFromRequest(testUser("u"), req, queryCfg)
	if err == nil || !strings.Contains(err.Error(), "empty value") {
		t.Fatalf("err=%v, want empty-value error for query", err)
	}

	bare := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events?namespace=", nil)
	_, _, err = EndpointAttributesFromRequest(testUser("u"), bare, queryCfg)
	if err == nil || !strings.Contains(err.Error(), "empty value") {
		t.Fatalf("err=%v, want empty-value error for a bare empty query parameter", err)
	}
}

func TestEndpointAttributesFromRequest_CombinedRewrites(t *testing.T) {
	cfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/tenants/{tenant}/events",
			Mappings: []EndpointMapping{{
				Methods: []string{http.MethodPost},
				Resources: []EndpointResourceRule{{
					Rewrites: SubjectAccessReviewRewrites{
						ByHTTPHeader:     &HTTPHeaderRewriteConfig{Name: "X-Tenant"},
						ByQueryParameter: &QueryParameterRewriteConfig{Name: "scope"},
					},
					ResourceAttributes: ResourceAttributes{
						Namespace: "{{.FromHeader}}-{{.FromQueryString}}",
						Name:      "{{.Value}}",
					},
				}},
			}},
		}},
	}
	cfg.PrepareEndpoints()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events?scope=x&scope=y", nil)
	req.Header.Add("X-Tenant", "tenant-a")
	req.Header.Add("X-Tenant", "tenant-b")

	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), req, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		t.Fatal("expected match")
	}
	if len(attrs) != 4 {
		t.Fatalf("len(attrs)=%d, want 4 (2x2 cartesian)", len(attrs))
	}
	got := map[string]string{}
	for _, a := range attrs {
		got[a.GetNamespace()] = a.GetName()
	}
	want := map[string]string{
		"tenant-a-x": "tenant-a",
		"tenant-a-y": "tenant-a",
		"tenant-b-x": "tenant-b",
		"tenant-b-y": "tenant-b",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("records = %v, want %v (each Name must match its own record's header)", got, want)
	}
}

func TestEndpointAttributesFromRequest_RewriteExpansionLimit(t *testing.T) {
	cfg := testFormat2Config(
		"/api/v1/tenants/{tenant}/events",
		SubjectAccessReviewRewrites{ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"}},
		"{{.FromHeader}}",
	)
	cfg.PrepareEndpoints()

	over := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events", nil)
	for range 100 {
		over.Header.Add("X-Tenant", "tenant")
	}
	_, _, err := EndpointAttributesFromRequest(testUser("u"), over, cfg)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err=%v, want expansion-limit error for 100 repeated header values", err)
	}
	if !strings.Contains(err.Error(), "/api/v1/tenants/{tenant}/events") || !strings.Contains(err.Error(), "rule 0") {
		t.Fatalf("err=%v, want endpoint path and rule index in the error", err)
	}

	atLimit := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events", nil)
	for range MaxRewriteAuthorizationRecords {
		atLimit.Header.Add("X-Tenant", "tenant")
	}
	attrs, matched, err := EndpointAttributesFromRequest(testUser("u"), atLimit, cfg)
	if err != nil {
		t.Fatalf("err=%v, want no error at the limit", err)
	}
	if !matched || len(attrs) != MaxRewriteAuthorizationRecords {
		t.Fatalf("matched=%v len(attrs)=%d, want %d records at the limit", matched, len(attrs), MaxRewriteAuthorizationRecords)
	}

	twoRuleCfg := &Config{
		Endpoints: []Endpoint{{
			Path: "/api/v1/tenants/{tenant}/events",
			Mappings: []EndpointMapping{{
				Methods: []string{http.MethodPost},
				Resources: []EndpointResourceRule{
					{
						Rewrites:           SubjectAccessReviewRewrites{ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"}},
						ResourceAttributes: ResourceAttributes{Namespace: "{{.FromHeader}}"},
					},
					{
						Rewrites:           SubjectAccessReviewRewrites{ByHTTPHeader: &HTTPHeaderRewriteConfig{Name: "X-Tenant"}},
						ResourceAttributes: ResourceAttributes{Namespace: "{{.FromHeader}}"},
					},
				},
			}},
		}},
	}
	twoRuleCfg.PrepareEndpoints()

	crossReq := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events", nil)
	for range 40 {
		crossReq.Header.Add("X-Tenant", "tenant")
	}
	_, _, err = EndpointAttributesFromRequest(testUser("u"), crossReq, twoRuleCfg)
	if err == nil || !strings.Contains(err.Error(), "rule 1") {
		t.Fatalf("err=%v, want rule-1 expansion-limit error for combined rules above the budget", err)
	}

	productCfg := &Config{Endpoints: []Endpoint{{
		Path: "/api/v1/tenants/{tenant}/events",
		Mappings: []EndpointMapping{{
			Methods: []string{http.MethodPost},
			Resources: []EndpointResourceRule{{
				Rewrites: SubjectAccessReviewRewrites{
					ByHTTPHeader:     &HTTPHeaderRewriteConfig{Name: "X-Tenant"},
					ByQueryParameter: &QueryParameterRewriteConfig{Name: "scope"},
				},
				ResourceAttributes: ResourceAttributes{Namespace: "{{.FromHeader}}-{{.FromQueryString}}"},
			}},
		}},
	}}}
	productCfg.PrepareEndpoints()
	productReq := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/acme/events?scope=1&scope=2&scope=3&scope=4&scope=5&scope=6&scope=7&scope=8", nil)
	for range 8 {
		productReq.Header.Add("X-Tenant", "tenant")
	}
	productAttrs, _, err := EndpointAttributesFromRequest(testUser("u"), productReq, productCfg)
	if err != nil {
		t.Fatalf("err=%v, want no error for an 8x8 cartesian product at the budget", err)
	}
	if len(productAttrs) != MaxRewriteAuthorizationRecords {
		t.Fatalf("len(attrs)=%d, want %d for the 8x8 cartesian product", len(productAttrs), MaxRewriteAuthorizationRecords)
	}
}

func TestCollectRewriteParams_AllValues(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/metrics?namespace=tenant-a&namespace=tenant-b", nil)
	req.Header.Add("X-Tenant", "tenant-c")
	req.Header.Add("X-Tenant", "tenant-d")

	rewrites := &SubjectAccessReviewRewrites{
		ByQueryParameter: &QueryParameterRewriteConfig{Name: "namespace"},
		ByHTTPHeader:     &HTTPHeaderRewriteConfig{Name: "X-Tenant"},
	}

	params := CollectRewriteParams(req, rewrites)
	want := []string{"tenant-a", "tenant-b", "tenant-c", "tenant-d"}
	if !reflect.DeepEqual(params, want) {
		t.Errorf("CollectRewriteParams = %v, want %v", params, want)
	}
}
