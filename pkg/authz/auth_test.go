/*
￼Copyright 2021 Kube RBAC Proxy Authors rights reserved.
￼
￼Licensed under the Apache License, Version 2.0 (the "License");
￼you may not use this file except in compliance with the License.
￼You may obtain a copy of the License at
￼
￼    http://www.apache.org/licenses/LICENSE-2.0
￼
￼Unless required by applicable law or agreed to in writing, software
￼distributed under the License is distributed on an "AS IS" BASIS,
￼WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
￼See the License for the specific language governing permissions and
￼limitations under the License.
￼*/

package authz

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

func TestStaticAuthorizer(t *testing.T) {
	tests := []struct {
		name   string
		config []StaticAuthorizationConfig

		shouldFail      bool
		shouldPass      []authorizer.Attributes
		shouldNoOpinion []authorizer.Attributes
	}{
		{
			name: "pathOnly",
			config: []StaticAuthorizationConfig{
				{Path: "/metrics", ResourceRequest: false},
			},
			shouldPass: []authorizer.Attributes{
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/metrics"},
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "update", Path: "/metrics"},
			},
			shouldNoOpinion: []authorizer.Attributes{
				// wrong path
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/api"},
			},
		},
		{
			name: "pathAndVerb",
			config: []StaticAuthorizationConfig{
				{Path: "/metrics", Verb: "get"},
			},
			shouldPass: []authorizer.Attributes{
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/metrics"},
			},
			shouldNoOpinion: []authorizer.Attributes{
				// wrong path
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/api"},
				// wrong path
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "update", Path: "/metrics"},
			},
		},
		{
			name: "nonResourceRequestSpecifiedTrue",
			config: []StaticAuthorizationConfig{
				{Path: "/metrics", Verb: "get", ResourceRequest: true},
			},
			shouldFail: true,
		},
		{
			name: "resourceRequestSpecifiedFalse",
			config: []StaticAuthorizationConfig{
				{Resource: "namespaces", Verb: "get", ResourceRequest: false},
			},
			shouldFail: true,
		},
		{
			name: "resourceRequestSpecifiedFalse",
			config: []StaticAuthorizationConfig{
				{Path: "/metrics", Verb: "get", ResourceRequest: false},
			},
			shouldPass: []authorizer.Attributes{
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/metrics", ResourceRequest: false},
			},
			shouldNoOpinion: []authorizer.Attributes{
				// wrong resourceRequest
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/metrics", ResourceRequest: true},
			},
		},
		{
			name: "resourceRequestUnspecified",
			config: []StaticAuthorizationConfig{
				{Path: "/metrics", Verb: "get"},
			},
			shouldPass: []authorizer.Attributes{
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/metrics", ResourceRequest: false},
			},
			shouldNoOpinion: []authorizer.Attributes{
				// Verb: get and ResourceRequest: true should be
				// mutually exclusive
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/metrics", ResourceRequest: true},
				// wrong path
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Path: "/api", ResourceRequest: true},
				// wrong path
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "update", Path: "/metrics", ResourceRequest: false},
			},
		},
		{
			name: "resourceRequest",
			config: []StaticAuthorizationConfig{
				{Resource: "namespaces", Verb: "get", ResourceRequest: true},
			},
			shouldPass: []authorizer.Attributes{
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Resource: "namespaces", ResourceRequest: true},
				authorizer.AttributesRecord{Verb: "get", Resource: "namespaces", ResourceRequest: true},
			},
			shouldNoOpinion: []authorizer.Attributes{
				authorizer.AttributesRecord{Verb: "get", Resource: "services", ResourceRequest: true},
			},
		},
		{
			name: "resourceRequestSpecificUser",
			config: []StaticAuthorizationConfig{
				{User: UserConfig{Name: "system:foo"}, Resource: "namespaces", Verb: "get", ResourceRequest: true},
			},
			shouldPass: []authorizer.Attributes{
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:foo"}, Verb: "get", Resource: "namespaces", ResourceRequest: true},
			},
			shouldNoOpinion: []authorizer.Attributes{
				authorizer.AttributesRecord{User: &user.DefaultInfo{Name: "system:bar"}, Verb: "get", Resource: "namespaces", ResourceRequest: true},
				authorizer.AttributesRecord{Verb: "get", Resource: "namespaces", ResourceRequest: true},
				authorizer.AttributesRecord{Verb: "get", Resource: "services", ResourceRequest: true},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth, err := NewStaticAuthorizer(tt.config)
			if failed := err != nil; tt.shouldFail != failed {
				t.Errorf("static authorizer creation expected to fail: %v, got %v, err: %v", tt.shouldFail, failed, err)
				return
			}

			for _, attr := range tt.shouldPass {
				if decision, _, _ := auth.Authorize(context.Background(), attr); decision != authorizer.DecisionAllow {
					t.Errorf("incorrectly restricted %v", attr)
				}
				if decision := auth.ConditionsAwareAuthorize(context.Background(), attr); !decision.IsAllow() {
					t.Errorf("incorrectly restricted by ConditionsAwareAuthorize %v", attr)
				}
			}

			for _, attr := range tt.shouldNoOpinion {
				if decision, _, _ := auth.Authorize(context.Background(), attr); decision != authorizer.DecisionNoOpinion {
					t.Errorf("incorrectly opinionated %v", attr)
				}
				if decision := auth.ConditionsAwareAuthorize(context.Background(), attr); !decision.IsNoOpinion() {
					t.Errorf("incorrectly opinionated by ConditionsAwareAuthorize %v", attr)
				}
			}
		})
	}
}

func TestStaticAuthorizerEvaluateConditions(t *testing.T) {
	auth, err := NewStaticAuthorizer(nil)
	if err != nil {
		t.Fatal(err)
	}

	decision, _, err := auth.EvaluateConditions(context.Background(), authorizer.ConditionsAwareDecision{}, nil)
	if decision != authorizer.DecisionDeny || !errors.Is(err, authorizer.ErrorConditionEvaluationNotSupported) {
		t.Errorf("want: %v, %v\nhave: %v, %v", authorizer.DecisionDeny, authorizer.ErrorConditionEvaluationNotSupported, decision, err)
	}
}

func TestValidateFormat1Templates(t *testing.T) {
	rewrites := &SubjectAccessReviewRewrites{ByQueryParameter: &QueryParameterRewriteConfig{Name: "namespace"}}
	tests := []struct {
		name      string
		cfg       *Config
		wantErr   bool
		errSubstr string
	}{
		{
			name: "nil config accepted",
			cfg:  nil,
		},
		{
			name: "nil resourceAttributes accepted",
			cfg:  &Config{Rewrites: rewrites},
		},
		{
			name: "nil rewrites accepted (literal mode)",
			cfg: &Config{ResourceAttributes: &ResourceAttributes{
				Namespace: "{{",
			}},
		},
		{
			name: "valid templates accepted and cached",
			cfg: &Config{
				Rewrites: rewrites,
				ResourceAttributes: &ResourceAttributes{
					Namespace: "{{ .Value }}",
					Name:      "pod-{{ .Value }}",
				},
			},
		},
		{
			name: "unclosed action rejected",
			cfg: &Config{
				Rewrites: rewrites,
				ResourceAttributes: &ResourceAttributes{
					Namespace: "{{",
				},
			},
			wantErr:   true,
			errSubstr: "authorization.resourceAttributes.namespace",
		},
		{
			name: "unknown function rejected",
			cfg: &Config{
				Rewrites: rewrites,
				ResourceAttributes: &ResourceAttributes{
					Name: "{{ nosuchfunction .Value }}",
				},
			},
			wantErr:   true,
			errSubstr: "authorization.resourceAttributes.name",
		},
		{
			name: "verb not validated (literal override, not a template)",
			cfg: &Config{
				Rewrites: rewrites,
				ResourceAttributes: &ResourceAttributes{
					Verb: "{{",
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateFormat1Templates(tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantErr && !strings.Contains(err.Error(), tc.errSubstr) {
				t.Errorf("error should contain %q, got: %v", tc.errSubstr, err)
			}
		})
	}

	t.Run("valid templates cached for reuse", func(t *testing.T) {
		cfg := &Config{
			Rewrites: rewrites,
			ResourceAttributes: &ResourceAttributes{
				Namespace: "{{ .Value }}",
			},
		}
		if err := ValidateFormat1Templates(cfg); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		tmpl, ok := cfg.ResourceAttributes.CachedTemplates["{{ .Value }}"]
		if !ok || tmpl == nil {
			t.Fatal("expected cached template for \"{{ .Value }}\"")
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, struct{ Value string }{Value: "ns1"}); err != nil {
			t.Fatalf("execute cached template: %v", err)
		}
		if buf.String() != "ns1" {
			t.Errorf("cached template rendered %q, want %q", buf.String(), "ns1")
		}
	})
}
