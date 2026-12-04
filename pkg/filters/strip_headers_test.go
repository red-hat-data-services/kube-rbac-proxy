/*
Copyright 2026 The kube-rbac-proxy Authors.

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

package filters

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/brancz/kube-rbac-proxy/pkg/authn"
)

func TestStripIdentityHeaders(t *testing.T) {
	tests := []struct {
		name     string
		cfg      *authn.AuthnHeaderConfig
		input    http.Header
		expected http.Header // headers that should be gone
		kept     http.Header // headers that should survive
	}{
		{
			name: "default headers stripped even when feature disabled",
			cfg:  &authn.AuthnHeaderConfig{Enabled: false},
			input: http.Header{
				"X-Remote-User":   []string{"injected-admin"},
				"X-Remote-Groups": []string{"system:masters"},
			},
			expected: http.Header{
				"X-Remote-User":   nil,
				"X-Remote-Groups": nil,
			},
		},
		{
			name: "custom header names stripped when feature enabled",
			cfg: &authn.AuthnHeaderConfig{
				Enabled:       true,
				UserFieldName: "x-custom-user",
			},
			input: http.Header{
				"X-Custom-User":   []string{"injected"},
				"X-Remote-User":   []string{"also-stripped"},
				"X-Remote-Groups": []string{"system:masters"},
			},
			expected: http.Header{
				"X-Custom-User":   nil,
				"X-Remote-User":   nil,
				"X-Remote-Groups": nil,
			},
		},
		{
			name: "unrelated headers preserved",
			cfg:  &authn.AuthnHeaderConfig{Enabled: false},
			input: http.Header{
				"X-Remote-User": []string{"injected"},
				"Content-Type":  []string{"application/json"},
				"Accept":        []string{"text/plain"},
			},
			expected: http.Header{
				"X-Remote-User": nil,
			},
			kept: http.Header{
				"Content-Type": []string{"application/json"},
				"Accept":       []string{"text/plain"},
			},
		},
		{
			name: "nil cfg does not panic",
			cfg:  nil,
			input: http.Header{
				"X-Remote-User": []string{"injected"},
			},
			expected: http.Header{
				"X-Remote-User": nil,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var captured http.Header
			handler := StripIdentityHeaders(tc.cfg, func(w http.ResponseWriter, r *http.Request) {
				captured = r.Header.Clone()
				w.WriteHeader(http.StatusOK)
			})

			req := httptest.NewRequest("GET", "/test", nil)
			for k, v := range tc.input {
				req.Header[k] = v
			}
			rec := httptest.NewRecorder()
			handler(rec, req)

			for name := range tc.expected {
				if captured.Get(name) != "" {
					t.Errorf("header %q should be stripped, got %q", name, captured.Get(name))
				}
			}
			for name, want := range tc.kept {
				if captured.Get(name) != want[0] {
					t.Errorf("header %q should be preserved, got %q", name, captured.Get(name))
				}
			}
		})
	}
}

func TestStripIdentityHeadersPreservesAuthorization(t *testing.T) {
	// Even if misconfigured to use Authorization as an identity header,
	// the bearer token must survive for authentication.
	cfg := &authn.AuthnHeaderConfig{
		Enabled:       true,
		UserFieldName: "Authorization",
	}
	handler := StripIdentityHeaders(cfg, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("Authorization header was stripped; bearer-token auth would fail")
		}
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("Authorization", "Bearer abc123")
	req.Header.Set("X-Remote-User", "should-be-stripped")
	rec := httptest.NewRecorder()
	handler(rec, req)
	if req.Header.Get("X-Remote-User") != "" {
		t.Error("X-Remote-User should be stripped")
	}
}
