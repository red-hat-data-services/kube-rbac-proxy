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

package authn

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/user"
)

func TestValidateOIDCIdentities(t *testing.T) {
	tests := []struct {
		name         string
		user         string
		groups       []string
		userPrefix   string
		groupsPrefix string
		wantErr      bool
		errContains  string
	}{
		{
			name:         "normal user, no prefix",
			user:         "alice@example.com",
			groups:       []string{"devs"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      false,
		},
		{
			name:         "system: username, no prefix, rejected",
			user:         "system:admin",
			groups:       []string{"users"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      true,
			errContains:  "starts with",
		},
		{
			name:         "system: username, with prefix, allowed",
			user:         "oidc:system:admin",
			groups:       []string{"users"},
			userPrefix:   "oidc:",
			groupsPrefix: "",
			wantErr:      false,
		},
		{
			name:         "system: group, no prefix, rejected",
			user:         "alice@example.com",
			groups:       []string{"system:masters"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      true,
			errContains:  "starts with",
		},
		{
			name:         "system: group, with prefix, allowed",
			user:         "alice@example.com",
			groups:       []string{"oidc:system:masters"},
			userPrefix:   "",
			groupsPrefix: "oidc:",
			wantErr:      false,
		},
		{
			name:         "mixed groups, one system:, no prefix, rejected",
			user:         "bob@example.com",
			groups:       []string{"devs", "system:authenticated"},
			userPrefix:   "",
			groupsPrefix: "",
			wantErr:      true,
			errContains:  "system:authenticated",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateOIDCIdentities(tc.user, tc.groups, tc.userPrefix, tc.groupsPrefix)
			if tc.wantErr && err == nil {
				t.Errorf("expected error containing %q, got nil", tc.errContains)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
			if tc.wantErr && err != nil && !strings.Contains(err.Error(), tc.errContains) {
				t.Errorf("error should contain %q, got: %v", tc.errContains, err)
			}
		})
	}
}

func TestAuthenticateRequestRejectsSystemIdentity(t *testing.T) {
	// A stub that always authenticates with a given identity, simulating
	// an IdP that reports system: identities.
	stubAuthn := &stubRequestAuthenticator{
		user: &user.DefaultInfo{
			Name:   "system:admin",
			Groups: []string{"system:masters"},
		},
	}
	authn := &OIDCAuthenticator{
		requestAuthenticator: stubAuthn,
		usernamePrefix:       "",
		groupsPrefix:         "",
	}

	req := httptest.NewRequest("GET", "/test", nil)
	res, ok, err := authn.AuthenticateRequest(req)
	if err == nil {
		t.Fatal("expected error for system: identity with empty prefix")
	}
	if ok {
		t.Fatal("expected ok=false for rejected identity")
	}
	if res != nil {
		t.Fatal("expected nil response for rejected identity")
	}
	if !strings.Contains(err.Error(), "system:") {
		t.Errorf("error should mention system:, got: %v", err)
	}
}

func TestAuthenticateRequestAllowsSystemIdentityWithPrefix(t *testing.T) {
	stubAuthn := &stubRequestAuthenticator{
		user: &user.DefaultInfo{
			Name:   "oidc:system:admin",
			Groups: []string{"oidc:system:masters"},
		},
	}
	authn := &OIDCAuthenticator{
		requestAuthenticator: stubAuthn,
		usernamePrefix:       "oidc:",
		groupsPrefix:         "oidc:",
	}

	req := httptest.NewRequest("GET", "/test", nil)
	res, ok, err := authn.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("expected no error with prefix set, got: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true for prefixed identity")
	}
	if res == nil || res.User == nil {
		t.Fatal("expected non-nil response with user")
	}
}

// stubRequestAuthenticator implements authenticator.Request for testing.
type stubRequestAuthenticator struct {
	user *user.DefaultInfo
	err  error
}

func (s *stubRequestAuthenticator) AuthenticateRequest(req *http.Request) (*authenticator.Response, bool, error) {
	if s.err != nil {
		return nil, false, s.err
	}
	if s.user == nil {
		return nil, false, nil
	}
	return &authenticator.Response{User: s.user}, true, nil
}

func TestAuthenticateRequestGroupOnlyRejection(t *testing.T) {
	// Username is normal but a group starts with system:. The group check
	// must reject the request even though the username passed.
	stubAuthn := &stubRequestAuthenticator{
		user: &user.DefaultInfo{
			Name:   "alice@example.com",
			Groups: []string{"devs", "system:masters"},
		},
	}
	authn := &OIDCAuthenticator{
		requestAuthenticator: stubAuthn,
		usernamePrefix:       "",
		groupsPrefix:         "",
	}

	req := httptest.NewRequest("GET", "/test", nil)
	res, ok, err := authn.AuthenticateRequest(req)
	if err == nil {
		t.Fatal("expected error for system: group with empty groups prefix")
	}
	if ok {
		t.Fatal("expected ok=false for rejected identity")
	}
	if res != nil {
		t.Fatal("expected nil response for rejected identity")
	}
	if !strings.Contains(err.Error(), "system:masters") {
		t.Errorf("error should mention the offending group, got: %v", err)
	}
}

func TestAuthenticateRequestNormalUserPassesThrough(t *testing.T) {
	stubAuthn := &stubRequestAuthenticator{
		user: &user.DefaultInfo{
			Name:   "alice@example.com",
			Groups: []string{"devs"},
		},
	}
	authn := &OIDCAuthenticator{
		requestAuthenticator: stubAuthn,
		usernamePrefix:       "",
		groupsPrefix:         "",
	}

	req := httptest.NewRequest("GET", "/test", nil)
	res, ok, err := authn.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("expected no error for normal identity, got: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true for normal identity")
	}
	if res == nil || res.User == nil {
		t.Fatal("expected non-nil response with user")
	}
	if res.User.GetName() != "alice@example.com" {
		t.Errorf("expected alice@example.com, got %q", res.User.GetName())
	}
}

func TestAuthenticateRequestUnderlyingErrorPreserved(t *testing.T) {
	underlying := fmt.Errorf("token expired")
	stubAuthn := &stubRequestAuthenticator{err: underlying}
	authn := &OIDCAuthenticator{
		requestAuthenticator: stubAuthn,
		usernamePrefix:       "",
		groupsPrefix:         "",
	}

	req := httptest.NewRequest("GET", "/test", nil)
	_, ok, err := authn.AuthenticateRequest(req)
	if err == nil {
		t.Fatal("expected underlying error to be preserved")
	}
	if !strings.Contains(err.Error(), "token expired") {
		t.Errorf("expected underlying error, got: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for error result")
	}
}

func TestAuthenticateRequestUnderlyingNotOKPreserved(t *testing.T) {
	// Underlying authenticator returns (nil, false, nil) — not authenticated,
	// no error. The wrapper must preserve this without calling the validator
	// (which would panic on a nil user).
	stubAuthn := &stubRequestAuthenticator{user: nil}
	authn := &OIDCAuthenticator{
		requestAuthenticator: stubAuthn,
		usernamePrefix:       "",
		groupsPrefix:         "",
	}

	req := httptest.NewRequest("GET", "/test", nil)
	res, ok, err := authn.AuthenticateRequest(req)
	if err != nil {
		t.Fatalf("expected no error for not-authenticated result, got: %v", err)
	}
	if ok {
		t.Fatal("expected ok=false for not-authenticated result")
	}
	if res != nil {
		t.Fatal("expected nil response for not-authenticated result")
	}
}
