/*
Copyright 2026 the kube-rbac-proxy maintainers. All rights reserved.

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
	"strings"
	"testing"
	"time"

	"github.com/brancz/kube-rbac-proxy/pkg/audit"
)

func TestAuthTimeoutFlag(t *testing.T) {
	o := NewProxyRunOptions()
	if o.AuthTimeout != 30*time.Second {
		t.Fatalf("default auth timeout = %v, want 30s", o.AuthTimeout)
	}

	flagSets := o.Flags()
	flagSet := flagSets.FlagSet("kube-rbac-proxy")
	if flagSet.Lookup("auth-timeout") == nil {
		t.Fatal("flag --auth-timeout is not registered")
	}
	if err := flagSet.Set("auth-timeout", "250ms"); err != nil {
		t.Fatalf("set --auth-timeout: %v", err)
	}
	if o.AuthTimeout != 250*time.Millisecond {
		t.Fatalf("parsed auth timeout = %v, want 250ms", o.AuthTimeout)
	}
}

func TestValidateRejectsNegativeAuthTimeout(t *testing.T) {
	o := NewProxyRunOptions()
	o.Flags()
	o.AuthTimeout = -time.Second

	err := o.Validate()
	if err == nil || !strings.Contains(err.Error(), "--auth-timeout cannot be negative") {
		t.Fatalf("Validate() error = %v, want negative auth timeout error", err)
	}
}

func TestValidateRejectsNegativeUpstreamTimeout(t *testing.T) {
	o := NewProxyRunOptions()
	o.Flags()
	o.UpstreamTimeout = -time.Second

	err := o.Validate()
	if err == nil || !strings.Contains(err.Error(), "--upstream-timeout cannot be negative") {
		t.Fatalf("Validate() error = %v, want negative upstream timeout error", err)
	}
}

func TestValidateRejectsNegativeReadHeaderTimeout(t *testing.T) {
	o := NewProxyRunOptions()
	o.Flags()
	o.ReadHeaderTimeout = -time.Second

	err := o.Validate()
	if err == nil || !strings.Contains(err.Error(), "--read-header-timeout cannot be negative") {
		t.Fatalf("Validate() error = %v, want negative read-header timeout error", err)
	}
}

func TestValidateRejectsNegativeIdleTimeout(t *testing.T) {
	o := NewProxyRunOptions()
	o.Flags()
	o.IdleTimeout = -time.Second

	err := o.Validate()
	if err == nil || !strings.Contains(err.Error(), "--idle-timeout cannot be negative") {
		t.Fatalf("Validate() error = %v, want negative idle timeout error", err)
	}
}

func TestValidateAllowsZeroServerReadTimeouts(t *testing.T) {
	o := NewProxyRunOptions()
	o.Flags()
	o.ReadHeaderTimeout = 0
	o.IdleTimeout = 0

	if err := o.Validate(); err != nil {
		t.Fatalf("Validate() error = %v, want zero server read timeouts to remain valid", err)
	}
}

func TestValidateAllowsZeroUpstreamTimeout(t *testing.T) {
	o := NewProxyRunOptions()
	o.Flags()
	o.UpstreamTimeout = 0

	if err := o.Validate(); err != nil {
		t.Fatalf("Validate() error = %v, want zero upstream timeout to remain valid", err)
	}
}

func TestAuditFlags(t *testing.T) {
	o := NewProxyRunOptions()
	flagSets := o.Flags()
	flagSet := flagSets.FlagSet("audit logging")
	for _, name := range []string{
		"audit-log-profile",
		"audit-resource-name",
		"audit-resource-namespace",
		"audit-resource-type",
		"audit-ai-provider",
		"audit-use-forwarded-for",
	} {
		if flagSet.Lookup(name) == nil {
			t.Fatalf("flag --%s is not registered", name)
		}
	}

	for _, name := range []string{"audit-log-enabled", "audit-isvc-name", "audit-isvc-namespace"} {
		if flagSet.Lookup(name) != nil {
			t.Fatalf("legacy flag --%s must not be registered", name)
		}
	}

	if o.AuditLogProfile != audit.ProfileNone || o.AuditUseForwardedFor || o.AuditResourceName != "" || o.AuditResourceNamespace != "" || o.AuditResourceType != "" || o.AuditAIProvider != "" {
		t.Fatalf("unexpected audit defaults: %+v", o)
	}

	if err := flagSet.Parse([]string{
		"--audit-log-profile=metadata",
		"--audit-resource-name=model",
		"--audit-resource-namespace=models",
		"--audit-resource-type=InferenceService",
		"--audit-ai-provider=KServe",
		"--audit-use-forwarded-for",
	}); err != nil {
		t.Fatal(err)
	}
	if o.AuditLogProfile != audit.ProfileMetadata || !o.AuditUseForwardedFor || o.AuditResourceName != "model" || o.AuditResourceNamespace != "models" || o.AuditResourceType != "InferenceService" || o.AuditAIProvider != "KServe" {
		t.Fatalf("audit flags were not parsed: %+v", o)
	}
}

func TestAuditLogProfileFlagRejectsUnimplementedProfile(t *testing.T) {
	o := NewProxyRunOptions()
	flagSets := o.Flags()
	flagSet := flagSets.FlagSet("audit logging")
	err := flagSet.Set("audit-log-profile", "request")
	if err == nil || !strings.Contains(err.Error(), `must be one of "none" or "metadata"`) {
		t.Fatalf("Parse(request) error = %v, want supported-profile error", err)
	}
}

func TestValidateUpstreamClientCertPair(t *testing.T) {
	tests := []struct {
		name     string
		certFile string
		keyFile  string
		wantErr  bool
	}{
		{name: "both empty accepted", certFile: "", keyFile: "", wantErr: false},
		{name: "both set accepted", certFile: "/tmp/cert.pem", keyFile: "/tmp/key.pem", wantErr: false},
		{name: "cert without key rejected", certFile: "/tmp/cert.pem", keyFile: "", wantErr: true},
		{name: "key without cert rejected", certFile: "", keyFile: "/tmp/key.pem", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := NewProxyRunOptions()
			// Initialize the flagset; Validate dereferences it via
			// validateDisabledFlags.
			_ = o.Flags()
			o.TLS.UpstreamClientCertFile = tc.certFile
			o.TLS.UpstreamClientKeyFile = tc.keyFile
			err := o.Validate()
			if tc.wantErr && err == nil {
				t.Fatal("expected error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
