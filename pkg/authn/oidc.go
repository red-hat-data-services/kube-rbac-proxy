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

package authn

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"k8s.io/apiserver/pkg/apis/apiserver"
	"k8s.io/apiserver/pkg/authentication/authenticator"
	"k8s.io/apiserver/pkg/authentication/request/bearertoken"
	"k8s.io/apiserver/pkg/server/dynamiccertificates"
	"k8s.io/apiserver/plugin/pkg/authenticator/token/oidc"
	"k8s.io/klog/v2"
)

type OIDCAuthenticator struct {
	dynamicClientCA      *dynamiccertificates.DynamicFileCAContent
	requestAuthenticator authenticator.Request
	usernamePrefix       string
	groupsPrefix         string
}

var (
	_ (authenticator.Request) = (*OIDCAuthenticator)(nil)
)

// NewOIDCAuthenticator returns OIDC authenticator
func NewOIDCAuthenticator(ctx context.Context, config *OIDCConfig) (*OIDCAuthenticator, error) {
	var (
		// Assign the [dynamiccertificates.CAContentProvider] interface only if the underlying concrete type is not nil.
		// Otherwise, the interface will get a type associated with it and will fail a nil check later on.
		// See https://github.com/brancz/kube-rbac-proxy/pull/361 for more details.
		dynamicCA         *dynamiccertificates.DynamicFileCAContent
		caContentProvider dynamiccertificates.CAContentProvider
	)

	if len(config.CAFile) > 0 { // if unset, the OIDC authenticator defaults to host's trust store
		var err error
		dynamicCA, err = dynamiccertificates.NewDynamicCAContentFromFile("oidc-ca", config.CAFile)
		if err != nil {
			return nil, err
		}
		caContentProvider = dynamicCA
	}

	tokenAuthenticator, err := oidc.New(ctx, oidc.Options{
		JWTAuthenticator: apiserver.JWTAuthenticator{
			Issuer: apiserver.Issuer{
				URL:       config.IssuerURL,
				Audiences: []string{config.ClientID},
			},
			ClaimMappings: apiserver.ClaimMappings{
				Username: apiserver.PrefixedClaimOrExpression{
					Prefix: &config.UsernamePrefix,
					Claim:  config.UsernameClaim,
				},
				Groups: apiserver.PrefixedClaimOrExpression{
					Prefix: &config.GroupsPrefix,
					Claim:  config.GroupsClaim,
				},
			},
		},
		CAContentProvider:    caContentProvider,
		SupportedSigningAlgs: config.SupportedSigningAlgs,
	})
	if err != nil {
		return nil, err
	}

	warnEmptyPrefixes(config)

	return &OIDCAuthenticator{
		dynamicClientCA:      dynamicCA,
		requestAuthenticator: bearertoken.New(tokenAuthenticator),
		usernamePrefix:       config.UsernamePrefix,
		groupsPrefix:         config.GroupsPrefix,
	}, nil
}

func (o *OIDCAuthenticator) AuthenticateRequest(req *http.Request) (*authenticator.Response, bool, error) {
	res, ok, err := o.requestAuthenticator.AuthenticateRequest(req)
	if err != nil || !ok {
		return res, ok, err
	}
	if res != nil && res.User != nil {
		if vErr := validateOIDCIdentities(
			res.User.GetName(),
			res.User.GetGroups(),
			o.usernamePrefix,
			o.groupsPrefix,
		); vErr != nil {
			return nil, false, vErr
		}
	}
	return res, ok, err
}

func (o *OIDCAuthenticator) Run(ctx context.Context) {
	if o.dynamicClientCA != nil {
		o.dynamicClientCA.Run(ctx, 1)
	}
}

// systemIdentityPrefix is the reserved namespace for Kubernetes system
// identities. OIDC users and groups must never collide with these.
const systemIdentityPrefix = "system:"

// validateOIDCIdentities rejects usernames and groups that start with
// "system:" when no OIDC prefix is configured. Without this check, an IdP
// that reports a user as "system:admin" or a group as "system:masters"
// gets that identity verbatim, and Kubernetes RBAC grants it the
// associated system privileges.
func validateOIDCIdentities(user string, groups []string, usernamePrefix, groupsPrefix string) error {
	if usernamePrefix == "" && strings.HasPrefix(user, systemIdentityPrefix) {
		return fmt.Errorf("oidc: username %q starts with %q and no --oidc-username-prefix is set; "+
			"set --oidc-username-prefix to namespace OIDC identities", user, systemIdentityPrefix)
	}
	if groupsPrefix == "" {
		for _, g := range groups {
			if strings.HasPrefix(g, systemIdentityPrefix) {
				return fmt.Errorf("oidc: group %q starts with %q and no --oidc-groups-prefix is set; "+
					"set --oidc-groups-prefix to namespace OIDC identities", g, systemIdentityPrefix)
			}
		}
	}
	return nil
}

// warnEmptyPrefixes logs a warning when OIDC is enabled with empty prefixes,
// since identities can collide with Kubernetes system identities.
func warnEmptyPrefixes(config *OIDCConfig) {
	if config.UsernamePrefix == "" {
		klog.Warningf("--oidc-username-prefix is empty; OIDC usernames are used verbatim and can collide with system: identities")
	}
	if config.GroupsPrefix == "" {
		klog.Warningf("--oidc-groups-prefix is empty; OIDC groups are used verbatim and can collide with system: identities")
	}
}
