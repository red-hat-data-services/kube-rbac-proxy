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

// Authorization config supports Format1 (top-level rewrites and resourceAttributes) and
// Format2 (path-scoped endpoints with per-method resource rules). This file implements
// Format2 matching and attribute construction; Format1 is handled in pkg/proxy.
//
// Format1 example (YAML under authorization:):
//
//	authorization:
//	  rewrites:
//	    byQueryParameter:
//	      name: "namespace"
//	  resourceAttributes:
//	    apiVersion: v1
//	    resource: namespace
//	    subresource: metrics
//	    namespace: "{{ .Value }}"
//
// Format2 example (wildcard segment):
//
//	authorization:
//	  endpoints:
//	    - path: /api/v1/evaluations/jobs/*/events
//	      mappings:
//	        - methods: [post]
//	          resources:
//	            - rewrites:
//	                byHttpHeader:
//	                  name: X-Tenant
//	              resourceAttributes:
//	                namespace: "{{.FromHeader}}"
//	                apiGroup: trustyai.opendatahub.io
//	                resource: status-events
//	                verb: create
//
// Format2 example (named path capture):
//
// Named captures use {name} segments. Captured values are available in templates
// via .PathParams, accessed with the standard Go text/template "index" function:
//
//	{{ index .PathParams "tenant" }}
//
// See https://pkg.go.dev/text/template for the full template syntax reference.
//
//	authorization:
//	  endpoints:
//	    - path: /api/v1/tenants/{tenant}/events
//	      mappings:
//	        - methods: [post]
//	          resources:
//	            - resourceAttributes:
//	                namespace: '{{ index .PathParams "tenant" }}'
//	                apiGroup: trustyai.opendatahub.io
//	                resource: status-events
//	                verb: create
//
// A single config may include both Format1 and Format2; see EndpointAttributesFromRequest
// and pkg/proxy for how requests choose between them.

package authz

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"text/template/parse"

	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

// ErrEndpointMethodNotAllowed is returned by EndpointAttributesFromRequest when the request
// path matches a Format2 endpoint but no mapping lists the request's HTTP method. Callers
// (e.g. filters.WithAuthorization) may map this to HTTP 403 Forbidden.
var ErrEndpointMethodNotAllowed = errors.New("HTTP method not allowed for matched authorization endpoint")

// Endpoint describes path-scoped SAR mappings (Format2). Path segments may contain
// named captures in the form {name}; captured values are available to templates
// through .PathParams. The legacy * segment remains supported as a match-only
// placeholder and is not exposed to templates.
type Endpoint struct {
	Path      string            `json:"path,omitempty"`
	Mappings  []EndpointMapping `json:"mappings,omitempty"`
	PathParts []string          `json:"-"`
}

// EndpointMapping selects resource rules by HTTP method.
type EndpointMapping struct {
	Methods   []string               `json:"methods,omitempty"`
	Resources []EndpointResourceRule `json:"resources,omitempty"`
}

// EndpointResourceRule is one SAR to evaluate for a matched request.
type EndpointResourceRule struct {
	Rewrites           SubjectAccessReviewRewrites `json:"rewrites,omitempty"`
	ResourceAttributes ResourceAttributes          `json:"resourceAttributes,omitempty"`
}

// TemplateData is passed to text/template when expanding resourceAttributes in Format2 endpoint rules.
// PathParams contains values captured by named endpoint path segments. Value remains
// compatible with header and query rewrites and is intentionally not populated from paths.
type TemplateData struct {
	Value           string
	FromHeader      string
	FromQueryString string
	FromMethod      string
	PathParams      map[string]string
}

// PrepareEndpoints must be called exactly once after building or unmarshaling a Config and
// before any Format2 endpoint matching. It populates Endpoint.PathParts from Endpoint.Path
// (via prepareEndpointPatterns) so matchEndpoint can run without splitting paths per request.
// The main binary calls this from Complete after parseAuthorizationConfigFile; tests and any
// library user that constructs Config with non-empty Endpoints must call it too. Omitting
// PrepareEndpoints leaves PathParts nil and endpoint patterns never match.
func (cfg *Config) PrepareEndpoints() {
	cfg.prepareEndpointPatterns()
}

// prepareEndpointPatterns sets PathParts for each entry in cfg.Endpoints. It exists only to
// implement PrepareEndpoints and must not be called from request handlers or tests; call
// PrepareEndpoints on the Config instead.
func (cfg *Config) prepareEndpointPatterns() {
	if cfg == nil {
		return
	}
	for endpointIndex := range cfg.Endpoints {
		cfg.Endpoints[endpointIndex].PathParts = strings.Split(cleanEndpointPath(cfg.Endpoints[endpointIndex].Path), "/")
	}
}

// cleanEndpointPath normalizes pattern and request paths into the same
// canonical form (leading slash prepended, then path.Clean) so they compare
// in one space.
func cleanEndpointPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

// MatchEndpoint reports whether requestPath matches the configured endpoint pattern.
// Both sides are normalized with cleanEndpointPath; matching is exact by segment count
// against the endpoint pattern (after PrepareEndpoints). A named capture segment such as
// "{tenant}" or a wildcard "*" matches exactly one nonempty request segment; neither
// matches an empty segment, zero, or multiple trailing segments.
func MatchEndpoint(requestPath string, endpoint Endpoint) bool {
	return matchEndpoint(requestPath, endpoint)
}

func matchEndpoint(requestPath string, endpoint Endpoint) bool {
	patternParts := endpoint.PathParts
	if len(patternParts) == 0 {
		return false
	}
	requestPath = cleanEndpointPath(requestPath)
	endpointParts := strings.Split(requestPath, "/")
	if len(endpointParts) != len(patternParts) {
		return false
	}
	for segmentIndex, patternSegment := range patternParts {
		isCapture := strings.HasPrefix(patternSegment, "{") && strings.HasSuffix(patternSegment, "}")
		if isCapture || patternSegment == "*" {
			// Captures and wildcards must bind a nonempty segment (empty would render an empty namespace).
			if endpointParts[segmentIndex] == "" {
				return false
			}
			continue
		}
		if strings.ContainsAny(patternSegment, "{}") {
			return false
		}
		if endpointParts[segmentIndex] != patternSegment {
			return false
		}
	}
	return true
}

// extractPathCaptures extracts named captures from a request path that has already been
// confirmed to match the endpoint pattern via matchEndpoint. A segment such as {tenant}
// captures one request segment under the key "tenant". The legacy "*" segment is not captured.
func extractPathCaptures(requestPath string, endpoint Endpoint) map[string]string {
	requestPath = cleanEndpointPath(requestPath)
	endpointParts := strings.Split(requestPath, "/")
	captured := map[string]string{}
	for segmentIndex, patternSegment := range endpoint.PathParts {
		if strings.HasPrefix(patternSegment, "{") && strings.HasSuffix(patternSegment, "}") {
			name := patternSegment[1 : len(patternSegment)-1]
			captured[name] = endpointParts[segmentIndex]
		}
	}
	return captured
}

func validPathCaptureName(name string) bool {
	if name == "" {
		return false
	}
	for index, char := range name {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (index > 0 && char >= '0' && char <= '9') || (index > 0 && char == '_') {
			continue
		}
		return false
	}
	return true
}

func matchMethods(fromRequest string, fromConfig []string) bool {
	if len(fromConfig) == 0 {
		return false
	}
	requestMethod := strings.ToLower(fromRequest)
	for _, configuredMethod := range fromConfig {
		if strings.ToLower(configuredMethod) == requestMethod {
			return true
		}
	}
	return false
}

// ValidateAuthorizationConfig checks Format2 authorization.endpoints for inconsistencies
// that would otherwise fail silently or confusingly at runtime. It is invoked after loading
// the config file.
func ValidateAuthorizationConfig(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	shapes := map[string]shapeEntry{}
	var normalizedShapes []string
	for endpointIndex, endpoint := range cfg.Endpoints {
		if strings.TrimSpace(endpoint.Path) == "" {
			return fmt.Errorf("authorization.endpoints[%d]: path must be non-empty", endpointIndex)
		}
		normalized := cleanEndpointPath(endpoint.Path)
		for segment := range strings.SplitSeq(endpoint.Path, "/") {
			if segment == "." || segment == ".." {
				return fmt.Errorf("authorization.endpoints[%d] (path %q): must not contain %q segments", endpointIndex, endpoint.Path, segment)
			}
		}
		if len(endpoint.Mappings) == 0 {
			return fmt.Errorf("authorization.endpoints[%d] (path %q): mappings must contain at least one entry", endpointIndex, endpoint.Path)
		}
		positions := map[string]int{}
		segmentIndex := 0
		for segment := range strings.SplitSeq(normalized, "/") {
			if strings.HasPrefix(segment, "{") || strings.HasSuffix(segment, "}") || strings.ContainsAny(segment, "{}") {
				if len(segment) < 3 || segment[0] != '{' || segment[len(segment)-1] != '}' {
					return fmt.Errorf("authorization.endpoints[%d] (path %q): malformed path capture %q", endpointIndex, endpoint.Path, segment)
				}
				name := segment[1 : len(segment)-1]
				if !validPathCaptureName(name) {
					return fmt.Errorf("authorization.endpoints[%d] (path %q): invalid path capture name %q", endpointIndex, endpoint.Path, name)
				}
				if _, exists := positions[name]; exists {
					return fmt.Errorf("authorization.endpoints[%d] (path %q): duplicate path capture %q", endpointIndex, endpoint.Path, name)
				}
				positions[name] = segmentIndex
			}
			segmentIndex++
		}
		for mappingIndex, mapping := range endpoint.Mappings {
			if len(mapping.Methods) == 0 {
				return fmt.Errorf("authorization.endpoints[%d] (path %q): mappings[%d] must specify a non-empty methods list", endpointIndex, endpoint.Path, mappingIndex)
			}
			if len(mapping.Resources) == 0 {
				return fmt.Errorf("authorization.endpoints[%d] (path %q): mappings[%d] must contain at least one resource rule", endpointIndex, endpoint.Path, mappingIndex)
			}
			if len(mapping.Resources) > MaxRewriteAuthorizationRecords {
				return fmt.Errorf(
					"authorization.endpoints[%d] (path %q): mappings[%d] exceeds %d resource rules (per-request authorization record budget)",
					endpointIndex, endpoint.Path, mappingIndex, MaxRewriteAuthorizationRecords,
				)
			}
			for resourceIndex, rule := range mapping.Resources {
				if err := validateEndpointResourceRuleRewrites(endpointIndex, endpoint.Path, mappingIndex, resourceIndex, &rule.Rewrites); err != nil {
					return err
				}
				if err := validateResourceAttributeCaptures(endpointIndex, endpoint.Path, mappingIndex, resourceIndex, rule.ResourceAttributes, positions); err != nil {
					return err
				}
			}
		}
		// Identical-shape duplicates are harmless; different rules would flip which entry matches.
		shape := endpointShape(normalized)
		if previous, exists := shapes[shape]; exists {
			if !equivalentEndpointRules(endpoint, positions, cfg.Endpoints[previous.endpointIndex], previous.positions) {
				return fmt.Errorf(
					"authorization.endpoints[%d] (path %q): matches the same paths as authorization.endpoints[%d] (path %q) with different rules; only the first entry would ever match",
					endpointIndex, endpoint.Path, previous.endpointIndex, cfg.Endpoints[previous.endpointIndex].Path,
				)
			}
		} else {
			shapes[shape] = shapeEntry{endpointIndex: endpointIndex, positions: positions}
			if endpoint.Path != normalized {
				normalizedShapes = append(normalizedShapes, shape)
			}
		}
		// Check whether normalization can displace a previously matching endpoint.
		if endpoint.Path != normalized {
			continue
		}
		for _, earlierShape := range normalizedShapes {
			if earlierShape == shape || !endpointShapesOverlap(earlierShape, shape) {
				continue
			}
			earlier := shapes[earlierShape]
			previous := cfg.Endpoints[earlier.endpointIndex]
			if equivalentEndpointRules(endpoint, positions, previous, earlier.positions) {
				continue
			}
			return fmt.Errorf(
				"authorization.endpoints[%d] (path %q) overlaps authorization.endpoints[%d] (path %q) after normalization; the earlier entry would take precedence",
				earlier.endpointIndex, previous.Path, endpointIndex, endpoint.Path,
			)
		}
	}
	return nil
}

type shapeEntry struct {
	endpointIndex int
	positions     map[string]int
}

// endpointShape collapses named captures to "*" so same-matching entries share a key.
func endpointShape(normalizedPath string) string {
	segments := strings.Split(normalizedPath, "/")
	for i, segment := range segments {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			segments[i] = "*"
		}
	}
	return strings.Join(segments, "/")
}

func endpointShapesOverlap(first, second string) bool {
	firstSegments := strings.Split(first, "/")
	secondSegments := strings.Split(second, "/")
	if len(firstSegments) != len(secondSegments) {
		return false
	}
	for i, firstSegment := range firstSegments {
		secondSegment := secondSegments[i]
		if firstSegment == secondSegment ||
			(firstSegment == "*" && secondSegment != "") ||
			(secondSegment == "*" && firstSegment != "") {
			continue
		}
		return false
	}
	return true
}

func equivalentEndpointRules(first Endpoint, firstPositions map[string]int, second Endpoint, secondPositions map[string]int) bool {
	firstMappings, firstUsesBindings := comparableMappings(first.Mappings, firstPositions)
	secondMappings, secondUsesBindings := comparableMappings(second.Mappings, secondPositions)
	if (firstUsesBindings || secondUsesBindings) && !reflect.DeepEqual(firstPositions, secondPositions) {
		return false
	}
	return reflect.DeepEqual(firstMappings, secondMappings)
}

// comparableMappings compares the first mapping selected for each method.
// Resource order matters because authorization stops at the first failure.
func comparableMappings(mappings []EndpointMapping, positions map[string]int) (map[string][]EndpointResourceRule, bool) {
	out := map[string][]EndpointResourceRule{}
	usesBindings := false
	for _, mapping := range mappings {
		var resources []EndpointResourceRule
		for _, method := range mapping.Methods {
			method = strings.ToLower(method)
			if _, exists := out[method]; exists {
				continue
			}
			if resources == nil {
				var rulesUseBindings bool
				resources, rulesUseBindings = comparableResources(mapping.Resources, positions)
				usesBindings = usesBindings || rulesUseBindings
			}
			out[method] = resources
		}
	}
	return out, usesBindings
}

func comparableResources(resources []EndpointResourceRule, positions map[string]int) ([]EndpointResourceRule, bool) {
	out := slices.Clone(resources)
	usesBindings := false
	for i := range out {
		rule := &out[i]
		if header := rule.Rewrites.ByHTTPHeader; header != nil {
			canonicalHeader := *header
			canonicalHeader.Name = textproto.CanonicalMIMEHeaderKey(header.Name)
			rule.Rewrites.ByHTTPHeader = &canonicalHeader
		}
		for _, field := range resourceAttributeFields(&rule.ResourceAttributes) {
			analysis, err := analyzeCaptureTemplate(*field.value)
			usesBindings = usesBindings || err != nil || analysis.usesBindings
			if err != nil || analysis.root == nil || analysis.hasNamedTemplates {
				continue
			}
			if analysis.usesBindings {
				*field.value = analysis.root.String()
			} else {
				*field.value = analysis.normalize(positions)
			}
		}
	}
	return out, usesBindings
}

func validateEndpointResourceRuleRewrites(endpointIndex int, endpointPath string, mappingIndex, resourceIndex int, rewrites *SubjectAccessReviewRewrites) error {
	if rewrites == nil {
		return nil
	}
	if rewrites.ByHTTPHeader != nil && strings.TrimSpace(rewrites.ByHTTPHeader.Name) == "" {
		return fmt.Errorf(
			"authorization.endpoints[%d] (path %q): mappings[%d].resources[%d].rewrites.byHttpHeader must specify a non-empty name",
			endpointIndex, endpointPath, mappingIndex, resourceIndex,
		)
	}
	if rewrites.ByQueryParameter != nil && strings.TrimSpace(rewrites.ByQueryParameter.Name) == "" {
		return fmt.Errorf(
			"authorization.endpoints[%d] (path %q): mappings[%d].resources[%d].rewrites.byQueryParameter must specify a non-empty name",
			endpointIndex, endpointPath, mappingIndex, resourceIndex,
		)
	}
	return nil
}

func validateResourceAttributeCaptures(endpointIndex int, endpointPath string, mappingIndex, resourceIndex int, resAttrs ResourceAttributes, positions map[string]int) error {
	for _, field := range resourceAttributeFields(&resAttrs) {
		analysis, err := analyzeCaptureTemplate(*field.value)
		if err != nil {
			return fmt.Errorf(
				"authorization.endpoints[%d] (path %q): mappings[%d].resources[%d].resourceAttributes.%s: %w",
				endpointIndex, endpointPath, mappingIndex, resourceIndex, field.name, err,
			)
		}
		for _, ref := range analysis.refs {
			if _, ok := positions[*ref.name]; !ok {
				return fmt.Errorf(
					"authorization.endpoints[%d] (path %q): mappings[%d].resources[%d].resourceAttributes.%s references unknown path capture %q",
					endpointIndex, endpointPath, mappingIndex, resourceIndex, field.name, *ref.name,
				)
			}
		}
	}
	return nil
}

type resourceAttributeField struct {
	name  string
	value *string
}

// resourceAttributeFields returns the template-bearing fields of a rule.
func resourceAttributeFields(attrs *ResourceAttributes) []resourceAttributeField {
	return []resourceAttributeField{
		{"verb", &attrs.Verb},
		{"namespace", &attrs.Namespace},
		{"apiGroup", &attrs.APIGroup},
		{"apiVersion", &attrs.APIVersion},
		{"resource", &attrs.Resource},
		{"subresource", &attrs.Subresource},
		{"name", &attrs.Name},
	}
}

type captureReference struct {
	name   *string
	quoted *string
}

type captureTemplate struct {
	root              *parse.ListNode
	refs              []captureReference
	usesBindings      bool
	hasNamedTemplates bool
}

func analyzeCaptureTemplate(source string) (captureTemplate, error) {
	if source == "" {
		return captureTemplate{}, nil
	}
	tmpl, err := template.New("endpointField").Parse(source)
	if err != nil {
		return captureTemplate{}, err
	}
	analysis := captureTemplate{root: tmpl.Root, hasNamedTemplates: len(tmpl.Templates()) > 1}
	analysis.visit(analysis.root, true)
	return analysis, nil
}

// normalize edits only the parsed comparison copy. Capture names are replaced
// with positions that cannot appear as valid capture names in configuration.
func (t captureTemplate) normalize(positions map[string]int) string {
	for _, ref := range t.refs {
		position := fmt.Sprintf("@%d", positions[*ref.name])
		*ref.name = position
		if ref.quoted != nil {
			*ref.quoted = strconv.Quote(position)
		}
	}
	return t.root.String()
}

func (t *captureTemplate) visit(node parse.Node, rootDot bool) {
	if selector := pathParamsSelector(node, rootDot); len(selector) != 0 {
		if len(selector) == 1 {
			t.usesBindings = true
		} else {
			t.refs = append(t.refs, captureReference{name: &selector[1]})
		}
		return
	}
	switch n := node.(type) {
	case *parse.ListNode:
		if n != nil {
			for _, child := range n.Nodes {
				t.visit(child, rootDot)
			}
		}
	case *parse.ActionNode:
		t.visit(n.Pipe, rootDot)
	case *parse.PipeNode:
		for _, variable := range n.Decl {
			if variable.Ident[0] == "$" {
				t.usesBindings = true
			}
		}
		for _, command := range n.Cmds {
			t.visit(command, rootDot)
		}
	case *parse.CommandNode:
		args := n.Args
		if id, ok := args[0].(*parse.IdentifierNode); ok && id.Ident == "index" &&
			len(args) >= 3 && len(pathParamsSelector(args[1], rootDot)) == 1 {
			if key, ok := args[2].(*parse.StringNode); ok {
				t.refs = append(t.refs, captureReference{name: &key.Text, quoted: &key.Quoted})
				args = args[3:]
			}
		}
		for _, arg := range args {
			t.visit(arg, rootDot)
		}
	case *parse.ChainNode:
		if len(pathParamsSelector(n.Node, rootDot)) == 1 {
			t.refs = append(t.refs, captureReference{name: &n.Field[0]})
		} else {
			t.visit(n.Node, rootDot)
		}
	case *parse.IfNode:
		t.visit(n.Pipe, rootDot)
		t.visit(n.List, rootDot)
		t.visit(n.ElseList, rootDot)
	case *parse.RangeNode:
		t.visit(n.Pipe, rootDot)
		t.visit(n.List, false)
		t.visit(n.ElseList, rootDot)
	case *parse.WithNode:
		t.visit(n.Pipe, rootDot)
		t.visit(n.List, false)
		t.visit(n.ElseList, rootDot)
	case *parse.DotNode:
		t.usesBindings = t.usesBindings || rootDot
	case *parse.VariableNode:
		t.usesBindings = t.usesBindings || (len(n.Ident) == 1 && n.Ident[0] == "$")
	case *parse.TemplateNode:
		// Named templates can receive a different dot and refer to other definitions.
		t.usesBindings = true
		if n.Pipe != nil {
			t.visit(n.Pipe, rootDot)
		}
	}
}

func pathParamsSelector(node parse.Node, rootDot bool) []string {
	var fields []string
	switch n := node.(type) {
	case *parse.FieldNode:
		if rootDot {
			fields = n.Ident
		}
	case *parse.VariableNode:
		if n.Ident[0] == "$" {
			fields = n.Ident[1:]
		}
	case *parse.PipeNode:
		if len(n.Cmds) == 1 && len(n.Cmds[0].Args) == 1 {
			return pathParamsSelector(n.Cmds[0].Args[0], rootDot)
		}
	}
	if len(fields) != 0 && fields[0] == "PathParams" {
		return fields
	}
	return nil
}

// HTTPToKubeVerb maps an HTTP method to a Kubernetes API verb.
func HTTPToKubeVerb(httpVerb string) string {
	switch httpVerb {
	case http.MethodGet:
		return "get"
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "update"
	case http.MethodDelete:
		return "delete"
	case http.MethodPatch:
		return "patch"
	case http.MethodOptions:
		return "options"
	case http.MethodHead:
		return "head"
	default:
		return ""
	}
}

func expandEndpointResourceField(fieldName, templateString string, templateData TemplateData) (string, error) {
	if templateString == "" {
		return "", nil
	}
	tmpl, err := template.New("endpointField").Parse(templateString)
	if err != nil {
		return "", fmt.Errorf("resourceAttributes.%s: parse template %q: %w", fieldName, templateString, err)
	}
	output := bytes.NewBuffer(nil)
	if err := tmpl.Execute(output, templateData); err != nil {
		return "", fmt.Errorf("resourceAttributes.%s: execute template %q: %w", fieldName, templateString, err)
	}
	if fieldName == "namespace" && output.Len() == 0 {
		return "", fmt.Errorf("resourceAttributes.namespace: template resolved to an empty namespace")
	}
	return output.String(), nil
}

// rulesForEndpointMethod returns the resource rules from the first mapping that accepts
// request.Method. The second return value is false when the endpoint path matched but no
// mapping listed the HTTP method (caller should treat as method not allowed for that path).
func rulesForEndpointMethod(request *http.Request, endpoint Endpoint) ([]EndpointResourceRule, bool) {
	for _, mapping := range endpoint.Mappings {
		if matchMethods(request.Method, mapping.Methods) {
			return mapping.Resources, true
		}
	}
	return nil, false
}

// EndpointAttributesFromRequest derives SAR attributes from authorization.endpoints (Format2).
// If the request path matches any endpoint entry, matched is true and Format1 top-level
// resourceAttributes/rewrites must not be used for that request (even when attrs is empty or err is set).
// If the path matches but no mapping accepts the request HTTP method, it returns matched==true
// and err==ErrEndpointMethodNotAllowed (use errors.Is).
func EndpointAttributesFromRequest(userInfo user.Info, request *http.Request, cfg *Config) (attrs []authorizer.Attributes, matched bool, err error) {
	if cfg == nil || len(cfg.Endpoints) == 0 {
		return nil, false, nil
	}
	for _, endpoint := range cfg.Endpoints {
		if !matchEndpoint(request.URL.Path, endpoint) {
			continue
		}
		rules, methodOK := rulesForEndpointMethod(request, endpoint)
		if !methodOK {
			return nil, true, ErrEndpointMethodNotAllowed
		}
		pathParams := extractPathCaptures(request.URL.Path, endpoint)
		attrs, err := attributesFromEndpointResourceRules(userInfo, request, endpoint.Path, rules, pathParams)
		return attrs, true, err
	}
	return nil, false, nil
}

// MaxRewriteAuthorizationRecords limits the authorization records per request
// in both formats. Format1 counts values; Format2 sums header × query
// combinations across resource rules, counting an unconfigured source as one.
// A single 8 × 8 rule uses the full budget; 9 × 8 exceeds it and returns HTTP 400.
// This bounds authorization work even when repeated values fit HTTP size limits.
const MaxRewriteAuthorizationRecords = 64

func attributesFromEndpointResourceRules(userInfo user.Info, request *http.Request, endpointPath string, rules []EndpointResourceRule, pathParams map[string]string) ([]authorizer.Attributes, error) {
	var attrsOut []authorizer.Attributes
	kubeVerb := HTTPToKubeVerb(request.Method)
	for ruleIndex, rule := range rules {
		headerValues, err := endpointRewriteHeaderValues(request, &rule.Rewrites)
		if err != nil {
			return nil, err
		}
		queryValues, err := endpointRewriteQueryValues(request, &rule.Rewrites)
		if err != nil {
			return nil, err
		}
		// The reverse proxy forwards every repeated header/query value to the
		// upstream untouched, so authorization must cover every value: one
		// record per rewrite value (cartesian when a rule combines header
		// and query rewrites), bounded across all rules by the record budget.
		remaining := MaxRewriteAuthorizationRecords - len(attrsOut)
		// Division instead of multiplication: the product can overflow int on 32-bit.
		if len(queryValues) > remaining/len(headerValues) {
			return nil, fmt.Errorf(
				"endpoint %q rule %d rewrite expansion exceeds %d authorization records for a single request",
				endpointPath, ruleIndex, MaxRewriteAuthorizationRecords,
			)
		}
		for _, headerValue := range headerValues {
			for _, queryValue := range queryValues {
				templateData := TemplateData{
					FromMethod:      kubeVerb,
					PathParams:      pathParams,
					FromHeader:      headerValue,
					FromQueryString: queryValue,
				}
				if templateData.FromHeader != "" {
					templateData.Value = templateData.FromHeader
				} else {
					templateData.Value = templateData.FromQueryString
				}

				attr, err := buildEndpointResourceAttributes(userInfo, rule.ResourceAttributes, templateData)
				if err != nil {
					return nil, err
				}
				attrsOut = append(attrsOut, attr)
			}
		}
	}
	return attrsOut, nil
}

// endpointRewriteHeaderValues returns all rewrite-header values; a single
// empty value when the rule has no header rewrite.
func endpointRewriteHeaderValues(request *http.Request, rewrites *SubjectAccessReviewRewrites) ([]string, error) {
	if rewrites == nil || rewrites.ByHTTPHeader == nil || rewrites.ByHTTPHeader.Name == "" {
		return []string{""}, nil
	}
	return rewriteValuesOrError("header", rewrites.ByHTTPHeader.Name, request.Header.Values(rewrites.ByHTTPHeader.Name))
}

// endpointRewriteQueryValues returns all rewrite-query values; a single empty
// value when the rule has no query rewrite.
func endpointRewriteQueryValues(request *http.Request, rewrites *SubjectAccessReviewRewrites) ([]string, error) {
	if rewrites == nil || rewrites.ByQueryParameter == nil || rewrites.ByQueryParameter.Name == "" {
		return []string{""}, nil
	}
	return rewriteValuesOrError("query", rewrites.ByQueryParameter.Name, request.URL.Query()[rewrites.ByQueryParameter.Name])
}

// rewriteValuesOrError requires every collected rewrite value to be present
// and nonempty: an empty value would render an empty template value, widening
// namespaced rules to cluster scope (compatibility break: empties previously
// passed through).
func rewriteValuesOrError(kind, name string, values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, fmt.Errorf("required %s %q is missing", kind, name)
	}
	if slices.Contains(values, "") {
		return nil, fmt.Errorf("required %s %q has an empty value", kind, name)
	}
	return values, nil
}

func buildEndpointResourceAttributes(userInfo user.Info, resAttrs ResourceAttributes, templateData TemplateData) (authorizer.Attributes, error) {
	verb, err := expandEndpointResourceField("verb", resAttrs.Verb, templateData)
	if err != nil {
		return nil, err
	}
	if verb == "" {
		verb = templateData.FromMethod
	}

	namespace, err := expandEndpointResourceField("namespace", resAttrs.Namespace, templateData)
	if err != nil {
		return nil, err
	}
	apiGroup, err := expandEndpointResourceField("apiGroup", resAttrs.APIGroup, templateData)
	if err != nil {
		return nil, err
	}
	apiVersion, err := expandEndpointResourceField("apiVersion", resAttrs.APIVersion, templateData)
	if err != nil {
		return nil, err
	}
	resource, err := expandEndpointResourceField("resource", resAttrs.Resource, templateData)
	if err != nil {
		return nil, err
	}
	subresource, err := expandEndpointResourceField("subresource", resAttrs.Subresource, templateData)
	if err != nil {
		return nil, err
	}
	name, err := expandEndpointResourceField("name", resAttrs.Name, templateData)
	if err != nil {
		return nil, err
	}

	return authorizer.AttributesRecord{
		User:            userInfo,
		Verb:            verb,
		Namespace:       namespace,
		APIGroup:        apiGroup,
		APIVersion:      apiVersion,
		Resource:        resource,
		Subresource:     subresource,
		Name:            name,
		ResourceRequest: true,
	}, nil
}

// CollectRewriteParams gathers rewrite values for Format1 authorization using the same
// header and query keys as SubjectAccessReviewRewrites.
func CollectRewriteParams(request *http.Request, rewrites *SubjectAccessReviewRewrites) []string {
	if rewrites == nil {
		return nil
	}
	var params []string
	if rewrites.ByQueryParameter != nil && rewrites.ByQueryParameter.Name != "" {
		if queryValues, ok := request.URL.Query()[rewrites.ByQueryParameter.Name]; ok {
			params = append(params, queryValues...)
		}
	}

	if rewrites.ByHTTPHeader != nil && rewrites.ByHTTPHeader.Name != "" {
		headerValues := request.Header.Values(rewrites.ByHTTPHeader.Name)
		if len(headerValues) > 0 {
			params = append(params, headerValues...)
		}
	}

	return params
}
