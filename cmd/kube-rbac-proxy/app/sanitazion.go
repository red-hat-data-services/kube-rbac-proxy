/*
Copyright 2024 the kube-rbac-proxy maintainers. All rights reserved.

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

package app

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	v1 "k8s.io/api/authentication/v1"
)

// tokenReviewRE matches a TokenReview kind marker in JSON, tolerant of
// whitespace between tokens ("kind":"TokenReview", "kind": "TokenReview",
// indented serialization).
var tokenReviewRE = regexp.MustCompile(`"kind"\s*:\s*"TokenReview"`)

// tokenFieldRE matches a "token" field and its (possibly opaque) value, for
// use in strings that carry a TokenReview marker but cannot be re-serialized
// (truncated bodies, bodies embedded in larger messages). The value portion
// is deliberately unanchored at the end so truncated values without a
// closing quote are still masked.
var tokenFieldRE = regexp.MustCompile(`"token"\s*:\s*"(?:[^"\\]|\\.)*`)

// jwtRE matches candidate JWT-shaped values: three dot-separated base64url
// segments (the third, the signature, may be empty). Candidates are then
// validated by redactTokens: the first two segments must decode as
// base64url and parse as JSON objects, which real JWT headers and claim
// sets always are (RFC 7515 permits whitespace after the opening brace and
// RFC 7519 permits whitespace before the claims object, so prefix checks on
// the encoded text are insufficient) and prose never is.
var jwtRE = regexp.MustCompile(`[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

const maskedToken = "<masked>"

// SanitizingFilter implements the LogFilter interface from klog with custom functions to detect and mask tokens.
type SanitizingFilter struct{}

// Filter is the filter function for non-formatting logging functions of klog.
func (sf *SanitizingFilter) Filter(args []interface{}) []interface{} {
	return sanitizeArgs(args)
}

// FilterF is the filter function for formatting logging functions of klog.
func (sf *SanitizingFilter) FilterF(format string, args []interface{}) (string, []interface{}) {
	return format, sanitizeArgs(args)
}

// FilterS is the filter function for structured logging functions of klog.
// The message itself is scanned too: tokens can be embedded in it (e.g.
// klog.ErrorS(err, "authentication failed for "+token)).
func (sf *SanitizingFilter) FilterS(msg string, keysAndValues []interface{}) (string, []interface{}) {
	return sanitizeString(msg), sanitizeArgs(keysAndValues)
}

// sanitizeArgs redacts token-shaped values from every string argument,
// regardless of how the surrounding content is serialized. Detection is
// decoupled from client-go's serialization and call shapes: a JWT anywhere in
// a logged string is masked, and a TokenReview body (compact or indented) is
// re-serialized with its token field masked.
func sanitizeArgs(args []interface{}) []interface{} {
	for i, v := range args {
		str, ok := v.(string)
		if !ok {
			continue
		}
		args[i] = sanitizeString(str)
	}
	return args
}

func sanitizeString(str string) string {
	if tokenReviewRE.MatchString(str) {
		if masked, ok := maskTokenInLog(str); ok {
			return masked
		}
		// Not a re-serializable standalone TokenReview body (truncated at a
		// verbosity limit, or embedded in a larger message): mask token
		// fields, JWT-shaped values, and any echo of the credential in other
		// fields (e.g. status.error) in place, so surrounding diagnostic
		// content is preserved. The credential must be extracted before the
		// token field is masked, otherwise it is destroyed first.
		out := redactTokens(str)
		if tok, ok := extractTokenValue(str); ok {
			out = replaceAllCredentialForms(out, tok)
		}
		return maskTokenFields(out)
	}
	return redactTokens(str)
}

// redactTokens masks signed-JWT-shaped values found anywhere in the string,
// including inside indented JSON, error strings, and Go struct renderings.
// Each candidate is masked only if its first two segments decode as
// base64url and parse as JSON objects; everything else, including ordinary
// prose that happens to contain dots, is left untouched.
func redactTokens(s string) string {
	var out strings.Builder
	for {
		match := jwtRE.FindStringIndex(s)
		if match == nil {
			out.WriteString(s)
			return out.String()
		}
		start, end := match[0], match[1]
		if isSignedJWT(s[start:end]) {
			out.WriteString(s[:start])
			out.WriteString(maskedToken)
			s = s[end:]
			continue
		}
		// Rejected candidate: resume right after its first dot, so a real
		// JWT embedded after a dotted prefix (auth.<jwt>) is still scanned.
		// Resuming after the whole candidate (as ReplaceAllStringFunc does)
		// would skip it, and a JWT inside the candidate always begins right
		// after some dot.
		advance := start + strings.IndexByte(s[start:end], '.') + 1
		out.WriteString(s[:advance])
		s = s[advance:]
	}
}

// isSignedJWT reports whether a candidate's first two segments decode as
// base64url and parse as JSON objects, which real JWT headers and claim sets
// always are and prose never is.
func isSignedJWT(candidate string) bool {
	parts := strings.SplitN(candidate, ".", 3)
	for _, part := range parts[:2] {
		decoded, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			return false
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(decoded, &object); err != nil || object == nil {
			return false
		}
	}
	return true
}

// maskTokenFields masks "token" field values, covering opaque bearer tokens
// that have no JWT shape. Intended only for strings that carry a TokenReview
// marker; applied to whole messages it could mask unrelated same-named
// fields.
func maskTokenFields(s string) string {
	return tokenFieldRE.ReplaceAllString(s, `"token":"`+maskedToken)
}

// tokenValueRE captures the raw (still JSON-escaped) value of a "token"
// field, escape-aware so escaped quotes inside the value do not terminate the
// match.
var tokenValueRE = regexp.MustCompile(`"token"\s*:\s*"((?:[^"\\]|\\.)*)`)

// extractTokenValue returns the decoded credential carried in a "token"
// field. For values truncated mid-escape it falls back to the raw escaped
// form, which still matches its own occurrences in the text.
func extractTokenValue(s string) (string, bool) {
	m := tokenValueRE.FindStringSubmatch(s)
	if m == nil || m[1] == "" {
		return "", false
	}
	var decoded string
	if err := json.Unmarshal([]byte(`"`+m[1]+`"`), &decoded); err == nil {
		return decoded, true
	}
	return m[1], true
}

// replaceAllCredentialForms replaces every occurrence of the credential in
// every serialized form with the masked placeholder: the raw decoded string,
// the JSON-escaped form built with the output's encoder settings
// (SetEscapeHTML(false)), and the HTML-escaping form produced by the default
// json.Marshal (e.g. \u003c for <), which is what a producer serializing
// with default settings would have embedded in the text. Without all three,
// a credential mixing HTML-sensitive and JSON-escaped characters matches
// none of the representations and survives verbatim.
func replaceAllCredentialForms(s, credential string) string {
	s = strings.ReplaceAll(s, credential, maskedToken)
	var escBuf strings.Builder
	escEnc := json.NewEncoder(&escBuf)
	escEnc.SetEscapeHTML(false)
	if err := escEnc.Encode(credential); err == nil {
		escaped := strings.TrimSuffix(escBuf.String(), "\n")
		s = strings.ReplaceAll(s, escaped[1:len(escaped)-1], maskedToken)
	}
	if encoded, err := json.Marshal(credential); err == nil {
		s = strings.ReplaceAll(s, string(encoded[1:len(encoded)-1]), maskedToken)
	}
	return s
}

// maskTokenInLog re-serializes a standalone TokenReview body with its
// spec.token masked. It reports false when the input is not a standalone
// TokenReview carrying a token: json.Unmarshal into v1.TokenReview ignores
// unknown fields, so a larger JSON document with a nested TokenReview would
// parse successfully; requiring the parsed Kind and a non-empty spec.token
// keeps the re-serialization path from replacing such a document wholesale
// and dropping its diagnostic content.
func maskTokenInLog(logStr string) (string, bool) {
	var tokenReview v1.TokenReview
	if err := json.Unmarshal([]byte(logStr), &tokenReview); err != nil {
		return "", false
	}
	if tokenReview.Kind != "TokenReview" || tokenReview.Spec.Token == "" {
		return "", false
	}

	originalToken := tokenReview.Spec.Token
	tokenReview.Spec.Token = maskedToken

	var buf strings.Builder
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(tokenReview); err != nil {
		return "", false
	}
	// Other retained string fields (e.g. status.error) can repeat the token,
	// including opaque non-JWT values no shape-based rule would catch: the
	// exact credential string is replaced wherever it appears in the output,
	// in both raw and JSON-escaped form.
	out := redactTokens(buf.String())
	if originalToken != "" {
		out = replaceAllCredentialForms(out, originalToken)
	}
	return out, true
}
