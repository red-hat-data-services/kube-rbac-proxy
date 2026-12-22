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

package app

import (
	"encoding/base64"
	"strings"
	"testing"
)

const testJWT = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleTEyMzQ1NiJ9.eyJpc3MiOiJrdWJlcm5ldGVzIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

func TestSanitizeArgsRedactsCompactTokenReview(t *testing.T) {
	in := []interface{}{"body", `{"kind":"TokenReview","apiVersion":"authentication.k8s.io/v1","spec":{"token":"` + testJWT + `"}}`}
	got := sanitizeArgs(in)
	s := got[1].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in compact TokenReview: %s", s)
	}
	if !strings.Contains(s, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", s)
	}
	// The rest of the body must survive masking.
	if !strings.Contains(s, `"kind":"TokenReview"`) {
		t.Errorf("TokenReview body lost during masking: %s", s)
	}
}

func TestSanitizeArgsRedactsIndentedTokenReview(t *testing.T) {
	in := []interface{}{`{
  "kind": "TokenReview",
  "spec": {
    "token": "` + testJWT + `"
  }
}`}
	got := sanitizeArgs(in)
	s := got[0].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in indented TokenReview: %s", s)
	}
	if !strings.Contains(s, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", s)
	}
}

func TestSanitizeArgsRedactsTokenInPlainErrorString(t *testing.T) {
	in := []interface{}{"unable to authenticate: token rejected " + testJWT}
	got := sanitizeArgs(in)
	s := got[0].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in plain error string: %s", s)
	}
	if !strings.Contains(s, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", s)
	}
}

func TestSanitizeArgsRedactsTokenInGoStructFormat(t *testing.T) {
	in := []interface{}{`TokenReview{Spec:TokenReviewSpec{Token:"` + testJWT + `"}}`}
	got := sanitizeArgs(in)
	if strings.Contains(got[0].(string), testJWT) {
		t.Errorf("token not masked in struct format: %s", got[0].(string))
	}
}

func TestSanitizeArgsRedactsTokenInEmbeddedJSON(t *testing.T) {
	in := []interface{}{"failed request body: {\"kind\":\"TokenReview\",\"spec\":{\"token\":\"" + testJWT + "\"}} and some context"}
	got := sanitizeArgs(in)
	s := got[0].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("token not masked in embedded JSON: %s", s)
	}
	if !strings.Contains(s, "and some context") {
		t.Errorf("embedded JSON masking lost surrounding context: %s", s)
	}
}

func TestSanitizeArgsLeavesNonTokenContentUntouched(t *testing.T) {
	plain := "GET /api/v1/namespaces default 200"
	got := sanitizeArgs([]interface{}{"body", plain})
	if got[1].(string) != plain {
		t.Errorf("plain string modified: %s", got[1].(string))
	}
}

func TestSanitizeArgsSkipsNonStringValues(t *testing.T) {
	num := 42
	got := sanitizeArgs([]interface{}{num, nil})
	if got[0] != 42 || got[1] != nil {
		t.Errorf("non-string values modified: %v", got)
	}
}

// TestSanitizeStringMasksEmbeddedOpaqueTokenEcho verifies that the fallback
// path (TokenReview embedded in a larger message) removes echoes of the
// opaque credential from other fields, not just the token field itself.
func TestSanitizeStringMasksEmbeddedOpaqueTokenEcho(t *testing.T) {
	const token = "sha256~AbCdEf123456789012345678901234567890"
	input := `response body: {"kind":"TokenReview","spec":{"token":"` + token + `"},"status":{"error":"rejected ` + token + `"}}`
	got := sanitizeString(input)
	if strings.Contains(got, token) {
		t.Fatalf("opaque credential remains in sanitized output: %s", got)
	}
	if !strings.Contains(got, "response body:") {
		t.Fatal("surrounding diagnostic content was lost")
	}
}

// TestSanitizeStringMasksEscapedEchoInTruncatedBody verifies the fallback
// path when both the token field and its echo precede a truncation cut.
func TestSanitizeStringMasksEscapedEchoInTruncatedBody(t *testing.T) {
	const token = "sha256~AbCdEf123456789012345678901234567890"
	input := `{"kind":"TokenReview","spec":{"token":"` + token + `"},"status":{"error":"rejected ` + token + `" [truncated 40 chars]`
	got := sanitizeString(input)
	if strings.Contains(got, token) {
		t.Fatalf("opaque credential echo remains in truncated body: %s", got)
	}
}

// TestSanitizeStringMasksHTMLEscapedCredentialEcho verifies that the
// fallback path masks the credential in its HTML-escaped JSON form
// (\u003c), which a producer serializing with default json.Marshal settings
// would embed in the text while extraction decodes it to the raw character.
func TestSanitizeStringMasksHTMLEscapedCredentialEcho(t *testing.T) {
	input := `response body: {"kind":"TokenReview","spec":{"token":"opaque\u003ccredential"},"status":{"error":"rejected opaque\u003ccredential"}}`
	got := sanitizeString(input)
	if strings.Contains(got, "opaque") {
		t.Fatalf("HTML-escaped credential echo remains: %s", got)
	}
	if !strings.Contains(got, "response body:") {
		t.Fatal("surrounding diagnostic content was lost")
	}
}

// TestRedactTokensLeavesProseUntouched verifies the segment prefixes keep
// ordinary prose from being masked even when it resembles dotted segments.
func TestRedactTokensLeavesProseUntouched(t *testing.T) {
	for _, prose := range []string{
		"eyes-of-the-tiger.and.me",
		"service.ey-some-long-name-xyz.prod.svc",
		"everything.incredible.awesome",
	} {
		if got := redactTokens(prose); got != prose {
			t.Errorf("prose %q was masked: %s", prose, got)
		}
	}
}

// TestSanitizeStringMasksWhitespaceClaimsTokenEcho verifies that a JWT whose
// claims segment encodes leading whitespace (RFC 7519 permits it), echoed in
// a status-only TokenReview embedded in a larger message, is masked. The
// body has no "token" field, so only shape-based redaction can catch it.
func TestSanitizeStringMasksWhitespaceClaimsTokenEcho(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte("\n\t {\"iss\":\"kubernetes\"}"))
	sig := "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	token := header + "." + claims + "." + sig
	if strings.HasPrefix(claims, "e") {
		t.Fatalf("test vector unexpectedly has an e-prefixed claims segment: %s", claims)
	}
	input := `response body: {"kind":"TokenReview","status":{"authenticated":false,"error":"rejected ` + token + `"}}`
	got := sanitizeString(input)
	if strings.Contains(got, token) {
		t.Fatalf("whitespace-claims JWT not masked: %s", got)
	}
	if !strings.Contains(got, maskedToken) {
		t.Fatalf("expected masked placeholder, got: %s", got)
	}
	if !strings.Contains(got, "response body:") {
		t.Fatal("surrounding diagnostic content was lost")
	}
}

// TestRedactTokensMasksJWTAfterDottedPrefix verifies that a JWT directly
// attached to a dotted word is masked even though the first candidate
// (word plus token) fails validation at the word segment.
func TestRedactTokensMasksJWTAfterDottedPrefix(t *testing.T) {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"kubernetes"}`))
	token := header + "." + claims + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	got := redactTokens("auth." + token)
	if strings.Contains(got, token) {
		t.Fatalf("JWT after dotted prefix not masked: %s", got)
	}
	if !strings.Contains(got, maskedToken) {
		t.Fatalf("expected masked placeholder, got: %s", got)
	}
}

func TestSanitizingFilterMethodsShareSanitization(t *testing.T) {
	sf := &SanitizingFilter{}
	tokenArg := "auth error " + testJWT

	filtered := sf.Filter([]interface{}{tokenArg})
	if strings.Contains(filtered[0].(string), testJWT) {
		t.Error("Filter did not mask token")
	}

	format, filteredF := sf.FilterF("%v", []interface{}{tokenArg})
	if format != "%v" || strings.Contains(filteredF[0].(string), testJWT) {
		t.Error("FilterF did not mask token")
	}

	msg, filteredS := sf.FilterS("auth failed", []interface{}{"token", tokenArg})
	if msg != "auth failed" || strings.Contains(filteredS[1].(string), testJWT) {
		t.Error("FilterS did not mask token")
	}
}

func TestRedactTokensMasksAllOccurrences(t *testing.T) {
	in := "first " + testJWT + " middle " + testJWT + " end"
	got := redactTokens(in)
	if strings.Contains(got, "eyJ") {
		t.Errorf("unmasked JWT remains: %s", got)
	}
	if got != "first "+maskedToken+" middle "+maskedToken+" end" {
		t.Errorf("unexpected redaction result: %s", got)
	}
}

// TestRedactTokensMasksWhitespaceHeaderJWT verifies that JWTs whose header
// contains whitespace after the opening brace (space, tab, LF, CR — all
// permitted by RFC 7515 section 3) are also masked. The second encoded
// character differs per whitespace byte (space -> eyA, tab -> ewk, LF -> ewo,
// CR -> ew0).
func TestRedactTokensMasksWhitespaceHeaderJWT(t *testing.T) {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"kubernetes"}`))
	sig := "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	for _, ws := range []string{" ", "\t", "\n", "\r"} {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{` + ws + `"alg":"RS256"}`))
		wsJWT := header + "." + payload + "." + sig
		if strings.HasPrefix(wsJWT, "eyJ") {
			t.Fatalf("test vector unexpectedly compact: %s", wsJWT)
		}
		got := redactTokens("auth error " + wsJWT)
		if strings.Contains(got, wsJWT) {
			t.Errorf("whitespace-header JWT (%q) not masked: %s", ws, got)
		}
	}
}

// TestRedactTokensMasksEmptySignatureTrailingDot verifies that the unsigned
// trailing-dot serialization (header.payload.) is masked.
func TestRedactTokensMasksEmptySignatureTrailingDot(t *testing.T) {
	trailing := "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleTEyMzQ1NiJ9.e30."
	got := redactTokens("auth error " + trailing)
	if strings.Contains(got, "eyJhbGci") {
		t.Errorf("trailing-dot JWT not masked: %s", got)
	}
	if !strings.Contains(got, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", got)
	}
}

func TestMaskTokenInLogMasksTokenInStatusError(t *testing.T) {
	body := `{"kind":"TokenReview","apiVersion":"authentication.k8s.io/v1","spec":{"token":"` + testJWT + `"},"status":{"authenticated":false,"error":"token rejected: ` + testJWT + `"}}`
	got, ok := maskTokenInLog(body)
	if !ok {
		t.Fatal("expected standalone TokenReview to be re-serialized")
	}
	if strings.Contains(got, testJWT) {
		t.Errorf("token in status.error not masked: %s", got)
	}
}

func TestMaskTokenInLogMasksOpaqueTokenInStatusError(t *testing.T) {
	opaque := "sha256~AbCdEf123456789012345678901234567890"
	body := `{"kind":"TokenReview","apiVersion":"authentication.k8s.io/v1","spec":{"token":"` + opaque + `"},"status":{"authenticated":false,"error":"invalid token ` + opaque + ` provided"}}`
	got, ok := maskTokenInLog(body)
	if !ok {
		t.Fatal("expected standalone TokenReview to be re-serialized")
	}
	if strings.Contains(got, opaque) {
		t.Errorf("opaque token repeated in status.error not masked: %s", got)
	}
	if !strings.Contains(got, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", got)
	}
}

// TestMaskTokenInLogMasksEscapedCredential verifies that credentials
// containing characters JSON escapes (quotes, backslashes) are masked in
// retained fields, where they appear in escaped form.
func TestMaskTokenInLogMasksEscapedCredential(t *testing.T) {
	// The escaped credential as it would appear inside a JSON string value.
	escaped := `opaque\"credential\\with\\backslashes`
	// The raw credential, unescaped, as it arrives in spec.token.
	raw := "opaque\"credential\\with\\backslashes"
	body := `{"kind":"TokenReview","apiVersion":"authentication.k8s.io/v1","spec":{"token":"` + escaped + `"},"status":{"authenticated":false,"error":"invalid token ` + escaped + ` provided"}}`
	got, ok := maskTokenInLog(body)
	if !ok {
		t.Fatal("expected standalone TokenReview to be re-serialized")
	}
	if strings.Contains(got, escaped) {
		t.Errorf("escaped credential in status.error not masked: %s", got)
	}
	if strings.Contains(got, raw) {
		t.Errorf("raw credential visible in output: %s", got)
	}
}

// TestMaskTokenInLogMasksHTMLAndQuoteCredential verifies that a credential
// mixing an HTML-sensitive character with a JSON-escaped character is masked
// in retained fields. The escaped form must be built with the same encoder
// settings (SetEscapeHTML(false)) as the output, otherwise no representation
// matches and the credential survives verbatim.
func TestMaskTokenInLogMasksHTMLAndQuoteCredential(t *testing.T) {
	body := `{"kind":"TokenReview","apiVersion":"authentication.k8s.io/v1","spec":{"token":"tok<en\"quote"},"status":{"authenticated":false,"error":"invalid token tok<en\"quote given"}}`
	got, ok := maskTokenInLog(body)
	if !ok {
		t.Fatal("expected standalone TokenReview to be re-serialized")
	}
	if strings.Contains(got, "tok<en") {
		t.Errorf("HTML+quote credential not masked in retained field: %s", got)
	}
	if !strings.Contains(got, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", got)
	}
}

// TestRedactTokensMasksEmptyClaimsPayload verifies that JWTs with the e30
// (empty object, {}) payload and other short payload segments are masked.
func TestRedactTokensMasksEmptyClaimsPayload(t *testing.T) {
	short := "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleTEyMzQ1NiJ9.e30.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	got := redactTokens("auth error " + short)
	if strings.Contains(got, short) {
		t.Errorf("short-payload JWT not masked: %s", got)
	}
	if !strings.Contains(got, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", got)
	}
}

func TestSanitizeArgsPreservesNestedTokenReviewDocument(t *testing.T) {
	doc := `{"level":"info","msg":"request body","object":{"kind":"TokenReview","spec":{"token":"` + testJWT + `"}}}`
	got := sanitizeArgs([]interface{}{doc})
	s := got[0].(string)
	if strings.Contains(s, testJWT) {
		t.Errorf("nested token not masked: %s", s)
	}
	if !strings.Contains(s, `"msg":"request body"`) {
		t.Errorf("surrounding diagnostic content dropped: %s", s)
	}
}

func TestSanitizeArgsMasksOpaqueTokenInTruncatedBody(t *testing.T) {
	opaque := "sha256~AbCdEf123456789012345678901234567890"
	truncated := `{"kind":"TokenReview","spec":{"token":"` + opaque + ` [truncated 40 chars]`
	got := sanitizeArgs([]interface{}{truncated})
	s := got[0].(string)
	if strings.Contains(s, opaque) {
		t.Errorf("opaque token in truncated body not masked: %s", s)
	}
	if !strings.Contains(s, maskedToken) {
		t.Errorf("expected masked placeholder, got: %s", s)
	}
}

// TestSanitizeArgsMasksEscapedQuoteTokenInTruncatedBody verifies that a
// token value containing a backslash-escaped quote is masked fully on the
// truncated/embedded path; the field matcher must not stop at the escaped
// quote and leak the tail of the credential.
func TestSanitizeArgsMasksEscapedQuoteTokenInTruncatedBody(t *testing.T) {
	escaped := "sha256~Ab\\\"CdEf1234 [truncated 20 chars]"
	truncated := `{"kind":"TokenReview","spec":{"token":"` + escaped
	got := sanitizeArgs([]interface{}{truncated})
	s := got[0].(string)
	if strings.Contains(s, "sha256") || strings.Contains(s, "CdEf1234") {
		t.Errorf("escaped-quote token tail leaked: %s", s)
	}
	if !strings.Contains(s, `"token":"`+maskedToken) {
		t.Errorf("expected fully masked token field, got: %s", s)
	}
}

func TestFilterSRedactsTokenInMessage(t *testing.T) {
	sf := &SanitizingFilter{}
	msg, kv := sf.FilterS("authentication failed for "+testJWT, []interface{}{"user", "alice"})
	if strings.Contains(msg, testJWT) {
		t.Errorf("token in message not masked: %s", msg)
	}
	if !strings.Contains(msg, maskedToken) {
		t.Errorf("expected masked placeholder in message, got: %s", msg)
	}
	if kv[0] != "user" || kv[1] != "alice" {
		t.Errorf("keysAndValues unexpectedly modified: %v", kv)
	}
}

func TestMaskTokenFieldsIsIdempotent(t *testing.T) {
	in := `{"token":"abc"}` + maskedToken
	got := maskTokenFields(in)
	want := `{"token":"` + maskedToken + `"}` + maskedToken
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
