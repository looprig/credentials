package oauth

import (
	"strings"
	"testing"
)

func FuzzParseCallbackURLNeverPanicsOrLeaksInput(f *testing.F) {
	for _, seed := range []string{
		"http://127.0.0.1:1234/callback/abc?state=s&code=c",
		"https://issuer.example/callback?state=attacker&error=top-secret",
		"%zz",
		strings.Repeat("x", 4096),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		result, err := ParseCallbackURL(raw, "expected-state")
		if err != nil && strings.Contains(err.Error(), "top-secret") {
			t.Fatalf("callback parse error retained sensitive input")
		}
		if result.Code != "" && result.Code != "expected-code" {
			// Parsed callback values are intentionally opaque to their String and
			// Error methods; this assertion only guards accidental unbounded test
			// fixtures from becoming an error payload.
			if strings.Contains(result.String(), result.Code) {
				t.Fatalf("callback String leaked code")
			}
		}
	})
}

func FuzzParseTokenResponseIsBoundedAndRedacted(f *testing.F) {
	for _, seed := range []string{
		`{"access_token":"access-secret","refresh_token":"refresh-secret","expires_in":3600}`,
		`{"error":"invalid_grant","error_description":"provider-body-secret"}`,
		"not-json",
		strings.Repeat("x", 8192),
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		response, err := ParseTokenResponse(body)
		if err != nil && (strings.Contains(err.Error(), "access-secret") || strings.Contains(err.Error(), "provider-body-secret")) {
			t.Fatalf("token parse error retained sensitive input")
		}
		if response.String() == string(body) && len(body) != 0 {
			t.Fatalf("token String unexpectedly returned input")
		}
	})
}
