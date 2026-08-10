package oauth_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/oauth"
)

func TestPKCEVerifierStateAndS256Challenge(t *testing.T) {
	first, err := oauth.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	second, err := oauth.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	if first.Verifier == "" || first.State == "" || first.Verifier == second.Verifier || first.State == second.State {
		t.Fatalf("PKCE randomness = %#v %#v", first, second)
	}
	if got, err := oauth.S256Challenge(first.Verifier); err != nil || got != first.Challenge {
		t.Fatalf("S256Challenge() = %q, %v; want %q", got, err, first.Challenge)
	}
	if len(first.Verifier) < 43 || len(first.Verifier) > 128 {
		t.Fatalf("verifier length = %d, want RFC 7636 bounds", len(first.Verifier))
	}
	if err := oauth.ValidateState(first.State, first.State); err != nil {
		t.Fatalf("ValidateState() = %v", err)
	}
	if err := oauth.ValidateState(first.State, "wrong-state"); !errors.Is(err, oauth.ErrStateMismatch) {
		t.Fatalf("ValidateState(wrong) = %v, want ErrStateMismatch", err)
	}
}

func TestDefinitionRequiresCanonicalSanctionedRegistration(t *testing.T) {
	bare := oauth.Definition{
		AuthorizationEndpoint: "https://issuer.example/authorize",
		TokenEndpoint:         "https://issuer.example/token",
		ClientID:              "bare-client",
		AllowedOrigins:        []string{"https://issuer.example"},
		AllowedGrants:         []oauth.Grant{oauth.GrantAuthorizationCode},
	}
	if err := bare.Validate(); !errors.Is(err, oauth.ErrInvalidClient) {
		t.Fatalf("bare definition Validate() = %v, want ErrInvalidClient", err)
	}
	canonical := bare
	canonical.ClientID = ""
	canonical.AllowedOrigins = nil
	canonical.AllowedGrants = nil
	canonical.Client = oauth.ClientRegistration{
		ClientID:       "sanctioned-client",
		Sanctioned:     true,
		Evidence:       "provider-registration-2026-08",
		AllowedOrigins: []string{"https://issuer.example"},
		AllowedGrants:  []oauth.Grant{oauth.GrantAuthorizationCode},
		Scopes:         []string{"inference.read"},
		LoopbackRedirect: oauth.LoopbackRedirectPolicy{
			Enabled: true, Host: "127.0.0.1", Method: "GET", PathPrefix: "/oauth/callback/", AllowDynamicPort: true,
		},
	}
	if err := canonical.Validate(); err != nil {
		t.Fatalf("canonical definition Validate() = %v", err)
	}
	for _, invalid := range []oauth.ClientRegistration{
		{ClientID: "id", Sanctioned: false, Evidence: "e"},
		{ClientID: "id", Sanctioned: true, Evidence: ""},
	} {
		candidate := canonical
		candidate.Client = invalid
		if err := candidate.Validate(); !errors.Is(err, oauth.ErrInvalidClient) {
			t.Fatalf("invalid registration %#v Validate() = %v, want ErrInvalidClient", invalid, err)
		}
	}
}

func TestDeviceVerificationURICompletePermitsBoundedQuery(t *testing.T) {
	body := []byte(`{"device_code":"device","user_code":"ABCD","verification_uri":"https://login.example/verify","verification_uri_complete":"https://login.example/verify?user_code=ABCD","expires_in":300,"interval":1}`)
	response, err := oauth.ParseDeviceAuthorizationResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if response.VerificationURIComplete == "" {
		t.Fatal("verification_uri_complete was discarded")
	}
	for _, unsafe := range []string{
		`{"device_code":"device","user_code":"ABCD","verification_uri":"https://login.example/verify","verification_uri_complete":"https://user:pass@login.example/verify","expires_in":300}`,
		`{"device_code":"device","user_code":"ABCD","verification_uri":"https://login.example/verify","verification_uri_complete":"https://login.example/verify?x=` + strings.Repeat("x", oauth.MaxCallbackValueLength) + `","expires_in":300}`,
	} {
		if _, err := oauth.ParseDeviceAuthorizationResponse([]byte(unsafe)); !errors.Is(err, oauth.ErrInvalidResponse) {
			t.Fatalf("unsafe verification URI error = %v, want ErrInvalidResponse", err)
		}
	}
}

func TestLoopbackCallbackUsesExactRandomPathMethodAndSingleUseState(t *testing.T) {
	listener, err := oauth.ListenLoopback(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	instructions := listener.Instructions()
	if instructions.Method != http.MethodGet || instructions.Path == "" || !strings.HasPrefix(instructions.URL, "http://127.0.0.1:") {
		t.Fatalf("callback instructions = %#v", instructions)
	}
	if strings.Contains(instructions.Path, "?") || !strings.HasPrefix(instructions.Path, "/") {
		t.Fatalf("callback path = %q, want exact path", instructions.Path)
	}

	client := listener.Client()
	wrongAuthority := instructions.URL + "?state=" + url.QueryEscape(listener.State()) + "&code=wrong"
	request, err := http.NewRequest(http.MethodGet, wrongAuthority, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "127.0.0.1:1"
	if response, err := client.Do(request); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("wrong callback authority status = %d, want 400", response.StatusCode)
		}
	}
	if _, err := listener.ParseCallback(strings.Replace(instructions.URL, "127.0.0.1:", "127.0.0.1:1", 1) + "?state=" + url.QueryEscape(listener.State()) + "&code=wrong"); !errors.Is(err, oauth.ErrCallbackOrigin) {
		t.Fatalf("wrong manual callback authority = %v, want ErrCallbackOrigin", err)
	}
	manualInvalid := []string{
		strings.Replace(instructions.URL, "http://", "http://user:pass@", 1),
		instructions.URL + "?state=" + url.QueryEscape(listener.State()) + "&code=wrong#fragment",
		strings.Replace(instructions.URL, instructions.Path, strings.Replace(instructions.Path, "/oauth", "/%6fauth", 1), 1),
		strings.Replace(instructions.URL, "127.0.0.1:", "127.0.0.1:80", 1),
		instructions.URL + "?" + strings.Repeat("x", oauth.MaxCallbackValueLength*2),
	}
	for _, raw := range manualInvalid {
		if _, err := listener.ParseCallback(raw); !errors.Is(err, oauth.ErrCallbackOrigin) && !errors.Is(err, oauth.ErrInvalidRequest) {
			t.Fatalf("invalid manual callback %q returned %v", raw[:min(len(raw), 40)], err)
		}
	}
	wrongPath := instructions.URL + "/extra?state=" + url.QueryEscape(listener.State()) + "&code=wrong"
	if response, err := client.Get(wrongPath); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("wrong path status = %d, want 404", response.StatusCode)
		}
	}
	wrongMethod, err := http.NewRequest(http.MethodPost, instructions.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongMethod.URL.RawQuery = "state=" + url.QueryEscape(listener.State()) + "&code=wrong"
	if response, err := client.Do(wrongMethod); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("wrong method status = %d, want 405", response.StatusCode)
		}
	}

	wrongState := instructions.URL + "?state=attacker-state&code=wrong"
	if response, err := client.Get(wrongState); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("wrong state status = %d, want 400", response.StatusCode)
		}
	}

	correct := instructions.URL + "?state=" + url.QueryEscape(listener.State()) + "&code=one-time-code"
	if response, err := client.Get(correct); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("correct callback status = %d, want 200", response.StatusCode)
		}
	}
	result, err := listener.Wait(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Code != "one-time-code" {
		t.Fatalf("callback code = %q, want one-time-code", result.Code)
	}
	if _, err := listener.Wait(context.Background()); !errors.Is(err, oauth.ErrStateUsed) {
		t.Fatalf("second callback Wait() = %v, want ErrStateUsed", err)
	}
	if response, err := client.Get(correct); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if response.StatusCode != http.StatusGone {
			t.Fatalf("replayed callback status = %d, want 410", response.StatusCode)
		}
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("first listener Close() = %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("second listener Close() = %v", err)
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, result); strings.Contains(got, "one-time-code") {
			t.Fatalf("callback result format %q leaked code: %q", format, got)
		}
	}
}

func TestAuthorizationCodeURLReturnsCallbackInstructionsWithoutOpeningBrowser(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	flow, err := oauth.BeginAuthorization(context.Background(), definition)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	parsed, err := url.Parse(flow.URL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsed.Query()
	for key, want := range map[string]string{
		"response_type":         "code",
		"client_id":             definition.Client.ClientID,
		"state":                 flow.State,
		"code_challenge":        flow.Challenge,
		"code_challenge_method": "S256",
	} {
		if got := query.Get(key); got != want {
			t.Fatalf("authorization query %s = %q, want %q", key, got, want)
		}
	}
	if query.Get("redirect_uri") != flow.Callback.URL || flow.Callback.Method != http.MethodGet {
		t.Fatalf("callback binding = %#v, redirect_uri=%q", flow.Callback, query.Get("redirect_uri"))
	}
}

func TestAuthorizationFlowRedirectPolicyAndExchangeAreSingleUse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"access","token_type":"Bearer","expires_in":60}`))
	}))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	flow, err := definition.BeginAuthorization(context.Background(), oauth.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	result := oauth.CallbackResult{Code: "code", State: flow.State}
	if _, err := flow.Exchange(context.Background(), result, oauth.WithHTTPClient(server.Client())); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Exchange(context.Background(), result, oauth.WithHTTPClient(server.Client())); !errors.Is(err, oauth.ErrStateUsed) {
		t.Fatalf("replayed flow exchange = %v, want ErrStateUsed", err)
	}
	bad := definition
	bad.Client.LoopbackRedirect.PathPrefix = "/other/"
	if _, err := bad.BeginAuthorization(context.Background()); !errors.Is(err, oauth.ErrRedirectRejected) {
		t.Fatalf("bad generated redirect policy = %v, want ErrRedirectRejected", err)
	}
}

func TestCustomTokenParserCannotRetainUnboundedFields(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	definition.TokenParser = func([]byte) (oauth.TokenResponse, error) {
		return oauth.TokenResponse{AccessToken: "access", RefreshToken: strings.Repeat("x", oauth.MaxTokenValueLength+1), TokenType: "Bearer", ExpiresIn: 60}, nil
	}
	verifier, err := oauth.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	_, err = definition.ExchangeCode(context.Background(), "code", verifier, "http://127.0.0.1:12345/oauth/callback/test", oauth.WithHTTPClient(server.Client()))
	if !errors.Is(err, oauth.ErrInvalidResponse) {
		t.Fatalf("unbounded custom token = %v, want ErrInvalidResponse", err)
	}
}

func TestTokenExchangeRejectsRedirectsAndUnpinnedOriginsAndBoundsProviderErrors(t *testing.T) {
	secretBody := `{"error":"invalid_grant","error_description":"access-token=top-secret-provider-body"}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Location", "https://attacker.invalid/token")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(secretBody))
	}))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	definition.TokenEndpoint = server.URL + "/token"
	definition.AuthorizationEndpoint = server.URL + "/authorize"
	definition.Client.AllowedGrants = []oauth.Grant{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken}
	client := &http.Client{Transport: server.Client().Transport}
	verifier, err := oauth.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	_, err = definition.ExchangeCode(context.Background(), "code-containing-secret", verifier, "http://127.0.0.1:12345/oauth/callback/test", oauth.WithHTTPClient(client))
	if !errors.Is(err, oauth.ErrRedirectRejected) {
		t.Fatalf("redirecting exchange = %v, want ErrRedirectRejected", err)
	}
	if strings.Contains(fmt.Sprint(err), "code-containing-secret") || strings.Contains(fmt.Sprint(err), "attacker.invalid") {
		t.Fatalf("redirect error leaked request/redirect data: %v", err)
	}

	definition.TokenEndpoint = "https://other.invalid/token"
	if _, err := definition.ExchangeCode(context.Background(), "code", verifier, "http://127.0.0.1:12345/oauth/callback/test", oauth.WithHTTPClient(client)); !errors.Is(err, oauth.ErrOriginMismatch) {
		t.Fatalf("unpinned exchange = %v, want ErrOriginMismatch", err)
	}
}

func TestProviderBodiesAndOversizedResponsesNeverEnterErrors(t *testing.T) {
	const providerSecret = "provider-body-secret-0123456789"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			_, _ = w.Write([]byte(strings.Repeat("x", oauth.MaxResponseBodyBytes+1)))
			return
		}
		if r.URL.Path == "/headers" {
			for i := 0; i < oauth.MaxResponseHeaders+1; i++ {
				w.Header().Set(fmt.Sprintf("X-Bounded-%03d", i), "header")
			}
			_, _ = w.Write([]byte(`{"access_token":"access","token_type":"Bearer"}`))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"` + providerSecret + `"}`))
	}))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	definition.TokenEndpoint = server.URL + "/token"
	verifier, err := oauth.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	_, err = definition.ExchangeCode(context.Background(), "callback-code", verifier, "http://127.0.0.1:12345/oauth/callback/test", oauth.WithHTTPClient(server.Client()))
	if !errors.Is(err, oauth.ErrProvider) || strings.Contains(fmt.Sprint(err), providerSecret) {
		t.Fatalf("provider error = %v, want safe ErrProvider", err)
	}
	definition.TokenEndpoint = server.URL + "/large"
	_, err = definition.ExchangeCode(context.Background(), "callback-code", verifier, "http://127.0.0.1:12345/oauth/callback/test", oauth.WithHTTPClient(server.Client()))
	if !errors.Is(err, oauth.ErrResponseTooLarge) || strings.Contains(fmt.Sprint(err), "xxx") {
		t.Fatalf("oversized response error = %v, want bounded safe error", err)
	}
	definition.TokenEndpoint = server.URL + "/headers"
	_, err = definition.ExchangeCode(context.Background(), "callback-code", verifier, "http://127.0.0.1:12345/oauth/callback/test", oauth.WithHTTPClient(server.Client()))
	if !errors.Is(err, oauth.ErrResponseHeadersTooLarge) {
		t.Fatalf("oversized response headers error = %v, want bounded safe error", err)
	}
}

func TestRevocationUsesReviewedRevocationEndpoint(t *testing.T) {
	var revocations atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/revoke" {
			revocations.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	definition.RevocationEndpoint = server.URL + "/revoke"
	if err := definition.RevokeToken(context.Background(), "access-token", oauth.WithHTTPClient(server.Client())); err != nil {
		t.Fatalf("RevokeToken() = %v", err)
	}
	if revocations.Load() != 1 {
		t.Fatalf("revocation calls = %d, want one", revocations.Load())
	}
}

func TestTokenRotationAndDevicePollingCancellationPreserveSafeErrors(t *testing.T) {
	var polls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/device":
			_, _ = w.Write([]byte(`{"device_code":"device-secret","user_code":"ABCD","verification_uri":"https://login.example/verify","expires_in":300,"interval":1}`))
		case "/token":
			polls.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"authorization_pending","error_description":"refresh-token=secret"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	definition.DeviceAuthorizationEndpoint = server.URL + "/device"
	definition.TokenEndpoint = server.URL + "/token"
	definition.Client.AllowedGrants = []oauth.Grant{oauth.GrantDeviceCode, oauth.GrantRefreshToken}
	device, err := definition.StartDeviceAuthorization(context.Background(), oauth.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = definition.PollDevice(canceled, device, oauth.WithHTTPClient(server.Client()), oauth.WithPollInterval(time.Nanosecond))
	if err == nil || !errors.Is(err, oauth.ErrCanceled) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled device poll = %v, want cancellation identity", err)
	}
	if polls.Load() != 0 {
		t.Fatalf("canceled poll sent %d requests", polls.Load())
	}
	device.ExpiresAt = time.Now().Add(time.Minute)
	if _, err := definition.PollDevice(context.Background(), device, oauth.WithHTTPClient(server.Client()), oauth.WithPollInterval(time.Nanosecond), oauth.WithMaxPolls(2)); !errors.Is(err, oauth.ErrPollLimit) {
		t.Fatalf("bounded pending poll = %v, want ErrPollLimit", err)
	}
	if polls.Load() != 2 {
		t.Fatalf("bounded pending poll requests = %d, want 2", polls.Load())
	}

	old := oauth.TokenResponse{AccessToken: "access-old", RefreshToken: "refresh-old", TokenType: "Bearer", ExpiresIn: 60}
	next := oauth.TokenResponse{AccessToken: "access-new", RefreshToken: "refresh-new", TokenType: "Bearer", ExpiresIn: 120}
	rotated := oauth.RotateRefreshToken(old, next)
	if rotated.AccessToken != "access-new" || rotated.RefreshToken != "refresh-new" {
		t.Fatalf("rotated token = %#v", rotated)
	}
	preserve := oauth.RotateRefreshToken(old, oauth.TokenResponse{AccessToken: "access-new"})
	if preserve.RefreshToken != "refresh-old" {
		t.Fatalf("missing rotated refresh token = %#v", preserve)
	}
	for _, format := range []string{"%s", "%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, preserve); strings.Contains(got, "access-new") || strings.Contains(got, "refresh-old") {
			t.Fatalf("token format %q leaked token: %q", format, got)
		}
	}
}

func TestCancellationAndDeadlineIdentity(t *testing.T) {
	definition := oauth.Definition{ClientID: "client", AuthorizationEndpoint: "https://issuer.example/authorize", TokenEndpoint: "https://issuer.example/token", AllowedGrants: []oauth.Grant{oauth.GrantAuthorizationCode}}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := definition.ExchangeCode(canceled, "code", "verifier", "http://127.0.0.1/callback"); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled exchange = %v, want canceled identity", err)
	}
	deadline, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()
	if _, err := definition.ExchangeCode(deadline, "code", "verifier", "http://127.0.0.1/callback"); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("deadline exchange = %v, want deadline identity", err)
	}
}

func TestDefinitionGrantConditionalEndpointAndRedirectMatrix(t *testing.T) {
	deviceOnly := oauth.Definition{
		DeviceAuthorizationEndpoint: "https://issuer.example/device",
		TokenEndpoint:               "https://issuer.example/token",
		Client:                      oauth.ClientRegistration{ClientID: "device-client", Sanctioned: true, Evidence: "reviewed", AllowedOrigins: []string{"https://issuer.example"}, AllowedGrants: []oauth.Grant{oauth.GrantDeviceCode}},
	}
	if err := deviceOnly.Validate(); err != nil {
		t.Fatalf("device-only definition = %v", err)
	}
	refreshOnly := deviceOnly
	refreshOnly.DeviceAuthorizationEndpoint = ""
	refreshOnly.Client.AllowedGrants = []oauth.Grant{oauth.GrantRefreshToken}
	if err := refreshOnly.Validate(); err != nil {
		t.Fatalf("refresh-only definition = %v", err)
	}
	for _, invalid := range []oauth.Definition{
		func() oauth.Definition { d := deviceOnly; d.TokenEndpoint = ""; return d }(),
		func() oauth.Definition { d := deviceOnly; d.DeviceAuthorizationEndpoint = ""; return d }(),
		func() oauth.Definition { d := refreshOnly; d.TokenEndpoint = ""; return d }(),
	} {
		if err := invalid.Validate(); !errors.Is(err, oauth.ErrInvalidEndpoint) {
			t.Fatalf("invalid grant endpoint definition = %v, want ErrInvalidEndpoint", err)
		}
	}
}

func TestTokenExpiryFieldsMustAgree(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer server.Close()
	definition := testDefinition(t, server.URL)
	definition.TokenParser = func([]byte) (oauth.TokenResponse, error) {
		return oauth.TokenResponse{AccessToken: "access", TokenType: "Bearer", ExpiresIn: 60, ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
	}
	verifier, err := oauth.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := definition.ExchangeCode(context.Background(), "code", verifier, "http://127.0.0.1:12345/oauth/callback/test", oauth.WithHTTPClient(server.Client())); !errors.Is(err, oauth.ErrInvalidResponse) {
		t.Fatalf("contradictory token expiry = %v, want ErrInvalidResponse", err)
	}
}

func testDefinition(t *testing.T, origin string) oauth.Definition {
	t.Helper()
	return oauth.Definition{
		AuthorizationEndpoint:       origin + "/authorize",
		TokenEndpoint:               origin + "/token",
		DeviceAuthorizationEndpoint: origin + "/device",
		Client: oauth.ClientRegistration{
			ClientID: "sanctioned-client", Sanctioned: true, Evidence: "provider-registration-2026-08",
			AllowedOrigins:   []string{origin},
			AllowedGrants:    []oauth.Grant{oauth.GrantAuthorizationCode, oauth.GrantDeviceCode, oauth.GrantRefreshToken},
			Scopes:           []string{"inference.read", "inference.write"},
			LoopbackRedirect: oauth.LoopbackRedirectPolicy{Enabled: true, Host: "127.0.0.1", Method: http.MethodGet, PathPrefix: "/oauth/callback/", AllowDynamicPort: true},
		},
	}
}
