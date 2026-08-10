package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/looprig/credentials"
)

// TokenResponse is the bounded result of an OAuth token exchange. Token
// strings are retained here because the caller must persist/use them; all
// formatting and errors redact them.
type TokenResponse struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	Scope        string
	ExpiresIn    int64
	ExpiresAt    time.Time
}

// Token is an alias retained for provider code that calls a response a token.
type Token = TokenResponse

func (t TokenResponse) Valid() bool {
	if !safeToken(t.AccessToken) || (t.RefreshToken != "" && !safeToken(t.RefreshToken)) || !safeTokenType(t.TokenType) || !safeScopeString(t.Scope) || t.ExpiresIn <= 0 || t.ExpiresIn > int64(MaxTokenLifetime/time.Second) || t.ExpiresAt.IsZero() {
		return false
	}
	now := time.Now()
	return !t.ExpiresAt.Before(now.Add(-time.Minute)) && !t.ExpiresAt.After(now.Add(MaxTokenLifetime+time.Minute))
}

func normalizeTokenResponse(t TokenResponse) (TokenResponse, error) {
	now := time.Now()
	if t.ExpiresIn < 0 || t.ExpiresIn > int64(MaxTokenLifetime/time.Second) {
		return TokenResponse{}, ErrInvalidResponse
	}
	if t.ExpiresAt.IsZero() {
		if t.ExpiresIn <= 0 {
			return TokenResponse{}, ErrInvalidResponse
		}
		t.ExpiresAt = now.Add(time.Duration(t.ExpiresIn) * time.Second)
	} else if t.ExpiresIn == 0 {
		remaining := time.Until(t.ExpiresAt)
		if remaining <= 0 {
			return TokenResponse{}, ErrInvalidResponse
		}
		t.ExpiresIn = int64((remaining + time.Second - 1) / time.Second)
	} else {
		want := now.Add(time.Duration(t.ExpiresIn) * time.Second)
		if delta := t.ExpiresAt.Sub(want); delta > 2*time.Second || delta < -2*time.Second {
			return TokenResponse{}, ErrInvalidResponse
		}
	}
	if !t.Valid() {
		return TokenResponse{}, ErrInvalidResponse
	}
	return t, nil
}

func (t TokenResponse) String() string                 { return "oauth: token response" }
func (t TokenResponse) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(t.String())) }
func (t TokenResponse) GoString() string               { return t.String() }
func (t TokenResponse) LogValue() slog.Value           { return slog.StringValue(t.String()) }

// RotateRefreshToken applies OAuth refresh-token rotation. Providers may omit
// refresh_token when the prior token remains valid; in that case the old token
// is copied into the new immutable response. It never retains a provider error.
func RotateRefreshToken(previous, next TokenResponse) TokenResponse {
	if next.RefreshToken == "" {
		next.RefreshToken = previous.RefreshToken
	}
	return next
}

// Rotate is a method spelling of RotateRefreshToken.
func (t TokenResponse) Rotate(previous TokenResponse) TokenResponse {
	return RotateRefreshToken(previous, t)
}

// ParseTokenResponse parses the standard OAuth JSON response with strict size
// and field bounds. Caller-provided provider parsers are given the same
// already-bounded bytes by Definition.
func ParseTokenResponse(body []byte) (TokenResponse, error) {
	if len(body) == 0 || len(body) > MaxResponseBodyBytes {
		return TokenResponse{}, ErrInvalidResponse
	}
	var wire struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		Scope        string `json:"scope"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&wire); err != nil {
		return TokenResponse{}, ErrInvalidResponse
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return TokenResponse{}, ErrInvalidResponse
	}
	if wire.Error != "" {
		return TokenResponse{}, newProviderError(0, safeProviderCode(wire.Error))
	}
	response := TokenResponse{
		AccessToken: wire.AccessToken, RefreshToken: wire.RefreshToken,
		TokenType: wire.TokenType, Scope: wire.Scope, ExpiresIn: wire.ExpiresIn,
	}
	response, err := normalizeTokenResponse(response)
	if err != nil {
		return TokenResponse{}, ErrInvalidResponse
	}
	return response, nil
}

func safeToken(value string) bool {
	return safeField(value, MaxTokenValueLength)
}

func safeTokenType(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e || value[i] == ' ' {
			return false
		}
	}
	return true
}

func safeScopeString(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > MaxScopes*MaxScopeLength {
		return false
	}
	for _, token := range strings.Split(value, " ") {
		if !safeField(token, MaxScopeLength) {
			return false
		}
	}
	return true
}

// ProviderError classifies a rejected request without retaining its body,
// description, headers, code, or request identifier.
type ProviderError struct {
	status int
	code   string
}

func newProviderError(status int, code string) *ProviderError {
	return &ProviderError{status: status, code: code}
}

func (e *ProviderError) Error() string { return ErrProvider.Error() }
func (e *ProviderError) Unwrap() error { return ErrProvider }
func (e *ProviderError) StatusCode() int {
	if e == nil {
		return 0
	}
	return e.status
}

// Code returns a tiny allowlisted protocol classification (never arbitrary
// provider text). It is intended only for polling state transitions.
func (e *ProviderError) Code() string {
	if e == nil {
		return ""
	}
	return e.code
}

func (e *ProviderError) String() string                 { return e.Error() }
func (e *ProviderError) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(e.Error())) }
func (e *ProviderError) GoString() string               { return e.Error() }
func (e *ProviderError) LogValue() slog.Value           { return slog.StringValue(e.Error()) }

var providerCodes = map[string]struct{}{
	"authorization_pending":  {},
	"slow_down":              {},
	"access_denied":          {},
	"invalid_client":         {},
	"invalid_grant":          {},
	"invalid_request":        {},
	"invalid_scope":          {},
	"invalid_token":          {},
	"expired_token":          {},
	"unsupported_grant_type": {},
	"invalid_device_code":    {},
}

func safeProviderCode(value string) string {
	if _, ok := providerCodes[value]; ok {
		return value
	}
	return ""
}

// ExchangeCode exchanges one callback code with PKCE. Code and verifier are
// validated before network use and are never retained in returned errors.
func (d Definition) ExchangeCode(ctx context.Context, code, verifier, redirectURI string, options ...Option) (TokenResponse, error) {
	if err := checkContext(ctx); err != nil {
		return TokenResponse{}, err
	}
	if err := d.validateForEndpoint(GrantAuthorizationCode, d.AuthorizationEndpoint, d.AuthorizationURL, true); err != nil {
		return TokenResponse{}, err
	}
	if !safeField(code, MaxCallbackValueLength) || !validVerifier(verifier) || !validLoopbackRedirect(redirectURI) || !d.Client.LoopbackRedirect.allows(CallbackInstructions{RedirectURI: redirectURI, Method: http.MethodGet}) {
		return TokenResponse{}, ErrInvalidRequest
	}
	form := d.formParams(d.TokenParams)
	form.Set("grant_type", string(GrantAuthorizationCode))
	form.Set("client_id", d.clientID())
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", redirectURI)
	return d.exchange(ctx, form, options...)
}

// ExchangeAuthorizationCode is a package-level convenience alias.
func ExchangeAuthorizationCode(ctx context.Context, definition Definition, code, verifier, redirectURI string, options ...Option) (TokenResponse, error) {
	return definition.ExchangeCode(ctx, code, verifier, redirectURI, options...)
}

// RefreshToken exchanges one refresh token and applies rotation semantics.
func (d Definition) RefreshToken(ctx context.Context, refreshToken string, previous TokenResponse, options ...Option) (TokenResponse, error) {
	if err := checkContext(ctx); err != nil {
		return TokenResponse{}, err
	}
	if err := d.validateForEndpoint(GrantRefreshToken, d.TokenEndpoint, d.TokenURL, true); err != nil {
		return TokenResponse{}, err
	}
	if !safeToken(refreshToken) {
		return TokenResponse{}, ErrInvalidRequest
	}
	form := d.formParams(d.TokenParams)
	form.Set("grant_type", string(GrantRefreshToken))
	form.Set("client_id", d.clientID())
	form.Set("refresh_token", refreshToken)
	response, err := d.exchange(ctx, form, options...)
	if err != nil {
		return TokenResponse{}, err
	}
	return RotateRefreshToken(previous, response), nil
}

// RevokeToken performs an explicit token revocation when the provider
// definition reviewed a revocation endpoint. It returns no provider body.
func (d Definition) RevokeToken(ctx context.Context, token string, options ...Option) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	endpoint := d.endpoint(d.RevocationEndpoint, d.RevocationURL)
	if endpoint == "" {
		return ErrRevocationUnsupported
	}
	if err := d.Validate(); err != nil {
		return err
	}
	if _, _, err := d.pinnedEndpoint(endpoint); err != nil {
		return err
	}
	if !safeToken(token) {
		return ErrInvalidRequest
	}
	form := d.formParams(d.TokenParams)
	form.Set("token", token)
	form.Set("client_id", d.clientID())
	_, err := d.postForm(ctx, endpoint, form, options...)
	return err
}

// Revoker is the minimal provider-neutral revocation seam.
type Revoker interface {
	RevokeToken(context.Context, string, ...Option) error
}

func (d Definition) validateForEndpoint(grant Grant, primary, alias string, requireToken bool) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if !d.allowed(grant) {
		return ErrUnsupportedGrant
	}
	endpoint := d.endpoint(primary, alias)
	if endpoint == "" || (requireToken && d.endpoint(d.TokenEndpoint, d.TokenURL) == "") {
		return ErrInvalidEndpoint
	}
	if _, _, err := parseHTTPSURL(endpoint); err != nil {
		return ErrInvalidEndpoint
	}
	if requireToken {
		if _, _, err := parseHTTPSURL(d.endpoint(d.TokenEndpoint, d.TokenURL)); err != nil {
			return ErrInvalidEndpoint
		}
	}
	return nil
}

func validLoopbackRedirect(raw string) bool {
	if raw == "" || len(raw) > MaxCallbackValueLength {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return false
	}
	if !isLoopbackHost(u.Hostname()) || u.Path == "" || !strings.HasPrefix(u.Path, "/") {
		return false
	}
	return true
}

func (d Definition) exchange(ctx context.Context, form url.Values, options ...Option) (TokenResponse, error) {
	endpoint := d.endpoint(d.TokenEndpoint, d.TokenURL)
	body, err := d.postForm(ctx, endpoint, form, options...)
	if err != nil {
		return TokenResponse{}, err
	}
	response, err := d.parserToken(body)
	if err != nil {
		if providerErr, ok := err.(*ProviderError); ok {
			return TokenResponse{}, providerErr
		}
		return TokenResponse{}, ErrInvalidResponse
	}
	response, err = normalizeTokenResponse(response)
	if err != nil {
		return TokenResponse{}, ErrInvalidResponse
	}
	return response, nil
}

func (d Definition) postForm(ctx context.Context, endpoint string, values url.Values, options ...Option) ([]byte, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	parsed, allowed, err := d.pinnedEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	encoded := values.Encode()
	if len(encoded) > MaxRequestBodyBytes {
		return nil, ErrRequestTooLarge
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, parsed.String(), strings.NewReader(encoded))
	if err != nil {
		return nil, ErrInvalidRequest
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	if err := validateRequestHeaders(request.Header); err != nil {
		return nil, err
	}
	client := newHTTPClient(applyOptions(options...))
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, credentials.NewCanceledError(ctx.Err())
		}
		return nil, ErrNetwork
	}
	defer response.Body.Close()
	if err := validateResponseHeaders(response.Header); err != nil {
		return nil, err
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, ErrRedirectRejected
	}
	if response.Request == nil || !sameOrigin(response.Request.URL, allowed) || !sameEndpoint(response.Request.URL, parsed) {
		return nil, ErrOriginMismatch
	}
	body, err := readBounded(response.Body, MaxResponseBodyBytes)
	if err != nil {
		return nil, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, newProviderError(response.StatusCode, parseProviderCode(body))
	}
	return body, nil
}

func (d Definition) pinnedEndpoint(raw string) (*url.URL, map[string]struct{}, error) {
	parsed, origin, err := parseHTTPSURL(raw)
	if err != nil {
		return nil, nil, ErrInvalidEndpoint
	}
	allowed, err := d.origins()
	if err != nil {
		return nil, nil, ErrInvalidDefinition
	}
	if _, ok := allowed[origin]; !ok {
		return nil, nil, ErrOriginMismatch
	}
	return parsed, allowed, nil
}

func sameEndpoint(actual, expected *url.URL) bool {
	if actual == nil || expected == nil || actual.Scheme != expected.Scheme || canonicalOrigin(actual) != canonicalOrigin(expected) {
		return false
	}
	return actual.User == nil && actual.EscapedPath() == expected.EscapedPath() && actual.RawQuery == expected.RawQuery && actual.Fragment == ""
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, ErrResponseTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, ErrNetwork
	}
	if int64(len(data)) > limit {
		return nil, ErrResponseTooLarge
	}
	return data, nil
}

func parseProviderCode(body []byte) string {
	var wire struct {
		Error string `json:"error"`
	}
	if len(body) == 0 || json.Unmarshal(body, &wire) != nil {
		return ""
	}
	return safeProviderCode(wire.Error)
}

// NewProviderError is intentionally not exported with a body/code argument;
// provider errors are only created from bounded protocol classification.
func IsProviderError(err error) bool { return errors.Is(err, ErrProvider) }

// ParseExpiresIn accepts provider values represented as JSON numbers or
// bounded decimal strings for provider parsers that need this helper.
func ParseExpiresIn(value string) (int64, error) {
	if value == "" || len(value) > 20 {
		return 0, ErrInvalidResponse
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 0 {
		return 0, ErrInvalidResponse
	}
	return parsed, nil
}
