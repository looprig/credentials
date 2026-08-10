// Package oauth contains provider-neutral OAuth acquisition mechanics.
//
// Provider packages provide a reviewed Definition: this package never chooses
// provider endpoints, client identities, scopes, or browser behavior for
// callers. It only validates and applies the definition's explicit policy.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/looprig/credentials"
)

// Limits are deliberately conservative. OAuth providers should exchange
// bounded form and JSON messages; unbounded provider output must never enter
// memory or an error value.
const (
	MaxVerifierLength         = 128
	MinVerifierLength         = 43
	MaxStateLength            = 128
	MaxCallbackValueLength    = 2048
	MaxTokenValueLength       = 16384
	MaxScopeLength            = 256
	MaxScopes                 = 128
	MaxExtraParams            = 64
	MaxRequestBodyBytes       = 64 << 10
	MaxResponseBodyBytes      = 256 << 10
	MaxRequestHeaders         = 64
	MaxResponseHeaders        = 128
	MaxHeaderBytes            = 32 << 10
	MaxPollAttempts           = 60
	MaxPollInterval           = 5 * time.Minute
	DefaultPollInterval       = 5 * time.Second
	MaxTokenLifetime          = 365 * 24 * time.Hour
	CallbackReadHeaderTimeout = 5 * time.Second
	CallbackIdleTimeout       = 30 * time.Second
	callbackPathRandomBytes   = 18
)

var (
	ErrInvalidDefinition       = errors.New("oauth: invalid provider definition")
	ErrInvalidEndpoint         = errors.New("oauth: invalid endpoint")
	ErrOriginMismatch          = errors.New("oauth: endpoint origin is not pinned")
	ErrRedirectRejected        = errors.New("oauth: redirect rejected")
	ErrUnsupportedGrant        = errors.New("oauth: grant is not allowed")
	ErrInvalidClient           = errors.New("oauth: invalid sanctioned client")
	ErrInvalidRequest          = errors.New("oauth: invalid request")
	ErrInvalidResponse         = errors.New("oauth: invalid provider response")
	ErrResponseTooLarge        = errors.New("oauth: provider response too large")
	ErrResponseHeadersTooLarge = errors.New("oauth: provider response headers too large")
	ErrRequestTooLarge         = errors.New("oauth: provider request too large")
	ErrRequestHeadersTooLarge  = errors.New("oauth: provider request headers too large")
	ErrProvider                = errors.New("oauth: provider rejected request")
	ErrNetwork                 = errors.New("oauth: provider request failed")
	ErrCanceled                = credentials.ErrCanceled
	ErrNilContext              = credentials.ErrNilContext
	ErrStateMismatch           = errors.New("oauth: callback state mismatch")
	ErrStateUsed               = errors.New("oauth: callback state already used")
	ErrCallbackOrigin          = errors.New("oauth: callback origin rejected")
	ErrCallbackClosed          = errors.New("oauth: callback listener closed")
	ErrCallbackTimeout         = errors.New("oauth: callback wait timed out")
	ErrPollLimit               = errors.New("oauth: device polling limit reached")
	ErrDeviceExpired           = errors.New("oauth: device authorization expired")
	ErrRevocationUnsupported   = errors.New("oauth: revocation endpoint unavailable")
)

// Grant is an OAuth grant identifier. Definitions must explicitly allow every
// grant a caller requests.
type Grant string

const (
	GrantAuthorizationCode   Grant = "authorization_code"
	GrantDeviceCode          Grant = "urn:ietf:params:oauth:grant-type:device_code"
	GrantDeviceAuthorization       = GrantDeviceCode
	GrantRefreshToken        Grant = "refresh_token"
)

func (g Grant) valid() bool {
	switch g {
	case GrantAuthorizationCode, GrantDeviceCode, GrantRefreshToken:
		return true
	default:
		return false
	}
}

// ClientRegistration is the provider-reviewed OAuth client identity. It has
// no client secret: PKCE/device mechanics are intended for public clients.
type ClientRegistration struct {
	// ClientID is the canonical sanctioned public-client identity. ID is a
	// compatibility spelling and must mirror ClientID when supplied.
	ClientID            string
	ID                  string
	RedirectURIs        []string
	AllowedRedirectURIs []string
	AllowedOrigins      []string
	AllowedGrants       []Grant
	Scopes              []string
	LoopbackRedirect    LoopbackRedirectPolicy
	Sanctioned          bool
	Evidence            string
}

// LoopbackRedirectPolicy is the reviewed redirect contract for public
// authorization-code clients. The port is intentionally dynamic, while host,
// method, and random path prefix remain exact.
type LoopbackRedirectPolicy struct {
	Enabled          bool
	Host             string
	Method           string
	PathPrefix       string
	AllowDynamicPort bool
}

// ClientIdentity is an alias used by integrations that name this policy
// object explicitly.
type ClientIdentity = ClientRegistration

// ResponseParser lets a provider package interpret bounded response bytes
// without making this package aware of account-specific fields.
type ResponseParser interface {
	ParseTokenResponse([]byte) (TokenResponse, error)
	ParseDeviceAuthorization([]byte) (DeviceAuthorization, error)
}

// Definition is an explicit, provider-supplied OAuth policy. Endpoint values
// are exact HTTPS URLs; AllowedOrigins pins all network requests to reviewed
// origins. No endpoint or client identity is inferred from provider names.
type Definition struct {
	AuthorizationEndpoint       string
	TokenEndpoint               string
	DeviceAuthorizationEndpoint string
	RevocationEndpoint          string

	// URL aliases are accepted for provider packages that use URL terminology.
	AuthorizationURL       string
	TokenURL               string
	DeviceAuthorizationURL string
	DeviceURL              string
	RevocationURL          string

	ClientID               string
	SanctionedClientID     string
	Client                 ClientRegistration
	Registration           ClientRegistration
	AllowedOrigins         []string
	Origins                []string
	AllowedEndpointOrigins []string
	AllowedGrants          []Grant
	Grants                 []Grant
	Scopes                 []string
	ExtraParams            map[string]string
	AuthorizationParams    map[string]string
	DeviceParams           map[string]string
	TokenParams            map[string]string
	Parser                 ResponseParser

	// Provider parsers are deliberately byte-oriented so provider packages can
	// interpret a bounded response without this package knowing account fields.
	TokenParser         func([]byte) (TokenResponse, error)
	DeviceParser        func([]byte) (DeviceAuthorization, error)
	ParseTokenResponse  func([]byte) (TokenResponse, error)
	ParseDeviceResponse func([]byte) (DeviceAuthorization, error)
}

func (d Definition) String() string                 { return "oauth: provider definition" }
func (d Definition) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(d.String())) }
func (d Definition) GoString() string               { return d.String() }
func (d Definition) LogValue() slog.Value           { return slog.StringValue(d.String()) }

// ProviderDefinition and Config are compatibility aliases for the same
// provider-neutral policy object.
type ProviderDefinition = Definition
type Config = Definition

// Option configures one operation. Options are copied and never retained by
// a provider definition.
type Option func(*operationOptions)

type operationOptions struct {
	client       *http.Client
	pollInterval time.Duration
	pollSet      bool
	maxPolls     int
	sleep        func(context.Context, time.Duration) error
}

func defaultOperationOptions() operationOptions {
	return operationOptions{pollInterval: DefaultPollInterval, maxPolls: MaxPollAttempts, sleep: sleepContext}
}

// WithHTTPClient supplies a caller-owned client/transport. The client is
// shallow-copied and its redirect policy is replaced with the package's
// fail-closed policy; the caller's client is never mutated or closed.
func WithHTTPClient(client *http.Client) Option {
	return func(options *operationOptions) { options.client = client }
}

// WithPollInterval controls device polling backoff for tests and callers with
// a provider-published interval. It is bounded by MaxPollInterval.
func WithPollInterval(interval time.Duration) Option {
	return func(options *operationOptions) { options.pollInterval, options.pollSet = interval, true }
}

// WithMaxPolls bounds the number of device token requests.
func WithMaxPolls(attempts int) Option {
	return func(options *operationOptions) { options.maxPolls = attempts }
}

// WithPollSleeper injects a context-aware sleeper. It is useful for tests and
// does not permit provider data to enter an error.
func WithPollSleeper(sleeper func(context.Context, time.Duration) error) Option {
	return func(options *operationOptions) {
		if sleeper != nil {
			options.sleep = sleeper
		}
	}
}

func applyOptions(options ...Option) operationOptions {
	result := defaultOperationOptions()
	for _, option := range options {
		if option != nil {
			option(&result)
		}
	}
	if result.pollInterval <= 0 || result.pollInterval > MaxPollInterval {
		result.pollInterval = DefaultPollInterval
	}
	if result.maxPolls <= 0 || result.maxPolls > MaxPollAttempts {
		result.maxPolls = MaxPollAttempts
	}
	if result.sleep == nil {
		result.sleep = sleepContext
	}
	return result
}

// Validate verifies the complete safe definition. It intentionally does not
// retain or report invalid endpoint/client strings.
func (d Definition) Validate() error {
	client, err := d.canonicalRegistration()
	if err != nil {
		return err
	}
	extra := d.allExtraParams()
	if len(extra) > MaxExtraParams {
		return ErrInvalidDefinition
	}
	for key, value := range extra {
		if !safeField(key, MaxScopeLength) || !safeField(value, MaxCallbackValueLength) {
			return ErrInvalidDefinition
		}
	}
	redirects := append(append([]string(nil), client.RedirectURIs...), client.AllowedRedirectURIs...)
	if len(redirects) > MaxScopes {
		return ErrInvalidDefinition
	}
	for _, redirect := range redirects {
		if !safeField(redirect, MaxCallbackValueLength) {
			return ErrInvalidDefinition
		}
	}
	if err := d.validateEndpointAliases(); err != nil {
		return err
	}
	if d.allowed(GrantAuthorizationCode) && (d.AuthorizationEndpoint == "" || d.TokenEndpoint == "") {
		return ErrInvalidEndpoint
	}
	if d.allowed(GrantDeviceCode) && (d.DeviceAuthorizationEndpoint == "" || d.TokenEndpoint == "") {
		return ErrInvalidEndpoint
	}
	if d.allowed(GrantRefreshToken) && d.TokenEndpoint == "" {
		return ErrInvalidEndpoint
	}
	origins, err := d.origins()
	if err != nil {
		return err
	}
	for _, endpoint := range []string{d.endpoint(d.AuthorizationEndpoint, d.AuthorizationURL), d.endpoint(d.TokenEndpoint, d.TokenURL), d.endpoint(d.DeviceAuthorizationEndpoint, firstNonEmpty(d.DeviceAuthorizationURL, d.DeviceURL)), d.endpoint(d.RevocationEndpoint, d.RevocationURL)} {
		if endpoint == "" {
			continue
		}
		u, endpointOrigin, err := parseHTTPSURL(endpoint)
		if err != nil || u == nil {
			return ErrInvalidEndpoint
		}
		if _, ok := origins[endpointOrigin]; !ok {
			return ErrOriginMismatch
		}
	}
	return nil
}

func (d Definition) validateEndpointAliases() error {
	if d.AuthorizationURL != "" && d.AuthorizationURL != d.AuthorizationEndpoint || d.TokenURL != "" && d.TokenURL != d.TokenEndpoint {
		return ErrInvalidEndpoint
	}
	if d.DeviceURL != "" && d.DeviceAuthorizationURL != d.DeviceURL || d.DeviceAuthorizationURL != "" && d.DeviceAuthorizationEndpoint != d.DeviceAuthorizationURL || d.DeviceURL != "" && d.DeviceAuthorizationEndpoint != d.DeviceURL {
		return ErrInvalidEndpoint
	}
	if d.RevocationURL != "" && d.RevocationURL != d.RevocationEndpoint {
		return ErrInvalidEndpoint
	}
	return nil
}

func (d Definition) clientID() string {
	return d.Client.ClientID
}

func (d Definition) grants() []Grant {
	return append([]Grant(nil), d.Client.AllowedGrants...)
}

func (d Definition) scopes() []string { return append([]string(nil), d.Client.Scopes...) }

func (d Definition) canonicalRegistration() (ClientRegistration, error) {
	client := d.Client
	if client.ClientID == "" || !safeField(client.ClientID, MaxCallbackValueLength) || !client.Sanctioned || !safeField(client.Evidence, MaxScopeLength) {
		return ClientRegistration{}, ErrInvalidClient
	}
	if client.ID != "" && client.ID != client.ClientID {
		return ClientRegistration{}, ErrInvalidClient
	}
	if len(client.AllowedOrigins) == 0 || len(client.AllowedOrigins) > MaxScopes {
		return ClientRegistration{}, ErrInvalidClient
	}
	for _, origin := range client.AllowedOrigins {
		if _, err := parseOrigin(origin); err != nil {
			return ClientRegistration{}, ErrInvalidClient
		}
	}
	if len(client.AllowedGrants) == 0 {
		return ClientRegistration{}, ErrInvalidClient
	}
	for _, grant := range client.AllowedGrants {
		if !grant.valid() {
			return ClientRegistration{}, ErrInvalidClient
		}
	}
	if len(client.Scopes) > MaxScopes {
		return ClientRegistration{}, ErrInvalidClient
	}
	for _, scope := range client.Scopes {
		if !safeScope(scope) {
			return ClientRegistration{}, ErrInvalidClient
		}
	}
	policy := client.LoopbackRedirect
	if policy.Enabled && (policy.Host != "127.0.0.1" || policy.Method != http.MethodGet || !policy.AllowDynamicPort || !safePathPrefix(policy.PathPrefix)) {
		return ClientRegistration{}, ErrInvalidClient
	}
	if d.allowed(GrantAuthorizationCode) && !policy.Enabled {
		return ClientRegistration{}, ErrInvalidClient
	}
	if !registrationZero(d.Registration) && !registrationEqual(client, d.Registration) {
		return ClientRegistration{}, ErrInvalidClient
	}
	if d.ClientID != "" && d.ClientID != client.ClientID || d.SanctionedClientID != "" && d.SanctionedClientID != client.ClientID {
		return ClientRegistration{}, ErrInvalidClient
	}
	if d.AllowedOrigins != nil && !stringSliceEqual(d.AllowedOrigins, client.AllowedOrigins) || d.Origins != nil && !stringSliceEqual(d.Origins, client.AllowedOrigins) || d.AllowedEndpointOrigins != nil && !stringSliceEqual(d.AllowedEndpointOrigins, client.AllowedOrigins) {
		return ClientRegistration{}, ErrInvalidClient
	}
	if d.AllowedGrants != nil && !grantSliceEqual(d.AllowedGrants, client.AllowedGrants) || d.Grants != nil && !grantSliceEqual(d.Grants, client.AllowedGrants) || d.Scopes != nil && !stringSliceEqual(d.Scopes, client.Scopes) {
		return ClientRegistration{}, ErrInvalidClient
	}
	return client, nil
}

func registrationZero(value ClientRegistration) bool {
	return value.ClientID == "" && value.ID == "" && len(value.RedirectURIs) == 0 && len(value.AllowedRedirectURIs) == 0 && len(value.AllowedOrigins) == 0 && len(value.AllowedGrants) == 0 && len(value.Scopes) == 0 && !value.LoopbackRedirect.Enabled && !value.Sanctioned && value.Evidence == ""
}

func registrationEqual(first, second ClientRegistration) bool {
	return first.ClientID == second.ClientID && first.ID == second.ID && first.Sanctioned == second.Sanctioned && first.Evidence == second.Evidence && first.LoopbackRedirect == second.LoopbackRedirect && stringSliceEqual(first.RedirectURIs, second.RedirectURIs) && stringSliceEqual(first.AllowedRedirectURIs, second.AllowedRedirectURIs) && stringSliceEqual(first.AllowedOrigins, second.AllowedOrigins) && grantSliceEqual(first.AllowedGrants, second.AllowedGrants) && stringSliceEqual(first.Scopes, second.Scopes)
}

func stringSliceEqual(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for i := range first {
		if first[i] != second[i] {
			return false
		}
	}
	return true
}

func grantSliceEqual(first, second []Grant) bool {
	if len(first) != len(second) {
		return false
	}
	for i := range first {
		if first[i] != second[i] {
			return false
		}
	}
	return true
}

func safePathPrefix(value string) bool {
	return len(value) > 1 && len(value) <= MaxCallbackValueLength && strings.HasPrefix(value, "/") && !strings.ContainsAny(value, "?#\\\r\n")
}

func (p LoopbackRedirectPolicy) allows(i CallbackInstructions) bool {
	if !p.Enabled || !p.AllowDynamicPort || p.Host != "127.0.0.1" || p.Method != http.MethodGet {
		return false
	}
	u, err := url.Parse(i.RedirectURI)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() != p.Host || u.Port() == "" {
		return false
	}
	return i.Method == p.Method && safePathPrefix(p.PathPrefix) && strings.HasPrefix(u.Path, p.PathPrefix)
}

func (d Definition) endpoint(primary, alias string) string {
	if primary != "" && alias != "" && primary != alias {
		return "\x00"
	}
	return firstNonEmpty(primary, alias)
}

func (d Definition) origins() (map[string]struct{}, error) {
	raw := d.Client.AllowedOrigins
	result := make(map[string]struct{}, len(raw)+1)
	for _, origin := range raw {
		canonical, err := parseOrigin(origin)
		if err != nil {
			return nil, ErrInvalidDefinition
		}
		result[canonical] = struct{}{}
	}
	if len(result) == 0 {
		return nil, ErrInvalidDefinition
	}
	return result, nil
}

func (d Definition) allowed(grant Grant) bool {
	for _, candidate := range d.grants() {
		if candidate == grant {
			return true
		}
	}
	return false
}

func (d Definition) parserToken(body []byte) (TokenResponse, error) {
	if d.Parser != nil {
		response, err := d.Parser.ParseTokenResponse(body)
		if err != nil {
			return TokenResponse{}, ErrInvalidResponse
		}
		return response, nil
	}
	parser := d.TokenParser
	if parser == nil {
		parser = d.ParseTokenResponse
	}
	if parser == nil {
		return ParseTokenResponse(body)
	}
	response, err := parser(body)
	if err != nil {
		return TokenResponse{}, ErrInvalidResponse
	}
	return response, nil
}

func (d Definition) parserDevice(body []byte) (DeviceAuthorization, error) {
	if d.Parser != nil {
		response, err := d.Parser.ParseDeviceAuthorization(body)
		if err != nil {
			return DeviceAuthorization{}, ErrInvalidResponse
		}
		return response, nil
	}
	parser := d.DeviceParser
	if parser == nil {
		parser = d.ParseDeviceResponse
	}
	if parser == nil {
		return ParseDeviceAuthorizationResponse(body)
	}
	response, err := parser(body)
	if err != nil {
		return DeviceAuthorization{}, ErrInvalidResponse
	}
	return response, nil
}

// AuthorizationFlow is the stateful authorization-code initiation result.
// State/verifier are returned so a caller can persist an encrypted operation
// state if needed; String and formatting methods never reveal them.
type AuthorizationFlow struct {
	URL       string
	State     string
	Verifier  string
	Challenge string
	Callback  CallbackInstructions

	definition Definition
	listener   *LoopbackListener
	closed     *atomic.Bool
	exchanged  *atomic.Bool
}

// BeginAuthorization starts an authorization-code + PKCE operation. It binds
// a random loopback path and returns instructions; no browser is opened.
func BeginAuthorization(ctx context.Context, definition Definition, options ...Option) (*AuthorizationFlow, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	if err := definition.Validate(); err != nil {
		return nil, err
	}
	if !definition.allowed(GrantAuthorizationCode) {
		return nil, ErrUnsupportedGrant
	}
	if definition.endpoint(definition.AuthorizationEndpoint, definition.AuthorizationURL) == "" {
		return nil, ErrInvalidEndpoint
	}
	pkce, err := NewPKCE()
	if err != nil {
		return nil, err
	}
	listener, err := listenLoopbackWithState(ctx, pkce.State)
	if err != nil {
		return nil, err
	}
	endpoint := definition.endpoint(definition.AuthorizationEndpoint, definition.AuthorizationURL)
	parsed, _, err := parseHTTPSURL(endpoint)
	if err != nil {
		_ = listener.Close()
		return nil, ErrInvalidEndpoint
	}
	if !definition.Client.LoopbackRedirect.allows(listener.Instructions()) {
		_ = listener.Close()
		return nil, ErrRedirectRejected
	}
	query := parsed.Query()
	for key, value := range definition.ExtraParams {
		query.Set(key, value)
	}
	for key, value := range definition.AuthorizationParams {
		query.Set(key, value)
	}
	query.Set("response_type", "code")
	query.Set("client_id", definition.clientID())
	query.Set("redirect_uri", listener.Instructions().URL)
	query.Set("state", pkce.State)
	query.Set("code_challenge", pkce.Challenge)
	query.Set("code_challenge_method", "S256")
	if len(definition.scopes()) != 0 {
		query.Set("scope", strings.Join(definition.scopes(), " "))
	}
	parsed.RawQuery = query.Encode()
	return &AuthorizationFlow{
		URL: parsed.String(), State: pkce.State, Verifier: pkce.Verifier, Challenge: pkce.Challenge,
		Callback: listener.Instructions(), definition: definition, listener: listener, closed: new(atomic.Bool), exchanged: new(atomic.Bool),
	}, nil
}

// BeginAuthorizationCode is an explicit alias for BeginAuthorization.
func BeginAuthorizationCode(ctx context.Context, definition Definition, options ...Option) (*AuthorizationFlow, error) {
	return BeginAuthorization(ctx, definition, options...)
}

// BeginAuthorization starts the same operation as the package function.
func (d Definition) BeginAuthorization(ctx context.Context, options ...Option) (*AuthorizationFlow, error) {
	return BeginAuthorization(ctx, d, options...)
}

// Wait consumes the one accepted callback invocation.
func (f *AuthorizationFlow) Wait(ctx context.Context) (CallbackResult, error) {
	if f == nil || f.listener == nil {
		return CallbackResult{}, ErrCallbackClosed
	}
	return f.listener.Wait(ctx)
}

// Exchange consumes the callback code and performs a PKCE token exchange.
func (f *AuthorizationFlow) Exchange(ctx context.Context, result CallbackResult, options ...Option) (TokenResponse, error) {
	if f == nil {
		return TokenResponse{}, ErrCallbackClosed
	}
	if err := ValidateState(f.State, result.State); err != nil {
		return TokenResponse{}, err
	}
	if f.exchanged == nil || f.exchanged.Swap(true) {
		return TokenResponse{}, ErrStateUsed
	}
	if result.ErrorCode != "" || result.Code == "" {
		return TokenResponse{}, ErrProvider
	}
	return f.definition.ExchangeCode(ctx, result.Code, f.Verifier, f.Callback.URL, options...)
}

// Close stops the callback listener. It is idempotent and does not close an
// injected HTTP client.
func (f *AuthorizationFlow) Close() error {
	if f == nil || f.listener == nil || f.closed != nil && f.closed.Swap(true) {
		return nil
	}
	if f.closed == nil {
		return f.listener.Close()
	}
	return f.listener.Close()
}

func (f AuthorizationFlow) String() string                 { return "oauth: authorization flow" }
func (f AuthorizationFlow) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(f.String())) }
func (f AuthorizationFlow) LogValue() slog.Value           { return slog.StringValue(f.String()) }

func checkContext(ctx context.Context) error {
	if ctx == nil {
		return credentials.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return credentials.NewCanceledError(err)
	}
	return nil
}

func safeField(value string, max int) bool {
	if value == "" || len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func safeScope(value string) bool {
	if !safeField(value, MaxScopeLength) {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] == ' ' || value[i] == '\t' {
			return false
		}
	}
	return true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func parseHTTPSURL(raw string) (*url.URL, string, error) {
	if raw == "" || len(raw) > MaxCallbackValueLength {
		return nil, "", ErrInvalidEndpoint
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, "", ErrInvalidEndpoint
	}
	if u.Hostname() == "" || strings.ContainsAny(u.Hostname(), "\r\n") {
		return nil, "", ErrInvalidEndpoint
	}
	return u, canonicalOrigin(u), nil
}

func parseOrigin(raw string) (string, error) {
	u, origin, err := parseHTTPSURL(strings.TrimSpace(raw))
	if err != nil || u.Path != "" && u.Path != "/" {
		return "", ErrInvalidDefinition
	}
	return origin, nil
}

func canonicalOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port != "" {
		return "https://" + net.JoinHostPort(host, port)
	}
	return "https://" + host
}

func sameOrigin(u *url.URL, allowed map[string]struct{}) bool {
	if u == nil || u.Scheme != "https" {
		return false
	}
	_, ok := allowed[canonicalOrigin(u)]
	return ok
}

func randomURLToken(bytes int) (string, error) {
	if bytes <= 0 || bytes > 64 {
		return "", ErrInvalidRequest
	}
	value := make([]byte, bytes)
	if _, err := io.ReadFull(rand.Reader, value); err != nil {
		return "", ErrNetwork
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func secureEqual(first, second string) bool {
	if len(first) != len(second) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(first), []byte(second)) == 1
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	if err := checkContext(ctx); err != nil {
		return err
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return credentials.NewCanceledError(ctx.Err())
	}
}

func newHTTPClient(options operationOptions) *http.Client {
	base := *http.DefaultClient
	client := &base
	if options.client != nil {
		copy := *options.client
		client = &copy
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return client
}

func validateRequestHeaders(headers http.Header) error {
	if len(headers) > MaxRequestHeaders {
		return ErrRequestHeadersTooLarge
	}
	bytes := 0
	for name, values := range headers {
		if !safeField(name, 1024) {
			return ErrInvalidRequest
		}
		for _, value := range values {
			if !safeField(value, MaxHeaderBytes) {
				return ErrInvalidRequest
			}
			bytes += len(name) + len(value)
			if bytes > MaxHeaderBytes {
				return ErrRequestHeadersTooLarge
			}
		}
	}
	return nil
}

func validateResponseHeaders(headers http.Header) error {
	if len(headers) > MaxResponseHeaders {
		return ErrResponseHeadersTooLarge
	}
	bytes := 0
	for name, values := range headers {
		bytes += len(name)
		for _, value := range values {
			bytes += len(value)
		}
		if bytes > MaxHeaderBytes {
			return ErrResponseHeadersTooLarge
		}
	}
	return nil
}

func (d Definition) allExtraParams() map[string]string {
	result := make(map[string]string, len(d.ExtraParams)+len(d.AuthorizationParams)+len(d.DeviceParams)+len(d.TokenParams))
	for key, value := range d.ExtraParams {
		result[key] = value
	}
	for key, value := range d.AuthorizationParams {
		result[key] = value
	}
	for key, value := range d.DeviceParams {
		result[key] = value
	}
	for key, value := range d.TokenParams {
		result[key] = value
	}
	return result
}

func (d Definition) formParams(extra map[string]string) url.Values {
	values := make(url.Values, len(d.ExtraParams)+len(extra))
	for key, value := range d.ExtraParams {
		values.Set(key, value)
	}
	for key, value := range extra {
		values.Set(key, value)
	}
	return values
}

// SortOrigins returns a stable copy useful to provider registration tests.
func (d Definition) SortOrigins() []string {
	origins, _ := d.origins()
	result := make([]string, 0, len(origins))
	for origin := range origins {
		result = append(result, origin)
	}
	sort.Strings(result)
	return result
}
