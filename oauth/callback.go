package oauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"

	"github.com/looprig/credentials"
)

// CallbackInstructions tell the product exactly where and how to receive the
// provider redirect. The product decides whether to open the authorization URL.
type CallbackInstructions struct {
	URL         string
	RedirectURI string
	Path        string
	Method      string
}

func (i CallbackInstructions) String() string                 { return "oauth: loopback callback instructions" }
func (i CallbackInstructions) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(i.String())) }
func (i CallbackInstructions) GoString() string               { return i.String() }
func (i CallbackInstructions) LogValue() slog.Value           { return slog.StringValue(i.String()) }

// CallbackResult is the one accepted callback. Code and error code are
// returned to the operation owner but deliberately redacted by formatting.
type CallbackResult struct {
	Code      string
	State     string
	ErrorCode string
}

func (r CallbackResult) HasError() bool                 { return r.ErrorCode != "" }
func (r CallbackResult) String() string                 { return "oauth: callback result" }
func (r CallbackResult) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(r.String())) }
func (r CallbackResult) GoString() string               { return r.String() }
func (r CallbackResult) LogValue() slog.Value           { return slog.StringValue(r.String()) }

// ParseCallbackURL is the explicit manual callback seam. It accepts only a
// loopback HTTP URL, requires an exact state, and never includes callback
// values in its errors.
func ParseCallbackURL(raw, expectedState string, exactPath ...string) (CallbackResult, error) {
	if len(raw) == 0 || len(raw) > MaxCallbackValueLength*2 {
		return CallbackResult{}, ErrInvalidRequest
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" || u.RawQuery == "" || !isLoopbackHost(u.Hostname()) {
		return CallbackResult{}, ErrCallbackOrigin
	}
	if len(exactPath) > 1 || len(exactPath) == 1 && u.Path != exactPath[0] {
		return CallbackResult{}, ErrCallbackOrigin
	}
	return parseCallbackQuery(u.Query(), expectedState)
}

// ParseCallbackURLForInstructions parses only the authority issued by a
// listener. It is the safe manual-completion API; the legacy parser above is
// retained only for callers that do not have an issued listener.
func ParseCallbackURLForInstructions(raw, expectedState string, instructions CallbackInstructions) (CallbackResult, error) {
	if len(raw) == 0 || len(raw) > MaxCallbackValueLength*2 || instructions.URL == "" || instructions.RedirectURI == "" || instructions.Path == "" || instructions.Method != http.MethodGet {
		return CallbackResult{}, ErrInvalidRequest
	}
	u, err := url.Parse(raw)
	issued, issuedErr := url.Parse(instructions.RedirectURI)
	if err != nil || issuedErr != nil || !sameCallbackAuthority(u, issued) || u.Path != instructions.Path {
		return CallbackResult{}, ErrCallbackOrigin
	}
	return parseCallbackQuery(u.Query(), expectedState)
}

func sameCallbackAuthority(callback, issued *url.URL) bool {
	if callback == nil || issued == nil || callback.Scheme != issued.Scheme || callback.Host != issued.Host || callback.User != nil || issued.User != nil || callback.Fragment != "" || issued.Fragment != "" || callback.Opaque != "" || issued.Opaque != "" || callback.RawPath != "" || issued.RawPath != "" {
		return false
	}
	return callback.Path == issued.Path
}

// ParseCallbackQuery parses manually collected callback query parameters.
func ParseCallbackQuery(query url.Values, expectedState string) (CallbackResult, error) {
	return parseCallbackQuery(query, expectedState)
}

func parseCallbackQuery(query url.Values, expectedState string) (CallbackResult, error) {
	if len(query["state"]) != 1 || len(query["code"]) > 1 || len(query["error"]) > 1 {
		return CallbackResult{}, ErrInvalidResponse
	}
	state := query.Get("state")
	if err := ValidateState(expectedState, state); err != nil {
		return CallbackResult{}, err
	}
	code := query.Get("code")
	errorCode := query.Get("error")
	if (code == "" && errorCode == "") || (code != "" && errorCode != "") {
		return CallbackResult{}, ErrInvalidResponse
	}
	if code != "" && !safeField(code, MaxCallbackValueLength) {
		return CallbackResult{}, ErrInvalidResponse
	}
	if errorCode != "" && !safeField(errorCode, MaxCallbackValueLength) {
		return CallbackResult{}, ErrInvalidResponse
	}
	if errorCode != "" {
		if normalized := safeProviderCode(errorCode); normalized != "" {
			errorCode = normalized
		} else {
			errorCode = "provider_error"
		}
	}
	return CallbackResult{Code: code, State: state, ErrorCode: errorCode}, nil
}

// LoopbackListener accepts one exact GET + path + state callback. It binds
// only to IPv4 loopback and does not retain provider error descriptions.
type LoopbackListener struct {
	server       *http.Server
	listener     net.Listener
	instructions CallbackInstructions
	state        string
	guard        *StateGuard
	result       chan CallbackResult
	waited       chan struct{}
	closed       chan struct{}
	closeOnce    sync.Once
	acceptOnce   sync.Once
	waitOnce     sync.Once
	mu           sync.RWMutex
	closeErr     error
}

func (l *LoopbackListener) String() string { return "oauth: loopback callback listener" }
func (l *LoopbackListener) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte(l.String()))
}
func (l *LoopbackListener) GoString() string     { return l.String() }
func (l *LoopbackListener) LogValue() slog.Value { return slog.StringValue(l.String()) }

// ListenLoopback creates a random exact callback path and state. BeginAuthorization
// uses the state-bearing internal constructor so the same state is included
// in its PKCE URL.
func ListenLoopback(ctx context.Context, options ...Option) (*LoopbackListener, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	state, err := NewState()
	if err != nil {
		return nil, err
	}
	return listenLoopbackWithState(ctx, state)
}

// NewLoopbackListener is an explicit constructor alias.
func NewLoopbackListener(ctx context.Context, options ...Option) (*LoopbackListener, error) {
	return ListenLoopback(ctx, options...)
}

func listenLoopbackWithState(ctx context.Context, state string) (*LoopbackListener, error) {
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	guard, err := NewStateGuard(state)
	if err != nil {
		return nil, err
	}
	randomPath, err := randomURLToken(callbackPathRandomBytes)
	if err != nil {
		return nil, err
	}
	path := "/oauth/callback/" + randomPath
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, ErrNetwork
	}
	base := "http://" + listener.Addr().String()
	callbackURL := base + path
	callback := CallbackInstructions{URL: callbackURL, RedirectURI: callbackURL, Path: path, Method: http.MethodGet}
	loopback := &LoopbackListener{
		instructions: callback, state: state, guard: guard,
		listener: listener, result: make(chan CallbackResult, 1), waited: make(chan struct{}), closed: make(chan struct{}),
	}
	loopback.server = &http.Server{Handler: loopback, MaxHeaderBytes: MaxHeaderBytes, ReadHeaderTimeout: CallbackReadHeaderTimeout, IdleTimeout: CallbackIdleTimeout}
	go func() {
		if serveErr := loopback.server.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			loopback.mu.Lock()
			loopback.closeErr = ErrNetwork
			loopback.mu.Unlock()
		}
	}()
	go func() {
		select {
		case <-ctx.Done():
			_ = loopback.Close()
		case <-loopback.closed:
		}
	}()
	return loopback, nil
}

// Instructions returns the fixed callback binding.
func (l *LoopbackListener) Instructions() CallbackInstructions {
	if l == nil {
		return CallbackInstructions{}
	}
	return l.instructions
}

// ParseCallback consumes a manually collected callback exactly once.
func (l *LoopbackListener) ParseCallback(raw string) (CallbackResult, error) {
	if l == nil {
		return CallbackResult{}, ErrCallbackClosed
	}
	result, err := ParseCallbackURLForInstructions(raw, l.state, l.instructions)
	if err != nil {
		return CallbackResult{}, err
	}
	if err := l.guard.Consume(result.State); err != nil {
		return CallbackResult{}, err
	}
	l.acceptOnce.Do(func() { l.result <- result })
	return result, nil
}

// State returns the operation's state to the owner of the listener.
func (l *LoopbackListener) State() string {
	if l == nil {
		return ""
	}
	return l.state
}

// Client returns a client suitable for calling the local callback endpoint.
// It follows no redirects and is independent from provider HTTP clients.
func (l *LoopbackListener) Client() *http.Client {
	return &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}

// Wait waits for the one accepted callback or context cancellation.
func (l *LoopbackListener) Wait(ctx context.Context) (CallbackResult, error) {
	if l == nil {
		return CallbackResult{}, ErrCallbackClosed
	}
	if err := checkContext(ctx); err != nil {
		return CallbackResult{}, err
	}
	select {
	case result := <-l.result:
		l.waitOnce.Do(func() { close(l.waited) })
		return result, nil
	case <-l.waited:
		return CallbackResult{}, ErrStateUsed
	case <-l.closed:
		select {
		case result := <-l.result:
			l.waitOnce.Do(func() { close(l.waited) })
			return result, nil
		default:
		}
		return CallbackResult{}, l.closeError()
	case <-ctx.Done():
		return CallbackResult{}, credentials.NewCanceledError(ctx.Err())
	}
}

// Close closes the callback endpoint. It does not retain arbitrary server
// errors and is safe to call multiple times.
func (l *LoopbackListener) Close() error {
	if l == nil {
		return nil
	}
	l.closeOnce.Do(func() {
		close(l.closed)
		if l.server != nil {
			if err := l.server.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				l.mu.Lock()
				l.closeErr = ErrNetwork
				l.mu.Unlock()
			}
		}
	})
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.closeErr
}

func (l *LoopbackListener) closeError() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closeErr != nil {
		return l.closeErr
	}
	return ErrCallbackClosed
}

func (l *LoopbackListener) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if l == nil || request == nil {
		return
	}
	if len(request.RequestURI) > MaxCallbackValueLength*2 {
		response.WriteHeader(http.StatusRequestURITooLong)
		return
	}
	if request.URL.Path != l.instructions.Path {
		response.WriteHeader(http.StatusNotFound)
		return
	}
	issued, err := url.Parse(l.instructions.RedirectURI)
	requestURL := &url.URL{Scheme: "http", Host: request.Host, Path: request.URL.Path, RawPath: request.URL.RawPath, Opaque: request.URL.Opaque, User: request.URL.User, Fragment: request.URL.Fragment}
	if err != nil || !sameCallbackAuthority(requestURL, issued) {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	if request.Method != l.instructions.Method {
		response.Header().Set("Allow", l.instructions.Method)
		response.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	query := request.URL.Query()
	if err := ValidateState(l.state, query.Get("state")); err != nil {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	result, err := parseCallbackQuery(query, l.state)
	if err != nil {
		response.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := l.guard.Consume(query.Get("state")); err != nil {
		if errors.Is(err, ErrStateUsed) {
			response.WriteHeader(http.StatusGone)
		} else {
			response.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	l.acceptOnce.Do(func() { l.result <- result })
	response.Header().Set("Content-Type", "text/plain; charset=utf-8")
	response.WriteHeader(http.StatusOK)
	_, _ = response.Write([]byte("Authorization received. You may close this window."))
}

func isLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// CallbackError returns a safe classified error for provider-declined
// callbacks. It never exposes ErrorCode or a provider description.
func (r CallbackResult) CallbackError() error {
	if r.ErrorCode == "" {
		return nil
	}
	return ErrProvider
}

// Ensure callback result formatting stays safe even when used as an error
// value by callers.
var _ fmt.Stringer = CallbackResult{}
