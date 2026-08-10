package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/looprig/credentials"
)

// DeviceAuthorization is the bounded device authorization response. Device
// and user codes are returned to the caller but never formatted in errors.
type DeviceAuthorization struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresIn               int64
	Interval                int
	ExpiresAt               time.Time
}

// DeviceAuthorizationResponse is a descriptive alias.
type DeviceAuthorizationResponse = DeviceAuthorization

func (d DeviceAuthorization) Valid() bool {
	return safeField(d.DeviceCode, MaxCallbackValueLength) &&
		safeField(d.UserCode, MaxCallbackValueLength) &&
		safeHTTPSURI(d.VerificationURI) &&
		(d.VerificationURIComplete == "" || safeHTTPSURIWithQuery(d.VerificationURIComplete)) &&
		d.ExpiresIn > 0 && d.ExpiresIn <= 24*60*60 && d.Interval >= 0 && d.Interval <= int(MaxPollInterval/time.Second)
}

func (d DeviceAuthorization) String() string                 { return "oauth: device authorization" }
func (d DeviceAuthorization) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(d.String())) }
func (d DeviceAuthorization) GoString() string               { return d.String() }
func (d DeviceAuthorization) LogValue() slog.Value           { return slog.StringValue(d.String()) }

// ParseDeviceAuthorizationResponse parses the standard RFC 8628 response.
func ParseDeviceAuthorizationResponse(body []byte) (DeviceAuthorization, error) {
	if len(body) == 0 || len(body) > MaxResponseBodyBytes {
		return DeviceAuthorization{}, ErrInvalidResponse
	}
	var wire struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		VerificationURL         string `json:"verification_url"`
		ExpiresIn               int64  `json:"expires_in"`
		Interval                int    `json:"interval"`
		Error                   string `json:"error"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return DeviceAuthorization{}, ErrInvalidResponse
	}
	if wire.Error != "" {
		return DeviceAuthorization{}, newProviderError(0, safeProviderCode(wire.Error))
	}
	verification := wire.VerificationURI
	if verification == "" {
		verification = wire.VerificationURL
	}
	response := DeviceAuthorization{
		DeviceCode: wire.DeviceCode, UserCode: wire.UserCode,
		VerificationURI: verification, VerificationURIComplete: wire.VerificationURIComplete,
		ExpiresIn: wire.ExpiresIn, Interval: wire.Interval,
	}
	if !response.Valid() {
		return DeviceAuthorization{}, ErrInvalidResponse
	}
	response.ExpiresAt = time.Now().Add(time.Duration(response.ExpiresIn) * time.Second)
	return response, nil
}

// StartDeviceAuthorization obtains one bounded device code. It does not open
// a browser or print a user code.
func (d Definition) StartDeviceAuthorization(ctx context.Context, options ...Option) (DeviceAuthorization, error) {
	if err := checkContext(ctx); err != nil {
		return DeviceAuthorization{}, err
	}
	if err := d.validateForEndpoint(GrantDeviceCode, d.DeviceAuthorizationEndpoint, firstNonEmpty(d.DeviceAuthorizationURL, d.DeviceURL), false); err != nil {
		return DeviceAuthorization{}, err
	}
	endpoint := d.endpoint(d.DeviceAuthorizationEndpoint, firstNonEmpty(d.DeviceAuthorizationURL, d.DeviceURL))
	values := d.formParams(d.DeviceParams)
	values.Set("client_id", d.clientID())
	if len(d.scopes()) != 0 {
		values.Set("scope", joinScopes(d.scopes()))
	}
	body, err := d.postForm(ctx, endpoint, values, options...)
	if err != nil {
		return DeviceAuthorization{}, err
	}
	response, err := d.parserDevice(body)
	if err != nil {
		if providerErr, ok := err.(*ProviderError); ok {
			return DeviceAuthorization{}, providerErr
		}
		return DeviceAuthorization{}, ErrInvalidResponse
	}
	if !response.Valid() {
		return DeviceAuthorization{}, ErrInvalidResponse
	}
	if response.ExpiresAt.IsZero() {
		response.ExpiresAt = time.Now().Add(time.Duration(response.ExpiresIn) * time.Second)
	}
	return response, nil
}

// DeviceAuthorizationRequest is an explicit alias for starting a device
// authorization request.
func DeviceAuthorizationRequest(ctx context.Context, definition Definition, options ...Option) (DeviceAuthorization, error) {
	return definition.StartDeviceAuthorization(ctx, options...)
}

// DeviceFlow packages a device response and its explicit definition.
type DeviceFlow struct {
	Definition Definition
	Device     DeviceAuthorization
}

// StartDeviceFlow is a convenience wrapper around StartDeviceAuthorization.
func (d Definition) StartDeviceFlow(ctx context.Context, options ...Option) (*DeviceFlow, error) {
	device, err := d.StartDeviceAuthorization(ctx, options...)
	if err != nil {
		return nil, err
	}
	return &DeviceFlow{Definition: d, Device: device}, nil
}

// Poll waits for user completion with bounded, cancellation-aware polling.
func (f *DeviceFlow) Poll(ctx context.Context, options ...Option) (TokenResponse, error) {
	if f == nil {
		return TokenResponse{}, ErrInvalidRequest
	}
	return f.Definition.PollDevice(ctx, f.Device, options...)
}

// PollDevice polls the token endpoint according to RFC 8628. A provider's
// authorization_pending and slow_down classifications are retained only as
// closed protocol classes; provider response bodies never enter errors.
func (d Definition) PollDevice(ctx context.Context, device DeviceAuthorization, options ...Option) (TokenResponse, error) {
	if err := checkContext(ctx); err != nil {
		return TokenResponse{}, err
	}
	if err := d.validateForEndpoint(GrantDeviceCode, d.DeviceAuthorizationEndpoint, firstNonEmpty(d.DeviceAuthorizationURL, d.DeviceURL), true); err != nil {
		// Polling needs device + token endpoints; validateForEndpoint's grant
		// check is still the most useful fail-closed classification.
		return TokenResponse{}, err
	}
	if !device.Valid() {
		return TokenResponse{}, ErrInvalidRequest
	}
	opts := applyOptions(options...)
	interval := time.Duration(device.Interval) * time.Second
	if opts.pollSet || interval <= 0 {
		interval = opts.pollInterval
	}
	if interval > MaxPollInterval {
		interval = MaxPollInterval
	}
	deadline := device.ExpiresAt
	if deadline.IsZero() {
		deadline = time.Now().Add(time.Duration(device.ExpiresIn) * time.Second)
	}
	for attempt := 0; attempt < opts.maxPolls; attempt++ {
		if err := checkContext(ctx); err != nil {
			return TokenResponse{}, err
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return TokenResponse{}, ErrDeviceExpired
		}
		values := d.formParams(d.TokenParams)
		values.Set("grant_type", string(GrantDeviceCode))
		values.Set("device_code", device.DeviceCode)
		values.Set("client_id", d.clientID())
		body, err := d.postForm(ctx, d.endpoint(d.TokenEndpoint, d.TokenURL), values, options...)
		if err == nil {
			response, parseErr := d.parserToken(body)
			if parseErr != nil {
				if providerErr, ok := parseErr.(*ProviderError); ok {
					if providerErr.Code() == "authorization_pending" || providerErr.Code() == "slow_down" {
						err = providerErr
					} else {
						return TokenResponse{}, providerErr
					}
				} else {
					return TokenResponse{}, ErrInvalidResponse
				}
			} else {
				if response, err = normalizeTokenResponse(response); err == nil {
					return response, nil
				}
				return TokenResponse{}, ErrInvalidResponse
			}
		}
		var providerErr *ProviderError
		if errors.As(err, &providerErr) {
			switch providerErr.Code() {
			case "authorization_pending":
			case "slow_down":
				interval += 5 * time.Second
				if interval > MaxPollInterval {
					interval = MaxPollInterval
				}
			default:
				return TokenResponse{}, providerErr
			}
		} else if err != nil {
			return TokenResponse{}, err
		}
		if attempt+1 >= opts.maxPolls {
			return TokenResponse{}, ErrPollLimit
		}
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return TokenResponse{}, ErrDeviceExpired
			}
			if interval > remaining {
				interval = remaining
			}
		}
		if err := opts.sleep(ctx, interval); err != nil {
			return TokenResponse{}, normalizePollCancellation(err)
		}
	}
	return TokenResponse{}, ErrPollLimit
}

// Poll is a package-level convenience spelling.
func Poll(ctx context.Context, definition Definition, device DeviceAuthorization, options ...Option) (TokenResponse, error) {
	return definition.PollDevice(ctx, device, options...)
}

// PollDeviceAuthorization is a descriptive alias for Poll.
func PollDeviceAuthorization(ctx context.Context, definition Definition, device DeviceAuthorization, options ...Option) (TokenResponse, error) {
	return Poll(ctx, definition, device, options...)
}

func normalizePollCancellation(err error) error {
	if errors.Is(err, credentials.ErrCanceled) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		if errors.Is(err, context.DeadlineExceeded) {
			return credentials.NewCanceledError(context.DeadlineExceeded)
		}
		return credentials.NewCanceledError(context.Canceled)
	}
	return err
}

func joinScopes(scopes []string) string {
	if len(scopes) == 0 {
		return ""
	}
	return strings.Join(scopes, " ")
}

func safeHTTPSURI(raw string) bool {
	return safeHTTPSURIWithQueryPolicy(raw, false)
}

func safeHTTPSURIWithQuery(raw string) bool {
	return safeHTTPSURIWithQueryPolicy(raw, true)
}

func safeHTTPSURIWithQueryPolicy(raw string, allowQuery bool) bool {
	if raw == "" || len(raw) > MaxCallbackValueLength {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	if !allowQuery {
		return u.RawQuery == ""
	}
	query := strings.ToLower(u.RawQuery)
	return len(u.RawQuery) <= MaxCallbackValueLength && !strings.ContainsAny(u.RawQuery, "\r\n") && !strings.Contains(query, "%0a") && !strings.Contains(query, "%0d") && !strings.Contains(query, "%00")
}
