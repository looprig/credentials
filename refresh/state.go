// Package refresh contains provider-neutral renewable credential sources.
//
// A refresh State is an opaque, versioned payload.  It deliberately keeps
// access authority out of its encoded form by default; a source may opt into
// access-token persistence only when its provider requires it for
// cross-process adoption.
package refresh

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/secrets"
)

const (
	// StateSchemaV1 is the only state schema understood by this release.
	StateSchemaV1 uint32 = 1
	SchemaV1      uint32 = StateSchemaV1
	StateVersion1 uint32 = StateSchemaV1
	// MaxStateBytes bounds decoding before a provider-controlled payload can be
	// retained in memory.
	MaxStateBytes = 128 << 10
	// MaxProviderDataBytes bounds continuity fields carried between exchanges.
	MaxProviderDataBytes = 32 << 10
)

var (
	ErrInvalidState      = errors.New("credentials/refresh: invalid state")
	ErrInvalidOptions    = errors.New("credentials/refresh: invalid options")
	ErrExchange          = errors.New("credentials/refresh: token exchange failed")
	ErrRefresh           = errors.New("credentials/refresh: refresh failed")
	ErrAmbiguousRotation = errors.New("credentials/refresh: ambiguous token rotation")
	// ErrReauthenticationRequired reports that the provider definitively
	// rejected the refresh grant (for example an expired, revoked, or reused
	// refresh token). Retrying cannot succeed; the account must sign in again.
	// It wraps ErrExchange. A provider adapter reports it by returning an error
	// for which errors.Is(err, ErrReauthenticationRequired) holds.
	ErrReauthenticationRequired = fmt.Errorf("%w: refresh grant rejected; sign in again", ErrExchange)
	// ErrExchangeTemporary reports a token exchange that failed before the
	// provider could have consumed the refresh token (a transport failure
	// before the request was sent, or a definitive throttling/server error
	// response). The state is unchanged and a later attempt may succeed with
	// bounded backoff. It wraps ErrExchange.
	ErrExchangeTemporary   = fmt.Errorf("%w: temporarily unavailable; retry later", ErrExchange)
	ErrAmbiguousRefresh    = ErrAmbiguousRotation
	ErrRefreshAmbiguous    = ErrAmbiguousRotation
	ErrAdoptionUnavailable = errors.New("credentials/refresh: advanced generation has no usable lease")
	ErrCoordinator         = errors.New("credentials/refresh: coordinator unavailable")
	ErrUnsupportedPlatform = errors.New("credentials/refresh: unsupported platform")
	ErrDurabilityUnknown   = errors.New("credentials/refresh: visible commit durability unknown")
	ErrClosed              = credentials.ErrSourceClosed
	ErrCanceled            = credentials.ErrCanceled
)

// State is the provider continuity needed to perform one refresh exchange.
// AccessToken is a process-memory field and is omitted by EncodeState unless
// PersistAccessToken is explicitly set.  ProviderData is copied at every
// boundary and is bounded by MaxProviderDataBytes.
type State struct {
	Schema       uint32
	Generation   credentials.Generation
	RefreshToken secrets.Secret
	ProviderData []byte
	// Continuity is an alias field for provider adapters that use that term;
	// when set it is encoded together with ProviderData.
	Continuity  []byte
	AccessToken secrets.Secret
	ExpiresAt   time.Time
	// Expiry is an alias for ExpiresAt.
	Expiry             time.Time
	PersistAccessToken bool
	// Recovery, when set, durably records that this state's refresh token
	// must never be exchanged again: every Source sharing the state refuses
	// to refresh it until a successful Reauthenticate (or any other write of
	// a fresh state) replaces it. It is written by the Source itself; a
	// provider adapter never sets it.
	Recovery Recovery
}

// Recovery is the closed set of durable "sign in again" markers.
type Recovery string

const (
	// RecoveryNone is a usable state.
	RecoveryNone Recovery = ""
	// RecoveryAmbiguousRotation marks a refresh token that may have been
	// consumed by a rotation whose replacement was lost (a lost exchange
	// response or an unconfirmed persistence). Reusing it could present a
	// rotated token, which providers treat as replay.
	RecoveryAmbiguousRotation Recovery = "ambiguous_rotation"
	// RecoveryReauthenticationRequired marks a refresh grant the provider
	// definitively rejected.
	RecoveryReauthenticationRequired Recovery = "reauthentication_required"
)

// Valid reports whether r is a member of the closed recovery set.
func (r Recovery) Valid() bool {
	return r == RecoveryNone || r == RecoveryAmbiguousRotation || r == RecoveryReauthenticationRequired
}

// RefreshState is a descriptive alias for State.
type RefreshState = State

func (s State) String() string                 { return "credentials/refresh: opaque state" }
func (s State) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(s.String())) }
func (s State) GoString() string               { return s.String() }
func (s State) LogValue() slog.Value           { return slog.StringValue(s.String()) }

func (r TokenResponse) String() string                 { return "credentials/refresh: token response" }
func (r TokenResponse) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(r.String())) }
func (r TokenResponse) GoString() string               { return r.String() }
func (r TokenResponse) LogValue() slog.Value           { return slog.StringValue(r.String()) }

// NewState constructs a state for a newly authenticated identity.

func NewState(generation credentials.Generation, value any) (State, error) {
	var refreshToken secrets.Secret
	switch typed := value.(type) {
	case secrets.Secret:
		refreshToken = typed
	case []byte:
		var err error
		refreshToken, err = secrets.New(typed)
		if err != nil {
			return State{}, &InvalidStateError{kind: invalidStateRefreshToken}
		}
	case string:
		var err error
		refreshToken, err = secrets.New([]byte(typed))
		if err != nil {
			return State{}, &InvalidStateError{kind: invalidStateRefreshToken}
		}
	default:
		return State{}, &InvalidStateError{kind: invalidStateRefreshToken}
	}
	state := State{Schema: StateSchemaV1, Generation: generation, RefreshToken: refreshToken}
	if err := state.Validate(); err != nil {
		return State{}, err
	}
	return state, nil
}

// Validate checks schema, generation, and secret boundaries without exposing
// any secret or provider response in the returned error.
func (s State) Validate() error {
	if s.Schema != StateSchemaV1 {
		return &InvalidStateError{kind: invalidStateSchema}
	}
	if err := s.Generation.Validate(); err != nil {
		return &InvalidStateError{kind: invalidStateGeneration}
	}
	if err := s.RefreshToken.Validate(); err != nil {
		return &InvalidStateError{kind: invalidStateRefreshToken}
	}
	if len(s.ProviderData) > MaxProviderDataBytes || len(s.Continuity) > MaxProviderDataBytes {
		return &InvalidStateError{kind: invalidStateProviderData}
	}
	if !s.AccessToken.IsZero() {
		if err := s.AccessToken.Validate(); err != nil {
			return &InvalidStateError{kind: invalidStateAccessToken}
		}
	}
	if !s.ExpiresAt.IsZero() && s.ExpiresAt.Location() == nil {
		return &InvalidStateError{kind: invalidStateExpiry}
	}
	if !s.ExpiresAt.IsZero() && !s.Expiry.IsZero() && !s.ExpiresAt.Equal(s.Expiry) {
		return &InvalidStateError{kind: invalidStateExpiry}
	}
	if !s.Recovery.Valid() {
		return &InvalidStateError{kind: invalidStateRecovery}
	}
	return nil
}

// Clone returns a detached state snapshot.  Secret.Bytes itself returns a
// copy; ProviderData is copied explicitly because it is a mutable slice.
func (s State) Clone() (State, error) {
	if err := s.Validate(); err != nil {
		return State{}, err
	}
	clone := s
	clone.ProviderData = append([]byte(nil), s.ProviderData...)
	clone.Continuity = append([]byte(nil), s.Continuity...)
	return clone, nil
}

// TokenResponse is the bounded result of one provider exchange.  A missing
// RefreshToken means “retain the previous refresh token”; set
// RefreshTokenSet when a provider intentionally returns a replacement that
// is represented by a non-zero Secret.  ExpiresIn is used only when
// ExpiresAt is zero.
type TokenResponse struct {
	AccessToken     secrets.Secret
	RefreshToken    secrets.Secret
	RefreshTokenSet bool
	Generation      credentials.Generation
	ExpiresAt       time.Time
	ExpiresIn       time.Duration
	// ExpiresInSeconds is accepted for providers whose wire response uses an
	// integer lifetime rather than a Go duration.
	ExpiresInSeconds   int64
	ProviderData       []byte
	Continuity         []byte
	PersistAccessToken bool
}

// ExchangeResult and Token are compatibility aliases for provider packages
// that use those names for a token exchange response.
type ExchangeResult = TokenResponse
type Token = TokenResponse
type RefreshResponse = TokenResponse

func (r TokenResponse) Validate() error {
	if err := r.AccessToken.Validate(); err != nil {
		return &InvalidStateError{kind: invalidStateAccessToken}
	}
	if !r.RefreshToken.IsZero() {
		if err := r.RefreshToken.Validate(); err != nil {
			return &InvalidStateError{kind: invalidStateRefreshToken}
		}
	}
	if !r.Generation.IsZero() {
		if err := r.Generation.Validate(); err != nil {
			return &InvalidStateError{kind: invalidStateGeneration}
		}
	}
	if len(r.ProviderData) > MaxProviderDataBytes || len(r.Continuity) > MaxProviderDataBytes {
		return &InvalidStateError{kind: invalidStateProviderData}
	}
	if r.ExpiresIn < 0 {
		return &InvalidStateError{kind: invalidStateExpiry}
	}
	if r.ExpiresInSeconds < 0 {
		return &InvalidStateError{kind: invalidStateExpiry}
	}
	return nil
}

// ExchangeFunc is the preferred provider callback shape.  Options.Exchange
// intentionally accepts any compatible function/interface so existing
// providers can use a State, Secret, or their own small adapter without the
// refresh package importing provider policy.
type ExchangeFunc func(context.Context, State) (TokenResponse, error)

// stateWire is private so callers cannot accidentally marshal secrets using
// a generic struct formatter.  RefreshToken is encoded only for persistence;
// AccessToken is included only with explicit PersistAccessToken opt-in.
type stateWire struct {
	Schema             uint32 `json:"schema"`
	Generation         string `json:"generation"`
	RefreshToken       string `json:"refresh_token"`
	ProviderData       string `json:"provider_data,omitempty"`
	ExpiresAt          string `json:"expires_at,omitempty"`
	AccessToken        string `json:"access_token,omitempty"`
	PersistAccessToken bool   `json:"persist_access_token,omitempty"`
	// Recovery is omitted for a usable state, so unmarked states encode
	// byte-identically to earlier releases. Earlier decoders reject the
	// unknown member, which fails closed on a marked state.
	Recovery string `json:"recovery,omitempty"`
}

// EncodeState validates and bounds an opaque persisted state value.
func EncodeState(state State) (secrets.Secret, error) {
	if err := state.Validate(); err != nil {
		return secrets.Secret{}, err
	}
	data := append([]byte(nil), state.ProviderData...)
	if len(state.Continuity) != 0 {
		data = append(data[:0], state.Continuity...)
	}
	defer clear(data)
	refreshBytes := state.RefreshToken.Bytes()
	defer clear(refreshBytes)
	wire := stateWire{
		Schema: state.Schema, Generation: state.Generation.String(),
		RefreshToken: encodeBytes(refreshBytes),
		ProviderData: encodeBytes(data), PersistAccessToken: state.PersistAccessToken,
		Recovery: string(state.Recovery),
	}
	expiresAt := state.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = state.Expiry
	}
	if !expiresAt.IsZero() {
		wire.ExpiresAt = expiresAt.UTC().Format(time.RFC3339Nano)
	}
	if state.PersistAccessToken && !state.AccessToken.IsZero() {
		accessBytes := state.AccessToken.Bytes()
		wire.AccessToken = encodeBytes(accessBytes)
		clear(accessBytes)
	}
	payload, err := json.Marshal(wire) // #nosec G117 -- private stateWire intentionally persists the refresh token in the bounded state secret.
	if err != nil || len(payload) > MaxStateBytes {
		return secrets.Secret{}, &InvalidStateError{kind: invalidStateSize}
	}
	value, err := secrets.New(payload)
	clear(payload)
	if err != nil {
		return secrets.Secret{}, &InvalidStateError{kind: invalidStateSize}
	}
	return value, nil
}

// MarshalState is an alias kept for callers that prefer an explicit verb.
func MarshalState(state State) (secrets.Secret, error) { return EncodeState(state) }

// DecodeState validates a bounded opaque persisted state value.  Unknown
// fields, duplicate fields, trailing JSON, and invalid base64 are rejected.
func DecodeState(value secrets.Secret) (State, error) {
	if err := value.Validate(); err != nil {
		return State{}, &InvalidStateError{kind: invalidStateEmpty}
	}
	payload := value.Bytes()
	defer clear(payload)
	if len(payload) > MaxStateBytes {
		return State{}, &InvalidStateError{kind: invalidStateSize}
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if hasDuplicateOrMalformedFields(payload) {
		return State{}, &InvalidStateError{kind: invalidStateEncoding}
	}
	var wire stateWire
	if err := decoder.Decode(&wire); err != nil {
		return State{}, &InvalidStateError{kind: invalidStateEncoding}
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return State{}, &InvalidStateError{kind: invalidStateEncoding}
	}
	generation, err := credentials.NewGeneration(wire.Generation)
	if err != nil {
		return State{}, &InvalidStateError{kind: invalidStateGeneration}
	}
	refreshBytes, err := decodeBytes(wire.RefreshToken)
	if err != nil {
		return State{}, &InvalidStateError{kind: invalidStateRefreshToken}
	}
	refreshToken, err := secrets.New(refreshBytes)
	clear(refreshBytes)
	if err != nil {
		return State{}, &InvalidStateError{kind: invalidStateRefreshToken}
	}
	providerData, err := decodeBytes(wire.ProviderData)
	if err != nil || len(providerData) > MaxProviderDataBytes {
		clear(providerData)
		return State{}, &InvalidStateError{kind: invalidStateProviderData}
	}
	var accessToken secrets.Secret
	if wire.AccessToken != "" {
		if !wire.PersistAccessToken {
			clear(providerData)
			return State{}, &InvalidStateError{kind: invalidStateAccessToken}
		}
		accessBytes, decodeErr := decodeBytes(wire.AccessToken)
		if decodeErr != nil {
			clear(providerData)
			return State{}, &InvalidStateError{kind: invalidStateAccessToken}
		}
		accessToken, err = secrets.New(accessBytes)
		clear(accessBytes)
		if err != nil {
			clear(providerData)
			return State{}, &InvalidStateError{kind: invalidStateAccessToken}
		}
	}
	var expiresAt time.Time
	if wire.ExpiresAt != "" {
		expiresAt, err = time.Parse(time.RFC3339Nano, wire.ExpiresAt)
		if err != nil {
			clear(providerData)
			return State{}, &InvalidStateError{kind: invalidStateExpiry}
		}
		expiresAt = expiresAt.UTC()
	}
	state := State{
		Schema:             wire.Schema,
		Generation:         generation,
		RefreshToken:       refreshToken,
		ProviderData:       providerData,
		Continuity:         append([]byte(nil), providerData...),
		AccessToken:        accessToken,
		ExpiresAt:          expiresAt,
		Expiry:             expiresAt,
		PersistAccessToken: wire.PersistAccessToken,
		Recovery:           Recovery(wire.Recovery),
	}
	if err := state.Validate(); err != nil {
		clear(providerData)
		return State{}, err
	}
	return state, nil
}

// UnmarshalState is an alias kept for callers that prefer an explicit verb.
func UnmarshalState(value secrets.Secret) (State, error) { return DecodeState(value) }

type invalidStateKind uint8

const (
	invalidStateEmpty invalidStateKind = iota
	invalidStateSchema
	invalidStateGeneration
	invalidStateRefreshToken
	invalidStateProviderData
	invalidStateAccessToken
	invalidStateExpiry
	invalidStateEncoding
	invalidStateSize
	invalidStateRecovery
)

// InvalidStateError never retains input bytes or provider response text.
type InvalidStateError struct{ kind invalidStateKind }

func (e *InvalidStateError) Error() string {
	if e == nil {
		return ErrInvalidState.Error()
	}
	return ErrInvalidState.Error() + " (" + e.reason() + ")"
}
func (e *InvalidStateError) Unwrap() error { return ErrInvalidState }
func (e *InvalidStateError) reason() string {
	if e == nil {
		return "invalid"
	}
	switch e.kind {
	case invalidStateEmpty:
		return "empty"
	case invalidStateSchema:
		return "schema"
	case invalidStateGeneration:
		return "generation"
	case invalidStateRefreshToken:
		return "refresh token"
	case invalidStateProviderData:
		return "provider data"
	case invalidStateAccessToken:
		return "access token"
	case invalidStateExpiry:
		return "expiry"
	case invalidStateEncoding:
		return "encoding"
	case invalidStateSize:
		return "size"
	case invalidStateRecovery:
		return "recovery"
	default:
		return "invalid"
	}
}
func (e *InvalidStateError) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(e.Error())) }
func (e *InvalidStateError) GoString() string               { return e.Error() }

func encodeBytes(value []byte) string {
	if len(value) == 0 {
		return ""
	}
	return base64.RawStdEncoding.EncodeToString(value)
}

func decodeBytes(value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	decoded, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

func clear(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

// hasDuplicateOrMalformedFields performs a small streaming pass before the
// struct decode. encoding/json intentionally accepts duplicate object keys;
// persisted coordination state must reject them so an attacker cannot make
// two readers interpret the same payload differently.
func hasDuplicateOrMalformedFields(payload []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	token, err := decoder.Token()
	if err != nil {
		return true
	}
	delim, ok := token.(json.Delim)
	if !ok || delim != '{' {
		return true
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return true
		}
		key, ok := keyToken.(string)
		if !ok {
			return true
		}
		if _, exists := seen[key]; exists {
			return true
		}
		seen[key] = struct{}{}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return true
		}
	}
	closing, err := decoder.Token()
	if err != nil {
		return true
	}
	closeDelim, ok := closing.(json.Delim)
	return !ok || closeDelim != '}'
}
