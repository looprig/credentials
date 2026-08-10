package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
)

var ErrInvalidVerifier = errors.New("oauth: invalid PKCE verifier")

// PKCE contains one authorization-code operation's verifier, state, and
// S256 challenge. Values are URL-safe and generated from crypto/rand.
type PKCE struct {
	Verifier  string
	Challenge string
	State     string
}

func (p PKCE) String() string                 { return "oauth: PKCE operation" }
func (p PKCE) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(p.String())) }
func (p PKCE) GoString() string               { return p.String() }
func (p PKCE) LogValue() slog.Value           { return slog.StringValue(p.String()) }

// NewVerifier returns a RFC 7636 verifier with 32 random bytes encoded using
// unpadded base64url (43 characters).
func NewVerifier() (string, error) {
	return randomURLToken(32)
}

// GenerateVerifier is an explicit alias for NewVerifier.
func GenerateVerifier() (string, error) { return NewVerifier() }

// NewState returns a cryptographically random, bounded callback state.
func NewState() (string, error) {
	return randomURLToken(32)
}

// GenerateState is an explicit alias for NewState.
func GenerateState() (string, error) { return NewState() }

// NewPKCE creates independent verifier and state values and derives the
// RFC 7636 S256 challenge.
func NewPKCE() (PKCE, error) {
	verifier, err := NewVerifier()
	if err != nil {
		return PKCE{}, err
	}
	state, err := NewState()
	if err != nil {
		return PKCE{}, err
	}
	challenge, err := S256Challenge(verifier)
	if err != nil {
		return PKCE{}, err
	}
	return PKCE{Verifier: verifier, Challenge: challenge, State: state}, nil
}

// S256Challenge derives the unpadded base64url SHA-256 challenge for a valid
// verifier. It does not retain the verifier or include it in an error.
func S256Challenge(verifier string) (string, error) {
	if !validVerifier(verifier) {
		return "", ErrInvalidVerifier
	}
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// S256 is a concise alias for S256Challenge.
func S256(verifier string) (string, error) { return S256Challenge(verifier) }

// ValidateVerifier checks RFC 7636's length and unreserved-byte grammar.
func ValidateVerifier(verifier string) error {
	if !validVerifier(verifier) {
		return ErrInvalidVerifier
	}
	return nil
}

func validVerifier(verifier string) bool {
	if len(verifier) < MinVerifierLength || len(verifier) > MaxVerifierLength {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		switch c := verifier[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '~':
		default:
			return false
		}
	}
	return true
}

// ValidateState compares callback state using constant-time equality and
// never returns either value in an error.
func ValidateState(expected, received string) error {
	if !safeField(expected, MaxStateLength) || !safeField(received, MaxStateLength) || !secureEqual(expected, received) {
		return ErrStateMismatch
	}
	return nil
}

// StateGuard is a single-use state validator. A matching state can be
// consumed exactly once; mismatches do not consume it.
type StateGuard struct {
	expected string
	used     *atomicBool
}

// atomicBool is kept tiny so StateGuard's representation cannot expose state
// through formatting while still being safe under concurrent callbacks.
type atomicBool struct{ value atomic.Uint32 }

func (b *atomicBool) Swap(value bool) bool {
	var encoded uint32
	if value {
		encoded = 1
	}
	return b.value.Swap(encoded) == 1
}

// NewStateGuard creates a one-use state guard.
func NewStateGuard(expected string) (*StateGuard, error) {
	if !safeField(expected, MaxStateLength) {
		return nil, ErrStateMismatch
	}
	return &StateGuard{expected: expected, used: new(atomicBool)}, nil
}

// Consume validates and atomically consumes one callback state.
func (g *StateGuard) Consume(received string) error {
	if g == nil || g.used == nil || !safeField(g.expected, MaxStateLength) {
		return ErrStateMismatch
	}
	if err := ValidateState(g.expected, received); err != nil {
		return err
	}
	if g.used.Swap(true) {
		return ErrStateUsed
	}
	return nil
}

// State returns the expected state only to the owner of a guard. It is safe
// metadata, but callers should still avoid logging it.
func (g *StateGuard) State() string {
	if g == nil {
		return ""
	}
	return g.expected
}

func (g StateGuard) String() string { return "oauth: single-use state guard" }
func (g StateGuard) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte(g.String()))
}
func (g StateGuard) GoString() string     { return g.String() }
func (g StateGuard) LogValue() slog.Value { return slog.StringValue(g.String()) }
