package refresh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/httpauth"
	"github.com/looprig/secrets"
)

// Clock is an injectable source clock. It is an alias so provider packages
// can use the same clock contract as credentials.Builder.
type Clock = credentials.Clock

// ClockFunc adapts a function to Clock.
type ClockFunc = credentials.ClockFunc

// Options constructs one renewable source for one exact credential identity.
// Resolver and Store refer to the same state reference. Store must affirm
// compare-and-swap support; a refresh never silently falls back to an
// unconditional write.
type Options struct {
	Reference  credentials.Reference
	Descriptor credentials.Descriptor
	State      secrets.Reference
	// StateReference is a descriptive alias for State.
	StateReference secrets.Reference

	Resolver      secrets.Resolver
	Store         secrets.Store
	Preconditions secrets.PreconditionCapabilities

	Coordinator        credentials.RefreshCoordinator
	RefreshCoordinator credentials.RefreshCoordinator
	StateSharing       credentials.SharingScope
	Sharing            credentials.SharingScope

	Clock Clock
	Now   func() time.Time

	ExpirySkew time.Duration
	// Skew is a descriptive alias for ExpirySkew.
	Skew time.Duration
	// RefreshTimeout bounds provider exchange and persistence. It is owned by
	// the source and is not derived from an initiating request context.
	RefreshTimeout       time.Duration
	SourceRefreshTimeout time.Duration

	// Exchange, Refresh, and Refresher may be a typed ExchangeFunc or an
	// adapter with a compatible method/function shape. Reflection at this
	// provider-neutral boundary lets provider packages retain their own token
	// response type while the source validates the normalized result.
	Exchange  any
	Refresh   any
	Refresher any

	// InitialState is useful when a provider has already acquired a memory-only
	// access token. If Schema is zero, the state is loaded from Resolver.
	InitialState State
	// PersistAccessToken opts into durable access-token adoption across
	// processes. It is false by default because access authority is normally
	// memory-only.
	PersistAccessToken bool

	// Context bounds constructor-time state resolution. A nil value uses a
	// background context; it never becomes the refresh context.
	Context context.Context
}

// SourceOptions and Config are compatibility aliases for callers that name
// the constructor configuration after the source or module.
type SourceOptions = Options
type Config = Options

// Source is a renewable credentials.Source. It owns refresh coordination for
// one exact reference and publishes only immutable leases after state CAS.
type Source struct {
	ref           credentials.Reference
	descriptor    credentials.Descriptor
	stateRef      secrets.Reference
	resolver      secrets.Resolver
	store         secrets.Store
	caps          secrets.PreconditionCapabilities
	coordinator   credentials.RefreshCoordinator
	clock         Clock
	skew          time.Duration
	timeout       time.Duration
	exchange      any
	persistAccess bool

	mu      sync.Mutex
	closed  bool
	state   State
	record  secrets.Record
	lease   *Lease
	invalid bool
	// recovery is the in-memory mirror of State.Recovery. It is also set
	// when a durable marker could not be written, so this process refuses
	// even if the store is unavailable.
	recovery Recovery
	flight   *refreshFlight
	sequence atomic.Uint64
}

// Lease is an immutable, concurrency-safe lease snapshot. Access tokens are
// retained only inside the authorizer constructed at publication time.
type Lease struct {
	generation credentials.Generation
	descriptor credentials.Descriptor
	expiresAt  time.Time
	authorizer httpauth.Authorizer
}

func (l *Lease) Generation() credentials.Generation {
	if l == nil {
		return credentials.Generation{}
	}
	return l.generation
}
func (l *Lease) Descriptor() credentials.Descriptor {
	if l == nil {
		return credentials.Descriptor{}
	}
	return l.descriptor
}
func (l *Lease) ExpiresAt() time.Time {
	if l == nil {
		return time.Time{}
	}
	return l.expiresAt
}
func (l *Lease) Authorizer() httpauth.Authorizer {
	if l == nil {
		return nil
	}
	return l.authorizer
}
func (l *Lease) String() string                 { return "credentials/refresh: immutable lease" }
func (l *Lease) Format(state fmt.State, _ rune) { _, _ = state.Write([]byte(l.String())) }
func (l *Lease) GoString() string               { return l.String() }

type refreshFlight struct {
	done     chan struct{}
	expected credentials.Generation
	lease    credentials.Lease
	err      error
}

// New constructs a Source from Options. The variadic form also accepts a
// *Options and keeps source construction forwards-compatible with provider
// adapters that pass an optional context as a second argument.
func New(args ...any) (*Source, error) {
	var options Options
	if len(args) == 0 {
		return nil, ErrInvalidOptions
	}
	switch value := args[0].(type) {
	case Options:
		options = value
	case *Options:
		if value == nil {
			return nil, ErrInvalidOptions
		}
		options = *value
	case credentials.Reference:
		// Positional compatibility form:
		// (reference, descriptor, state reference, resolver, store, exchange).
		if len(args) < 6 {
			return nil, ErrInvalidOptions
		}
		descriptor, ok := args[1].(credentials.Descriptor)
		if !ok {
			return nil, ErrInvalidOptions
		}
		stateRef, ok := args[2].(secrets.Reference)
		if !ok {
			return nil, ErrInvalidOptions
		}
		resolver, ok := args[3].(secrets.Resolver)
		if !ok {
			return nil, ErrInvalidOptions
		}
		store, ok := args[4].(secrets.Store)
		if !ok {
			return nil, ErrInvalidOptions
		}
		options = Options{Reference: value, Descriptor: descriptor, State: stateRef, Resolver: resolver, Store: store, Exchange: args[5]}
	case context.Context:
		if len(args) != 2 {
			return nil, ErrInvalidOptions
		}
		switch configured := args[1].(type) {
		case Options:
			options = configured
		case *Options:
			if configured == nil {
				return nil, ErrInvalidOptions
			}
			options = *configured
		default:
			return nil, ErrInvalidOptions
		}
		options.Context = value
	default:
		return nil, ErrInvalidOptions
	}
	if len(args) > 1 {
		switch args[0].(type) {
		case Options, *Options:
			if ctx, ok := args[1].(context.Context); ok {
				options.Context = ctx
			} else {
				return nil, ErrInvalidOptions
			}
		case credentials.Reference:
			if len(args) > 6 {
				ctx, ok := args[len(args)-1].(context.Context)
				if !ok || len(args) != 7 {
					return nil, ErrInvalidOptions
				}
				options.Context = ctx
			}
		}
	}
	return newSource(options)
}

// NewSource is the conventional constructor alias.
func NewSource(args ...any) (*Source, error) { return New(args...) }

// NewRefreshableSource is a descriptive constructor alias.
func NewRefreshableSource(args ...any) (*Source, error) { return New(args...) }

// NewWithOptions is an explicit constructor alias.
func NewWithOptions(args ...any) (*Source, error) { return New(args...) }

func newSource(options Options) (*Source, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if err := options.Context.Err(); err != nil {
		return nil, credentials.NewCanceledError(err)
	}
	if !options.Reference.Valid() || !options.Descriptor.Valid() || options.Descriptor.Scheme == credentials.SchemeNone || options.Reference.Provider() != options.Descriptor.Provider {
		return nil, ErrInvalidOptions
	}
	stateRef := options.State
	if stateRef.IsZero() {
		stateRef = options.StateReference
	}
	if stateRef.IsZero() {
		return nil, ErrInvalidOptions
	}
	if _, err := stateRef.MarshalText(); err != nil {
		return nil, ErrInvalidOptions
	}
	if isNil(options.Store) {
		return nil, ErrInvalidOptions
	}
	if !isNil(options.Resolver) && !sameObject(options.Resolver, options.Store) {
		return nil, ErrInvalidOptions
	}
	resolver := options.Store
	store := options.Store
	caps := options.Preconditions
	if isNil(caps) {
		if inferred, ok := store.(secrets.PreconditionCapabilities); ok {
			caps = inferred
		}
	}
	if isNil(caps) || !caps.SupportsCreateOnly() || !caps.SupportsCompareAndSwap() {
		return nil, ErrInvalidOptions
	}
	coordinator := options.Coordinator
	if isNil(coordinator) {
		coordinator = options.RefreshCoordinator
	}
	if isNil(coordinator) {
		return nil, ErrInvalidOptions
	}
	requiredSharing := options.StateSharing
	if requiredSharing == 0 {
		requiredSharing = options.Sharing
	}
	if !requiredSharing.Valid() || !coordinator.Scope().AtLeast(requiredSharing) {
		return nil, credentials.ErrRefreshScope
	}
	if !options.Descriptor.Valid() || !options.Descriptor.Scheme.Valid() {
		return nil, ErrInvalidOptions
	}
	clock := options.Clock
	if isNil(clock) {
		if options.Now != nil {
			clock = ClockFunc(options.Now)
		} else {
			clock = wallClock{}
		}
	}
	skew := options.ExpirySkew
	if skew == 0 {
		skew = options.Skew
	}
	if skew < 0 {
		return nil, ErrInvalidOptions
	}
	timeout := options.RefreshTimeout
	if timeout == 0 {
		timeout = options.SourceRefreshTimeout
	}
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	if timeout < 0 {
		return nil, ErrInvalidOptions
	}
	exchange := options.Exchange
	if exchange == nil {
		exchange = options.Refresh
	}
	if exchange == nil {
		exchange = options.Refresher
	}
	if isNil(exchange) {
		return nil, ErrInvalidOptions
	}
	record, err := resolver.Resolve(options.Context, stateRef)
	if err != nil {
		if isCancellation(err) {
			return nil, credentials.NewCanceledError(err)
		}
		return nil, ErrRefresh
	}
	if err := record.Validate(); err != nil || record.Reference != stateRef || record.Version.IsUnsupported() {
		return nil, ErrRefresh
	}
	state, err := DecodeState(record.Value)
	if err != nil {
		return nil, err
	}
	if options.InitialState.Schema != 0 {
		initial := options.InitialState
		if err := initial.Validate(); err != nil || initial.Generation != state.Generation || !bytes.Equal(initial.ProviderData, state.ProviderData) || !bytes.Equal(initial.Continuity, state.Continuity) || !bytes.Equal(initial.RefreshToken.Bytes(), state.RefreshToken.Bytes()) {
			return nil, ErrInvalidState
		}
		state.AccessToken = initial.AccessToken
		if !initial.ExpiresAt.IsZero() && !initial.Expiry.IsZero() && !initial.ExpiresAt.Equal(initial.Expiry) {
			return nil, ErrInvalidState
		}
		effectiveExpiry := initial.ExpiresAt
		if effectiveExpiry.IsZero() {
			effectiveExpiry = initial.Expiry
		}
		if !effectiveExpiry.IsZero() {
			state.ExpiresAt, state.Expiry = effectiveExpiry, effectiveExpiry
		}
		if err := state.Validate(); err != nil {
			return nil, err
		}
	}
	if options.PersistAccessToken {
		state.PersistAccessToken = true
	}
	source := &Source{
		ref: options.Reference, descriptor: options.Descriptor, stateRef: stateRef,
		resolver: resolver, store: store, caps: caps, coordinator: coordinator,
		clock: clock, skew: skew, timeout: timeout, exchange: exchange,
		persistAccess: options.PersistAccessToken || state.PersistAccessToken,
		state:         state, record: record, recovery: state.Recovery,
	}
	if !state.AccessToken.IsZero() {
		lease, leaseErr := newLease(source.descriptor, state)
		if leaseErr != nil {
			return nil, leaseErr
		}
		source.lease = lease
	}
	return source, nil
}

func sameObject(a, b any) bool {
	if isNil(a) || isNil(b) {
		return isNil(a) && isNil(b)
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if ta.Comparable() {
		return va.Interface() == vb.Interface()
	}
	return false
}

// CanRecover reports whether this source can recover from an authentication
// failure without provider-specific policy.
func (s *Source) CanRecover(failure credentials.Failure) bool {
	return s != nil && !s.isClosed() && failure.Valid()
}
func (s *Source) isClosed() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.closed }

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now().UTC() }

// Reference returns the exact configured identity.
func (s *Source) Reference() credentials.Reference {
	if s == nil {
		return credentials.Reference{}
	}
	return s.ref
}

// Descriptor returns a copy of the exact authority binding.
func (s *Source) Descriptor() credentials.Descriptor {
	if s == nil {
		return credentials.Descriptor{}
	}
	return s.descriptor
}

// Acquire returns a current immutable lease or starts one shared refresh.
// Waiting callers observe their own context cancellation; cancellation never
// cancels the source-owned exchange shared by other callers.
func (s *Source) Acquire(ctx context.Context) (credentials.Lease, error) {
	if ctx == nil {
		return nil, credentials.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, credentials.NewCanceledError(err)
	}
	if s == nil {
		return nil, credentials.ErrSourceClosed
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, credentials.ErrSourceClosed
	}
	if s.recovery != RecoveryNone {
		err := s.recoveryError(s.recovery, s.state.Generation)
		s.mu.Unlock()
		return nil, err
	}
	if s.lease != nil && !s.invalid && !s.expiringLocked() {
		lease := s.lease
		s.mu.Unlock()
		return lease, nil
	}
	flight := s.flight
	if flight == nil {
		flight = &refreshFlight{done: make(chan struct{}), expected: s.state.Generation}
		s.flight = flight
		go s.runFlight(flight)
	}
	s.mu.Unlock()
	return s.waitFlight(ctx, flight)
}

func (s *Source) expiringLocked() bool {
	if s.lease == nil || s.lease.expiresAt.IsZero() {
		return true
	}
	return !s.clock.Now().Before(s.lease.expiresAt.Add(-s.skew))
}

func (s *Source) waitFlight(ctx context.Context, flight *refreshFlight) (credentials.Lease, error) {
	select {
	case <-flight.done:
		if err := ctx.Err(); err != nil {
			return nil, credentials.NewCanceledError(err)
		}
		return flight.lease, flight.err
	case <-ctx.Done():
		return nil, credentials.NewCanceledError(ctx.Err())
	}
}

func (s *Source) runFlight(flight *refreshFlight) {
	lease, err := s.refresh(flight.expected)
	s.mu.Lock()
	if lease != nil {
		flight.lease = lease
	}
	flight.err = err
	if recovery := recoveryFor(err); recovery != RecoveryNone {
		s.recovery = recovery
	}
	if s.flight == flight {
		s.flight = nil
	}
	close(flight.done)
	s.mu.Unlock()
}

func (s *Source) refresh(expected credentials.Generation) (credentials.Lease, error) {
	if expected.IsZero() {
		return nil, ErrRefresh
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	var result credentials.Lease
	err := s.coordinator.WithLock(ctx, s.ref, func(lockCtx context.Context) error {
		var err error
		result, err = s.refreshLocked(lockCtx, expected)
		return err
	})
	if err != nil {
		if isCancellation(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, credentials.NewCanceledError(err)
		}
		return nil, err
	}
	return result, nil
}

func (s *Source) refreshLocked(ctx context.Context, expected credentials.Generation) (lease credentials.Lease, err error) {
	record, err := s.store.Resolve(ctx, s.stateRef)
	if err != nil {
		if isCancellation(err) {
			return nil, credentials.NewCanceledError(err)
		}
		return nil, ErrRefresh
	}
	if err := record.Validate(); err != nil || record.Reference != s.stateRef || record.Version.IsUnsupported() {
		return nil, ErrRefresh
	}
	persisted, err := DecodeState(record.Value)
	if err != nil {
		return nil, err
	}
	if persisted.Recovery != RecoveryNone {
		// Another source (or this one before a restart) recorded that this
		// refresh token must not be exchanged again.
		s.mu.Lock()
		s.recovery = persisted.Recovery
		s.mu.Unlock()
		return nil, s.recoveryError(persisted.Recovery, persisted.Generation)
	}
	if persisted.Generation != expected {
		return s.adopt(ctx, record, persisted)
	}
	// From here on the exchange may consume the refresh token. Any outcome
	// that leaves that unknown, or that proves the grant unusable, is
	// recorded durably so no other source can submit the token again.
	defer func() {
		if recovery := recoveryFor(err); recovery != RecoveryNone {
			s.recordRecovery(ctx, record, persisted, recovery)
		}
	}()
	exchangeState, cloneErr := persisted.Clone()
	if cloneErr != nil {
		return nil, cloneErr
	}
	response, err := invokeExchange(ctx, s.exchange, exchangeState)
	if err != nil {
		if errors.Is(err, ErrAmbiguousRotation) {
			return nil, &AmbiguousRotationError{Reference: s.ref, Generation: expected}
		}
		return nil, err
	}
	next, err := s.nextState(persisted, response)
	if err != nil {
		return nil, err
	}
	value, err := EncodeState(next)
	if err != nil {
		return nil, err
	}
	// The response may contain an access token that must remain available to
	// the freshly published lease even when persistence intentionally omits it.
	for attempt := 0; attempt < 2; attempt++ {
		committed, putErr := s.store.Put(ctx, s.stateRef, value, secrets.CompareAndSwapPut(record.Version))
		if putErr == nil {
			if err := committed.Validate(); err != nil || committed.Version.IsUnsupported() || committed.Reference != s.stateRef {
				return nil, ErrRefresh
			}
			committedState, decodeErr := DecodeState(committed.Value)
			if decodeErr != nil || committedState.Generation != next.Generation {
				return nil, ErrRefresh
			}
			committedState.AccessToken = next.AccessToken
			return s.publish(committed, committedState)
		}
		if errors.Is(putErr, secrets.ErrConflict) {
			return s.rereadAndAdopt(ctx, expected)
		}
		if secrets.IsVisibleCommit(putErr) {
			if validStateRecord(committed, s.stateRef) {
				visible, decodeErr := DecodeState(committed.Value)
				if decodeErr == nil && visible.Generation != expected {
					fallback := secrets.Secret{}
					if durableEqual(visible, next) {
						fallback = next.AccessToken
					}
					return s.adoptWithAccess(committed, visible, fallback)
				}
			}
			return s.rereadAndAdoptOrAmbiguous(ctx, expected, next)
		}
		if isCancellation(putErr) || errors.Is(putErr, context.Canceled) || errors.Is(putErr, context.DeadlineExceeded) {
			// The exchange has already run. A source-owned persistence
			// deadline therefore leaves token consumption uncertain even when
			// the backend reports cancellation rather than visibility.
			// A live source context, however, means this cancellation is known
			// to precede mutation linearization. Retry the same value and CAS
			// precondition without repeating the exchange. If that retry also
			// cannot establish the outcome, surface ambiguity rather than
			// allowing a later Acquire to consume the refresh token again.
			if ctx.Err() != nil || attempt == 1 {
				return nil, &AmbiguousRotationError{Reference: s.ref, Generation: expected}
			}
			continue
		}
		// The failure is known to precede mutation linearization. Retry the
		// exact same value/precondition, never the exchange.
	}
	return nil, &AmbiguousRotationError{Reference: s.ref, Generation: expected}
}

func (s *Source) nextState(previous State, response TokenResponse) (State, error) {
	if err := response.Validate(); err != nil {
		return State{}, err
	}
	nextGeneration := response.Generation
	if nextGeneration.IsZero() || nextGeneration == previous.Generation {
		nextGeneration = s.newGeneration(previous.Generation)
	}
	refreshToken := previous.RefreshToken
	if response.RefreshTokenSet || !response.RefreshToken.IsZero() {
		refreshToken = response.RefreshToken
	}
	if err := refreshToken.Validate(); err != nil {
		return State{}, &InvalidStateError{kind: invalidStateRefreshToken}
	}
	expiresAt := response.ExpiresAt
	if expiresAt.IsZero() {
		expiresIn := response.ExpiresIn
		if expiresIn == 0 && response.ExpiresInSeconds > 0 {
			expiresIn = time.Duration(response.ExpiresInSeconds) * time.Second
		}
		if expiresIn > 0 {
			expiresAt = s.clock.Now().Add(expiresIn)
		}
	}
	providerData := append([]byte(nil), previous.ProviderData...)
	if len(previous.Continuity) != 0 {
		providerData = append(providerData[:0], previous.Continuity...)
	}
	if response.ProviderData != nil {
		providerData = append(providerData[:0], response.ProviderData...)
	}
	if response.Continuity != nil {
		providerData = append(providerData[:0], response.Continuity...)
	}
	next := State{
		Schema: StateSchemaV1, Generation: nextGeneration, RefreshToken: refreshToken,
		ProviderData: providerData, Continuity: providerData, AccessToken: response.AccessToken,
		ExpiresAt: expiresAt.UTC(), Expiry: expiresAt.UTC(), PersistAccessToken: s.persistAccess,
	}
	if response.PersistAccessToken {
		next.PersistAccessToken = true
	}
	if err := next.Validate(); err != nil {
		return State{}, err
	}
	return next, nil
}

func (s *Source) publish(record secrets.Record, state State) (credentials.Lease, error) {
	lease, err := newLease(s.descriptor, state)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		// The refresh was admitted before Close and persistence has linearized;
		// publishing the immutable result remains safe for that caller.
	}
	s.state = state
	s.record = record
	s.lease = lease
	s.invalid = false
	s.recovery = RecoveryNone
	return lease, nil
}

func (s *Source) rereadAndAdopt(ctx context.Context, expected credentials.Generation) (credentials.Lease, error) {
	record, err := s.store.Resolve(ctx, s.stateRef)
	if err != nil {
		return nil, ErrRefresh
	}
	if !validStateRecord(record, s.stateRef) {
		return nil, ErrRefresh
	}
	state, err := DecodeState(record.Value)
	if err != nil {
		return nil, err
	}
	if state.Generation == expected {
		return nil, &AmbiguousRotationError{Reference: s.ref, Generation: expected}
	}
	return s.adopt(ctx, record, state)
}

func (s *Source) rereadAndAdoptOrAmbiguous(ctx context.Context, expected credentials.Generation, attempted State) (credentials.Lease, error) {
	record, err := s.store.Resolve(ctx, s.stateRef)
	if err == nil && validStateRecord(record, s.stateRef) {
		state, decodeErr := DecodeState(record.Value)
		if decodeErr == nil && state.Generation != expected {
			fallback := secrets.Secret{}
			if durableEqual(state, attempted) {
				fallback = attempted.AccessToken
			}
			return s.adoptWithAccess(record, state, fallback)
		}
	}
	return nil, &AmbiguousRotationError{Reference: s.ref, Generation: expected}
}

func durableEqual(a, b State) bool {
	aExpiry, bExpiry := a.ExpiresAt, b.ExpiresAt
	if aExpiry.IsZero() {
		aExpiry = a.Expiry
	}
	if bExpiry.IsZero() {
		bExpiry = b.Expiry
	}
	return a.Generation == b.Generation && bytes.Equal(a.RefreshToken.Bytes(), b.RefreshToken.Bytes()) && bytes.Equal(a.ProviderData, b.ProviderData) && bytes.Equal(a.Continuity, b.Continuity) && aExpiry.Equal(bExpiry) && a.PersistAccessToken == b.PersistAccessToken
}

func (s *Source) adopt(_ context.Context, record secrets.Record, state State) (credentials.Lease, error) {
	return s.adoptWithAccess(record, state, secrets.Secret{})
}

func (s *Source) adoptWithAccess(record secrets.Record, state State, fallback secrets.Secret) (credentials.Lease, error) {
	if state.Recovery != RecoveryNone {
		return nil, s.recoveryError(state.Recovery, state.Generation)
	}
	var access secrets.Secret
	s.mu.Lock()
	if state.Generation == s.state.Generation && !s.state.AccessToken.IsZero() {
		access = s.state.AccessToken
	}
	s.mu.Unlock()
	if !state.AccessToken.IsZero() {
		access = state.AccessToken
	}
	if access.IsZero() && !fallback.IsZero() {
		access = fallback
	}
	state.AccessToken = access
	if s.persistAccess {
		state.PersistAccessToken = true
	}
	if err := state.Validate(); err != nil {
		return nil, err
	}
	if access.IsZero() {
		s.mu.Lock()
		s.state, s.record, s.lease, s.invalid = state, record, nil, false
		s.mu.Unlock()
		return nil, ErrAdoptionUnavailable
	}
	return s.publish(record, state)
}

func validStateRecord(record secrets.Record, expected secrets.Reference) bool {
	return record.Validate() == nil && !record.Version.IsUnsupported() && record.Reference == expected
}

// Invalidate marks only the currently matching generation unusable. A late
// invalidation from an older request is ignored after a successful rotation.
func (s *Source) Invalidate(ctx context.Context, generation credentials.Generation, failure credentials.Failure) error {
	if ctx == nil {
		return credentials.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return credentials.NewCanceledError(err)
	}
	if err := generation.Validate(); err != nil {
		return err
	}
	if err := failure.Validate(); err != nil {
		return err
	}
	if s == nil {
		return credentials.ErrSourceClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return credentials.ErrSourceClosed
	}
	if generation != s.state.Generation {
		return nil
	}
	s.invalid = true
	return nil
}

// Reauthenticate rotates the single opaque state record for this existing
// reference with a CAS against its current version. It never deletes or
// recreates the safe catalog record. value may be a TokenResponse, State, or
// the same exchange callback shape accepted by Options.Exchange.
func (s *Source) Reauthenticate(ctx context.Context, value any) error {
	_, err := s.ReauthenticateLease(ctx, value)
	return err
}

// ReauthenticateLease is the lease-returning form of Reauthenticate.
func (s *Source) ReauthenticateLease(ctx context.Context, value any) (credentials.Lease, error) {
	if ctx == nil {
		return nil, credentials.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return nil, credentials.NewCanceledError(err)
	}
	if s == nil {
		return nil, credentials.ErrSourceClosed
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, credentials.ErrSourceClosed
	}
	owned, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	var lease credentials.Lease
	err := s.coordinator.WithLock(owned, s.ref, func(lockCtx context.Context) error {
		record, resolveErr := s.store.Resolve(lockCtx, s.stateRef)
		if resolveErr != nil {
			if isCancellation(resolveErr) {
				return credentials.NewCanceledError(resolveErr)
			}
			return ErrRefresh
		}
		if !validStateRecord(record, s.stateRef) {
			return ErrRefresh
		}
		previous, decodeErr := DecodeState(record.Value)
		if decodeErr != nil {
			return decodeErr
		}
		if previous.Recovery != RecoveryNone && !isAuthenticatedValue(value) {
			// An exchange callback would submit the marked refresh token.
			// Only a freshly authenticated response may replace it.
			return s.recoveryError(previous.Recovery, previous.Generation)
		}
		response, responseErr := reauthenticationResponse(lockCtx, value, previous)
		if responseErr != nil {
			return responseErr
		}
		next, nextErr := s.nextState(previous, response)
		if nextErr != nil {
			return nextErr
		}
		encoded, encodeErr := EncodeState(next)
		if encodeErr != nil {
			return encodeErr
		}
		for attempt := 0; attempt < 2; attempt++ {
			committed, putErr := s.store.Put(lockCtx, s.stateRef, encoded, secrets.CompareAndSwapPut(record.Version))
			if putErr == nil {
				if !validStateRecord(committed, s.stateRef) {
					return ErrRefresh
				}
				committedState, committedStateErr := DecodeState(committed.Value)
				if committedStateErr != nil || committedState.Generation != next.Generation {
					return ErrRefresh
				}
				if !durableEqual(committedState, next) {
					return &AmbiguousRotationError{Reference: s.ref, Generation: previous.Generation}
				}
				committedState.AccessToken = next.AccessToken
				var publishErr error
				lease, publishErr = s.publish(committed, committedState)
				return publishErr
			}
			if errors.Is(putErr, secrets.ErrConflict) {
				winner, winnerErr := s.store.Resolve(lockCtx, s.stateRef)
				if winnerErr != nil || !validStateRecord(winner, s.stateRef) {
					return &AmbiguousRotationError{Reference: s.ref, Generation: previous.Generation}
				}
				winnerState, decodeErr := DecodeState(winner.Value)
				if decodeErr != nil {
					return decodeErr
				}
				if winnerState.Generation == previous.Generation {
					return &AmbiguousRotationError{Reference: s.ref, Generation: previous.Generation}
				}
				fallback := secrets.Secret{}
				if durableEqual(winnerState, next) {
					fallback = next.AccessToken
				}
				var adoptErr error
				lease, adoptErr = s.adoptWithAccess(winner, winnerState, fallback)
				return adoptErr
			}
			if secrets.IsVisibleCommit(putErr) {
				if validStateRecord(committed, s.stateRef) {
					visible, visibleErr := DecodeState(committed.Value)
					if visibleErr == nil {
						fallback := secrets.Secret{}
						if durableEqual(visible, next) {
							fallback = next.AccessToken
						}
						if fallback.IsZero() && visible.AccessToken.IsZero() && visible.Generation == next.Generation {
							return &AmbiguousRotationError{Reference: s.ref, Generation: previous.Generation}
						}
						if !fallback.IsZero() {
							visible.AccessToken = fallback
						}
						lease, visibleErr = s.publish(committed, visible)
						if visibleErr != nil {
							return visibleErr
						}
						return ErrDurabilityUnknown
					}
				}
				return &AmbiguousRotationError{Reference: s.ref, Generation: previous.Generation}
			}
			if isCancellation(putErr) || errors.Is(putErr, context.Canceled) || errors.Is(putErr, context.DeadlineExceeded) {
				return &AmbiguousRotationError{Reference: s.ref, Generation: previous.Generation}
			}
		}
		return &AmbiguousRotationError{Reference: s.ref, Generation: previous.Generation}
	})
	if err != nil {
		if errors.Is(err, ErrAmbiguousRotation) {
			s.mu.Lock()
			s.recovery = RecoveryAmbiguousRotation
			s.mu.Unlock()
		}
		if isCancellation(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, credentials.NewCanceledError(err)
		}
		return lease, err
	}
	return lease, nil
}

// Reauth is a concise alias for Reauthenticate.
func (s *Source) Reauth(ctx context.Context, value any) error { return s.Reauthenticate(ctx, value) }

func reauthenticationResponse(ctx context.Context, value any, previous State) (TokenResponse, error) {
	switch typed := value.(type) {
	case TokenResponse:
		return normalizeExchangeResult(typed, nil)
	case *TokenResponse:
		if typed == nil {
			return TokenResponse{}, ErrInvalidOptions
		}
		return normalizeExchangeResult(*typed, nil)
	case State:
		expiresAt := typed.ExpiresAt
		if expiresAt.IsZero() {
			expiresAt = typed.Expiry
		}
		return TokenResponse{AccessToken: typed.AccessToken, RefreshToken: typed.RefreshToken, RefreshTokenSet: true, Generation: typed.Generation, ExpiresAt: expiresAt, ProviderData: typed.ProviderData, Continuity: typed.Continuity, PersistAccessToken: typed.PersistAccessToken}, nil
	case *State:
		if typed == nil {
			return TokenResponse{}, ErrInvalidOptions
		}
		return reauthenticationResponse(ctx, *typed, previous)
	default:
		copyState, cloneErr := previous.Clone()
		if cloneErr != nil {
			return TokenResponse{}, cloneErr
		}
		return invokeExchange(ctx, value, copyState)
	}
}

// Close prevents new acquisitions. In-flight refreshes retain their
// source-owned bounded context and may complete an already-admitted lease.
func (s *Source) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}

func newLease(descriptor credentials.Descriptor, state State) (*Lease, error) {
	if err := descriptor.Validate(); err != nil {
		return nil, err
	}
	if err := state.Validate(); err != nil {
		return nil, err
	}
	authorizer, err := httpauth.Bearer(state.AccessToken)
	if err != nil {
		return nil, ErrRefresh
	}
	return &Lease{generation: state.Generation, descriptor: descriptor, expiresAt: state.ExpiresAt, authorizer: authorizer}, nil
}

func (s *Source) newGeneration(previous credentials.Generation) credentials.Generation {
	sequence := s.sequence.Add(1)
	// Include a digest of the old generation to make accidental cross-source
	// reuse exceedingly unlikely without exposing provider material.
	digest := sha256.Sum256([]byte(previous.String()))
	text := "r-" + hex.EncodeToString(digest[:4]) + "-" + fmt.Sprint(sequence)
	generation, err := credentials.NewGeneration(text)
	if err != nil {
		generation, _ = credentials.NewGeneration("refresh-1")
	}
	return generation
}

func invokeExchange(ctx context.Context, callback any, state State) (response TokenResponse, err error) {
	if callback == nil || isNil(callback) {
		return TokenResponse{}, ErrInvalidOptions
	}
	defer func() {
		if recover() != nil {
			response = TokenResponse{}
			err = ErrExchange
		}
	}()
	if typed, ok := callback.(ExchangeFunc); ok {
		response, err = typed(ctx, state)
		return normalizeExchangeResult(response, err)
	}
	if exchanger, ok := callback.(interface {
		Exchange(context.Context, State) (TokenResponse, error)
	}); ok {
		response, err = exchanger.Exchange(ctx, state)
		return normalizeExchangeResult(response, err)
	}
	if exchanger, ok := callback.(interface {
		Exchange(context.Context, secrets.Secret) (TokenResponse, error)
	}); ok {
		response, err = exchanger.Exchange(ctx, state.RefreshToken)
		return normalizeExchangeResult(response, err)
	}
	if refresher, ok := callback.(interface {
		Refresh(context.Context, State) (TokenResponse, error)
	}); ok {
		response, err = refresher.Refresh(ctx, state)
		return normalizeExchangeResult(response, err)
	}
	if refresher, ok := callback.(interface {
		Refresh(context.Context, secrets.Secret) (TokenResponse, error)
	}); ok {
		response, err = refresher.Refresh(ctx, state.RefreshToken)
		return normalizeExchangeResult(response, err)
	}
	value := reflect.ValueOf(callback)
	if value.Kind() != reflect.Func {
		return TokenResponse{}, ErrInvalidOptions
	}
	input, ok := reflectCallInput(value.Type(), ctx, state)
	if !ok {
		return TokenResponse{}, ErrInvalidOptions
	}
	outputs := value.Call(input)
	response, err = reflectCallOutput(outputs)
	return normalizeExchangeResult(response, err)
}

// normalizeExchangeResult discards the provider error value and keeps only
// its class. A provider adapter classifies a failure by returning an error
// for which errors.Is holds against one of:
//
//   - ErrAmbiguousRotation: the request may have reached the provider and the
//     response was lost, so the refresh token may already be consumed. This
//     takes precedence over cancellation: a request canceled after it was
//     sent is still ambiguous.
//   - ErrReauthenticationRequired: the grant was definitively rejected.
//   - ErrExchangeTemporary: the token was definitively not consumed and a
//     later attempt may succeed.
//
// Context cancellation is preserved as credentials.ErrCanceled; any other
// error becomes an unspecified *ExchangeError.
func normalizeExchangeResult(response TokenResponse, err error) (TokenResponse, error) {
	if err != nil {
		if errors.Is(err, ErrAmbiguousRotation) {
			return TokenResponse{}, ErrAmbiguousRotation
		}
		if isCancellation(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return TokenResponse{}, credentials.NewCanceledError(err)
		}
		switch {
		case errors.Is(err, ErrReauthenticationRequired):
			return TokenResponse{}, &ExchangeError{Reason: ExchangeReasonReauthenticationRequired}
		case errors.Is(err, ErrExchangeTemporary):
			return TokenResponse{}, &ExchangeError{Reason: ExchangeReasonTemporary}
		}
		return TokenResponse{}, &ExchangeError{}
	}
	if validateErr := response.Validate(); validateErr != nil {
		return TokenResponse{}, validateErr
	}
	return response, nil
}

// ExchangeReason is the provider-neutral class of a failed exchange.
type ExchangeReason uint8

const (
	// ExchangeReasonUnspecified is an exchange failure the provider did not
	// classify. Its recovery is unknown.
	ExchangeReasonUnspecified ExchangeReason = iota
	// ExchangeReasonReauthenticationRequired: the grant was rejected; sign in
	// again. It unwraps to ErrReauthenticationRequired.
	ExchangeReasonReauthenticationRequired
	// ExchangeReasonTemporary: retry later with bounded backoff. It unwraps
	// to ErrExchangeTemporary.
	ExchangeReasonTemporary
)

// ExchangeError intentionally discards arbitrary provider error values,
// retaining only the closed Reason. Every ExchangeError unwraps (directly or
// through its reason sentinel) to ErrExchange.
type ExchangeError struct{ Reason ExchangeReason }

func (e *ExchangeError) Error() string { return e.Unwrap().Error() }
func (e *ExchangeError) Unwrap() error {
	if e == nil {
		return ErrExchange
	}
	switch e.Reason {
	case ExchangeReasonReauthenticationRequired:
		return ErrReauthenticationRequired
	case ExchangeReasonTemporary:
		return ErrExchangeTemporary
	default:
		return ErrExchange
	}
}
func (e *ExchangeError) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(e.Error())) }
func (e *ExchangeError) GoString() string           { return e.Error() }

// AmbiguousRotationError reports a possibly consumed refresh token whose
// durable CAS outcome could not be established. It intentionally carries only
// safe identity metadata and must trigger explicit recovery/login.
type AmbiguousRotationError struct {
	Reference  credentials.Reference
	Generation credentials.Generation
}

func (e *AmbiguousRotationError) Error() string {
	if e == nil || !e.Reference.Valid() {
		return ErrAmbiguousRotation.Error()
	}
	return ErrAmbiguousRotation.Error() + " for " + e.Reference.String()
}
func (e *AmbiguousRotationError) Unwrap() error              { return ErrAmbiguousRotation }
func (e *AmbiguousRotationError) Format(s fmt.State, _ rune) { _, _ = s.Write([]byte(e.Error())) }
func (e *AmbiguousRotationError) GoString() string           { return e.Error() }

func reflectCallInput(typ reflect.Type, ctx context.Context, state State) ([]reflect.Value, bool) {
	if typ.NumIn() == 0 || typ.NumIn() > 2 {
		return nil, false
	}
	args := make([]reflect.Value, typ.NumIn())
	for i := 0; i < typ.NumIn(); i++ {
		parameter := typ.In(i)
		if i == 0 && reflect.TypeOf(ctx).AssignableTo(parameter) {
			args[i] = reflect.ValueOf(ctx)
			continue
		}
		value, ok := stateArgument(parameter, state)
		if !ok {
			return nil, false
		}
		args[i] = value
	}
	return args, true
}

func stateArgument(parameter reflect.Type, state State) (reflect.Value, bool) {
	stateType := reflect.TypeOf(State{})
	if stateType.AssignableTo(parameter) {
		return reflect.ValueOf(state), true
	}
	if reflect.PointerTo(stateType).AssignableTo(parameter) {
		copyState, _ := state.Clone()
		return reflect.ValueOf(&copyState), true
	}
	secretType := reflect.TypeOf(secrets.Secret{})
	if secretType.AssignableTo(parameter) {
		return reflect.ValueOf(state.RefreshToken), true
	}
	if parameter.Kind() == reflect.String {
		bytes := state.RefreshToken.Bytes()
		value := string(bytes)
		clearBytes(bytes)
		return reflect.ValueOf(value).Convert(parameter), true
	}
	if parameter.Kind() == reflect.Slice && parameter.Elem().Kind() == reflect.Uint8 {
		return reflect.ValueOf(state.RefreshToken.Bytes()).Convert(parameter), true
	}
	return reflect.Value{}, false
}

func clearBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

func reflectCallOutput(outputs []reflect.Value) (TokenResponse, error) {
	if len(outputs) == 0 || len(outputs) > 2 {
		return TokenResponse{}, ErrExchange
	}
	var err error
	if len(outputs) == 2 {
		if !outputs[1].IsValid() || outputs[1].IsNil() {
			err = nil
		} else if value, ok := outputs[1].Interface().(error); ok {
			err = value
		} else {
			return TokenResponse{}, ErrExchange
		}
	}
	if err != nil {
		return TokenResponse{}, err
	}
	value := outputs[0]
	if value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return TokenResponse{}, ErrExchange
		}
		value = value.Elem()
	}
	if value.Type() == reflect.TypeOf(TokenResponse{}) {
		return value.Interface().(TokenResponse), nil
	}
	if value.Type() == reflect.TypeOf(State{}) {
		state := value.Interface().(State)
		return TokenResponse{AccessToken: state.AccessToken, RefreshToken: state.RefreshToken, RefreshTokenSet: true, Generation: state.Generation, ExpiresAt: state.ExpiresAt, ProviderData: state.ProviderData, Continuity: state.Continuity, PersistAccessToken: state.PersistAccessToken}, nil
	}
	return TokenResponse{}, ErrExchange
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func isCancellation(err error) bool {
	return errors.Is(err, credentials.ErrCanceled) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// recoveryFor maps a refresh outcome to the durable marker it requires.
func recoveryFor(err error) Recovery {
	switch {
	case err == nil:
		return RecoveryNone
	case errors.Is(err, ErrAmbiguousRotation):
		return RecoveryAmbiguousRotation
	case errors.Is(err, ErrReauthenticationRequired):
		return RecoveryReauthenticationRequired
	default:
		return RecoveryNone
	}
}

// recoveryError is the error a source reports for a marked state.
func (s *Source) recoveryError(recovery Recovery, generation credentials.Generation) error {
	if recovery == RecoveryReauthenticationRequired {
		return &ExchangeError{Reason: ExchangeReasonReauthenticationRequired}
	}
	return &AmbiguousRotationError{Reference: s.ref, Generation: generation}
}

// recordRecovery best-effort writes the marker over the exact record the
// exchange started from. The compare-and-swap means it can never overwrite a
// rotation that did commit, and it runs on a fresh bounded context because a
// cancellation is itself a reason the outcome is unknown. A failed write
// leaves the in-memory marker, which still protects this process.
func (s *Source) recordRecovery(ctx context.Context, record secrets.Record, persisted State, recovery Recovery) {
	marked, err := persisted.Clone()
	if err != nil {
		return
	}
	marked.Recovery = recovery
	value, err := EncodeState(marked)
	if err != nil {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.timeout)
	defer cancel()
	committed, err := s.store.Put(writeCtx, s.stateRef, value, secrets.CompareAndSwapPut(record.Version))
	if err != nil || !validStateRecord(committed, s.stateRef) {
		return
	}
	s.mu.Lock()
	s.state.Recovery = recovery
	s.record = committed
	s.mu.Unlock()
}

// isAuthenticatedValue reports whether a Reauthenticate value already carries
// freshly authenticated authority rather than an exchange callback.
func isAuthenticatedValue(value any) bool {
	switch value.(type) {
	case TokenResponse, *TokenResponse, State, *State:
		return true
	default:
		return false
	}
}
