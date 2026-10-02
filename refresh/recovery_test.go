package refresh_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/refresh"
	"github.com/looprig/secrets"
)

// exchangeFailure is a provider adapter error that classifies itself by
// wrapping one of the refresh sentinels, the documented input contract.
type exchangeFailure struct{ class error }

func (e exchangeFailure) Error() string { return "provider: exchange failed" }
func (e exchangeFailure) Unwrap() error { return e.class }

func newRecoverySource(t *testing.T, fixture refreshFixture, exchanges *atomic.Int32, result func() (refresh.TokenResponse, error)) *refresh.Source {
	t.Helper()
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second, PersistAccessToken: true,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			return result()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Close() })
	return source
}

func persistedRecovery(t *testing.T, fixture refreshFixture) refresh.Recovery {
	t.Helper()
	record, err := fixture.store.Resolve(context.Background(), fixture.stateRef)
	if err != nil {
		t.Fatal(err)
	}
	state, err := refresh.DecodeState(record.Value)
	if err != nil {
		t.Fatal(err)
	}
	return state.Recovery
}

func TestExchangeReportedAmbiguityIsDurableAcrossSources(t *testing.T) {
	for name, class := range map[string]error{
		"lost response":          refresh.ErrAmbiguousRotation,
		"canceled after sending": fmt.Errorf("%w: %w", refresh.ErrAmbiguousRotation, context.Canceled),
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newRefreshFixture(t, true)
			var exchanges atomic.Int32
			fail := func() (refresh.TokenResponse, error) { return refresh.TokenResponse{}, exchangeFailure{class: class} }
			first := newRecoverySource(t, fixture, &exchanges, fail)
			_, err := first.Acquire(context.Background())
			if !errors.Is(err, refresh.ErrAmbiguousRotation) || errors.Is(err, credentials.ErrCanceled) {
				t.Fatalf("Acquire() = %v, want ambiguous rotation, not cancellation", err)
			}
			if got := persistedRecovery(t, fixture); got != refresh.RecoveryAmbiguousRotation {
				t.Fatalf("persisted recovery = %q, want ambiguous rotation", got)
			}
			if _, err := first.Acquire(context.Background()); !errors.Is(err, refresh.ErrAmbiguousRotation) {
				t.Fatalf("second Acquire() = %v, want ambiguous rotation", err)
			}
			// A second Source models another process or a restart: it must not
			// submit the possibly consumed refresh token again.
			second := newRecoverySource(t, fixture, &exchanges, fail)
			if _, err := second.Acquire(context.Background()); !errors.Is(err, refresh.ErrAmbiguousRotation) {
				t.Fatalf("other source Acquire() = %v, want ambiguous rotation", err)
			}
			if exchanges.Load() != 1 {
				t.Fatalf("exchanges = %d, want one", exchanges.Load())
			}
		})
	}
}

func TestPersistenceAmbiguityIsRecordedDurablyWhenStoreRecovers(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	// Two pre-linearization failures exhaust the retry and make the rotation
	// ambiguous; the store accepts the following recovery marker.
	fixture.store.preLinearizationCancellationFailures = 2
	newAccess, _ := secrets.New([]byte("new-access"))
	var exchanges atomic.Int32
	ok := func() (refresh.TokenResponse, error) {
		return refresh.TokenResponse{AccessToken: newAccess, ExpiresAt: time.Unix(200, 0).UTC()}, nil
	}
	first := newRecoverySource(t, fixture, &exchanges, ok)
	if _, err := first.Acquire(context.Background()); !errors.Is(err, refresh.ErrAmbiguousRotation) {
		t.Fatalf("Acquire() = %v, want ambiguous rotation", err)
	}
	if got := persistedRecovery(t, fixture); got != refresh.RecoveryAmbiguousRotation {
		t.Fatalf("persisted recovery = %q, want ambiguous rotation", got)
	}
	second := newRecoverySource(t, fixture, &exchanges, ok)
	if _, err := second.Acquire(context.Background()); !errors.Is(err, refresh.ErrAmbiguousRotation) {
		t.Fatalf("other source Acquire() = %v, want ambiguous rotation", err)
	}
	if exchanges.Load() != 1 {
		t.Fatalf("exchanges = %d, want one", exchanges.Load())
	}
}

func TestRejectedGrantIsDurableAndNotResubmitted(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	var exchanges atomic.Int32
	reject := func() (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, exchangeFailure{class: refresh.ErrReauthenticationRequired}
	}
	first := newRecoverySource(t, fixture, &exchanges, reject)
	_, err := first.Acquire(context.Background())
	if !errors.Is(err, refresh.ErrReauthenticationRequired) || !errors.Is(err, refresh.ErrExchange) {
		t.Fatalf("Acquire() = %v, want reauthentication required", err)
	}
	var exchangeErr *refresh.ExchangeError
	if !errors.As(err, &exchangeErr) || exchangeErr.Reason != refresh.ExchangeReasonReauthenticationRequired {
		t.Fatalf("Acquire() = %#v, want typed exchange reason", err)
	}
	if got := persistedRecovery(t, fixture); got != refresh.RecoveryReauthenticationRequired {
		t.Fatalf("persisted recovery = %q, want reauthentication required", got)
	}
	if _, err := first.Acquire(context.Background()); !errors.Is(err, refresh.ErrReauthenticationRequired) {
		t.Fatalf("second Acquire() = %v", err)
	}
	second := newRecoverySource(t, fixture, &exchanges, reject)
	if _, err := second.Acquire(context.Background()); !errors.Is(err, refresh.ErrReauthenticationRequired) {
		t.Fatalf("other source Acquire() = %v", err)
	}
	if exchanges.Load() != 1 {
		t.Fatalf("exchanges = %d, want one", exchanges.Load())
	}
}

func TestTemporaryExchangeFailureIsRetryableAndNotDurable(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	var exchanges atomic.Int32
	source := newRecoverySource(t, fixture, &exchanges, func() (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, exchangeFailure{class: refresh.ErrExchangeTemporary}
	})
	for range 2 {
		_, err := source.Acquire(context.Background())
		var exchangeErr *refresh.ExchangeError
		if !errors.Is(err, refresh.ErrExchangeTemporary) || !errors.Is(err, refresh.ErrExchange) || !errors.As(err, &exchangeErr) || exchangeErr.Reason != refresh.ExchangeReasonTemporary {
			t.Fatalf("Acquire() = %v, want temporary exchange failure", err)
		}
	}
	if exchanges.Load() != 2 {
		t.Fatalf("exchanges = %d, want a retry per acquisition", exchanges.Load())
	}
	if got := persistedRecovery(t, fixture); got != refresh.RecoveryNone {
		t.Fatalf("persisted recovery = %q, want none", got)
	}
}

func TestUnclassifiedExchangeFailureKeepsLegacyShape(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	var exchanges atomic.Int32
	source := newRecoverySource(t, fixture, &exchanges, func() (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, errors.New("provider secret detail")
	})
	_, err := source.Acquire(context.Background())
	var exchangeErr *refresh.ExchangeError
	if !errors.As(err, &exchangeErr) || exchangeErr.Reason != refresh.ExchangeReasonUnspecified || err.Error() != refresh.ErrExchange.Error() {
		t.Fatalf("Acquire() = %v, want unspecified exchange error", err)
	}
	if strings.Contains(fmt.Sprintf("%+v", err), "secret") {
		t.Fatal("exchange error retained provider detail")
	}
}

func TestReauthenticateClearsDurableRecovery(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	var exchanges atomic.Int32
	source := newRecoverySource(t, fixture, &exchanges, func() (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, exchangeFailure{class: refresh.ErrAmbiguousRotation}
	})
	if _, err := source.Acquire(context.Background()); !errors.Is(err, refresh.ErrAmbiguousRotation) {
		t.Fatalf("Acquire() = %v", err)
	}
	generation, _ := credentials.NewGeneration("login-generation")
	access, _ := secrets.New([]byte("login-access"))
	renewable, _ := secrets.New([]byte("login-refresh"))
	if err := source.Reauthenticate(context.Background(), refresh.TokenResponse{AccessToken: access, RefreshToken: renewable, RefreshTokenSet: true, Generation: generation, ExpiresAt: time.Unix(300, 0).UTC(), PersistAccessToken: true}); err != nil {
		t.Fatal(err)
	}
	if got := persistedRecovery(t, fixture); got != refresh.RecoveryNone {
		t.Fatalf("persisted recovery after login = %q", got)
	}
	lease, err := source.Acquire(context.Background())
	if err != nil || lease.Generation() != generation {
		t.Fatalf("Acquire() after login = %v, %v", lease, err)
	}
}

func TestReauthenticateRefusesExchangeCallbackOnRecoveryState(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	var exchanges atomic.Int32
	source := newRecoverySource(t, fixture, &exchanges, func() (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, exchangeFailure{class: refresh.ErrReauthenticationRequired}
	})
	if _, err := source.Acquire(context.Background()); !errors.Is(err, refresh.ErrReauthenticationRequired) {
		t.Fatalf("Acquire() = %v", err)
	}
	called := false
	err := source.Reauthenticate(context.Background(), refresh.ExchangeFunc(func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		called = true
		return refresh.TokenResponse{}, errors.New("unexpected")
	}))
	if err == nil || called {
		t.Fatalf("Reauthenticate(callback) = %v, called = %v; want refusal before exchange", err, called)
	}
}

func TestRecoveryEncodingIsStrict(t *testing.T) {
	generation, _ := credentials.NewGeneration("generation-1")
	refreshToken, _ := secrets.New([]byte("refresh-secret"))
	for _, recovery := range []refresh.Recovery{refresh.RecoveryAmbiguousRotation, refresh.RecoveryReauthenticationRequired} {
		value, err := refresh.EncodeState(refresh.State{Schema: refresh.StateSchemaV1, Generation: generation, RefreshToken: refreshToken, Recovery: recovery})
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := refresh.DecodeState(value)
		if err != nil || decoded.Recovery != recovery {
			t.Fatalf("round trip recovery = %q, %v", decoded.Recovery, err)
		}
	}
	if _, err := refresh.EncodeState(refresh.State{Schema: refresh.StateSchemaV1, Generation: generation, RefreshToken: refreshToken, Recovery: "unknown"}); !errors.Is(err, refresh.ErrInvalidState) {
		t.Fatalf("EncodeState(unknown recovery) = %v", err)
	}
	raw, _ := secrets.New([]byte(`{"schema":1,"generation":"generation-1","refresh_token":"cmVmcmVzaC1zZWNyZXQ","recovery":"unknown"}`))
	if _, err := refresh.DecodeState(raw); !errors.Is(err, refresh.ErrInvalidState) {
		t.Fatalf("DecodeState(unknown recovery) = %v", err)
	}
}
