package refresh_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/httpauth"
	"github.com/looprig/credentials/refresh"
	"github.com/looprig/secrets"
)

func TestSourceRefreshesInsideExpirySkewAndExchangesOnce(t *testing.T) {
	ref, err := credentials.ParseReference("credential://provider/refresh")
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := credentials.NewDescriptor(
		"provider", "transport", credentials.SchemeOAuth,
		credentials.UsageSubscription, "https://issuer.example", "api://audience", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	stateRef, err := secrets.ParseReference("local://credentials/refresh")
	if err != nil {
		t.Fatal(err)
	}
	refreshToken, err := secrets.New([]byte("refresh-token"))
	if err != nil {
		t.Fatal(err)
	}
	accessToken, err := secrets.New([]byte("old-access"))
	if err != nil {
		t.Fatal(err)
	}
	generation, err := credentials.NewGeneration("generation-1")
	if err != nil {
		t.Fatal(err)
	}
	state := refresh.State{
		Schema:       refresh.StateSchemaV1,
		Generation:   generation,
		RefreshToken: refreshToken,
		AccessToken:  accessToken,
		ExpiresAt:    time.Unix(105, 0).UTC(),
	}
	value, err := refresh.EncodeState(state)
	if err != nil {
		t.Fatal(err)
	}
	version, err := secrets.NewVersion("v1")
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{record: secrets.Record{Reference: stateRef, Value: value, Version: version}}
	clock := &fakeClock{now: time.Unix(100, 0).UTC()}
	var exchanges atomic.Int32
	newGeneration, err := credentials.NewGeneration("generation-2")
	if err != nil {
		t.Fatal(err)
	}
	newAccess, err := secrets.New([]byte("new-access"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := refresh.New(refresh.Options{
		Reference: ref, Descriptor: descriptor, State: stateRef,
		Resolver: store, Store: store, Clock: clock, ExpirySkew: 10 * time.Second,
		RefreshTimeout: time.Second,
		StateSharing:   credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			return refresh.TokenResponse{AccessToken: newAccess, Generation: newGeneration, ExpiresAt: time.Unix(200, 0).UTC()}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	lease, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := lease.Generation(); got != newGeneration {
		t.Fatalf("lease generation = %v, want %v", got, newGeneration)
	}
	if got := exchanges.Load(); got != 1 {
		t.Fatalf("exchange count = %d, want one", got)
	}
	if lease.ExpiresAt() != time.Unix(200, 0).UTC() {
		t.Fatalf("lease expiry = %v", lease.ExpiresAt())
	}
	if lease.Authorizer() == nil || httpauth.None() == lease.Authorizer() {
		t.Fatal("refresh lease did not carry bearer authority")
	}
}

func TestSourceRejectsClosedAndPreservesStaleInvalidation(t *testing.T) {
	ref, _ := credentials.ParseReference("credential://provider/closed")
	descriptor, _ := credentials.NewDescriptor("provider", "transport", credentials.SchemeOAuth, credentials.UsageSubscription, "https://issuer.example", "api://audience", "")
	stateRef, _ := secrets.ParseReference("local://credentials/closed")
	refreshToken, _ := secrets.New([]byte("refresh-token"))
	generation, _ := credentials.NewGeneration("generation-1")
	state := refresh.State{Schema: refresh.StateSchemaV1, Generation: generation, RefreshToken: refreshToken, ExpiresAt: time.Unix(200, 0).UTC()}
	value, _ := refresh.EncodeState(state)
	version, _ := secrets.NewVersion("v1")
	store := &memoryStore{record: secrets.Record{Reference: stateRef, Value: value, Version: version}}
	clock := &fakeClock{now: time.Unix(100, 0).UTC()}
	source, err := refresh.New(refresh.Options{
		Reference: ref, Descriptor: descriptor, State: stateRef, Resolver: store, Store: store,
		Clock: clock, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			return refresh.TokenResponse{}, errors.New("exchange failure")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	stale, _ := credentials.NewGeneration("generation-old")
	if err := source.Invalidate(context.Background(), stale, credentials.FailureAuthExpired); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Acquire(context.Background()); err == nil || !errors.Is(err, credentials.ErrSourceClosed) {
		t.Fatalf("Acquire after Close() = %v, want ErrSourceClosed", err)
	}
}

func TestExchangeAdapterReceivesRawRefreshSecretOnlyAtCallbackBoundary(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	access, _ := secrets.New([]byte("new-access"))
	seen := ""
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second,
		Exchange: func(context.Context, string) (refresh.TokenResponse, error) {
			seen = "refresh-token"
			return refresh.TokenResponse{AccessToken: access, ExpiresAt: time.Unix(200, 0).UTC()}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen != "refresh-token" {
		t.Fatalf("exchange saw %q, want raw refresh token", seen)
	}
}

func TestSourceRequiresExplicitScopeAndDurableInitialIdentity(t *testing.T) {
	fixture := newRefreshFixture(t, false)
	durable, _ := refresh.DecodeState(fixture.store.record.Value)
	other := &distinctResolver{store: fixture.store}
	_, err := refresh.New(refresh.Options{Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef, Store: fixture.store, Resolver: other, Coordinator: refresh.NewProcessCoordinator(), Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, nil
	}})
	if !errors.Is(err, refresh.ErrInvalidOptions) {
		t.Fatalf("distinct resolver error = %v", err)
	}
	_, err = refresh.New(refresh.Options{Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef, Store: fixture.store, Coordinator: refresh.NewProcessCoordinator(), Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, nil
	}})
	if !errors.Is(err, credentials.ErrRefreshScope) {
		t.Fatalf("missing scope error = %v", err)
	}
	initial := durable
	initial.AccessToken, _ = secrets.New([]byte("initial-access"))
	initial.Generation, _ = credentials.NewGeneration("different")
	_, err = refresh.New(refresh.Options{Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(), InitialState: initial, Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, nil
	}})
	if !errors.Is(err, refresh.ErrInvalidState) {
		t.Fatalf("stale initial state error = %v", err)
	}
}

func TestRefreshSourceCanRecoverOnlyWhileOpen(t *testing.T) {
	fixture := newRefreshFixture(t, false)
	source, err := refresh.New(refresh.Options{Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(), Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !source.CanRecover(credentials.FailureAuthExpired) || source.CanRecover(credentials.Failure("other")) {
		t.Fatal("unexpected recovery capability")
	}
	_ = source.Close()
	if source.CanRecover(credentials.FailureAuthExpired) {
		t.Fatal("closed source advertises recovery")
	}
}

func TestInitialStateExpiryAliasesNormalizeWithoutStaleDurableAlias(t *testing.T) {
	fixture := newRefreshFixture(t, false)
	durable, _ := refresh.DecodeState(fixture.store.record.Value)
	initial := durable
	initial.AccessToken, _ = secrets.New([]byte("initial-access"))
	initial.ExpiresAt = time.Unix(300, 0).UTC()
	initial.Expiry = time.Time{}
	source, err := refresh.New(refresh.Options{Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef, Store: fixture.store, Clock: fixture.clock, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(), InitialState: initial, Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, errors.New("unexpected exchange")
	}})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !lease.ExpiresAt().Equal(initial.ExpiresAt) {
		t.Fatalf("expiry = %v, want %v", lease.ExpiresAt(), initial.ExpiresAt)
	}
	_ = source.Close()
	initial.ExpiresAt = time.Unix(300, 0).UTC()
	initial.Expiry = time.Unix(301, 0).UTC()
	if _, err := refresh.New(refresh.Options{Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(), InitialState: initial, Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		return refresh.TokenResponse{}, nil
	}}); !errors.Is(err, refresh.ErrInvalidState) {
		t.Fatalf("contradictory expiry error = %v", err)
	}
}

type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time { return c.now }

type memoryStore struct{ record secrets.Record }

type distinctResolver struct{ store *raceStore }

func (r *distinctResolver) Resolve(ctx context.Context, ref secrets.Reference) (secrets.Record, error) {
	return r.store.Resolve(ctx, ref)
}

func (s *memoryStore) Resolve(_ context.Context, ref secrets.Reference) (secrets.Record, error) {
	if s.record.Reference != ref {
		return secrets.Record{}, secrets.ErrNotFound
	}
	return s.record, nil
}

func (s *memoryStore) Put(_ context.Context, ref secrets.Reference, value secrets.Secret, options secrets.PutOptions) (secrets.Record, error) {
	if s.record.Reference != ref || options.Precondition != secrets.PreconditionCompareAndSwap || options.ExpectedVersion != s.record.Version {
		return secrets.Record{}, secrets.ErrConflict
	}
	next, _ := secrets.NewVersion(s.record.Version.String() + "-next")
	s.record = secrets.Record{Reference: ref, Value: value, Version: next}
	return s.record, nil
}

func (s *memoryStore) Delete(context.Context, secrets.Reference, secrets.DeleteOptions) (secrets.DeleteResult, error) {
	return secrets.DeleteResult{}, errors.New("not implemented")
}

func (s *memoryStore) SupportsCreateOnly() bool     { return true }
func (s *memoryStore) SupportsCompareAndSwap() bool { return true }
