package refresh_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/refresh"
	"github.com/looprig/secrets"
	"github.com/looprig/secrets/local"
)

// TestRefreshSubprocessContention starts two independent test processes. The
// helper callback's O_EXCL marker makes a duplicate exchange observable even
// though each process has its own Go heap and source/coordinator instance.
func TestRefreshSubprocessContention(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file coordinator is unsupported on Windows")
	}
	if os.Getenv("LOOPRIG_REFRESH_SUBPROCESS_HELPER") == "1" {
		return
	}
	root := t.TempDir() + "/lock-root"
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	storeRoot := filepath.Join(root, "store")
	lockRoot := filepath.Join(root, "coordinator")
	if err := os.MkdirAll(storeRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(lockRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(root, "exchange.marker")
	stateRef, _ := secrets.ParseReference("local://credentials/subprocess")
	generation, _ := credentials.NewGeneration("generation-1")
	refreshToken, _ := secrets.New([]byte("refresh-token"))
	state := refresh.State{Schema: refresh.StateSchemaV1, Generation: generation, RefreshToken: refreshToken, ExpiresAt: time.Unix(100, 0).UTC(), PersistAccessToken: true}
	value, err := refresh.EncodeState(state)
	if err != nil {
		t.Fatal(err)
	}
	store, err := local.New(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Put(context.Background(), stateRef, value, secrets.CreateOnlyPut()); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	commands := make([]*exec.Cmd, 2)
	for i := range commands {
		cmd := exec.Command(os.Args[0], "-test.run=TestRefreshSubprocessHelper")
		cmd.Env = append(os.Environ(),
			"LOOPRIG_REFRESH_SUBPROCESS_HELPER=1",
			"LOOPRIG_REFRESH_STORE_ROOT="+storeRoot,
			"LOOPRIG_REFRESH_LOCK_ROOT="+lockRoot,
			"LOOPRIG_REFRESH_MARKER="+marker,
		)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		commands[i] = cmd
	}
	for _, cmd := range commands {
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, len(commands))
	for _, cmd := range commands {
		go func(cmd *exec.Cmd) { done <- cmd.Wait() }(cmd)
	}
	deadline := time.After(5 * time.Second)
	for range commands {
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("subprocess failed: %v", err)
			}
		case <-deadline:
			t.Fatal("subprocess contention timed out")
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("exchange marker: %v", err)
	}
	store, err = local.New(storeRoot)
	if err != nil {
		t.Fatal(err)
	}
	record, err := store.Resolve(context.Background(), stateRef)
	if err != nil {
		t.Fatal(err)
	}
	finalState, err := refresh.DecodeState(record.Value)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := credentials.NewGeneration("generation-2")
	if finalState.Generation != want {
		t.Fatalf("final generation = %v, want %v", finalState.Generation, want)
	}
	_ = store.Close()
}

func TestRefreshSubprocessHelper(t *testing.T) {
	if os.Getenv("LOOPRIG_REFRESH_SUBPROCESS_HELPER") != "1" {
		return
	}
	store, err := local.New(os.Getenv("LOOPRIG_REFRESH_STORE_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ref, _ := credentials.ParseReference("credential://provider/subprocess")
	descriptor, _ := credentials.NewDescriptor("provider", "transport", credentials.SchemeOAuth, credentials.UsageSubscription, "https://issuer.example", "api://audience", "")
	stateRef, _ := secrets.ParseReference("local://credentials/subprocess")
	want, _ := credentials.NewGeneration("generation-2")
	coordinator, err := refresh.NewFileCoordinator(os.Getenv("LOOPRIG_REFRESH_LOCK_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	defer coordinator.Close()
	source, err := refresh.New(refresh.Options{Reference: ref, Descriptor: descriptor, State: stateRef, Store: store, StateSharing: credentials.SharingHost, Coordinator: coordinator, PersistAccessToken: true, RefreshTimeout: 3 * time.Second, Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
		f, createErr := os.OpenFile(os.Getenv("LOOPRIG_REFRESH_MARKER"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if createErr != nil {
			return refresh.TokenResponse{}, fmt.Errorf("duplicate exchange side effect: %w", createErr)
		}
		_, _ = f.WriteString("one")
		_ = f.Close()
		time.Sleep(100 * time.Millisecond)
		access, _ := secrets.New([]byte("subprocess-access"))
		return refresh.TokenResponse{AccessToken: access, Generation: want, ExpiresAt: time.Unix(200, 0).UTC(), PersistAccessToken: true}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	lease, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if lease.Generation() != want {
		t.Fatalf("helper generation = %v, want %v", lease.Generation(), want)
	}
}

func TestConcurrentAcquireUsesOneExchangeAndOwnCancellation(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	entered := make(chan struct{})
	release := make(chan struct{})
	var exchanges atomic.Int32
	newGeneration, _ := credentials.NewGeneration("generation-2")
	newAccess, _ := secrets.New([]byte("new-access"))
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second, RefreshTimeout: time.Second,
		PersistAccessToken: true,
		Exchange: func(ctx context.Context, _ refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			close(entered)
			select {
			case <-release:
				return refresh.TokenResponse{AccessToken: newAccess, Generation: newGeneration, ExpiresAt: time.Unix(200, 0).UTC(), PersistAccessToken: true}, nil
			case <-ctx.Done():
				return refresh.TokenResponse{}, ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() {
		_, firstErr := source.Acquire(firstCtx)
		firstDone <- firstErr
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("exchange did not start")
	}
	cancelFirst()
	if err := <-firstDone; err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled caller error = %v", err)
	}
	secondDone := make(chan error, 1)
	go func() {
		lease, acquireErr := source.Acquire(context.Background())
		if acquireErr == nil && lease.Generation() != newGeneration {
			acquireErr = errors.New("wrong generation")
		}
		secondDone <- acquireErr
	}()
	close(release)
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("uncanceled caller did not receive shared result")
	}
	if got := exchanges.Load(); got != 1 {
		t.Fatalf("exchange count = %d, want one", got)
	}
}

func TestStaleInvalidationCannotInvalidateRotatedLease(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	newGeneration, _ := credentials.NewGeneration("generation-2")
	newAccess, _ := secrets.New([]byte("new-access"))
	var exchanges atomic.Int32
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second, PersistAccessToken: true,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			return refresh.TokenResponse{AccessToken: newAccess, Generation: newGeneration, ExpiresAt: time.Unix(200, 0).UTC(), PersistAccessToken: true}, nil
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
	if err := source.Invalidate(context.Background(), fixture.generation, credentials.FailureAuthExpired); err != nil {
		t.Fatal(err)
	}
	next, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if next.Generation() != lease.Generation() || exchanges.Load() != 1 {
		t.Fatalf("stale invalidation changed lease=%v exchanges=%d", next.Generation(), exchanges.Load())
	}
}

func TestPreLinearizationPersistenceRetryDoesNotExchangeAgain(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	fixture.store.preLinearizationFailures = 1
	newGeneration, _ := credentials.NewGeneration("generation-2")
	newAccess, _ := secrets.New([]byte("new-access"))
	var exchanges atomic.Int32
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			return refresh.TokenResponse{AccessToken: newAccess, Generation: newGeneration, ExpiresAt: time.Unix(200, 0).UTC()}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exchanges.Load() != 1 || fixture.store.putCalls != 2 {
		t.Fatalf("exchange/put counts = %d/%d, want one exchange and two puts", exchanges.Load(), fixture.store.putCalls)
	}
}

func TestCancellationPersistenceRetryDoesNotExchangeAgain(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	fixture.store.preLinearizationCancellationFailures = 1
	newGeneration, _ := credentials.NewGeneration("generation-2")
	newAccess, _ := secrets.New([]byte("new-access"))
	var exchanges atomic.Int32
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second,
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
	if lease.Generation() != newGeneration {
		t.Fatalf("lease generation = %v, want %v", lease.Generation(), newGeneration)
	}
	if exchanges.Load() != 1 || fixture.store.putCalls != 2 {
		t.Fatalf("exchange/put counts = %d/%d, want one exchange and two puts", exchanges.Load(), fixture.store.putCalls)
	}
	if len(fixture.store.putValues) != 2 || string(fixture.store.putValues[0].Bytes()) != string(fixture.store.putValues[1].Bytes()) {
		t.Fatal("cancellation retry changed the persisted value")
	}
	if len(fixture.store.putOptions) != 2 || fixture.store.putOptions[0] != fixture.store.putOptions[1] {
		t.Fatalf("cancellation retry changed CAS precondition: %#v vs %#v", fixture.store.putOptions[0], fixture.store.putOptions[1])
	}
}

func TestRepeatedCancellationPersistenceIsAmbiguousWithoutReexchange(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	fixture.store.preLinearizationCancellationFailures = 2
	newAccess, _ := secrets.New([]byte("new-access"))
	var exchanges atomic.Int32
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			return refresh.TokenResponse{AccessToken: newAccess, ExpiresAt: time.Unix(200, 0).UTC()}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.Acquire(context.Background()); err == nil || !errors.Is(err, refresh.ErrAmbiguousRotation) {
		t.Fatalf("Acquire() = %v, want ambiguous rotation", err)
	}
	// Two state puts, then one compare-and-swap recording the durable
	// ambiguity marker; never a second exchange.
	if exchanges.Load() != 1 || fixture.store.putCalls != 3 {
		t.Fatalf("exchange/put counts = %d/%d, want one exchange and three puts", exchanges.Load(), fixture.store.putCalls)
	}
}

func TestCASConflictAdoptsAdvancedGenerationWithoutReexchange(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	fixture.store.persistAccess = true
	newGeneration, _ := credentials.NewGeneration("generation-2")
	newAccess, _ := secrets.New([]byte("new-access"))
	var exchanges atomic.Int32
	fixture.store.onFirstPut = func(value secrets.Secret) {
		state, err := refresh.DecodeState(value)
		if err != nil {
			return
		}
		state.Generation = newGeneration
		state.AccessToken = newAccess
		state.PersistAccessToken = true
		encoded, _ := refresh.EncodeState(state)
		fixture.store.record.Value = encoded
		fixture.store.nextVersion()
	}
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second, PersistAccessToken: true,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			return refresh.TokenResponse{AccessToken: newAccess, Generation: newGeneration, ExpiresAt: time.Unix(200, 0).UTC(), PersistAccessToken: true}, nil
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
	if lease.Generation() != newGeneration || exchanges.Load() != 1 {
		t.Fatalf("adopted lease/exchanges = %v/%d", lease.Generation(), exchanges.Load())
	}
	if fixture.store.putCalls != 1 {
		t.Fatalf("CAS conflict caused %d puts, want one", fixture.store.putCalls)
	}
}

func TestAmbiguousRotationIsTypedAndDoesNotRepeatExchange(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	fixture.store.alwaysFailPut = true
	newAccess, _ := secrets.New([]byte("new-access"))
	var exchanges atomic.Int32
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			exchanges.Add(1)
			return refresh.TokenResponse{AccessToken: newAccess, ExpiresAt: time.Unix(200, 0).UTC()}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if _, err := source.Acquire(context.Background()); err == nil || !errors.Is(err, refresh.ErrAmbiguousRotation) {
		t.Fatalf("Acquire() = %v, want ambiguous rotation", err)
	}
	// Two failed state puts plus one (also failed) durable-marker attempt.
	if exchanges.Load() != 1 || fixture.store.putCalls != 3 {
		t.Fatalf("exchange/put counts = %d/%d", exchanges.Load(), fixture.store.putCalls)
	}
}

func TestReauthenticateUsesCASOnExistingStateReference(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	newGeneration, _ := credentials.NewGeneration("reauth-generation")
	newAccess, _ := secrets.New([]byte("reauth-access"))
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, PersistAccessToken: true,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			return refresh.TokenResponse{}, errors.New("unexpected exchange")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	if err := source.Reauthenticate(context.Background(), refresh.TokenResponse{AccessToken: newAccess, Generation: newGeneration, ExpiresAt: time.Unix(300, 0).UTC(), PersistAccessToken: true}); err != nil {
		t.Fatal(err)
	}
	lease, err := source.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if lease.Generation() != newGeneration {
		t.Fatalf("reauth lease generation = %v", lease.Generation())
	}
	if fixture.store.putCalls != 1 {
		t.Fatalf("reauth put calls = %d, want one CAS put", fixture.store.putCalls)
	}
}

func TestSourceCloseRaceWithAcquire(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	newAccess, _ := secrets.New([]byte("new-access"))
	entered := make(chan struct{})
	release := make(chan struct{})
	source, err := refresh.New(refresh.Options{
		Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
		Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingProcess, Coordinator: refresh.NewProcessCoordinator(),
		Clock: fixture.clock, ExpirySkew: 10 * time.Second, RefreshTimeout: time.Second,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			close(entered)
			<-release
			return refresh.TokenResponse{AccessToken: newAccess, ExpiresAt: time.Unix(200, 0).UTC()}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	done := make(chan error, 1)
	go func() {
		_, acquireErr := source.Acquire(context.Background())
		done <- acquireErr
	}()
	<-entered
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("admitted Acquire after Close() = %v", err)
	}
	if _, err := source.Acquire(context.Background()); err == nil || !errors.Is(err, credentials.ErrSourceClosed) {
		t.Fatalf("new Acquire after Close() = %v", err)
	}
}

func TestFileCoordinatorSerializesRereadCallbacksAndHonorsCancellation(t *testing.T) {
	root := t.TempDir() + "/lock-root"
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := refresh.NewFileCoordinator(root)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := refresh.NewFileCoordinator(root)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if first.Scope() != credentials.SharingHost || second.Scope() != credentials.SharingHost {
		t.Fatalf("coordinator scopes = %v/%v", first.Scope(), second.Scope())
	}
	ref, _ := credentials.ParseReference("credential://provider/file-lock")
	entered := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- first.WithLock(context.Background(), ref, func(context.Context) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if err := second.WithLock(canceled, ref, func(context.Context) error { return errors.New("must not enter") }); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("already-canceled lock = %v, want canceled", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if err := second.WithLock(ctx, ref, func(context.Context) error { return errors.New("must not enter") }); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked lock = %v, want deadline cancellation", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatal(err)
	}
}

func TestFileCoordinatorGlobalLockCoversAllReferencesAndInstances(t *testing.T) {
	root := t.TempDir() + "/lock-root"
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := refresh.NewFileCoordinator(root)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := refresh.NewFileCoordinator(root)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	refA, _ := credentials.ParseReference("credential://provider/global-a")
	refB, _ := credentials.ParseReference("credential://provider/global-b")
	entered, release := make(chan struct{}), make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- first.WithLock(context.Background(), refA, func(context.Context) error { close(entered); <-release; return nil })
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first callback did not enter")
	}
	secondEntered := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- first.WithLock(context.Background(), refB, func(context.Context) error { close(secondEntered); return nil })
	}()
	canceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if err := first.WithLock(canceled, refB, func(context.Context) error { return errors.New("must not enter") }); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("same-coordinator canceled lock = %v, want canceled", err)
	}
	deadlineCtx, deadlineCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer deadlineCancel()
	if err := first.WithLock(deadlineCtx, refB, func(context.Context) error { return errors.New("must not enter") }); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("same-coordinator deadline lock = %v, want deadline", err)
	}
	independentEntered := make(chan struct{})
	independentDone := make(chan error, 1)
	go func() {
		independentDone <- second.WithLock(context.Background(), refB, func(context.Context) error { close(independentEntered); return nil })
	}()
	select {
	case <-secondEntered:
		t.Fatal("same coordinator admitted another reference")
	case <-independentEntered:
		t.Fatal("independent coordinator admitted while lock held")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	if err := <-secondDone; err != nil {
		t.Fatal(err)
	}
	if err := <-independentDone; err != nil {
		t.Fatal(err)
	}
}

func TestSourcesRereadAndAdoptAdvancedGenerationUnderHostLock(t *testing.T) {
	fixture := newRefreshFixture(t, true)
	root := t.TempDir() + "/lock-root"
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	firstCoordinator, err := refresh.NewFileCoordinator(root)
	if err != nil {
		t.Fatal(err)
	}
	defer firstCoordinator.Close()
	secondCoordinator, err := refresh.NewFileCoordinator(root)
	if err != nil {
		t.Fatal(err)
	}
	defer secondCoordinator.Close()
	newGeneration, _ := credentials.NewGeneration("generation-host-2")
	newAccess, _ := secrets.New([]byte("host-access"))
	var exchanges atomic.Int32
	makeSource := func(coordinator credentials.RefreshCoordinator) *refresh.Source {
		source, sourceErr := refresh.New(refresh.Options{
			Reference: fixture.ref, Descriptor: fixture.descriptor, State: fixture.stateRef,
			Resolver: fixture.store, Store: fixture.store, StateSharing: credentials.SharingHost, Coordinator: coordinator,
			Clock: fixture.clock, ExpirySkew: 10 * time.Second, PersistAccessToken: true,
			Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
				exchanges.Add(1)
				return refresh.TokenResponse{AccessToken: newAccess, Generation: newGeneration, ExpiresAt: time.Unix(200, 0).UTC(), PersistAccessToken: true}, nil
			},
		})
		if sourceErr != nil {
			t.Fatal(sourceErr)
		}
		return source
	}
	first := makeSource(firstCoordinator)
	second := makeSource(secondCoordinator)
	defer first.Close()
	defer second.Close()
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() { defer wg.Done(); _, acquireErr := first.Acquire(context.Background()); errs <- acquireErr }()
	go func() { defer wg.Done(); _, acquireErr := second.Acquire(context.Background()); errs <- acquireErr }()
	wg.Wait()
	close(errs)
	for acquireErr := range errs {
		if acquireErr != nil {
			t.Fatal(acquireErr)
		}
	}
	if exchanges.Load() != 1 {
		t.Fatalf("host-coordinated exchanges = %d, want one", exchanges.Load())
	}
}

type refreshFixture struct {
	ref        credentials.Reference
	descriptor credentials.Descriptor
	stateRef   secrets.Reference
	generation credentials.Generation
	clock      *fakeClock
	store      *raceStore
}

func newRefreshFixture(t *testing.T, persistAccess bool) refreshFixture {
	t.Helper()
	ref, _ := credentials.ParseReference("credential://provider/race")
	descriptor, _ := credentials.NewDescriptor("provider", "transport", credentials.SchemeOAuth, credentials.UsageSubscription, "https://issuer.example", "api://audience", "")
	stateRef, _ := secrets.ParseReference("local://credentials/race")
	generation, _ := credentials.NewGeneration("generation-1")
	refreshToken, _ := secrets.New([]byte("refresh-token"))
	accessToken, _ := secrets.New([]byte("old-access"))
	state := refresh.State{Schema: refresh.StateSchemaV1, Generation: generation, RefreshToken: refreshToken, AccessToken: accessToken, ExpiresAt: time.Unix(105, 0).UTC(), PersistAccessToken: persistAccess}
	value, err := refresh.EncodeState(state)
	if err != nil {
		t.Fatal(err)
	}
	version, _ := secrets.NewVersion("v1")
	return refreshFixture{ref: ref, descriptor: descriptor, stateRef: stateRef, generation: generation, clock: &fakeClock{now: time.Unix(100, 0).UTC()}, store: &raceStore{record: secrets.Record{Reference: stateRef, Value: value, Version: version}, persistAccess: persistAccess}}
}

type raceStore struct {
	mu                                   sync.Mutex
	record                               secrets.Record
	putCalls                             int
	preLinearizationFailures             int
	preLinearizationCancellationFailures int
	alwaysFailPut                        bool
	persistAccess                        bool
	onFirstPut                           func(secrets.Secret)
	putValues                            []secrets.Secret
	putOptions                           []secrets.PutOptions
}

func (s *raceStore) Resolve(_ context.Context, ref secrets.Reference) (secrets.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.record.Reference != ref {
		return secrets.Record{}, secrets.ErrNotFound
	}
	return s.record, nil
}

func (s *raceStore) Put(_ context.Context, ref secrets.Reference, value secrets.Secret, options secrets.PutOptions) (secrets.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putCalls++
	s.putValues = append(s.putValues, value)
	s.putOptions = append(s.putOptions, options)
	if s.record.Reference != ref || options.Precondition != secrets.PreconditionCompareAndSwap || options.ExpectedVersion != s.record.Version {
		return secrets.Record{}, secrets.ErrConflict
	}
	if s.onFirstPut != nil && s.putCalls == 1 {
		s.onFirstPut(value)
		return secrets.Record{}, secrets.ErrConflict
	}
	if s.alwaysFailPut || s.preLinearizationFailures > 0 {
		if s.preLinearizationFailures > 0 {
			s.preLinearizationFailures--
		}
		return secrets.Record{}, secrets.ErrUnavailable
	}
	if s.preLinearizationCancellationFailures > 0 {
		s.preLinearizationCancellationFailures--
		return secrets.Record{}, secrets.NewCanceledError("put", context.Canceled)
	}
	s.record.Value = value
	s.nextVersion()
	return s.record, nil
}

func (s *raceStore) nextVersion() {
	next, _ := secrets.NewVersion(s.record.Version.String() + "-next")
	s.record.Version = next
}

func (s *raceStore) Delete(context.Context, secrets.Reference, secrets.DeleteOptions) (secrets.DeleteResult, error) {
	return secrets.DeleteResult{}, errors.New("not implemented")
}
func (s *raceStore) SupportsCreateOnly() bool     { return true }
func (s *raceStore) SupportsCompareAndSwap() bool { return true }
