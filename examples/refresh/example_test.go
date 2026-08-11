package refreshexample_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/refresh"
	"github.com/looprig/secrets"
	"github.com/looprig/secrets/local"
)

func Example_refreshAndInvalidate() {
	root, err := os.MkdirTemp("", "looprig-credentials-refresh-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)
	store, err := local.New(filepath.Join(root, "state"))
	if err != nil {
		panic(err)
	}
	defer store.Close()

	reference, err := credentials.ParseReference("credential://example/subscription")
	if err != nil {
		panic(err)
	}
	descriptor, err := credentials.NewDescriptor(
		"example", "api", credentials.SchemeOAuth, credentials.UsageSubscription,
		"https://issuer.example", "api://example", "Subscription",
	)
	if err != nil {
		panic(err)
	}
	stateReference, err := secrets.ParseReference("local://credentials/example-subscription")
	if err != nil {
		panic(err)
	}
	initialGeneration, err := credentials.NewGeneration("generation-1")
	if err != nil {
		panic(err)
	}
	refreshToken, err := secrets.New([]byte("fixture-refresh-authority"))
	if err != nil {
		panic(err)
	}
	initial := refresh.State{
		Schema: refresh.StateSchemaV1, Generation: initialGeneration,
		RefreshToken: refreshToken, ExpiresAt: time.Unix(100, 0).UTC(),
	}
	encoded, err := refresh.EncodeState(initial)
	if err != nil {
		panic(err)
	}
	if _, err := store.Put(context.Background(), stateReference, encoded, secrets.CreateOnlyPut()); err != nil {
		panic(err)
	}

	var exchanges atomic.Int32
	source, err := refresh.New(refresh.Options{
		Reference: reference, Descriptor: descriptor, State: stateReference,
		Store: store, Coordinator: refresh.NewProcessCoordinator(),
		StateSharing: credentials.SharingProcess,
		Clock:        credentials.ClockFunc(func() time.Time { return time.Unix(100, 0).UTC() }),
		ExpirySkew:   time.Second, RefreshTimeout: time.Second,
		Exchange: func(context.Context, refresh.State) (refresh.TokenResponse, error) {
			attempt := exchanges.Add(1)
			accessToken, err := secrets.New([]byte("fixture-access-authority"))
			if err != nil {
				return refresh.TokenResponse{}, err
			}
			generation, err := credentials.NewGeneration(fmt.Sprintf("generation-%d", attempt+1))
			if err != nil {
				return refresh.TokenResponse{}, err
			}
			return refresh.TokenResponse{
				AccessToken: accessToken, Generation: generation,
				ExpiresAt: time.Unix(200+int64(attempt), 0).UTC(),
			}, nil
		},
	})
	if err != nil {
		panic(err)
	}
	defer source.Close()

	first, err := source.Acquire(context.Background())
	if err != nil {
		panic(err)
	}
	request, err := http.NewRequest(http.MethodGet, "https://api.example/resource", nil)
	if err != nil {
		panic(err)
	}
	if err := first.Authorizer().Authorize(context.Background(), request); err != nil {
		panic(err)
	}
	fmt.Printf("first=%s exchanges=%d authorized=%t\n",
		first.Generation(), exchanges.Load(), request.Header.Get("Authorization") != "")

	if err := source.Invalidate(context.Background(), first.Generation(), credentials.FailureAuthExpired); err != nil {
		panic(err)
	}
	second, err := source.Acquire(context.Background())
	if err != nil {
		panic(err)
	}
	fmt.Printf("after-invalidate=%s exchanges=%d rotated=%t\n",
		second.Generation(), exchanges.Load(), second.Generation() != first.Generation())

	// Output:
	// first=generation-2 exchanges=1 authorized=true
	// after-invalidate=generation-3 exchanges=2 rotated=true
}
