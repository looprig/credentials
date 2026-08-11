package sourcelifecycleexample_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/looprig/credentials"
)

func Example_acquireAndClose() {
	descriptor, err := credentials.NewDescriptor(
		"local", "loopback", credentials.SchemeNone, credentials.UsageLocal, "", "", "Local service",
	)
	if err != nil {
		panic(err)
	}
	source, err := credentials.NewNoneSource(descriptor)
	if err != nil {
		panic(err)
	}

	lease, err := source.Acquire(context.Background())
	if err != nil {
		panic(err)
	}
	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/resource", nil)
	if err != nil {
		panic(err)
	}
	if err := lease.Authorizer().Authorize(context.Background(), request); err != nil {
		panic(err)
	}
	fmt.Printf("generation=%s non-expiring=%t authorization-header=%t\n",
		lease.Generation(), lease.ExpiresAt().IsZero(), request.Header.Get("Authorization") != "")

	// Closing the source releases its resources. Existing immutable lease
	// metadata remains readable, while new acquisition is rejected.
	if err := source.Close(); err != nil {
		panic(err)
	}
	_, err = source.Acquire(context.Background())
	fmt.Println("closed:", errors.Is(err, credentials.ErrSourceClosed))

	// Output:
	// generation=none non-expiring=true authorization-header=false
	// closed: true
}
