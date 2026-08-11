package catalogselectionexample_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/catalog"
	"github.com/looprig/secrets"
)

func Example_selectExplicitIdentity() {
	root, err := os.MkdirTemp("", "looprig-credentials-catalog-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)

	configured, err := catalog.New(filepath.Join(root, "catalog"))
	if err != nil {
		panic(err)
	}
	defer configured.Close()

	ctx := context.Background()
	createdAt := time.Unix(1_700_000_000, 0).UTC()
	for _, name := range []string{"batch", "interactive"} {
		reference, err := credentials.NewReference("example", name)
		if err != nil {
			panic(err)
		}
		descriptor, err := credentials.NewDescriptor(
			"example", name, credentials.SchemeAPIKey,
			credentials.UsageMeteredAPI, "https://issuer.example", "api://example", name,
		)
		if err != nil {
			panic(err)
		}
		state, err := secrets.ParseReference("local://credentials/" + name)
		if err != nil {
			panic(err)
		}
		record, err := credentials.NewRecord(reference, descriptor, state, createdAt, createdAt)
		if err != nil {
			panic(err)
		}
		if err := configured.Create(ctx, record); err != nil {
			panic(err)
		}
	}

	selectedRef, err := credentials.ParseReference("credential://example/interactive")
	if err != nil {
		panic(err)
	}
	selected, err := configured.Get(ctx, selectedRef)
	if err != nil {
		panic(err)
	}
	all, err := configured.List(ctx)
	if err != nil {
		panic(err)
	}
	fmt.Printf("configured=%d selected=%s transport=%s\n", len(all), selected.Reference, selected.Descriptor.Transport)

	// Output:
	// configured=2 selected=credential://example/interactive transport=interactive
}
