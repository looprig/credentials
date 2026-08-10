package credentials_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/httpauth"
	"github.com/looprig/secrets"
)

func TestBuilderSelectsExactlyOneCompleteBindingAndRejectsDescriptorMismatch(t *testing.T) {
	ref, err := credentials.ParseReference("credential://openai/personal")
	if err != nil {
		t.Fatal(err)
	}
	stateRef, err := secrets.ParseReference("local://credentials/personal")
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := credentials.NewDescriptor("openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "Personal")
	if err != nil {
		t.Fatal(err)
	}
	record, err := credentials.NewRecord(ref, descriptor, stateRef, time.Now().UTC(), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	cat := &builderCatalog{record: record}
	resolver := &builderResolver{}
	var calls int
	b := credentials.Builder{
		Catalog:        cat,
		Resolver:       resolver,
		StateNamespace: mustNamespace(t, "local://credentials"),
		Providers: credentials.NewProviderFactories(map[credentials.DescriptorBinding]credentials.SourceFactory{
			credentials.DescriptorBindingOf(descriptor): func(_ context.Context, input credentials.FactoryInput) (credentials.Source, error) {
				calls++
				if calls == 1 && (input.Record.Reference != record.Reference || input.Record.Descriptor != record.Descriptor || input.Resolver == nil) {
					got, want := input.Record.Descriptor, record.Descriptor
					t.Fatalf("factory input = %#v got=(%q,%q,%q,%q,%q,%q,%q) want=(%q,%q,%q,%q,%q,%q,%q) refok=%v descok=%v resolverok=%v", input, got.Provider, got.Transport, got.Scheme, got.Usage, got.Issuer, got.Audience, got.Label, want.Provider, want.Transport, want.Scheme, want.Usage, want.Issuer, want.Audience, want.Label, input.Record.Reference == record.Reference, input.Record.Descriptor == record.Descriptor, input.Resolver != nil)
				}
				return &testSource{ref: ref, descriptor: descriptor}, nil
			},
		}),
	}
	source, err := b.Build(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || source.Reference() != ref || source.Descriptor() != descriptor {
		t.Fatalf("Build result calls=%d ref=%v descriptor=%#v", calls, source.Reference(), source.Descriptor())
	}

	badRecord := record
	badRecord.Descriptor.Label = "Other"
	cat.record = badRecord
	if _, err := b.Build(context.Background(), ref); err == nil || !errors.Is(err, credentials.ErrFactoryMismatch) {
		t.Fatalf("descriptor mismatch Build() = %v, want factory mismatch", err)
	}
}

func TestBuilderRequiresRefreshDependenciesAndCoordinatorScope(t *testing.T) {
	ref, _ := credentials.ParseReference("credential://openai/subscription")
	stateRef, _ := secrets.ParseReference("local://credentials/subscription")
	descriptor, _ := credentials.NewDescriptor("openai", "subscription", credentials.SchemeOAuth, credentials.UsageSubscription, "issuer", "audience", "")
	record, _ := credentials.NewRecord(ref, descriptor, stateRef, time.Now().UTC(), time.Now().UTC())
	cat := &builderCatalog{record: record}
	factory := credentials.NewProviderFactories(map[credentials.DescriptorBinding]credentials.SourceFactory{
		credentials.DescriptorBindingOf(descriptor): func(context.Context, credentials.FactoryInput) (credentials.Source, error) {
			return &testSource{ref: ref, descriptor: descriptor}, nil
		},
	})
	base := credentials.Builder{Catalog: cat, StateNamespace: mustNamespace(t, "local://credentials"), Providers: factory}
	if _, err := base.Build(context.Background(), ref); err == nil || !errors.Is(err, credentials.ErrBuilderDependency) {
		t.Fatalf("missing refresh dependencies Build() = %v, want dependency error", err)
	}
	store := &fakeSecretStore{caps: true}
	base.Store = store
	base.Preconditions = store
	base.RefreshLocks = fakeCoordinator{scope: credentials.SharingProcess}
	base.StateSharing = credentials.SharingHost
	if _, err := base.Build(context.Background(), ref); err == nil || !errors.Is(err, credentials.ErrRefreshScope) {
		t.Fatalf("weak refresh scope Build() = %v, want scope error", err)
	}
	base.RefreshLocks = fakeCoordinator{scope: credentials.SharingDistributed}
	if _, err := base.Build(context.Background(), ref); err != nil {
		t.Fatalf("strong refresh scope Build() = %v", err)
	}
}

func TestBuilderUsesConcreteFactoriesEffectiveCapabilitiesAndNoStateIndex(t *testing.T) {
	field, ok := reflect.TypeOf(credentials.Builder{}).FieldByName("Providers")
	if !ok || field.Type != reflect.TypeOf(credentials.ProviderFactories{}) {
		t.Fatalf("Builder.Providers type = %v, want credentials.ProviderFactories", field.Type)
	}
	ref, _ := credentials.ParseReference("credential://openai/effective-caps")
	stateRef, _ := secrets.ParseReference("local://credentials/effective-caps")
	descriptor, _ := credentials.NewDescriptor("openai", "responses", credentials.SchemeOAuth, credentials.UsageSubscription, "issuer", "audience", "")
	record, _ := credentials.NewRecord(ref, descriptor, stateRef, time.Now().UTC(), time.Now().UTC())
	cat := &builderCatalog{record: record}
	store := &fakeSecretStore{caps: true}
	factory := credentials.NewProviderFactories(map[credentials.DescriptorBinding]credentials.SourceFactory{
		credentials.DescriptorBindingOf(descriptor): func(_ context.Context, input credentials.FactoryInput) (credentials.Source, error) {
			if input.Preconditions == nil || input.Preconditions != store {
				return nil, errors.New("factory did not receive effective store capabilities")
			}
			if input.StateIndex != nil {
				return nil, errors.New("factory unexpectedly required state index")
			}
			return &testSource{ref: ref, descriptor: descriptor}, nil
		},
	})
	b := credentials.Builder{
		Catalog: cat, Store: store, StateNamespace: mustNamespace(t, "local://credentials"),
		RefreshLocks: fakeCoordinator{scope: credentials.SharingDistributed}, StateSharing: credentials.SharingHost,
		Providers: factory,
	}
	if _, err := b.Build(context.Background(), ref); err != nil {
		t.Fatalf("Build() = %v, want success without StateIndex", err)
	}
}

func TestBuilderAllowsStaticSourceWithStoreWithoutMutationCapabilities(t *testing.T) {
	ref, _ := credentials.ParseReference("credential://openai/static-store")
	stateRef, _ := secrets.ParseReference("local://credentials/static-store")
	descriptor, _ := credentials.NewDescriptor("openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "")
	record, _ := credentials.NewRecord(ref, descriptor, stateRef, time.Now().UTC(), time.Now().UTC())
	store := &fakeSecretStore{caps: false}
	factory := credentials.NewProviderFactories(map[credentials.DescriptorBinding]credentials.SourceFactory{
		credentials.DescriptorBindingOf(descriptor): func(_ context.Context, input credentials.FactoryInput) (credentials.Source, error) {
			if input.Resolver != store || input.Store != store {
				return nil, errors.New("factory did not receive store-as-resolver")
			}
			if input.Preconditions != store {
				return nil, errors.New("factory did not receive available capabilities")
			}
			return &testSource{ref: ref, descriptor: descriptor}, nil
		},
	})
	b := credentials.Builder{
		Catalog: &builderCatalog{record: record}, Store: store,
		StateNamespace: mustNamespace(t, "local://credentials"), Providers: factory,
	}
	if _, err := b.Build(context.Background(), ref); err != nil {
		t.Fatalf("Build() = %v, want static source to allow a non-mutating store", err)
	}
}

func TestBuilderRejectsReferenceProviderDescriptorMismatch(t *testing.T) {
	ref, _ := credentials.ParseReference("credential://openai/provider-mismatch")
	stateRef, _ := secrets.ParseReference("local://credentials/provider-mismatch")
	descriptor, _ := credentials.NewDescriptor("anthropic", "messages", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "")
	record := credentials.Record{
		Schema: credentials.RecordSchemaV1, Reference: ref, Descriptor: descriptor, State: stateRef,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	b := credentials.Builder{
		Catalog: &builderCatalog{record: record}, Resolver: &builderResolver{},
		StateNamespace: mustNamespace(t, "local://credentials"),
		Providers: credentials.NewProviderFactories(map[credentials.DescriptorBinding]credentials.SourceFactory{credentials.DescriptorBindingOf(descriptor): func(context.Context, credentials.FactoryInput) (credentials.Source, error) {
			return &testSource{ref: ref, descriptor: descriptor}, nil
		}}),
	}
	if _, err := b.Build(context.Background(), ref); err == nil || !errors.Is(err, credentials.ErrBuilderRecord) {
		t.Fatalf("provider-mismatched Build() = %v, want ErrBuilderRecord", err)
	}
}

func TestBuilderRejectsNilContextAndUnknownReferenceWithoutFactory(t *testing.T) {
	b := credentials.Builder{}
	if _, err := b.Build(context.Background(), credentials.Reference{}); err == nil {
		t.Fatal("zero reference unexpectedly built")
	}
	if _, err := b.Build(nil, credentials.Reference{}); err == nil {
		t.Fatal("nil context unexpectedly built")
	}
}

func TestBuilderPreservesCancellationAndDeadlineKinds(t *testing.T) {
	ref, _ := credentials.ParseReference("credential://openai/canceled-build")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&credentials.Builder{}).Build(canceled, ref); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled Build() = %v, want cancellation kind", err)
	}
	deadline, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()
	if _, err := (&credentials.Builder{}).Build(deadline, ref); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("deadline Build() = %v, want deadline kind", err)
	}

	stateRef, _ := secrets.ParseReference("local://credentials/canceled-build")
	descriptor, _ := credentials.NewDescriptor("openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "")
	record, _ := credentials.NewRecord(ref, descriptor, stateRef, time.Now().UTC(), time.Now().UTC())
	cat := &builderCatalog{record: record, getErr: context.DeadlineExceeded}
	factory := credentials.NewProviderFactories(map[credentials.DescriptorBinding]credentials.SourceFactory{
		credentials.DescriptorBindingOf(descriptor): func(context.Context, credentials.FactoryInput) (credentials.Source, error) {
			return &testSource{ref: ref, descriptor: descriptor}, nil
		},
	})
	b := &credentials.Builder{Catalog: cat, Resolver: &builderResolver{}, StateNamespace: mustNamespace(t, "local://credentials"), Providers: factory}
	if _, err := b.Build(context.Background(), ref); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("dependency deadline Build() = %v, want deadline kind", err)
	}
}

func TestProviderFactoriesCopyAndLookupWithoutMutableSharedState(t *testing.T) {
	descriptor, _ := credentials.NewDescriptor("openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "")
	binding := credentials.DescriptorBindingOf(descriptor)
	factory := func(context.Context, credentials.FactoryInput) (credentials.Source, error) { return nil, nil }
	input := map[credentials.DescriptorBinding]credentials.SourceFactory{binding: factory}
	factories := credentials.NewProviderFactories(input)
	delete(input, binding)
	got, ok := factories.Lookup(binding)
	if !ok || got == nil {
		t.Fatal("Lookup() lost factory after caller map mutation")
	}
	snapshot := factories.Snapshot()
	delete(snapshot, binding)
	if got, ok := factories.Lookup(binding); !ok || got == nil {
		t.Fatal("Snapshot() exposed mutable factory state")
	}
	list := factories.List()
	if len(list) != 1 || list[0] != binding {
		t.Fatalf("List() = %#v, want one binding", list)
	}
}

func mustNamespace(t *testing.T, raw string) secrets.Namespace {
	t.Helper()
	ns, err := secrets.ParseNamespace(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

type builderCatalog struct {
	record credentials.Record
	getErr error
}

func (c *builderCatalog) Get(context.Context, credentials.Reference) (credentials.Record, error) {
	if c.getErr != nil {
		return credentials.Record{}, c.getErr
	}
	return c.record, nil
}
func (c *builderCatalog) List(context.Context) ([]credentials.Record, error) {
	return []credentials.Record{c.record}, nil
}
func (*builderCatalog) Create(context.Context, credentials.Record) error    { return nil }
func (*builderCatalog) Delete(context.Context, credentials.Reference) error { return nil }

type builderResolver struct{}

func (*builderResolver) Resolve(context.Context, secrets.Reference) (secrets.Record, error) {
	value, _ := secrets.New([]byte("opaque-state"))
	version, _ := secrets.NewVersion("v1")
	ref, _ := secrets.ParseReference("local://credentials/personal")
	return secrets.Record{Reference: ref, Value: value, Version: version}, nil
}

type testSource struct {
	ref        credentials.Reference
	descriptor credentials.Descriptor
	mu         sync.Mutex
	closed     bool
}

func (s *testSource) Reference() credentials.Reference   { return s.ref }
func (s *testSource) Descriptor() credentials.Descriptor { return s.descriptor }
func (s *testSource) Acquire(context.Context) (credentials.Lease, error) {
	return nil, errors.New("unused")
}
func (*testSource) Invalidate(context.Context, credentials.Generation, credentials.Failure) error {
	return nil
}
func (s *testSource) Close() error { s.mu.Lock(); s.closed = true; s.mu.Unlock(); return nil }

type fakeSecretStore struct{ caps bool }

func (s *fakeSecretStore) Resolve(context.Context, secrets.Reference) (secrets.Record, error) {
	return (&builderResolver{}).Resolve(context.Background(), secrets.Reference{})
}
func (*fakeSecretStore) Put(context.Context, secrets.Reference, secrets.Secret, secrets.PutOptions) (secrets.Record, error) {
	return secrets.Record{}, nil
}
func (*fakeSecretStore) Delete(context.Context, secrets.Reference, secrets.DeleteOptions) (secrets.DeleteResult, error) {
	return secrets.DeleteResult{}, nil
}
func (s *fakeSecretStore) SupportsCreateOnly() bool     { return s.caps }
func (s *fakeSecretStore) SupportsCompareAndSwap() bool { return s.caps }

type fakeStateIndex struct{}

func (*fakeStateIndex) List(context.Context, secrets.Namespace, secrets.PageToken, int) (secrets.Page[secrets.Metadata], error) {
	return secrets.NewPage([]secrets.Metadata{}, secrets.PageToken{})
}

type fakeCoordinator struct{ scope credentials.SharingScope }

func (c fakeCoordinator) Scope() credentials.SharingScope { return c.scope }
func (fakeCoordinator) WithLock(ctx context.Context, _ credentials.Reference, fn func(context.Context) error) error {
	return fn(ctx)
}

var _ httpauth.Authorizer = httpauth.None()
var _ http.RoundTripper
