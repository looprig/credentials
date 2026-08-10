package credentials_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/secrets"
)

func TestStatePublisherCreatesStateBeforeCatalogAndCASCleansExactVersion(t *testing.T) {
	record := lifecycleRecord(t)
	version, _ := secrets.NewVersion("state-v1")
	store := &lifecycleStore{version: version}
	cat := &lifecycleCatalog{createErr: credentials.ErrCatalogUnavailable}
	value, err := secrets.New([]byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	publisher := credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}
	if err := publisher.Create(context.Background(), record, value); err == nil {
		t.Fatal("catalog failure unexpectedly succeeded")
	}
	if got, want := store.calls, []string{"put:create-only", "delete:cas"}; !equalStrings(got, want) {
		t.Fatalf("state calls = %v, want %v", got, want)
	}
	if store.deleteVersion != version {
		t.Fatalf("cleanup version = %v, want %v", store.deleteVersion, version)
	}
}

func TestStatePublisherReportsOrphanWhenExactCleanupFails(t *testing.T) {
	record := lifecycleRecord(t)
	version, _ := secrets.NewVersion("state-v1")
	store := &lifecycleStore{version: version, deleteErr: errors.New("cleanup failed")}
	cat := &lifecycleCatalog{createErr: credentials.ErrCatalogUnavailable}
	value, _ := secrets.New([]byte("opaque"))
	err := (credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}).Create(context.Background(), record, value)
	var orphanErr *credentials.StatePublicationError
	if !errors.As(err, &orphanErr) || !orphanErr.Orphaned() || orphanErr.Orphan == nil {
		t.Fatalf("Create() = %#v, want reportable orphan", err)
	}
	if orphanErr.Orphan.State != record.State || orphanErr.Orphan.Version != version {
		t.Fatalf("orphan = %#v", orphanErr.Orphan)
	}
}

func TestStatePublisherMakesCatalogUnavailableBeforeExactStateDelete(t *testing.T) {
	record := lifecycleRecord(t)
	version, _ := secrets.NewVersion("state-v1")
	store := &lifecycleStore{version: version}
	cat := &lifecycleCatalog{store: store, record: record}
	if err := (credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}).Delete(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if got, want := cat.calls, []string{"delete:catalog"}; !equalStrings(got, want) {
		t.Fatalf("catalog calls = %v, want %v", got, want)
	}
	if got, want := store.calls, []string{"resolve", "delete:cas"}; !equalStrings(got, want) {
		t.Fatalf("state calls = %v, want %v", got, want)
	}
	if !cat.catalogDeletedBeforeStateDelete {
		t.Fatal("state delete was not sequenced after catalog deletion")
	}
}

func TestStatePublisherPreservesVisiblePutRecordAndReportsWarning(t *testing.T) {
	record := lifecycleRecord(t)
	version, _ := secrets.NewVersion("state-visible-v7")
	store := &visibleLifecycleStore{record: lifecycleStateRecord(t, record.State, version), putErr: visibleCommitError{}}
	cat := &currentLifecycleCatalog{}
	value, _ := secrets.New([]byte("opaque"))
	err := (credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}).Create(context.Background(), record, value)
	if !errors.Is(err, credentials.ErrStateDurabilityUnknown) {
		t.Fatalf("Create() = %v, want state durability warning", err)
	}
	if !cat.created || store.deleteCalls != 0 {
		t.Fatalf("visible Put outcome created=%v deleteCalls=%d, want published without rollback", cat.created, store.deleteCalls)
	}
	if store.putVersion != version {
		t.Fatalf("visible Put version = %v, want exact returned %v", store.putVersion, version)
	}
}

func TestStatePublisherDoesNotRollbackAfterVisibleCatalogPublication(t *testing.T) {
	record := lifecycleRecord(t)
	version, _ := secrets.NewVersion("state-visible-catalog")
	store := &visibleLifecycleStore{record: lifecycleStateRecord(t, record.State, version)}
	cat := &currentLifecycleCatalog{createErr: credentials.NewCatalogDurabilityUnknownError(record.Reference)}
	value, _ := secrets.New([]byte("opaque"))
	err := (credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}).Create(context.Background(), record, value)
	if !errors.Is(err, credentials.ErrCatalogDurabilityUnknown) {
		t.Fatalf("Create() = %v, want catalog durability warning", err)
	}
	if store.deleteCalls != 0 {
		t.Fatalf("visible catalog publication rolled back state with %d delete calls", store.deleteCalls)
	}
}

func TestStatePublisherPreservesCatalogCancellationAndDeadlineKinds(t *testing.T) {
	record := lifecycleRecord(t)
	version, _ := secrets.NewVersion("state-canceled-v1")
	store := &lifecycleStore{version: version}
	value, _ := secrets.New([]byte("opaque"))
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (credentials.StatePublisher{Catalog: &lifecycleCatalog{}, Store: store, Namespace: lifecycleNamespace(t)}).Create(canceled, record, value); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled Create() = %v, want cancellation kind", err)
	}
	deadline, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()
	if err := (credentials.StatePublisher{Catalog: &lifecycleCatalog{}, Store: store, Namespace: lifecycleNamespace(t)}).Create(deadline, record, value); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("deadline Create() = %v, want deadline kind", err)
	}
	cat := &lifecycleCatalog{createErr: context.DeadlineExceeded}
	if err := (credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}).Create(context.Background(), record, value); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("catalog deadline Create() = %v, want deadline kind", err)
	}
}

func TestStatePublisherDeleteLoadsCurrentCatalogRecordBeforeResolvingState(t *testing.T) {
	current := lifecycleRecord(t)
	current.State, _ = secrets.ParseReference("local://credentials/current")
	stale := current
	stale.State, _ = secrets.ParseReference("local://unrelated/stale")
	version, _ := secrets.NewVersion("current-v9")
	store := &visibleLifecycleStore{record: lifecycleStateRecord(t, current.State, version)}
	cat := &currentLifecycleCatalog{record: current}
	if err := (credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}).Delete(context.Background(), stale); err != nil {
		t.Fatal(err)
	}
	if store.resolvedRef != current.State || store.deleteRef != current.State || store.deleteVersion != version {
		t.Fatalf("Delete() used stale state: resolved=%v deleted=%v version=%v", store.resolvedRef, store.deleteRef, store.deleteVersion)
	}
	if cat.deletedRef != current.Reference {
		t.Fatalf("Delete() catalog ref = %v, want %v", cat.deletedRef, current.Reference)
	}
}

func TestStatePublisherDeleteContinuesAfterVisibleCatalogAndStateDeletion(t *testing.T) {
	current := lifecycleRecord(t)
	version, _ := secrets.NewVersion("delete-visible-v4")
	store := &visibleLifecycleStore{record: lifecycleStateRecord(t, current.State, version), deleteErr: visibleCommitError{}}
	cat := &currentLifecycleCatalog{record: current, deleteErr: credentials.NewCatalogDurabilityUnknownError(current.Reference)}
	err := (credentials.StatePublisher{Catalog: cat, Store: store, Namespace: lifecycleNamespace(t)}).Delete(context.Background(), current)
	if !errors.Is(err, credentials.ErrCatalogDurabilityUnknown) || !errors.Is(err, credentials.ErrStateDurabilityUnknown) {
		t.Fatalf("Delete() = %v, want separately reportable catalog/state durability warnings", err)
	}
	var stateDeleteErr *credentials.StateDeletionError
	if errors.As(err, &stateDeleteErr) {
		t.Fatalf("Delete() = %v, visible state delete was misclassified as failed", err)
	}
	if store.deleteCalls != 1 || store.deleteVersion != version {
		t.Fatalf("visible state delete calls=%d version=%v, want one exact CAS delete", store.deleteCalls, store.deleteVersion)
	}
}

func TestLifecycleErrorsDoNotExportArbitraryCauseOrLeakFormatting(t *testing.T) {
	for _, typ := range []reflect.Type{reflect.TypeOf(credentials.StatePublicationError{}), reflect.TypeOf(credentials.StateDeletionError{})} {
		if field, ok := typ.FieldByName("Cause"); ok && field.PkgPath == "" {
			t.Fatalf("%v exports arbitrary Cause field", typ)
		}
	}
	ref, _ := secrets.ParseReference("local://credentials/safe-error")
	err := &credentials.StateDeletionError{Credential: lifecycleRecord(t).Reference, State: ref}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%q"} {
		got := fmt.Sprintf(format, err)
		if strings.Contains(got, "top-secret") {
			t.Fatalf("format %q leaked unsafe cause: %q", format, got)
		}
	}
	var output strings.Builder
	slog.New(slog.NewTextHandler(&output, nil)).Error("state error", "error", err)
	if strings.Contains(output.String(), "top-secret") {
		t.Fatalf("slog leaked unsafe cause: %q", output.String())
	}
}

func lifecycleRecord(t *testing.T) credentials.Record {
	t.Helper()
	ref, _ := credentials.ParseReference("credential://openai/lifecycle")
	state, _ := secrets.ParseReference("local://credentials/lifecycle")
	descriptor, _ := credentials.NewDescriptor("openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "")
	record, err := credentials.NewRecord(ref, descriptor, state, time.Unix(1, 0).UTC(), time.Unix(2, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func lifecycleNamespace(t *testing.T) secrets.Namespace {
	t.Helper()
	ns, err := secrets.ParseNamespace("local://credentials")
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

type lifecycleCatalog struct {
	createErr                       error
	store                           *lifecycleStore
	record                          credentials.Record
	calls                           []string
	catalogDeletedBeforeStateDelete bool
}

func (c *lifecycleCatalog) Get(context.Context, credentials.Reference) (credentials.Record, error) {
	if !c.record.Reference.IsZero() {
		return c.record, nil
	}
	return credentials.Record{}, credentials.ErrCatalogNotFound
}
func (*lifecycleCatalog) List(context.Context) ([]credentials.Record, error) { return nil, nil }
func (c *lifecycleCatalog) Create(context.Context, credentials.Record) error {
	c.calls = append(c.calls, "create:catalog")
	return c.createErr
}
func (c *lifecycleCatalog) Delete(context.Context, credentials.Reference) error {
	c.calls = append(c.calls, "delete:catalog")
	c.catalogDeletedBeforeStateDelete = true
	return nil
}

type lifecycleStore struct {
	version       secrets.Version
	deleteVersion secrets.Version
	deleteErr     error
	calls         []string
}

type visibleCommitError struct{}

func (visibleCommitError) Error() string { return "visible commit" }
func (visibleCommitError) Visible() bool { return true }

type visibleLifecycleStore struct {
	record        secrets.Record
	putErr        error
	deleteErr     error
	putVersion    secrets.Version
	resolvedRef   secrets.Reference
	deleteRef     secrets.Reference
	deleteVersion secrets.Version
	deleteCalls   int
}

func (s *visibleLifecycleStore) Resolve(_ context.Context, ref secrets.Reference) (secrets.Record, error) {
	s.resolvedRef = ref
	return s.record, nil
}
func (s *visibleLifecycleStore) Put(_ context.Context, ref secrets.Reference, _ secrets.Secret, _ secrets.PutOptions) (secrets.Record, error) {
	s.putVersion = s.record.Version
	s.record.Reference = ref
	return s.record, s.putErr
}
func (s *visibleLifecycleStore) Delete(_ context.Context, ref secrets.Reference, options secrets.DeleteOptions) (secrets.DeleteResult, error) {
	s.deleteCalls++
	s.deleteRef = ref
	s.deleteVersion = options.ExpectedVersion
	result, err := secrets.NewDeleteResult(ref, secrets.DeleteStatusDeleted, s.record.Version)
	if err != nil {
		return secrets.DeleteResult{}, err
	}
	return result, s.deleteErr
}
func (*visibleLifecycleStore) SupportsCreateOnly() bool     { return true }
func (*visibleLifecycleStore) SupportsCompareAndSwap() bool { return true }

type currentLifecycleCatalog struct {
	record     credentials.Record
	createErr  error
	deleteErr  error
	created    bool
	deletedRef credentials.Reference
}

func (c *currentLifecycleCatalog) Get(context.Context, credentials.Reference) (credentials.Record, error) {
	if c.record.Reference.IsZero() {
		return credentials.Record{}, credentials.ErrCatalogNotFound
	}
	return c.record, nil
}
func (*currentLifecycleCatalog) List(context.Context) ([]credentials.Record, error) { return nil, nil }
func (c *currentLifecycleCatalog) Create(context.Context, credentials.Record) error {
	c.created = true
	return c.createErr
}
func (c *currentLifecycleCatalog) Delete(_ context.Context, ref credentials.Reference) error {
	c.deletedRef = ref
	return c.deleteErr
}

func lifecycleStateRecord(t *testing.T, ref secrets.Reference, version secrets.Version) secrets.Record {
	t.Helper()
	value, err := secrets.New([]byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	return secrets.Record{Reference: ref, Value: value, Version: version}
}

func (s *lifecycleStore) Resolve(context.Context, secrets.Reference) (secrets.Record, error) {
	s.calls = append(s.calls, "resolve")
	value, _ := secrets.New([]byte("opaque"))
	ref, _ := secrets.ParseReference("local://credentials/lifecycle")
	return secrets.Record{Reference: ref, Value: value, Version: s.version}, nil
}
func (s *lifecycleStore) Put(context.Context, secrets.Reference, secrets.Secret, secrets.PutOptions) (secrets.Record, error) {
	s.calls = append(s.calls, "put:create-only")
	ref, _ := secrets.ParseReference("local://credentials/lifecycle")
	value, _ := secrets.New([]byte("opaque"))
	return secrets.Record{Reference: ref, Value: value, Version: s.version}, nil
}
func (s *lifecycleStore) Delete(_ context.Context, _ secrets.Reference, options secrets.DeleteOptions) (secrets.DeleteResult, error) {
	s.calls = append(s.calls, "delete:cas")
	s.deleteVersion = options.ExpectedVersion
	if s.deleteErr != nil {
		return secrets.DeleteResult{}, s.deleteErr
	}
	return secrets.NewDeleteResult(mustLifecycleStateRef(), secrets.DeleteStatusDeleted, s.version)
}
func (*lifecycleStore) SupportsCreateOnly() bool     { return true }
func (*lifecycleStore) SupportsCompareAndSwap() bool { return true }

func mustLifecycleStateRef() secrets.Reference {
	ref, _ := secrets.ParseReference("local://credentials/lifecycle")
	return ref
}
