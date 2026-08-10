package credentials_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/catalog"
	"github.com/looprig/secrets"
)

func TestCatalogRoundTripOrdersByCanonicalReference(t *testing.T) {
	cat, err := catalog.New(filepath.Join(t.TempDir(), "catalog"))
	if err != nil {
		t.Fatal(err)
	}
	defer cat.Close()

	first := testCredentialRecord(t, "credential://openai/z", "local://credentials/z")
	second := testCredentialRecord(t, "credential://anthropic/a", "local://credentials/a")
	if err := cat.Create(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	if err := cat.Create(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	got, err := cat.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Reference.String() != second.Reference.String() || got[1].Reference.String() != first.Reference.String() {
		t.Fatalf("List() = %#v, want canonical order", got)
	}
	resolved, err := cat.Get(context.Background(), first.Reference)
	if err != nil {
		t.Fatal(err)
	}
	if resolved != first {
		t.Fatalf("Get() = %#v, want %#v", resolved, first)
	}
}

func TestCatalogRejectsDuplicateCreateAndUnknownRecord(t *testing.T) {
	cat, err := catalog.New(filepath.Join(t.TempDir(), "catalog"))
	if err != nil {
		t.Fatal(err)
	}
	defer cat.Close()
	record := testCredentialRecord(t, "credential://openai/personal", "local://credentials/personal")
	if err := cat.Create(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if err := cat.Create(context.Background(), record); err == nil || !errors.Is(err, credentials.ErrCatalogConflict) {
		t.Fatalf("duplicate Create() = %v, want catalog conflict", err)
	}
	if err := os.WriteFile(filepath.Join(cat.Root(), catalog.Filename), []byte(`{"schema":2,"records":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.List(context.Background()); err == nil || !errors.Is(err, credentials.ErrCatalogCorrupt) {
		t.Fatalf("unknown schema List() = %v, want catalog corrupt", err)
	}
}

func TestCatalogDeleteMakesReferenceUnavailable(t *testing.T) {
	cat, err := catalog.New(filepath.Join(t.TempDir(), "catalog"))
	if err != nil {
		t.Fatal(err)
	}
	defer cat.Close()
	record := testCredentialRecord(t, "credential://openai/personal", "local://credentials/personal")
	if err := cat.Create(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if err := cat.Delete(context.Background(), record.Reference); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.Get(context.Background(), record.Reference); err == nil || !errors.Is(err, credentials.ErrCatalogNotFound) {
		t.Fatalf("Get after Delete() = %v, want not found", err)
	}
}

func TestCatalogCancellationDoesNotPublish(t *testing.T) {
	cat, err := catalog.NewWithOptions(filepath.Join(t.TempDir(), "catalog"), catalog.Options{Hooks: catalog.Hooks{
		BeforeRename: func() error { return context.Canceled },
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer cat.Close()
	record := testCredentialRecord(t, "credential://openai/canceled", "local://credentials/canceled")
	if err := cat.Create(context.Background(), record); err == nil || !errors.Is(err, credentials.ErrCatalogCanceled) {
		t.Fatalf("canceled Create() = %v, want canceled", err)
	}
	if _, err := cat.Get(context.Background(), record.Reference); err == nil {
		t.Fatal("canceled Create() published a record")
	}
}

func TestReconcileFindingsAreStableAndNamespaceBound(t *testing.T) {
	ns, err := secrets.NewNamespace("local", "credentials")
	if err != nil {
		t.Fatal(err)
	}
	cat := &fakeCatalog{records: []credentials.Record{
		testCredentialRecord(t, "credential://openai/missing", "local://credentials/missing"),
	}}
	lister := &fakeStateLister{items: []secrets.Metadata{
		{Reference: mustSecretRef(t, "local://credentials/orphan-z"), Version: mustVersion(t, "z")},
		{Reference: mustSecretRef(t, "local://outside/ignored"), Version: mustVersion(t, "x")},
	}}
	findings, err := credentials.Reconcile(context.Background(), cat, lister, ns)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 || findings[0].Kind != credentials.FindingOrphanState || findings[1].Kind != credentials.FindingMissingState {
		t.Fatalf("findings = %#v, want stable orphan/missing", findings)
	}
	if findings[0].State.String() != "local://credentials/orphan-z" || findings[1].State.String() != "local://credentials/missing" {
		t.Fatalf("findings state refs = %#v", findings)
	}
}

func TestReconcilePreservesCancellationAndDeadlineKinds(t *testing.T) {
	ns, err := secrets.NewNamespace("local", "credentials")
	if err != nil {
		t.Fatal(err)
	}
	record := testCredentialRecord(t, "credential://openai/reconcile-canceled", "local://credentials/reconcile-canceled")
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := credentials.Reconcile(canceled, &fakeCatalog{records: []credentials.Record{record}}, &fakeStateLister{}, ns); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled Reconcile() = %v, want cancellation kind", err)
	}
	deadline, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()
	if _, err := credentials.Reconcile(deadline, &fakeCatalog{records: []credentials.Record{record}}, &fakeStateLister{}, ns); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("deadline Reconcile() = %v, want deadline kind", err)
	}
	if _, err := credentials.Reconcile(context.Background(), &fakeCatalog{records: []credentials.Record{record}}, &fakeStateLister{err: context.DeadlineExceeded}, ns); err == nil || !errors.Is(err, credentials.ErrCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("state deadline Reconcile() = %v, want deadline kind", err)
	}
}

func testCredentialRecord(t *testing.T, rawRef, rawState string) credentials.Record {
	t.Helper()
	ref, err := credentials.ParseReference(rawRef)
	if err != nil {
		t.Fatal(err)
	}
	state := mustSecretRef(t, rawState)
	descriptor, err := credentials.NewDescriptor(ref.Provider(), "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "label")
	if err != nil {
		t.Fatal(err)
	}
	record, err := credentials.NewRecord(ref, descriptor, state, time.Unix(1, 0).UTC(), time.Unix(2, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func mustSecretRef(t *testing.T, raw string) secrets.Reference {
	t.Helper()
	ref, err := secrets.ParseReference(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func mustVersion(t *testing.T, raw string) secrets.Version {
	t.Helper()
	v, err := secrets.NewVersion(raw)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type fakeCatalog struct {
	records []credentials.Record
	listErr error
}

func (f *fakeCatalog) Get(_ context.Context, ref credentials.Reference) (credentials.Record, error) {
	for _, record := range f.records {
		if record.Reference == ref {
			return record, nil
		}
	}
	return credentials.Record{}, credentials.ErrCatalogNotFound
}
func (f *fakeCatalog) List(context.Context) ([]credentials.Record, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	got := append([]credentials.Record(nil), f.records...)
	sort.Slice(got, func(i, j int) bool { return got[i].Reference.String() < got[j].Reference.String() })
	return got, nil
}
func (*fakeCatalog) Create(context.Context, credentials.Record) error    { return nil }
func (*fakeCatalog) Delete(context.Context, credentials.Reference) error { return nil }

type fakeStateLister struct {
	items []secrets.Metadata
	err   error
}

func (f *fakeStateLister) List(_ context.Context, ns secrets.Namespace, token secrets.PageToken, limit int) (secrets.Page[secrets.Metadata], error) {
	if f.err != nil {
		return secrets.Page[secrets.Metadata]{}, f.err
	}
	if !token.IsZero() {
		return secrets.Page[secrets.Metadata]{}, errors.New("unexpected continuation")
	}
	items := make([]secrets.Metadata, 0, len(f.items))
	for _, item := range f.items {
		if ns.Contains(item.Reference) {
			items = append(items, item)
		}
	}
	return secrets.NewPage(items, secrets.PageToken{})
}
