package catalog_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/looprig/credentials"
	"github.com/looprig/credentials/catalog"
	"github.com/looprig/secrets"
)

func TestLocalCatalogRejectsDuplicateUnknownAndTrailingJSON(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	l, err := catalog.New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	valid := `{"schema":1,"records":[]}`
	for name, raw := range map[string]string{
		"unknown":   `{"schema":2,"records":[]}`,
		"duplicate": `{"schema":1,"records":[],"records":[]}`,
		"trailing":  valid + `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(l.Path(), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := l.List(context.Background()); err == nil || !errors.Is(err, credentials.ErrCatalogCorrupt) {
				t.Fatalf("List() = %v, want corrupt", err)
			}
		})
	}
}

func TestLocalCatalogUsesOwnerOnlyFilesAndAtomicDurabilityResult(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	var syncCalls int
	failSync := false
	l, err := catalog.NewWithOptions(root, catalog.Options{Hooks: catalog.Hooks{SyncDir: func() error {
		syncCalls++
		if !failSync {
			return nil
		}
		return errors.New("injected")
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := rootInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("root permissions = %o, want 700", got)
	}
	lockInfo, err := os.Stat(filepath.Join(root, catalog.LockFilename))
	if err != nil {
		t.Fatal(err)
	}
	if got := lockInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("lock permissions = %o, want 600", got)
	}
	if _, err := l.List(context.Background()); err != nil {
		// A newly created catalog is initialized before New returns.
		t.Fatalf("empty List() = %v", err)
	}
	failSync = true
	record := localRecord(t, "credential://openai/durable")
	if err := l.Create(context.Background(), record); err == nil || !errors.Is(err, credentials.ErrCatalogDurabilityUnknown) {
		t.Fatalf("Create() = %v, want visible durability unknown", err)
	}
	if syncCalls == 0 {
		t.Fatal("SyncDir hook was not invoked")
	}
	got, err := l.Get(context.Background(), record.Reference)
	if err != nil || got.Reference != record.Reference {
		t.Fatalf("visible Get() = %#v, %v", got, err)
	}
}

func TestLocalCatalogRejectsRootAndLockReplacement(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "catalog")
	l, err := catalog.New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	record := localRecord(t, "credential://openai/replacement")
	if err := os.Rename(root, filepath.Join(parent, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := l.Create(context.Background(), record); err == nil || !errors.Is(err, credentials.ErrCatalogCorrupt) {
		t.Fatalf("renamed/recreated root Create() = %v, want corrupt", err)
	}
	if _, err := os.Stat(filepath.Join(root, catalog.Filename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replacement root received catalog: %v", err)
	}
	// Replacing the lock path must fail closed even though the held descriptor
	// still points at the original root.
	oldLock := filepath.Join(filepath.Join(parent, "old"), catalog.LockFilename)
	if err := os.Remove(oldLock); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(parent, "outside"), oldLock); err != nil {
		t.Fatal(err)
	}
	if _, err := l.List(context.Background()); err == nil || !errors.Is(err, credentials.ErrCatalogCorrupt) {
		t.Fatalf("lock replacement List() = %v, want corrupt", err)
	}
}

func TestLocalCatalogRejectsExternallyTruncatedCatalogOnReopen(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	l, err := catalog.New(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(root, catalog.Filename), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := l.List(context.Background()); err == nil || !errors.Is(err, credentials.ErrCatalogCorrupt) {
		t.Fatalf("List after external truncate = %v, want corrupt", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := catalog.New(root)
	if reopened != nil {
		_ = reopened.Close()
		t.Fatal("reopened externally truncated catalog")
	}
	if err == nil || !errors.Is(err, credentials.ErrCatalogCorrupt) {
		t.Fatalf("reopen truncated catalog = %v, want corrupt", err)
	}
}

func TestLocalCatalogSerializesConcurrentFirstOpenInitialization(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	entered := make(chan struct{})
	release := make(chan struct{})
	type openResult struct {
		catalog *catalog.Local
		err     error
	}
	firstDone := make(chan openResult, 1)
	go func() {
		first, err := catalog.NewWithOptions(root, catalog.Options{Hooks: catalog.Hooks{BeforeInitialize: func() error {
			close(entered)
			<-release
			return nil
		}}})
		firstDone <- openResult{catalog: first, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first opener did not reach initialization window")
	}

	secondDone := make(chan openResult, 1)
	go func() {
		second, err := catalog.New(root)
		secondDone <- openResult{catalog: second, err: err}
	}()
	select {
	case result := <-secondDone:
		close(release)
		first := <-firstDone
		if first.catalog != nil {
			_ = first.catalog.Close()
		}
		if result.catalog != nil {
			_ = result.catalog.Close()
		}
		t.Fatalf("second opener returned during first initialization: %v", result.err)
	case <-time.After(250 * time.Millisecond):
	}

	close(release)
	first := <-firstDone
	if first.err != nil || first.catalog == nil {
		t.Fatalf("first opener = (%#v, %v), want success", first.catalog, first.err)
	}
	defer first.catalog.Close()
	second := <-secondDone
	if second.err != nil || second.catalog == nil {
		t.Fatalf("second opener = (%#v, %v), want success", second.catalog, second.err)
	}
	defer second.catalog.Close()
}

func TestLocalCatalogCrossProcessLockHonorsCancellation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	entered := make(chan struct{})
	release := make(chan struct{})
	first, err := catalog.NewWithOptions(root, catalog.Options{Hooks: catalog.Hooks{BeforeRename: func() error {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		return nil
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := catalog.New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	firstRecord := localRecord(t, "credential://openai/lock-first")
	done := make(chan error, 1)
	go func() { done <- first.Create(context.Background(), firstRecord) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first mutation did not reach lock hook")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	secondRecord := localRecord(t, "credential://openai/lock-second")
	if err := second.Create(ctx, secondRecord); err == nil || !errors.Is(err, credentials.ErrCatalogCanceled) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Fatalf("lock-wait Create() = %v, want canceled", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first Create() = %v", err)
	}
}

func TestLocalCatalogReadDoesNotDeadlockBehindCloseWriter(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	entered := make(chan struct{})
	release := make(chan struct{})
	closeHooksDone := make(chan struct{})
	probeReady := make(chan struct{})
	var readyCalls atomic.Int32
	var closeCalls atomic.Int32
	var probeOnce sync.Once
	l, err := catalog.NewWithOptions(root, catalog.Options{Hooks: catalog.Hooks{
		BeforeReady: func() error {
			if readyCalls.Add(1) == 1 {
				close(entered)
				<-release
				return nil
			}
			probeOnce.Do(func() { close(probeReady) })
			return nil
		},
		BeforeClose: func() error {
			if closeCalls.Add(1) == 8 {
				close(closeHooksDone)
			}
			return nil
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	readDone := make(chan error, 1)
	go func() {
		_, err := l.List(context.Background())
		readDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("catalog read did not reach ready hook")
	}

	for i := 0; i < 8; i++ {
		go func() { _ = l.Close() }()
	}
	select {
	case <-closeHooksDone:
	case <-time.After(time.Second):
		t.Fatal("Close writers did not reach lock boundary")
	}
	for i := 0; i < 1000; i++ {
		runtime.Gosched()
	}
	probeDone := make(chan error, 1)
	go func() {
		_, err := l.List(context.Background())
		probeDone <- err
	}()
	select {
	case <-probeReady:
		t.Fatal("probe reader acquired lock while Close writers were pending")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)

	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("List() = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("catalog read remained blocked behind Close writer")
	}
	select {
	case <-probeDone:
	case <-time.After(time.Second):
		t.Fatal("probe read remained blocked after Close writers drained")
	}
}

func TestLocalCatalogCancellationBeforeMutationLeavesNoRecord(t *testing.T) {
	l, err := catalog.New(filepath.Join(t.TempDir(), "catalog"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	record := localRecord(t, "credential://openai/canceled")
	if err := l.Create(ctx, record); err == nil || !errors.Is(err, credentials.ErrCatalogCanceled) {
		t.Fatalf("canceled Create() = %v, want canceled", err)
	}
	if _, err := l.Get(context.Background(), record.Reference); err == nil {
		t.Fatal("canceled Create() published a record")
	}
}

func localRecord(t *testing.T, raw string) credentials.Record {
	t.Helper()
	ref, err := credentials.ParseReference(raw)
	if err != nil {
		t.Fatal(err)
	}
	state, err := secrets.ParseReference("local://credentials/" + ref.Name())
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := credentials.NewDescriptor("openai", "responses", credentials.SchemeAPIKey, credentials.UsageMeteredAPI, "issuer", "audience", "label")
	if err != nil {
		t.Fatal(err)
	}
	record, err := credentials.NewRecord(ref, descriptor, state, time.Unix(1, 0).UTC(), time.Unix(2, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	return record
}
