//go:build darwin || linux

package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/looprig/credentials"
)

func TestUnixReadRejectsOpenedDescriptorReplacement(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	l, err := New(root)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	u, ok := l.impl.(*unixPlatform)
	if !ok {
		t.Fatal("local catalog did not use unix platform")
	}

	u.beforeReadOpen = func() error {
		backup := filepath.Join(root, "catalog.backup")
		if err := os.Rename(filepath.Join(root, Filename), backup); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(root, Filename), []byte(`{"schema":1,"records":[]}`), 0o600)
	}
	defer func() { u.beforeReadOpen = nil }()

	if _, err := u.read(Filename); err == nil || !errors.Is(err, errInsecure) {
		t.Fatalf("replacement read error = %v, want insecure identity mismatch", err)
	}
}

func TestUnixExistingZeroLengthFileCannotBeInitialized(t *testing.T) {
	root := filepath.Join(t.TempDir(), "catalog")
	impl, err := openPlatform(root)
	if err != nil {
		t.Fatal(err)
	}
	defer impl.close()
	file, err := os.OpenFile(filepath.Join(root, Filename), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := New(root); err == nil || !errors.Is(err, credentials.ErrCatalogCorrupt) {
		t.Fatalf("existing zero-length open = %v, want corruption", err)
	}
}
