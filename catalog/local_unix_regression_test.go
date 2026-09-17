//go:build darwin || linux

package catalog

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/looprig/credentials"
	"golang.org/x/sys/unix"
)

func TestFileIDPreservesNativeStatFields(t *testing.T) {
	stat := &unix.Stat_t{Dev: 42, Ino: 99}
	got := fileID(stat)
	if !reflect.DeepEqual(got.dev, stat.Dev) {
		t.Fatalf("identity device = %#v (%T), want native %#v (%T)", got.dev, got.dev, stat.Dev, stat.Dev)
	}
	if !reflect.DeepEqual(got.ino, stat.Ino) {
		t.Fatalf("identity inode = %#v (%T), want native %#v (%T)", got.ino, got.ino, stat.Ino, stat.Ino)
	}
}

func TestUIDMatchesPreserves32BitPattern(t *testing.T) {
	tests := []struct {
		name       string
		statUID    uint32
		processUID int
		want       bool
	}{
		{name: "ordinary uid", statUID: 1000, processUID: 1000, want: true},
		{name: "high bit uid sign extended", statUID: 0x80000000, processUID: -2147483648, want: true},
		{name: "all bits uid sign extended", statUID: 0xffffffff, processUID: -1, want: true},
		{name: "different high bit uid", statUID: 0x80000000, processUID: -1, want: false},
		{name: "negative uid is not ordinary uid", statUID: 1000, processUID: -1, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := uidMatches(tc.statUID, tc.processUID); got != tc.want {
				t.Fatalf("uidMatches(%#x, %d) = %t, want %t", tc.statUID, tc.processUID, got, tc.want)
			}
		})
	}
}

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
