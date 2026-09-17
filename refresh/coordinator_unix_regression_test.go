//go:build darwin || linux

package refresh

import (
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUnixIdentityPreservesNativeStatFields(t *testing.T) {
	stat := &unix.Stat_t{Dev: 42, Ino: 99}
	got := unixIdentity(stat)
	if !reflect.DeepEqual(got.dev, stat.Dev) {
		t.Fatalf("identity device = %#v (%T), want native %#v (%T)", got.dev, got.dev, stat.Dev, stat.Dev)
	}
	if !reflect.DeepEqual(got.ino, stat.Ino) {
		t.Fatalf("identity inode = %#v (%T), want native %#v (%T)", got.ino, got.ino, stat.Ino, stat.Ino)
	}
}
