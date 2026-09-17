//go:build darwin || linux

package refresh

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const coordinatorLockName = LockFilename

type unixFilePlatform struct {
	rootPath string
	rootFD   int
	lockFD   int
	rootID   fileIdentity
	lockID   fileIdentity
}

type fileIdentity struct {
	// Keep native Stat_t field types. Darwin's dev_t is signed int32 while
	// Linux uses an unsigned type; these values are only compared within this
	// process and are all scalar, comparable stat fields.
	dev any
	ino any
}

func openFilePlatform(root string) (filePlatform, error) {
	clean := filepath.Clean(root)
	if root == "" || !filepath.IsAbs(root) || clean != root || clean == "/" {
		return nil, ErrInvalidOptions
	}
	walkRoot := rootWalkPath(clean)
	rootFD, err := openDirectoryNoFollow(walkRoot)
	if err != nil {
		return nil, ErrCoordinator
	}
	rootStat := &unix.Stat_t{}
	if err := unix.Fstat(rootFD, rootStat); err != nil || !ownerOnlyDirectory(uint32(rootStat.Mode)) {
		_ = unix.Close(rootFD)
		return nil, ErrCoordinator
	}
	lockFD, err := unix.Openat(rootFD, coordinatorLockName, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		_ = unix.Close(rootFD)
		return nil, ErrCoordinator
	}
	lockStat := &unix.Stat_t{}
	if err := unix.Fstat(lockFD, lockStat); err != nil || !ownerOnlyRegular(uint32(lockStat.Mode)) || lockStat.Size != 0 {
		_ = unix.Close(lockFD)
		_ = unix.Close(rootFD)
		return nil, ErrCoordinator
	}
	return &unixFilePlatform{rootPath: walkRoot, rootFD: rootFD, lockFD: lockFD, rootID: unixIdentity(rootStat), lockID: unixIdentity(lockStat)}, nil
}

func rootWalkPath(root string) string {
	if runtime.GOOS == "darwin" && (root == "/var" || strings.HasPrefix(root, "/var/")) {
		return "/private" + root
	}
	return root
}

func openDirectoryNoFollow(root string) (int, error) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(strings.TrimPrefix(root, "/"), "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(fd)
			return -1, errors.New("invalid path")
		}
		next, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if openErr != nil {
			_ = unix.Close(fd)
			return -1, openErr
		}
		_ = unix.Close(fd)
		fd = next
	}
	return fd, nil
}

func (u *unixFilePlatform) lock(ctx context.Context) (func(), error) {
	if err := u.validate(); err != nil {
		return nil, err
	}
	for {
		err := unix.Flock(u.lockFD, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			if validateErr := u.validate(); validateErr != nil {
				_ = unix.Flock(u.lockFD, unix.LOCK_UN)
				return nil, validateErr
			}
			return func() { _ = unix.Flock(u.lockFD, unix.LOCK_UN) }, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			return nil, err
		}
		if ctx == nil {
			return nil, context.Canceled
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (u *unixFilePlatform) validate() error {
	if u == nil || u.rootFD < 0 || u.lockFD < 0 {
		return ErrCoordinator
	}
	rootStat := &unix.Stat_t{}
	if err := unix.Fstat(u.rootFD, rootStat); err != nil || !ownerOnlyDirectory(uint32(rootStat.Mode)) || unixIdentity(rootStat) != u.rootID {
		return ErrCoordinator
	}
	pathFD, err := openDirectoryNoFollow(u.rootPath)
	if err != nil {
		return ErrCoordinator
	}
	pathStat := &unix.Stat_t{}
	statErr := unix.Fstat(pathFD, pathStat)
	_ = unix.Close(pathFD)
	if statErr != nil || !ownerOnlyDirectory(uint32(pathStat.Mode)) || unixIdentity(pathStat) != u.rootID {
		return ErrCoordinator
	}
	lockStat := &unix.Stat_t{}
	if err := unix.Fstatat(u.rootFD, coordinatorLockName, lockStat, unix.AT_SYMLINK_NOFOLLOW); err != nil || !ownerOnlyRegular(uint32(lockStat.Mode)) || lockStat.Size != 0 || unixIdentity(lockStat) != u.lockID {
		return ErrCoordinator
	}
	return nil
}

func (u *unixFilePlatform) close() error {
	if u == nil {
		return nil
	}
	var first error
	if u.lockFD >= 0 {
		if err := unix.Close(u.lockFD); err != nil {
			first = err
		}
		u.lockFD = -1
	}
	if u.rootFD >= 0 {
		if err := unix.Close(u.rootFD); err != nil && first == nil {
			first = err
		}
		u.rootFD = -1
	}
	return first
}

func unixIdentity(stat *unix.Stat_t) fileIdentity {
	return fileIdentity{dev: stat.Dev, ino: stat.Ino}
}

func ownerOnlyDirectory(mode uint32) bool {
	return mode&uint32(unix.S_IFMT) == uint32(unix.S_IFDIR) && mode&0o077 == 0
}

func ownerOnlyRegular(mode uint32) bool {
	return mode&uint32(unix.S_IFMT) == uint32(unix.S_IFREG) && mode&0o077 == 0
}
