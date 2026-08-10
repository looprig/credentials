package refresh

import (
	"context"
	"errors"
	"reflect"
	"sync"

	"github.com/looprig/credentials"
)

// RefreshCoordinator is re-exported for provider packages that only import
// the refresh package.
type RefreshCoordinator = credentials.RefreshCoordinator

// Coordinator is the concise name used by provider adapters.
type Coordinator = credentials.RefreshCoordinator

// LockFilename is the owner-only lock entry used by FileCoordinator.
const LockFilename = ".credential-refresh.lock"

// ProcessCoordinator provides keyed in-process single exclusion. It is useful
// for tests and process-local state; callers using host/shared state should
// use NewFileCoordinator or inject an equivalent distributed implementation.
type ProcessCoordinator struct {
	mu     sync.Mutex
	closed bool
	locks  map[string]chan struct{}
}

// NewProcessCoordinator constructs a process-local coordinator.
func NewProcessCoordinator() *ProcessCoordinator {
	return &ProcessCoordinator{locks: make(map[string]chan struct{})}
}

// NewInProcessCoordinator is a descriptive constructor alias.
func NewInProcessCoordinator() *ProcessCoordinator { return NewProcessCoordinator() }

func (c *ProcessCoordinator) Scope() credentials.SharingScope {
	if c == nil {
		return 0
	}
	return credentials.SharingProcess
}

func (c *ProcessCoordinator) WithLock(ctx context.Context, ref credentials.Reference, fn func(context.Context) error) error {
	if ctx == nil {
		return credentials.NewCanceledError(context.Canceled)
	}
	if err := ctx.Err(); err != nil {
		return credentials.NewCanceledError(err)
	}
	if !ref.Valid() || fn == nil || c == nil {
		return ErrInvalidOptions
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return credentials.ErrSourceClosed
	}
	if c.locks == nil {
		c.locks = make(map[string]chan struct{})
	}
	key := ref.String()
	lock := c.locks[key]
	if lock == nil {
		lock = make(chan struct{}, 1)
		c.locks[key] = lock
	}
	c.mu.Unlock()
	select {
	case lock <- struct{}{}:
		defer func() { <-lock }()
	case <-ctx.Done():
		return credentials.NewCanceledError(ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		return credentials.NewCanceledError(err)
	}
	return fn(ctx)
}

// Close prevents new lock acquisitions. Existing callbacks are not canceled;
// source-owned refresh contexts provide their own bounded lifetime.
func (c *ProcessCoordinator) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

// FileCoordinator is a host-visible coordinator backed by an owner-only lock
// file. The platform implementation owns descriptor and no-follow details.
type FileCoordinator struct {
	platform filePlatform
	scope    credentials.SharingScope
	mu       sync.RWMutex
	closed   bool
	active   sync.WaitGroup
	local    chan struct{}
}

type filePlatform interface {
	lock(context.Context) (func(), error)
	close() error
}

// NewFileCoordinator opens a host-visible lock rooted at root. The root is
// explicit and is never inferred from the environment or user home.
func NewFileCoordinator(root string) (*FileCoordinator, error) {
	platform, err := openFilePlatform(root)
	if err != nil {
		return nil, err
	}
	return &FileCoordinator{platform: platform, scope: credentials.SharingHost, local: make(chan struct{}, 1)}, nil
}

// NewLocalCoordinator is an alias for NewFileCoordinator.
func NewLocalCoordinator(root string) (*FileCoordinator, error) { return NewFileCoordinator(root) }

func (c *FileCoordinator) Scope() credentials.SharingScope {
	if c == nil {
		return 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.scope
}

func (c *FileCoordinator) WithLock(ctx context.Context, ref credentials.Reference, fn func(context.Context) error) error {
	if ctx == nil {
		return credentials.NewCanceledError(context.Canceled)
	}
	if err := ctx.Err(); err != nil {
		return credentials.NewCanceledError(err)
	}
	if c == nil || !ref.Valid() || fn == nil {
		return ErrInvalidOptions
	}
	c.mu.RLock()
	closed, platform := c.closed, c.platform
	if !closed && platform != nil {
		c.active.Add(1)
	}
	c.mu.RUnlock()
	if closed || platform == nil {
		return credentials.ErrSourceClosed
	}
	defer c.active.Done()
	select {
	case c.local <- struct{}{}:
		defer func() { <-c.local }()
	case <-ctx.Done():
		return credentials.NewCanceledError(ctx.Err())
	}
	unlock, err := platform.lock(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return credentials.NewCanceledError(err)
		}
		return ErrCoordinator
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return credentials.NewCanceledError(err)
	}
	return fn(ctx)
}

func (c *FileCoordinator) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	platform := c.platform
	c.platform = nil
	c.mu.Unlock()
	c.active.Wait()
	if platform == nil {
		return nil
	}
	return platform.close()
}

// NewCoordinator is a convenience constructor. With no argument it returns
// a process coordinator; with a string argument it opens a host lock. A
// credentials.SharingScope argument selects the process implementation (the
// scope is retained for validation by callers but cannot provide host safety).
func NewCoordinator(args ...any) (credentials.RefreshCoordinator, error) {
	if len(args) == 0 {
		return NewProcessCoordinator(), nil
	}
	if len(args) != 1 {
		return nil, ErrInvalidOptions
	}
	switch value := args[0].(type) {
	case string:
		return NewFileCoordinator(value)
	case credentials.SharingScope:
		if value != credentials.SharingProcess {
			return nil, ErrCoordinator
		}
		return NewProcessCoordinator(), nil
	case *ProcessCoordinator:
		if value == nil {
			return nil, ErrInvalidOptions
		}
		return value, nil
	case *FileCoordinator:
		if value == nil {
			return nil, ErrInvalidOptions
		}
		return value, nil
	default:
		if reflect.TypeOf(value) == nil {
			return nil, ErrInvalidOptions
		}
		return nil, ErrInvalidOptions
	}
}
