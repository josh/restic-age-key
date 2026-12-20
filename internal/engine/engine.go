package engine

import (
	"context"
	"fmt"
	"time"

	"github.com/josh/restic-api/api/backend"
	"github.com/josh/restic-api/api/backend/limiter"
	"github.com/josh/restic-api/api/backend/location"
	"github.com/josh/restic-api/api/backend/logger"
	"github.com/josh/restic-api/api/backend/retry"
	"github.com/josh/restic-api/api/backend/sema"
	"github.com/josh/restic-api/api/errors"
	"github.com/josh/restic-api/api/options"
	"github.com/josh/restic-api/api/repository"
)

// Options says where a repository is and how to reach it.
type Options struct {
	Repo      string
	Backends  *location.Registry
	Extended  options.Options
	Transport backend.TransportOptions
	Limits    limiter.Limits
	RetryLock time.Duration

	// Log receives one line per call, without a trailing newline: progress at
	// LevelInfo, problems worth reporting at LevelWarn. Nil discards both.
	Log func(Level, string)
}

// Level is how much a log line matters.
type Level int

const (
	// LevelInfo is progress, such as a key being added.
	LevelInfo Level = iota
	// LevelWarn is a problem worth reporting even when progress is not, such as
	// a backend retry or a key that could not be read.
	LevelWarn
)

func (o *Options) logf(level Level, format string, args ...any) {
	if o.Log != nil {
		o.Log(level, fmt.Sprintf(format, args...))
	}
}

// lockRetryLog reports why the repository is still locked while RetryLock
// waits, instead of leaving the caller staring at a silent command.
func (o *Options) lockRetryLog(msg string) {
	o.logf(LevelWarn, "%s", msg)
}

func (o *Options) backendErrorLog(msg string, args ...any) {
	o.logf(LevelWarn, msg, args...)
}

// DisplayLocation is the repository location with any password removed.
func (o *Options) DisplayLocation() string {
	return location.StripPassword(o.Backends, o.Repo)
}

// ErrNoRepository reports that nothing exists at the location yet.
var ErrNoRepository = errors.New("repository does not exist")

// noRepositoryError marks a backend's own report that the repository does
// not exist, which restic gives a different error value, as ErrNoRepository.
type noRepositoryError struct{ err error }

func (e noRepositoryError) Error() string        { return e.err.Error() }
func (e noRepositoryError) Unwrap() error        { return e.err }
func (e noRepositoryError) Is(target error) bool { return target == ErrNoRepository }

// Repo is an open repository. Most operations also need a key, loaded with
// OpenKey.
type Repo struct {
	opts     *Options
	repo     *repository.Repository
	be       backend.Backend
	password string
}

// Open opens the repository at o.Repo without loading a key.
func Open(ctx context.Context, o *Options) (*Repo, error) {
	be, err := createOrOpenBackend(ctx, o, false)
	if err != nil {
		return nil, err
	}

	r, err := repository.New(be, repository.Options{})
	if err != nil {
		_ = be.Close()
		return nil, fmt.Errorf("failed to initialize repository: %w", err)
	}

	_, err = be.Stat(ctx, backend.Handle{Type: backend.ConfigFile})
	if be.IsNotExist(err) {
		_ = be.Close()
		return nil, fmt.Errorf("%w: unable to open config file", ErrNoRepository)
	}
	if err != nil {
		_ = be.Close()
		return nil, fmt.Errorf("unable to open config file: %w", err)
	}

	return &Repo{opts: o, repo: r, be: be}, nil
}

// Close closes the backend.
func (r *Repo) Close() error {
	return r.be.Close()
}

// Password is the password of the key OpenKey loaded.
func (r *Repo) Password() string {
	return r.password
}

func createOrOpenBackend(ctx context.Context, o *Options, create bool) (backend.Backend, error) {
	loc, err := location.Parse(o.Backends, o.Repo)
	if err != nil {
		return nil, fmt.Errorf("failed to parse repository location: %w", err)
	}

	cfg := loc.Config
	if envCfg, ok := cfg.(backend.ApplyEnvironmenter); ok {
		envCfg.ApplyEnvironment("")
	}

	if err := o.Extended.Extract(loc.Scheme).Apply(loc.Scheme, cfg); err != nil {
		return nil, fmt.Errorf("failed to apply extended options: %w", err)
	}

	rt, err := backend.Transport(o.Transport)
	if err != nil {
		return nil, fmt.Errorf("failed to create backend transport: %w", err)
	}
	lim := limiter.NewStaticLimiter(o.Limits)
	rt = lim.Transport(rt)

	factory := o.Backends.Lookup(loc.Scheme)
	if factory == nil {
		return nil, fmt.Errorf("unknown repository backend: %s", loc.Scheme)
	}

	if create {
		be, err := factory.Create(ctx, cfg, rt, lim, o.backendErrorLog)
		if err != nil {
			return nil, fmt.Errorf("failed to create backend: %w", err)
		}
		return wrapBackend(o, be), nil
	}

	be, err := factory.Open(ctx, cfg, rt, lim, o.backendErrorLog)
	if err != nil {
		err = fmt.Errorf("failed to open backend: %w", err)
		if errors.Is(err, backend.ErrNoRepository) {
			return nil, noRepositoryError{err}
		}
		return nil, err
	}
	return wrapBackend(o, be), nil
}

// wrapBackend layers the connection limiting and retry behaviour that restic
// applies to every backend, so transient failures do not abort the operation.
func wrapBackend(o *Options, be backend.Backend) backend.Backend {
	be = logger.New(sema.NewBackend(be))

	report := func(msg string, err error, d time.Duration) {
		if d >= 0 {
			o.backendErrorLog("%v returned error, retrying after %v: %v", msg, d, err)
		} else {
			o.backendErrorLog("%v failed: %v", msg, err)
		}
	}
	success := func(msg string, retries int) {
		o.backendErrorLog("%v operation successful after %d retries", msg, retries)
	}

	return retry.New(be, 15*time.Minute, report, success)
}
