package resticagekey

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/josh/restic-age-key/internal/backends"
	"github.com/josh/restic-age-key/internal/engine"
	"github.com/josh/restic-api/api/backend"
	"github.com/josh/restic-api/api/backend/location"
	"github.com/restic/chunker"
)

// Repository names a restic repository and how to open it. It holds no
// connection: each method opens the repository, does its work and closes it.
// A Repository may be shared between goroutines, as long as its Age and
// Logger may be too. Fields may be added in later releases, so build it with
// field names.
type Repository struct {
	// Location is the repository in restic's own syntax, such as
	// "rest:https://host/repo", "s3:https://host/bucket/prefix" or a local
	// path. Its backend has to be linked in by importing the matching
	// package under backend/.
	Location string

	// Age encrypts the password of every key written and decrypts the
	// password of the key the repository is opened with. Required.
	Age Age

	// RetryLock is how long to keep trying while another process holds a
	// conflicting lock. Zero fails on the first conflict.
	RetryLock time.Duration

	// Logger receives progress and retry messages. Nil discards them. The
	// messages are for people; their text is not part of the API.
	Logger *slog.Logger
}

// Recipient is an age public key and the labels restic shows for its key.
// Its JSON form is one entry of the recipients file the command line reads.
type Recipient struct {
	PublicKey string `json:"pubkey"`
	User      string `json:"user"`
	Host      string `json:"host"`
}

// Key is one key file in a repository.
type Key struct {
	// ID is the full key ID, 64 hex characters.
	ID string
	// PublicKey is the age recipient the key's password is encrypted to,
	// empty for a key that is not an age key.
	PublicKey string
	User      string
	Host      string
	Created   time.Time
	// Current is set on the key this call opened the repository with. Init
	// opens nothing, so it never sets it.
	Current bool
}

// Changes is what SetRecipients wrote.
type Changes struct {
	Added   []Key
	Removed []Key
}

// InitOptions are the choices made once, when a repository is created.
type InitOptions struct {
	// ChunkerPolynomial fixes the chunker polynomial, written in hex as the
	// command line's --chunker-polynomial takes it, so that repositories
	// copied into one another deduplicate. Empty picks a random one.
	ChunkerPolynomial string
}

// Init creates the repository with one key per recipient and returns those
// keys in the order of recipients. It fails if a repository already exists at
// the location. The recipients are checked as SetRecipients checks them: each
// needs a public key, a user and a host, the list may not be empty, and a
// recipient listed twice gets one key, so fewer keys than recipients may come
// back. The Age only has to encrypt: Init decrypts nothing.
func (r *Repository) Init(ctx context.Context, recipients []Recipient, opts InitOptions) ([]Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keys, err := r.init(ctx, recipients, opts)
	return keys, contextError(ctx, err)
}

func (r *Repository) init(ctx context.Context, recipients []Recipient, opts InitOptions) ([]Key, error) {
	if r.Age == nil {
		return nil, errors.New("repository has no Age")
	}
	desired, err := checkRecipients(recipients)
	if err != nil {
		return nil, err
	}

	// Parse the location before encrypting anything, so a missing backend
	// fails without calling the Age once per recipient.
	if _, err := location.Parse(backends.Registry(), r.Location); err != nil {
		return nil, err
	}

	var pol *chunker.Pol
	if opts.ChunkerPolynomial != "" {
		pol, err = engine.ParsePolynomial(opts.ChunkerPolynomial)
	} else {
		pol, err = engine.RandomPolynomial()
	}
	if err != nil {
		return nil, err
	}

	encrypted := make(map[string]engine.EncryptedPassword, len(desired))
	for _, recipient := range desired {
		password, err := engine.EncryptPassword(ctx, r.Age, recipient.Pubkey)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt key for recipient %s: %w", engine.DisplayPubkey(recipient.Pubkey), err)
		}
		encrypted[recipient.Pubkey] = password
	}

	_, keys, err := engine.CreateRepository(ctx, r.options(), desired, encrypted, pol, true)
	if err != nil {
		return nil, err
	}
	return publicKeys(keys), nil
}

// SetRecipients makes the repository's age keys match recipients, as the
// command line's set does:
//
//   - Every recipient needs a public key, a user and a host. The same public
//     key listed twice with the same labels counts once; with different
//     labels it is an error before anything is written. An empty list is an
//     error.
//   - A recipient with no key gets one. An age key whose public key is not
//     listed is removed. A key whose user or host differs is rewritten,
//     which gives it a new ID, so it shows as one Added and one Removed.
//   - Keys that are not age keys, such as plain restic passwords, are never
//     touched.
//   - The repository is opened with a listed recipient's key when the Age
//     can decrypt one, and otherwise with any key it can decrypt.
//   - The key the repository was opened with is never removed, except to
//     rewrite its labels. If the list would remove it, everything else is
//     still added and removed, that key stays, and SetRecipients returns an
//     error.
//   - It takes restic's exclusive lock, waiting up to RetryLock.
//
// The Changes say what was written even when the error is not nil. A second
// call with the same list after a success writes nothing. When nothing exists
// at the location yet, the error matches ErrNoRepository.
func (r *Repository) SetRecipients(ctx context.Context, recipients []Recipient) (Changes, error) {
	if err := ctx.Err(); err != nil {
		return Changes{}, err
	}
	changes, err := r.setRecipients(ctx, recipients)
	return changes, contextError(ctx, err)
}

func (r *Repository) setRecipients(ctx context.Context, recipients []Recipient) (Changes, error) {
	if r.Age == nil {
		return Changes{}, errors.New("repository has no Age")
	}
	desired, err := checkRecipients(recipients)
	if err != nil {
		return Changes{}, err
	}

	repo, err := r.open(ctx, desired)
	if err != nil {
		return Changes{}, err
	}
	defer func() {
		_ = repo.Close()
	}()

	result, err := repo.SetRecipients(ctx, r.Age, desired, engine.Recipient{}, false, false)
	// The engine logs why a set failed and returns only "failed to set
	// keys", which is all the command line prints. A caller may log nothing,
	// so put the reasons in the error itself.
	var setErr *engine.SetError
	if errors.As(err, &setErr) {
		err = fmt.Errorf("failed to set keys: %w", errors.Join(setErr.Reasons...))
	}
	return Changes{Added: publicKeys(result.Added), Removed: publicKeys(result.Removed)}, err
}

// Keys lists every key in the repository, age key or not. It opens the
// repository with a key the Age can decrypt and holds restic's non-exclusive
// lock while it lists. A key file that cannot be read is logged and left out.
// When nothing exists at the location yet, the error matches
// ErrNoRepository.
func (r *Repository) Keys(ctx context.Context) ([]Key, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keys, err := r.keys(ctx)
	return keys, contextError(ctx, err)
}

func (r *Repository) keys(ctx context.Context) ([]Key, error) {
	if r.Age == nil {
		return nil, errors.New("repository has no Age")
	}

	repo, err := r.open(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = repo.Close()
	}()

	keys, err := repo.ListKeys(ctx, true)
	if err != nil {
		return nil, err
	}
	return publicKeys(keys), nil
}

// open opens the repository with the first key the Age can decrypt, trying
// keys for preferred recipients first.
func (r *Repository) open(ctx context.Context, preferred []engine.Recipient) (*engine.Repo, error) {
	repo, err := engine.Open(ctx, r.options())
	if err != nil {
		return nil, err
	}

	byPubkey := make(map[string]engine.Recipient, len(preferred))
	for _, recipient := range preferred {
		byPubkey[recipient.Pubkey] = recipient
	}

	password, keyID, err := repo.IdentityPassword(ctx, r.Age, byPubkey, "")
	if err == nil {
		err = repo.OpenKey(ctx, password, "", keyID)
	}
	if err != nil {
		_ = repo.Close()
		return nil, fmt.Errorf("failed to open a key with the age identity: %w", err)
	}
	return repo, nil
}

func (r *Repository) options() *engine.Options {
	return &engine.Options{
		Repo:      r.Location,
		Backends:  backends.Registry(),
		Transport: backend.TransportOptions{StuckRequestTimeout: 5 * time.Minute},
		RetryLock: r.RetryLock,
		Log:       r.log,
	}
}

func (r *Repository) log(level engine.Level, msg string) {
	switch {
	case r.Logger == nil:
	case level == engine.LevelWarn:
		r.Logger.Warn(msg)
	default:
		r.Logger.Info(msg)
	}
}

// checkRecipients requires every field and drops repeated entries.
func checkRecipients(recipients []Recipient) ([]engine.Recipient, error) {
	if len(recipients) == 0 {
		return nil, errors.New("no recipients")
	}

	out := make([]engine.Recipient, 0, len(recipients))
	for _, recipient := range recipients {
		switch {
		case recipient.PublicKey == "":
			return nil, errors.New("recipient public key is empty")
		case recipient.User == "":
			return nil, fmt.Errorf("recipient %s has no user", engine.DisplayPubkey(recipient.PublicKey))
		case recipient.Host == "":
			return nil, fmt.Errorf("recipient %s has no host", engine.DisplayPubkey(recipient.PublicKey))
		}
		out = append(out, engine.Recipient{Pubkey: recipient.PublicKey, User: recipient.User, Host: recipient.Host})
	}

	unique, _, err := engine.PrepareRecipients(out)
	return unique, err
}

func publicKeys(keys []engine.KeyInfo) []Key {
	if keys == nil {
		return nil
	}
	out := make([]Key, 0, len(keys))
	for _, key := range keys {
		out = append(out, Key{
			ID:        key.ID.String(),
			PublicKey: key.Pubkey,
			User:      key.User,
			Host:      key.Host,
			Created:   key.Created,
			Current:   key.Current,
		})
	}
	return out
}

// contextError makes an error from a cancelled or expired operation match
// the context's error, whatever restic wrapped it in. Only the context's
// error is kept for errors.Is: an operation cut short has not found out
// whether a repository exists, so it must not match ErrNoRepository.
func contextError(ctx context.Context, err error) error {
	ctxErr := ctx.Err()
	if err == nil || ctxErr == nil {
		return err
	}
	if errors.Is(err, ctxErr) && !errors.Is(err, ErrNoRepository) {
		return err
	}
	return fmt.Errorf("%w: %v", ctxErr, err)
}
