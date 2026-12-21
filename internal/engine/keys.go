package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/josh/restic-api/api/backend"
	"github.com/josh/restic-api/api/repository"
	"github.com/josh/restic-api/api/repository/crypto"
	"github.com/josh/restic-api/api/restic"
)

// ageKey is a restic key file with the age fields this program adds.
type ageKey struct {
	Created  time.Time `json:"created"`
	Username string    `json:"username"`
	Hostname string    `json:"hostname"`

	KDF  string `json:"kdf"`
	N    int    `json:"N"`
	R    int    `json:"r"`
	P    int    `json:"p"`
	Salt []byte `json:"salt"`
	Data []byte `json:"data"`

	AgePubkey string `json:"age-pubkey"`
	AgeData   []byte `json:"age-data"`
}

func (k ageKey) isIncomplete() bool {
	return len(k.AgeData) == 0 || len(k.Data) < crypto.CiphertextLength(0)
}

// Recipient is an age public key and the labels of its key. Its JSON form is
// one entry of a recipients file.
type Recipient struct {
	ID     restic.ID
	Pubkey string `json:"pubkey"`
	Host   string `json:"host"`
	User   string `json:"user"`
}

// KeyInfo describes one key file.
type KeyInfo struct {
	ID      restic.ID
	Pubkey  string
	User    string
	Host    string
	Created time.Time
	Current bool
}

type preparedAgeKey struct {
	id       restic.ID
	raw      []byte
	password string
	created  time.Time
}

func compareID(a, b restic.ID) int {
	return bytes.Compare(a[:], b[:])
}

// calibrateParams picks the scrypt cost once per process, as restic does.
var calibrateParams = sync.OnceValues(func() (crypto.Params, error) {
	return crypto.Calibrate(500*time.Millisecond, 60)
})

func prepareAgeKey(recipient, host, user string, master crypto.Key, encrypted EncryptedPassword) (preparedAgeKey, error) {
	params, err := calibrateParams()
	if err != nil {
		return preparedAgeKey{}, fmt.Errorf("failed to calibrate crypto parameters: %w", err)
	}

	newkey := &ageKey{
		Created: time.Now(),
		KDF:     "scrypt",
		N:       params.N,
		R:       params.R,
		P:       params.P,
	}

	newkey.Hostname = host
	if newkey.Hostname == "" {
		return preparedAgeKey{}, errors.New("hostname is empty")
	}

	newkey.Username = user
	if newkey.Username == "" {
		return preparedAgeKey{}, errors.New("username is empty")
	}

	newkey.Salt, err = crypto.NewSalt()
	if err != nil {
		return preparedAgeKey{}, fmt.Errorf("failed to generate new salt: %w", err)
	}

	newkey.AgePubkey = recipient
	newkey.AgeData = encrypted.Data

	userKey, err := crypto.KDF(params, newkey.Salt, encrypted.Password)
	if err != nil {
		return preparedAgeKey{}, fmt.Errorf("failed to generate key from password: %w", err)
	}

	buf, err := json.Marshal(&master)
	if err != nil {
		return preparedAgeKey{}, fmt.Errorf("failed to marshal repository key: %w", err)
	}

	nonce := crypto.NewRandomNonce()
	ciphertext := make([]byte, 0, crypto.CiphertextLength(len(buf)))
	ciphertext = append(ciphertext, nonce...)
	ciphertext = userKey.Seal(ciphertext, nonce, buf, nil)
	newkey.Data = ciphertext

	buf, err = json.Marshal(newkey)
	if err != nil {
		return preparedAgeKey{}, fmt.Errorf("failed to marshal new key: %w", err)
	}

	return preparedAgeKey{
		id:       restic.Hash(buf),
		raw:      buf,
		password: encrypted.Password,
		created:  newkey.Created,
	}, nil
}

func savePreparedAgeKey(ctx context.Context, repo *repository.Repository, be backend.Backend, key preparedAgeKey, adoptExisting, dryRun bool) (bool, error) {
	if dryRun {
		return false, nil
	}

	h := backend.Handle{Type: backend.KeyFile, Name: key.id.String()}

	if adoptExisting {
		// Probe with Stat rather than Load: the retry backend treats a missing
		// file as permanent for Stat only, so a Load here would retry and log
		// on the common path where the key does not exist yet.
		_, err := be.Stat(ctx, h)
		switch {
		case err == nil:
			adopted, err := adoptExistingAgeKey(ctx, repo, be, key)
			if err != nil || adopted {
				return false, err
			}
		case be.IsNotExist(err):
		default:
			return false, fmt.Errorf("failed to check key before saving: %w", err)
		}
	}

	if err := be.Save(ctx, h, backend.NewByteReader(key.raw, be.Hasher())); err != nil {
		cleanupErr := cleanupUnverifiedKey(ctx, repo, be, key.id)
		if cleanupErr != nil {
			return false, fmt.Errorf("failed to save key to backend: %w; failed to remove it: %w", err, cleanupErr)
		}
		return false, fmt.Errorf("failed to save key to backend: %w", err)
	}

	return true, nil
}

// adoptExistingAgeKey inspects a key file that already carries the expected ID.
// It reports whether that file can be kept as-is; a corrupt file is removed so
// the caller can write it again.
func adoptExistingAgeKey(ctx context.Context, repo *repository.Repository, be backend.Backend, key preparedAgeKey) (bool, error) {
	saved, err := repo.LoadRaw(ctx, restic.KeyFile, key.id)
	switch {
	case err == nil:
		if !bytes.Equal(saved, key.raw) {
			return false, errors.New("existing key differs from expected content")
		}
		return true, nil
	case errors.Is(err, restic.ErrInvalidData):
		if err := repository.RemoveKey(ctx, repo, key.id); err != nil && !be.IsNotExist(err) {
			return false, fmt.Errorf("failed to remove corrupt key: %w", err)
		}
		return false, nil
	case be.IsNotExist(err):
		return false, nil
	default:
		return false, fmt.Errorf("failed to check key before saving: %w", err)
	}
}

func buildAndSaveAgeKey(ctx context.Context, recipient, host, user string, encrypted EncryptedPassword, repo *repository.Repository, be backend.Backend) (preparedAgeKey, error) {
	if repo.Key() == nil {
		return preparedAgeKey{}, errors.New("repo master key not loaded")
	}

	key, err := prepareAgeKey(recipient, host, user, *repo.Key(), encrypted)
	if err != nil {
		return preparedAgeKey{}, err
	}

	if _, err := savePreparedAgeKey(ctx, repo, be, key, false, false); err != nil {
		return preparedAgeKey{}, err
	}

	if err := verifyNewAgeKey(ctx, repo, be, key.id, key.password, *repo.Key()); err != nil {
		return preparedAgeKey{}, err
	}

	return key, nil
}

func rewriteAgeKeyFields(data []byte, updates map[string]any) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, fmt.Errorf("failed to parse age key: %w", err)
	}
	if fields == nil {
		return nil, errors.New("failed to parse age key: expected JSON object")
	}

	for name, value := range updates {
		raw, err := json.Marshal(value)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal %s: %w", name, err)
		}
		fields[name] = raw
	}

	updated, err := json.Marshal(fields)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal updated age key: %w", err)
	}

	return updated, nil
}

func rewriteAgeKeyMetadata(data []byte, host, user string) ([]byte, error) {
	return rewriteAgeKeyFields(data, map[string]any{"hostname": host, "username": user})
}

func verifyKeyAccess(ctx context.Context, be backend.Backend, id restic.ID, password string, expectedMaster crypto.Key) (*repository.Repository, error) {
	probe, err := repository.New(be, repository.Options{})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize verification repository: %w", err)
	}

	if err := probe.SearchKey(ctx, password, 1, id.String()); err != nil {
		return nil, fmt.Errorf("failed to open key: %w", err)
	}
	if probe.KeyID() != id {
		return nil, fmt.Errorf("opened key %s instead of expected key %s", probe.KeyID().String(), id.String())
	}
	if probe.Key() == nil || *probe.Key() != expectedMaster {
		return nil, errors.New("key decrypts to a different repository master key")
	}

	return probe, nil
}

// verifyNewAgeKey proves a freshly written key really opens the repository and
// removes it if it does not, mirroring restic's switchToNewKeyAndRemoveIfBroken.
// Only the scrypt half is checkable here: whether the recipient can decrypt the
// age payload cannot be known without their identity.
func verifyNewAgeKey(ctx context.Context, repo *repository.Repository, be backend.Backend, id restic.ID, password string, expectedMaster crypto.Key) error {
	if _, err := verifyKeyAccess(ctx, be, id, password, expectedMaster); err != nil {
		if cleanupErr := cleanupUnverifiedKey(ctx, repo, be, id); cleanupErr != nil {
			return fmt.Errorf("failed to verify new key %s: %w; failed to remove it: %w", id.Str(), err, cleanupErr)
		}
		return fmt.Errorf("failed to verify new key %s: %w", id.Str(), err)
	}
	return nil
}

func cleanupUnverifiedKey(ctx context.Context, repo *repository.Repository, be backend.Backend, id restic.ID) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()

	if err := repository.RemoveKey(cleanupCtx, repo, id); err != nil && !be.IsNotExist(err) {
		return err
	}
	return nil
}

// ListKeys lists every key file, age key or not, in the order the backend
// lists them. A key file that cannot be read is logged and left out. With
// lock, it holds restic's non-exclusive lock so a concurrent writer cannot
// remove a key midway through the listing; without, a read-only repository
// can be listed.
func (r *Repo) ListKeys(ctx context.Context, lock bool) ([]KeyInfo, error) {
	if lock {
		unlock, lockedCtx, err := repository.LockRepo(ctx, r.repo, false, r.opts.RetryLock, r.opts.lockRetryLog, r.opts.backendErrorLog)
		if err != nil {
			return nil, fmt.Errorf("failed to lock repository: %w", err)
		}
		defer unlock()
		ctx = lockedCtx
	}

	var keys []KeyInfo
	currentKeyID := r.repo.KeyID()

	err := r.repo.List(ctx, restic.KeyFile, func(id restic.ID, size int64) error {
		data, err := r.repo.LoadRaw(ctx, restic.KeyFile, id)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.opts.logf(LevelWarn, "LoadKey() failed: %v", err)
			return nil
		}

		k := &ageKey{}
		err = json.Unmarshal(data, k)
		if err != nil {
			r.opts.logf(LevelWarn, "LoadKey() failed: %v", err)
			return nil
		}

		keys = append(keys, KeyInfo{
			ID:      id,
			Pubkey:  k.AgePubkey,
			User:    k.Username,
			Host:    k.Hostname,
			Created: k.Created,
			Current: id == currentKeyID,
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list repository files: %w", err)
	}

	return keys, nil
}

// AddKey writes a key for recipient, whose host and user must be set. The
// repository must already be open with a key.
func (r *Repo) AddKey(ctx context.Context, age Age, recipient Recipient, dryRun bool) (restic.ID, error) {
	if r.repo.Key() == nil {
		return restic.ID{}, errors.New("repo master key not loaded")
	}

	if recipient.Host == "" {
		return restic.ID{}, errors.New("hostname is empty")
	}
	if recipient.User == "" {
		return restic.ID{}, errors.New("username is empty")
	}

	expectedMaster := *r.repo.Key()
	originalKeyID := r.repo.KeyID()
	encrypted, err := EncryptPassword(ctx, age, recipient.Pubkey)
	if err != nil {
		return restic.ID{}, err
	}
	key, err := prepareAgeKey(recipient.Pubkey, recipient.Host, recipient.User, expectedMaster, encrypted)
	if err != nil {
		return restic.ID{}, err
	}

	if !dryRun {
		unlock, lockedCtx, err := repository.LockRepo(ctx, r.repo, false, r.opts.RetryLock, r.opts.lockRetryLog, r.opts.backendErrorLog)
		if err != nil {
			return restic.ID{}, fmt.Errorf("failed to lock repository: %w", err)
		}
		defer unlock()
		ctx = lockedCtx

		if _, err := verifyKeyAccess(ctx, r.be, originalKeyID, r.password, expectedMaster); err != nil {
			return restic.ID{}, fmt.Errorf("failed to verify repository key after acquiring lock: %w", err)
		}
	}

	if _, err := savePreparedAgeKey(ctx, r.repo, r.be, key, false, dryRun); err != nil {
		return restic.ID{}, err
	}

	if dryRun {
		r.opts.logf(LevelInfo, "[DRY RUN] Add key %s for %s@%s", DisplayPubkey(recipient.Pubkey), recipient.User, recipient.Host)
		return key.id, nil
	}

	if err := verifyNewAgeKey(ctx, r.repo, r.be, key.id, key.password, expectedMaster); err != nil {
		return restic.ID{}, err
	}

	r.opts.logf(LevelInfo, "Add key %s for %s@%s", DisplayPubkey(recipient.Pubkey), recipient.User, recipient.Host)
	return key.id, nil
}

// State is what Inspect found at a location.
type State struct {
	Exists  bool
	AgeKeys []Recipient
}

// Inspect reports whether a repository exists at o.Repo and, with
// loadAgeKeys, which age keys it holds, without needing any key to open it.
func Inspect(ctx context.Context, o *Options, loadAgeKeys bool) (State, error) {
	be, err := createOrOpenBackend(ctx, o, false)
	if err != nil {
		if errors.Is(err, ErrNoRepository) {
			return State{}, nil
		}
		return State{}, err
	}
	defer func() {
		_ = be.Close()
	}()

	_, err = be.Stat(ctx, backend.Handle{Type: backend.ConfigFile})
	if err != nil {
		if be.IsNotExist(err) {
			return State{}, nil
		}
		return State{}, fmt.Errorf("unable to open config file: %w", err)
	}
	if !loadAgeKeys {
		return State{Exists: true}, nil
	}

	repo, err := repository.New(be, repository.Options{})
	if err != nil {
		return State{}, fmt.Errorf("failed to initialize repository: %w", err)
	}

	var ageKeys []Recipient
	err = repo.List(ctx, restic.KeyFile, func(id restic.ID, size int64) error {
		data, err := repo.LoadRaw(ctx, restic.KeyFile, id)
		if err != nil {
			if errors.Is(err, restic.ErrInvalidData) {
				return nil
			}
			return fmt.Errorf("failed to load key %s: %w", id.Str(), err)
		}

		var key ageKey
		if err := json.Unmarshal(data, &key); err != nil {
			return fmt.Errorf("failed to parse key %s: %w", id.Str(), err)
		}
		if key.AgePubkey == "" {
			return nil
		}
		if key.isIncomplete() {
			return fmt.Errorf("age key %s is incomplete", id.Str())
		}

		ageKeys = append(ageKeys, Recipient{
			ID:     id,
			Pubkey: key.AgePubkey,
			Host:   key.Hostname,
			User:   key.Username,
		})
		return nil
	})
	if err != nil {
		return State{}, fmt.Errorf("failed to inspect repository keys: %w", err)
	}

	slices.SortFunc(ageKeys, func(a, b Recipient) int {
		return compareID(a.ID, b.ID)
	})
	return State{Exists: true, AgeKeys: ageKeys}, nil
}
