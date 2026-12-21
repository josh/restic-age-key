package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/josh/restic-api/api/errors"
	"github.com/josh/restic-api/api/repository"
	"github.com/josh/restic-api/api/repository/crypto"
	"github.com/josh/restic-api/api/restic"
)

// OpenKey loads the repository's master key with password, trying at most 20
// keys and keyHint first, as restic does. A non-zero identityKeyID is the key
// whose age data the password came from, and only that key is tried.
func (r *Repo) OpenKey(ctx context.Context, password, keyHint string, identityKeyID restic.ID) error {
	maxKeys := 20
	if identityKeyID != (restic.ID{}) {
		if r.repo.KeyID() == identityKeyID {
			r.password = password
			return nil
		}
		maxKeys = 1
		keyHint = identityKeyID.String()
	}

	if err := r.repo.SearchKey(ctx, password, maxKeys, keyHint); err != nil {
		return fmt.Errorf("failed to verify repository key: %w", err)
	}
	if identityKeyID != (restic.ID{}) && r.repo.KeyID() != identityKeyID {
		return fmt.Errorf("opened key %s instead of decrypted key %s", r.repo.KeyID().String(), identityKeyID.String())
	}

	r.password = password
	return nil
}

type identityKeyCandidate struct {
	id      restic.ID
	pubkey  string
	ageData []byte
	data    []byte
}

func openIdentityKeyError(id restic.ID, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, crypto.ErrUnauthenticated):
		return fmt.Errorf("decrypted password does not open key %s: %w", id.Str(), err)
	default:
		return fmt.Errorf("failed to verify key %s: %w", id.Str(), err)
	}
}

// openKey checks that password decrypts key id to a valid master key. It
// mirrors restic's unexported repository.openKey.
func openKey(ctx context.Context, repo *repository.Repository, id restic.ID, password string) error {
	k, err := repository.LoadKey(ctx, repo, id)
	if err != nil {
		return err
	}
	if k.KDF != "scrypt" {
		return errors.New("only supported KDF is scrypt()")
	}
	if len(k.Data) < crypto.CiphertextLength(0) {
		return errors.New("invalid key file, data too short")
	}

	userKey, err := crypto.KDF(crypto.Params{N: k.N, R: k.R, P: k.P}, k.Salt, password)
	if err != nil {
		return errors.Wrap(err, "crypto.KDF")
	}

	nonce, ciphertext := k.Data[:userKey.NonceSize()], k.Data[userKey.NonceSize():]
	buf, err := userKey.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return err
	}

	var master crypto.Key
	if err := json.Unmarshal(buf, &master); err != nil {
		return errors.Wrap(err, "Unmarshal")
	}
	if !master.Valid() {
		return errors.New("Invalid key for repository")
	}
	return nil
}

// verifyIdentityKey checks that password opens key id and that the key belongs
// to this repository. A repository whose config cannot be read is left
// unverified so that restic reports the damaged config itself instead of this
// surfacing as a password failure.
func verifyIdentityKey(ctx context.Context, repo *repository.Repository, id restic.ID, password string, keysComplete bool) error {
	config, err := repo.LoadRaw(ctx, restic.ConfigFile, restic.ID{})
	if err != nil || len(config) < crypto.CiphertextLength(0) {
		openErr := openKey(ctx, repo, id, password)
		return openIdentityKeyError(id, openErr)
	}

	// SearchKey scans other key files when the hinted key fails to open.
	// Opening the hinted key first keeps that scan from running.
	if !keysComplete {
		if openErr := openKey(ctx, repo, id, password); openErr != nil {
			return openIdentityKeyError(id, openErr)
		}
	}

	searchErr := repo.SearchKey(ctx, password, 1, id.String())
	if errors.Is(searchErr, crypto.ErrUnauthenticated) {
		return fmt.Errorf("key %s does not open this repository: %w", id.Str(), searchErr)
	}
	if searchErr != nil {
		openErr := openKey(ctx, repo, id, password)
		return openIdentityKeyError(id, openErr)
	}
	if openedID := repo.KeyID(); openedID != id {
		return fmt.Errorf("opened key %s instead of decrypted key %s", openedID.Str(), id.Str())
	}
	return nil
}

// matchesKeyHint reports whether id is the key named by keyHint, which restic
// matches as an ID prefix.
func matchesKeyHint(keyHint string, id restic.ID) bool {
	return keyHint != "" && strings.HasPrefix(id.String(), keyHint)
}

// IdentityPassword finds an age key that age can decrypt and returns its
// password and ID, having checked the password opens that key. Keys for
// preferred public keys are tried first, then the one keyHint names.
func (r *Repo) IdentityPassword(ctx context.Context, age Age, preferred map[string]Recipient, keyHint string) (string, restic.ID, error) {
	repo := r.repo

	var candidates []identityKeyCandidate
	var keyErr error
	keysComplete := true

	listErr := repo.List(ctx, restic.KeyFile, func(id restic.ID, size int64) error {
		data, err := repo.LoadRaw(ctx, restic.KeyFile, id)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if keyErr == nil {
				keyErr = err
			}
			keysComplete = false
			return nil
		}

		var key ageKey
		if err := json.Unmarshal(data, &key); err != nil {
			keysComplete = false
			return nil
		}
		if len(key.Data) < crypto.CiphertextLength(0) {
			keysComplete = false
		}
		if key.AgePubkey == "" {
			return nil
		}

		candidates = append(candidates, identityKeyCandidate{
			id:      id,
			pubkey:  key.AgePubkey,
			ageData: key.AgeData,
			data:    key.Data,
		})
		return nil
	})
	if listErr != nil {
		return "", restic.ID{}, listErr
	}

	sort.Slice(candidates, func(i, j int) bool {
		_, iPreferred := preferred[candidates[i].pubkey]
		_, jPreferred := preferred[candidates[j].pubkey]
		if iPreferred != jPreferred {
			return iPreferred
		}
		iHinted := matchesKeyHint(keyHint, candidates[i].id)
		jHinted := matchesKeyHint(keyHint, candidates[j].id)
		if iHinted != jHinted {
			return iHinted
		}
		return candidates[i].id.String() < candidates[j].id.String()
	})

	var verifyErr error
	for _, candidate := range candidates {
		if len(candidate.ageData) == 0 {
			if keyErr == nil {
				keyErr = fmt.Errorf("age key %s is incomplete", candidate.id.Str())
			}
			continue
		}
		password, err := decryptPassword(ctx, age, candidate.ageData)
		if err == nil {
			if len(candidate.data) < crypto.CiphertextLength(0) {
				if verifyErr == nil {
					verifyErr = fmt.Errorf("age key %s is incomplete", candidate.id.Str())
				}
				continue
			}
			openErr := verifyIdentityKey(ctx, repo, candidate.id, password, keysComplete)
			if openErr == nil {
				return password, candidate.id, nil
			}
			if ctx.Err() != nil {
				return "", restic.ID{}, fmt.Errorf("failed to verify key %s: %w", candidate.id.Str(), openErr)
			}
			if verifyErr == nil {
				verifyErr = openErr
			}
			continue
		}
		// A cancelled or expired context will fail every remaining candidate,
		// so report it instead of aggregating it behind an earlier failure.
		if ctx.Err() != nil {
			return "", restic.ID{}, err
		}
		if errors.Is(err, ErrNoIdentityMatch) {
			continue
		}
		if keyErr == nil {
			keyErr = err
		}
	}

	if verifyErr != nil {
		return "", restic.ID{}, verifyErr
	}
	if keyErr != nil {
		return "", restic.ID{}, keyErr
	}

	return "", restic.ID{}, errors.New("no password found")
}
