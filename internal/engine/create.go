package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/josh/restic-api/api/backend"
	"github.com/josh/restic-api/api/errors"
	"github.com/josh/restic-api/api/repository"
	"github.com/josh/restic-api/api/restic"
	"github.com/restic/chunker"
)

// ParsePolynomial reads a chunker polynomial written in hex, with or without
// 0x. An empty string is no polynomial and no error.
func ParsePolynomial(hexStr string) (*chunker.Pol, error) {
	if hexStr == "" {
		return nil, nil
	}

	digits, ok := strings.CutPrefix(hexStr, "0x")
	if !ok {
		digits, _ = strings.CutPrefix(hexStr, "0X")
	}
	val, err := strconv.ParseUint(digits, 16, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid chunker polynomial: %w", err)
	}

	pol := chunker.Pol(val)
	if pol.Deg() != 53 || !pol.Irreducible() {
		return nil, fmt.Errorf("invalid chunker polynomial: %s is not an irreducible polynomial of degree 53", hexStr)
	}
	return &pol, nil
}

// RandomPolynomial picks a chunker polynomial the way restic init does.
func RandomPolynomial() (*chunker.Pol, error) {
	randomPol, err := chunker.RandomPolynomial()
	if err != nil {
		return nil, fmt.Errorf("failed to generate random polynomial: %w", err)
	}
	return &randomPol, nil
}

// CreateRepository creates a repository at o.Repo whose only keys are age
// keys for recipients, each with its host and user set and its password in
// encrypted, keyed by public key. With namedErrors, a failure to write a key
// names its recipient. It returns the repository ID and the keys in the
// order of recipients.
func CreateRepository(ctx context.Context, o *Options, recipients []Recipient, encrypted map[string]EncryptedPassword, pol *chunker.Pol, namedErrors bool) (restic.ID, []KeyInfo, error) {
	keyError := func(pubkey string, err error) error {
		if namedErrors {
			return fmt.Errorf("failed to create age key for %s: %w", DisplayPubkey(pubkey), err)
		}
		return fmt.Errorf("failed to create age key: %w", err)
	}

	if len(recipients) == 0 {
		return restic.ID{}, nil, errors.New("no recipients")
	}
	first := recipients[0]
	if first.Host == "" {
		return restic.ID{}, nil, errors.New("hostname is empty")
	}
	if first.User == "" {
		return restic.ID{}, nil, errors.New("username is empty")
	}
	firstEncrypted, ok := encrypted[first.Pubkey]
	if !ok {
		return restic.ID{}, nil, fmt.Errorf("no validated age encryption for recipient %s", DisplayPubkey(first.Pubkey))
	}

	repo, be, repoID, err := initializeRepository(ctx, o, firstEncrypted.Password, pol)
	if err != nil {
		return restic.ID{}, nil, err
	}
	defer func() {
		_ = be.Close()
	}()

	if err := repo.SearchKey(ctx, firstEncrypted.Password, 1, ""); err != nil {
		return restic.ID{}, nil, fmt.Errorf("failed to load master key: %w", err)
	}

	initialKeyID := repo.KeyID()
	initialData, err := repo.LoadRaw(ctx, restic.KeyFile, initialKeyID)
	if err != nil {
		return restic.ID{}, nil, keyError(first.Pubkey, err)
	}
	firstData, err := rewriteAgeKeyFields(initialData, map[string]any{
		"hostname":   first.Host,
		"username":   first.User,
		"age-pubkey": first.Pubkey,
		"age-data":   firstEncrypted.Data,
	})
	if err != nil {
		return restic.ID{}, nil, keyError(first.Pubkey, err)
	}
	var firstFields ageKey
	if err := json.Unmarshal(firstData, &firstFields); err != nil {
		return restic.ID{}, nil, keyError(first.Pubkey, err)
	}
	firstKey := preparedAgeKey{id: restic.Hash(firstData), raw: firstData, password: firstEncrypted.Password, created: firstFields.Created}
	if _, err := savePreparedAgeKey(ctx, repo, be, firstKey, false, false); err != nil {
		return restic.ID{}, nil, keyError(first.Pubkey, err)
	}
	if err := verifyNewAgeKey(ctx, repo, be, firstKey.id, firstKey.password, *repo.Key()); err != nil {
		return restic.ID{}, nil, keyError(first.Pubkey, err)
	}

	keys := []KeyInfo{{ID: firstKey.id, Pubkey: first.Pubkey, User: first.User, Host: first.Host, Created: firstKey.created}}

	for _, recipient := range recipients[1:] {
		enc, ok := encrypted[recipient.Pubkey]
		if !ok {
			return restic.ID{}, nil, fmt.Errorf("no validated age encryption for recipient %s", DisplayPubkey(recipient.Pubkey))
		}
		key, err := buildAndSaveAgeKey(ctx, recipient.Pubkey, recipient.Host, recipient.User, enc, repo, be)
		if err != nil {
			return restic.ID{}, nil, keyError(recipient.Pubkey, err)
		}
		keys = append(keys, KeyInfo{ID: key.id, Pubkey: recipient.Pubkey, User: recipient.User, Host: recipient.Host, Created: key.created})
	}

	if err := be.Remove(ctx, backend.Handle{Type: backend.KeyFile, Name: initialKeyID.String()}); err != nil {
		return restic.ID{}, nil, fmt.Errorf("failed to remove temporary password key: %w", err)
	}

	return repoID, keys, nil
}

func initializeRepository(ctx context.Context, o *Options, password string, pol *chunker.Pol) (*repository.Repository, backend.Backend, restic.ID, error) {
	be, err := createOrOpenBackend(ctx, o, true)
	if err != nil {
		return nil, nil, restic.ID{}, err
	}

	repo, err := repository.New(be, repository.Options{})
	if err != nil {
		_ = be.Close()
		return nil, nil, restic.ID{}, fmt.Errorf("failed to initialize repository: %w", err)
	}

	err = repo.Init(ctx, 2, password, pol)
	if err != nil {
		_ = be.Close()
		return nil, nil, restic.ID{}, fmt.Errorf("failed to initialize repository: %w", err)
	}

	id, err := restic.ParseID(repo.Config().ID)
	if err != nil {
		_ = be.Close()
		return nil, nil, restic.ID{}, fmt.Errorf("failed to parse repository ID: %w", err)
	}

	return repo, be, id, nil
}
