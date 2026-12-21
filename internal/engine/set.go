package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/josh/restic-api/api/backend"
	"github.com/josh/restic-api/api/repository"
	"github.com/josh/restic-api/api/repository/crypto"
	"github.com/josh/restic-api/api/restic"
)

type storedRecipient struct {
	Recipient
	created time.Time
	raw     []byte
}

type setKeySpec struct {
	pubkey string
	host   string
	user   string
}

type setKeyCreation struct {
	recipient       Recipient
	existing        storedRecipient
	prepared        preparedAgeKey
	updatesExisting bool
}

type setKeyInventory struct {
	recipients map[string][]storedRecipient
	invalid    map[restic.ID]error
}

// SetResult is what SetRecipients wrote, and with wantFinal the age keys the
// repository held afterwards.
type SetResult struct {
	Added   []KeyInfo
	Removed []KeyInfo
	Final   []Recipient
}

// PrepareRecipients drops repeated entries for a public key and returns the
// rest in order, with an index by public key. Repeats with different labels
// are an error.
func PrepareRecipients(recipients []Recipient) ([]Recipient, map[string]Recipient, error) {
	unique := make([]Recipient, 0, len(recipients))
	byPubkey := make(map[string]Recipient, len(recipients))

	for _, recipient := range recipients {
		if recipient.Pubkey == "" {
			return nil, nil, errors.New("recipient pubkey is empty")
		}

		existing, ok := byPubkey[recipient.Pubkey]
		if !ok {
			byPubkey[recipient.Pubkey] = recipient
			unique = append(unique, recipient)
			continue
		}

		if existing.Host != recipient.Host || existing.User != recipient.User {
			return nil, nil, fmt.Errorf("conflicting entries for pubkey %s", DisplayPubkey(recipient.Pubkey))
		}
	}

	return unique, byPubkey, nil
}

func saveUpdatedAgeKey(ctx context.Context, repo *repository.Repository, be backend.Backend, existing storedRecipient, recipient Recipient, dryRun bool) (preparedAgeKey, bool, error) {
	data, err := rewriteAgeKeyMetadata(existing.raw, recipient.Host, recipient.User)
	if err != nil {
		return preparedAgeKey{}, false, err
	}

	key := preparedAgeKey{id: restic.Hash(data), raw: data, created: existing.created}
	saved, err := savePreparedAgeKey(ctx, repo, be, key, true, dryRun)
	return key, saved, err
}

func verifySavedRawKey(ctx context.Context, repo *repository.Repository, id restic.ID, expected []byte) error {
	saved, err := repo.LoadRaw(ctx, restic.KeyFile, id)
	if err != nil {
		return fmt.Errorf("failed to read back key: %w", err)
	}
	if !bytes.Equal(saved, expected) {
		return errors.New("stored key differs from expected content")
	}
	return nil
}

func recipientKeySpec(recipient Recipient) setKeySpec {
	return setKeySpec{
		pubkey: recipient.Pubkey,
		host:   recipient.Host,
		user:   recipient.User,
	}
}

func resolveNewSetRecipient(recipient Recipient, defaults Recipient) (Recipient, error) {
	if recipient.Host == "" {
		recipient.Host = defaults.Host
	}
	if recipient.User == "" {
		recipient.User = defaults.User
	}
	if recipient.Host == "" {
		return Recipient{}, errors.New("hostname is empty")
	}
	if recipient.User == "" {
		return Recipient{}, errors.New("username is empty")
	}
	return recipient, nil
}

func resolveUpdatedSetRecipient(desired Recipient, existing storedRecipient) (Recipient, bool, error) {
	if desired.Host == "" {
		desired.Host = existing.Host
	}
	if desired.User == "" {
		desired.User = existing.User
	}
	if desired.Host == existing.Host && desired.User == existing.User {
		return desired, false, nil
	}
	if desired.Host == "" {
		return Recipient{}, false, errors.New("hostname is empty")
	}
	if desired.User == "" {
		return Recipient{}, false, errors.New("username is empty")
	}
	return desired, true, nil
}

func inspectSetKeys(ctx context.Context, repo *repository.Repository) (setKeyInventory, error) {
	inventory := setKeyInventory{
		recipients: make(map[string][]storedRecipient),
		invalid:    make(map[restic.ID]error),
	}

	err := repo.List(ctx, restic.KeyFile, func(id restic.ID, size int64) error {
		data, err := repo.LoadRaw(ctx, restic.KeyFile, id)
		if err != nil {
			if errors.Is(err, restic.ErrInvalidData) {
				inventory.invalid[id] = err
				return nil
			}
			return fmt.Errorf("failed to load key %s: %w", id.Str(), err)
		}

		var key ageKey
		if err := json.Unmarshal(data, &key); err != nil {
			return fmt.Errorf("failed to parse key %s: %w", id.Str(), err)
		}
		if key.AgePubkey != "" {
			if key.isIncomplete() {
				return fmt.Errorf("age key %s is incomplete", id.Str())
			}
			inventory.recipients[key.AgePubkey] = append(inventory.recipients[key.AgePubkey], storedRecipient{
				Recipient: Recipient{
					ID:     id,
					Pubkey: key.AgePubkey,
					Host:   key.Hostname,
					User:   key.Username,
				},
				created: key.Created,
				raw:     data,
			})
		}
		return nil
	})
	if err != nil {
		return setKeyInventory{}, err
	}

	for pubkey := range inventory.recipients {
		slices.SortFunc(inventory.recipients[pubkey], func(a, b storedRecipient) int {
			return compareID(a.ID, b.ID)
		})
	}
	return inventory, nil
}

func validateSetInventory(inventory setKeyInventory, recipients []Recipient, defaults Recipient, prepared map[setKeySpec]preparedAgeKey) error {
	repairIDs := make(map[restic.ID]struct{})

	for _, desired := range recipients {
		existingRecipients := inventory.recipients[desired.Pubkey]
		if len(existingRecipients) == 0 {
			recipient, err := resolveNewSetRecipient(desired, defaults)
			if err != nil {
				return err
			}
			if key, ok := prepared[recipientKeySpec(recipient)]; ok {
				repairIDs[key.id] = struct{}{}
			}
			continue
		}

		for _, existing := range existingRecipients {
			recipient, changed, err := resolveUpdatedSetRecipient(desired, existing)
			if err != nil {
				return err
			}
			if !changed {
				continue
			}
			data, err := rewriteAgeKeyMetadata(existing.raw, recipient.Host, recipient.User)
			if err != nil {
				return err
			}
			repairIDs[restic.Hash(data)] = struct{}{}
		}
	}

	for _, id := range slices.SortedFunc(maps.Keys(inventory.invalid), compareID) {
		if _, repairable := repairIDs[id]; !repairable {
			return fmt.Errorf("failed to inspect key %s: %w", id.Str(), inventory.invalid[id])
		}
	}
	return nil
}

type setPlan struct {
	toCreate            []setKeyCreation
	toRemove            []storedRecipient
	removesCurrentKey   bool
	cannotRemoveCurrent bool
}

// lockAndInspectSet acquires the exclusive lock, verifies the opening key is
// still valid, and checks whether all missing recipients already have prepared
// keys. On error or retry, the lock is released automatically.
func (r *Repo) lockAndInspectSet(ctx context.Context, setRecipients []Recipient, defaults Recipient, expectedMaster crypto.Key, originalKeyID restic.ID, prepared map[setKeySpec]preparedAgeKey) (setKeyInventory, context.Context, func(), bool, error) {
	unlock, lockedCtx, err := repository.LockRepo(ctx, r.repo, true, r.opts.RetryLock, r.opts.lockRetryLog, r.opts.backendErrorLog)
	if err != nil {
		return setKeyInventory{}, nil, nil, false, fmt.Errorf("failed to lock repository: %w", err)
	}
	keepLock := false
	defer func() {
		if !keepLock {
			unlock()
		}
	}()

	if _, err := verifyKeyAccess(lockedCtx, r.be, originalKeyID, r.password, expectedMaster); err != nil {
		return setKeyInventory{}, nil, nil, false, fmt.Errorf("failed to verify repository key after acquiring lock: %w", err)
	}

	lockedInventory, err := inspectSetKeys(lockedCtx, r.repo)
	if err != nil {
		return setKeyInventory{}, nil, nil, false, fmt.Errorf("failed to inspect repository keys: %w", err)
	}

	for _, desired := range setRecipients {
		if len(lockedInventory.recipients[desired.Pubkey]) != 0 {
			continue
		}
		recipient, err := resolveNewSetRecipient(desired, defaults)
		if err != nil {
			return setKeyInventory{}, nil, nil, false, err
		}
		if _, ok := prepared[recipientKeySpec(recipient)]; !ok {
			return setKeyInventory{}, nil, nil, true, nil
		}
	}

	if err := validateSetInventory(lockedInventory, setRecipients, defaults, prepared); err != nil {
		return setKeyInventory{}, nil, nil, false, fmt.Errorf("failed to inspect repository keys: %w", err)
	}

	keepLock = true
	return lockedInventory, lockedCtx, unlock, false, nil
}

// prepareAndLockSet encrypts any new keys before taking the exclusive lock so
// slow age plugins never stall other repository users, retrying if keys change
// while preparing.
func (r *Repo) prepareAndLockSet(ctx context.Context, age Age, setRecipients []Recipient, defaults Recipient, expectedMaster crypto.Key, originalKeyID restic.ID, dryRun bool) (setKeyInventory, map[setKeySpec]preparedAgeKey, context.Context, func(), error) {
	prepared := make(map[setKeySpec]preparedAgeKey)
	const maxPlanAttempts = 3

	for attempt := 0; ; attempt++ {
		snapshot, err := inspectSetKeys(ctx, r.repo)
		if err != nil {
			return setKeyInventory{}, nil, nil, nil, fmt.Errorf("failed to inspect repository keys: %w", err)
		}

		for _, desired := range setRecipients {
			if len(snapshot.recipients[desired.Pubkey]) != 0 {
				continue
			}

			recipient, err := resolveNewSetRecipient(desired, defaults)
			if err != nil {
				return setKeyInventory{}, nil, nil, nil, err
			}
			spec := recipientKeySpec(recipient)
			if _, ok := prepared[spec]; ok {
				continue
			}

			encrypted, err := EncryptPassword(ctx, age, recipient.Pubkey)
			if err != nil {
				return setKeyInventory{}, nil, nil, nil, fmt.Errorf("failed to add key %s: %w", DisplayPubkey(recipient.Pubkey), err)
			}
			key, err := prepareAgeKey(recipient.Pubkey, recipient.Host, recipient.User, expectedMaster, encrypted)
			if err != nil {
				return setKeyInventory{}, nil, nil, nil, fmt.Errorf("failed to add key %s: %w", DisplayPubkey(recipient.Pubkey), err)
			}
			prepared[spec] = key
		}

		if err := validateSetInventory(snapshot, setRecipients, defaults, prepared); err != nil {
			return setKeyInventory{}, nil, nil, nil, fmt.Errorf("failed to inspect repository keys: %w", err)
		}

		if dryRun {
			return snapshot, prepared, ctx, nil, nil
		}

		inventory, lockedCtx, unlock, needsRetry, err := r.lockAndInspectSet(ctx, setRecipients, defaults, expectedMaster, originalKeyID, prepared)
		if err != nil {
			return setKeyInventory{}, nil, nil, nil, err
		}
		if needsRetry {
			if attempt+1 >= maxPlanAttempts {
				return setKeyInventory{}, nil, nil, nil, errors.New("repository keys changed while preparing set; retry")
			}
			continue
		}
		return inventory, prepared, lockedCtx, unlock, nil
	}
}

func planSetChanges(repoKeys map[string][]storedRecipient, setRecipients []Recipient, desiredByPubkey map[string]Recipient, defaults Recipient, prepared map[setKeySpec]preparedAgeKey, originalKeyID restic.ID) (setPlan, error) {
	var plan setPlan

	for _, desired := range setRecipients {
		existingRecipients := repoKeys[desired.Pubkey]
		if len(existingRecipients) == 0 {
			recipient, err := resolveNewSetRecipient(desired, defaults)
			if err != nil {
				return setPlan{}, err
			}
			key, ok := prepared[recipientKeySpec(recipient)]
			if !ok {
				return setPlan{}, errors.New("repository keys changed while preparing set; retry")
			}
			plan.toCreate = append(plan.toCreate, setKeyCreation{
				recipient: recipient,
				prepared:  key,
			})
			continue
		}

		for _, existing := range existingRecipients {
			recipient, changed, err := resolveUpdatedSetRecipient(desired, existing)
			if err != nil {
				return setPlan{}, err
			}
			if !changed {
				continue
			}

			plan.toCreate = append(plan.toCreate, setKeyCreation{
				recipient:       recipient,
				existing:        existing,
				updatesExisting: true,
			})
			plan.toRemove = append(plan.toRemove, existing)
		}
	}

	for _, pubkey := range slices.Sorted(maps.Keys(repoKeys)) {
		if _, desired := desiredByPubkey[pubkey]; !desired {
			plan.toRemove = append(plan.toRemove, repoKeys[pubkey]...)
		}
	}

	plan.removesCurrentKey = slices.ContainsFunc(plan.toRemove, func(existing storedRecipient) bool {
		return existing.ID == originalKeyID
	})
	hasPlannedReplacement := slices.ContainsFunc(plan.toCreate, func(creation setKeyCreation) bool {
		return creation.updatesExisting && creation.existing.ID == originalKeyID
	})
	plan.cannotRemoveCurrent = plan.removesCurrentKey && !hasPlannedReplacement
	return plan, nil
}

// SetRecipients makes the repository's age keys match recipients: it adds a
// key for each missing one, relabels keys whose host or user differ, and
// removes age keys for public keys not listed. A recipient without a host or
// user takes it from its existing key, or from defaults for a new key. Keys
// that are not age keys are left alone, and so is the key the repository was
// opened with unless it is being relabelled. The repository must already be
// open with a key. The result says what was written even when err is not nil.
func (r *Repo) SetRecipients(ctx context.Context, age Age, recipients []Recipient, defaults Recipient, dryRun, wantFinal bool) (SetResult, error) {
	var result SetResult

	setRecipients, desiredByPubkey, err := PrepareRecipients(recipients)
	if err != nil {
		return result, err
	}

	repo, be := r.repo, r.be
	if repo.Key() == nil {
		return result, errors.New("repo master key not loaded")
	}

	expectedMaster := *repo.Key()
	originalKeyID := repo.KeyID()

	inventory, prepared, operationCtx, unlock, err := r.prepareAndLockSet(ctx, age, setRecipients, defaults, expectedMaster, originalKeyID, dryRun)
	if err != nil {
		return result, err
	}
	if unlock != nil {
		defer unlock()
	}
	ctx = operationCtx

	plan, err := planSetChanges(inventory.recipients, setRecipients, desiredByPubkey, defaults, prepared, originalKeyID)
	if err != nil {
		return result, err
	}

	logPrefix := ""
	if dryRun {
		logPrefix = "[DRY RUN] "
	}

	var replacementRepo *repository.Repository

	for _, creation := range plan.toCreate {
		var key preparedAgeKey
		var password string
		var created bool
		var verifyAccess bool

		if creation.updatesExisting {
			key, created, err = saveUpdatedAgeKey(ctx, repo, be, creation.existing, creation.recipient, dryRun)
			if err == nil && creation.existing.ID == originalKeyID {
				password = r.password
				verifyAccess = true
			}
		} else {
			key = creation.prepared
			password = creation.prepared.password
			verifyAccess = true
			created, err = savePreparedAgeKey(ctx, repo, be, creation.prepared, true, dryRun)
		}
		if err != nil {
			return result, fmt.Errorf("failed to add key %s: %w", DisplayPubkey(creation.recipient.Pubkey), err)
		}

		var verifiedRepo *repository.Repository
		if !dryRun {
			if verifyAccess {
				verifiedRepo, err = verifyKeyAccess(ctx, be, key.id, password, expectedMaster)
			} else {
				err = verifySavedRawKey(ctx, repo, key.id, key.raw)
			}
			if err != nil {
				if created {
					if cleanupErr := cleanupUnverifiedKey(ctx, repo, be, key.id); cleanupErr != nil {
						r.opts.logf(LevelWarn, "failed to remove unverified key %s: %v", key.id.Str(), cleanupErr)
					}
				}
				return result, fmt.Errorf("failed to verify key %s: %w", DisplayPubkey(creation.recipient.Pubkey), err)
			}
		}

		r.opts.logf(LevelInfo, "%sAdd key %s for %s@%s", logPrefix, DisplayPubkey(creation.recipient.Pubkey), creation.recipient.User, creation.recipient.Host)
		if !dryRun {
			result.Added = append(result.Added, KeyInfo{
				ID:      key.id,
				Pubkey:  creation.recipient.Pubkey,
				User:    creation.recipient.User,
				Host:    creation.recipient.Host,
				Created: key.created,
			})
		}

		if verifiedRepo != nil && creation.updatesExisting && creation.existing.ID == originalKeyID {
			replacementRepo = verifiedRepo
		}
	}

	var failures []error
	repoForRemoval := repo
	blockedKeyID := restic.ID{}

	if plan.cannotRemoveCurrent {
		r.opts.logf(LevelWarn, "Error: refusing to remove key currently used to access repository")
		if !dryRun && len(plan.toCreate) > 0 {
			r.opts.logf(LevelWarn, "Additions were staged. The current key was retained.")
		}
		r.opts.logf(LevelWarn, "Re-run set using a retained recipient's identity to verify access before removing it.")
		failures = append(failures, errCurrentKey)
		blockedKeyID = originalKeyID
	} else if plan.removesCurrentKey && !dryRun {
		if replacementRepo == nil {
			return result, errCurrentKey
		}
		repoForRemoval = replacementRepo
		blockedKeyID = replacementRepo.KeyID()
	} else if !dryRun {
		blockedKeyID = repo.KeyID()
	}

	for _, existing := range plan.toRemove {
		if existing.ID == blockedKeyID {
			if !plan.cannotRemoveCurrent {
				r.opts.logf(LevelWarn, "Error: refusing to remove key currently used to access repository")
				failures = append(failures, errCurrentKey)
			}
			continue
		}

		r.opts.logf(LevelInfo, "%sRemove key %s for %s@%s", logPrefix, DisplayPubkey(existing.Pubkey), existing.User, existing.Host)

		if dryRun {
			continue
		}

		if err := repository.RemoveKey(ctx, repoForRemoval, existing.ID); err != nil {
			// An interrupt should stop the run and surface the cancellation
			// rather than failing every remaining removal in turn.
			if ctx.Err() != nil {
				return result, fmt.Errorf("failed to remove key %s: %w", DisplayPubkey(existing.Pubkey), ctx.Err())
			}
			r.opts.logf(LevelWarn, "failed to remove key %s: %v", DisplayPubkey(existing.Pubkey), err)
			failures = append(failures, fmt.Errorf("failed to remove key %s: %w", DisplayPubkey(existing.Pubkey), err))
			continue
		}
		result.Removed = append(result.Removed, KeyInfo{
			ID:      existing.ID,
			Pubkey:  existing.Pubkey,
			User:    existing.User,
			Host:    existing.Host,
			Created: existing.created,
			Current: existing.ID == originalKeyID,
		})
	}

	if len(failures) > 0 {
		return result, &SetError{Reasons: failures}
	}
	if wantFinal && !dryRun {
		finalInventory, err := inspectSetKeys(ctx, repo)
		if err != nil {
			return result, fmt.Errorf("failed to inspect reconciled repository keys: %w", err)
		}
		if len(finalInventory.invalid) > 0 {
			id := slices.SortedFunc(maps.Keys(finalInventory.invalid), compareID)[0]
			return result, fmt.Errorf("failed to inspect reconciled key %s: %w", id.Str(), finalInventory.invalid[id])
		}

		for _, recipients := range finalInventory.recipients {
			for _, recipient := range recipients {
				result.Final = append(result.Final, recipient.Recipient)
			}
		}
		slices.SortFunc(result.Final, func(a, b Recipient) int {
			return compareID(a.ID, b.ID)
		})
	}

	return result, nil
}

// errCurrentKey is why set keeps the key the repository was opened with.
var errCurrentKey = errors.New("refusing to remove key currently used to access repository")

// SetError is a set that wrote what it could but left keys it should have
// removed. Its message is the command line's; Reasons says what went wrong,
// for callers that print nothing else.
type SetError struct {
	Reasons []error
}

func (e *SetError) Error() string { return "failed to set keys" }

func (e *SetError) Unwrap() []error { return e.Reasons }
