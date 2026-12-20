package resticagekey_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	resticagekey "github.com/josh/restic-age-key"
	_ "github.com/josh/restic-age-key/backend/local"
	"github.com/josh/restic-api/api/backend/local"
	"github.com/josh/restic-api/api/repository"
)

// fakeAge "encrypts" by tagging the plaintext with its recipient, and decrypts
// only data tagged for a recipient it holds the identity of. It is not age,
// but it exercises everything the package asks of an Age.
type fakeAge struct {
	identities []string

	mu        sync.Mutex
	passwords map[string]string
}

func newFakeAge(identities ...string) *fakeAge {
	return &fakeAge{identities: identities, passwords: map[string]string{}}
}

func (a *fakeAge) Encrypt(ctx context.Context, recipient string, plaintext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(recipient, "age1") {
		return nil, fmt.Errorf("malformed recipient %q", recipient)
	}
	a.mu.Lock()
	a.passwords[recipient] = hex.EncodeToString(plaintext)
	a.mu.Unlock()
	return append([]byte(recipient+"\n"), plaintext...), nil
}

func (a *fakeAge) Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	recipient, plaintext, ok := bytes.Cut(ciphertext, []byte("\n"))
	if !ok {
		return nil, errors.New("malformed ciphertext")
	}
	if !slices.Contains(a.identities, string(recipient)) {
		return nil, resticagekey.ErrNoIdentityMatch
	}
	return plaintext, nil
}

// password is the restic password of the last key written for recipient.
func (a *fakeAge) password(recipient string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.passwords[recipient]
}

const (
	alice = "age1alice"
	bob   = "age1bob"
	carol = "age1carol"
)

func recipient(publicKey, user string) resticagekey.Recipient {
	return resticagekey.Recipient{PublicKey: publicKey, User: user, Host: "test"}
}

func newRepository(t *testing.T, age resticagekey.Age) *resticagekey.Repository {
	t.Helper()
	return &resticagekey.Repository{
		Location: filepath.Join(t.TempDir(), "repo"),
		Age:      age,
	}
}

// labels lists keys as "publicKey user@host", sorted, for comparison.
func labels(keys []resticagekey.Key) []string {
	var out []string
	for _, key := range keys {
		out = append(out, fmt.Sprintf("%s %s@%s", key.PublicKey, key.User, key.Host))
	}
	sort.Strings(out)
	return out
}

func assertLabels(t *testing.T, what string, keys []resticagekey.Key, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := labels(keys); !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func TestInitThenKeys(t *testing.T) {
	ctx := context.Background()
	age := newFakeAge(alice)
	repo := newRepository(t, age)

	created, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a"), recipient(bob, "b")}, resticagekey.InitOptions{
		ChunkerPolynomial: "0x2a0708b1ba242f",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Init", created, alice+" a@test", bob+" b@test")
	for _, key := range created {
		if len(key.ID) != 64 || key.Created.IsZero() || key.Current {
			t.Errorf("Init returned %+v", key)
		}
	}

	keys, err := repo.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Keys", keys, alice+" a@test", bob+" b@test")
	for _, key := range keys {
		if want := key.PublicKey == alice; key.Current != want {
			t.Errorf("key %s Current = %v, want %v", key.PublicKey, key.Current, want)
		}
		if !slices.ContainsFunc(created, func(c resticagekey.Key) bool { return c.ID == key.ID }) {
			t.Errorf("Keys returned %s, which Init did not create", key.ID)
		}
	}
}

func TestInitTwice(t *testing.T) {
	ctx := context.Background()
	repo := newRepository(t, newFakeAge(alice))
	recipients := []resticagekey.Recipient{recipient(alice, "a")}

	if _, err := repo.Init(ctx, recipients, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Init(ctx, recipients, resticagekey.InitOptions{}); err == nil {
		t.Fatal("second Init succeeded")
	}
}

func TestNoRepository(t *testing.T) {
	ctx := context.Background()
	repo := newRepository(t, newFakeAge(alice))

	if _, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(alice, "a")}); !errors.Is(err, resticagekey.ErrNoRepository) {
		t.Errorf("SetRecipients error = %v, want ErrNoRepository", err)
	}
	if _, err := repo.Keys(ctx); !errors.Is(err, resticagekey.ErrNoRepository) {
		t.Errorf("Keys error = %v, want ErrNoRepository", err)
	}
}

func TestSetRecipients(t *testing.T) {
	ctx := context.Background()
	repo := newRepository(t, newFakeAge(alice))
	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a"), recipient(bob, "b")}, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}

	changes, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(alice, "a"), recipient(carol, "c")})
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Added", changes.Added, carol+" c@test")
	assertLabels(t, "Removed", changes.Removed, bob+" b@test")

	// Relabelling the key the repository is opened with replaces it.
	changes, err = repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(alice, "a2"), recipient(carol, "c")})
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Added", changes.Added, alice+" a2@test")
	assertLabels(t, "Removed", changes.Removed, alice+" a@test")
	if !changes.Removed[0].Current {
		t.Error("the relabelled key was not reported as the current one")
	}

	changes, err = repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(carol, "c"), recipient(alice, "a2"), recipient(alice, "a2")})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes.Added) != 0 || len(changes.Removed) != 0 {
		t.Errorf("an unchanged list wrote %+v", changes)
	}

	keys, err := repo.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Keys", keys, alice+" a2@test", carol+" c@test")
}

func TestSetRecipientsKeepsOpeningKey(t *testing.T) {
	ctx := context.Background()
	repo := newRepository(t, newFakeAge(alice))
	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a")}, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}

	changes, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(bob, "b")})
	if err == nil {
		t.Fatal("removing the opening key succeeded")
	}
	// With no Logger, the error is the only place the reason can be.
	if !strings.Contains(err.Error(), "refusing to remove key currently used") {
		t.Errorf("error %q does not say why", err)
	}
	assertLabels(t, "Added", changes.Added, bob+" b@test")
	assertLabels(t, "Removed", changes.Removed)

	keys, err := repo.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Keys", keys, alice+" a@test", bob+" b@test")
}

func TestSetRecipientsOpensWithListedKey(t *testing.T) {
	ctx := context.Background()
	// The Age can open both keys, so removing alice works only if the
	// repository is opened with bob's, the one that stays listed.
	repo := newRepository(t, newFakeAge(alice, bob))
	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a"), recipient(bob, "b")}, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}

	changes, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(bob, "b")})
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Removed", changes.Removed, alice+" a@test")
}

func TestLogger(t *testing.T) {
	ctx := context.Background()
	var out bytes.Buffer
	repo := newRepository(t, newFakeAge(alice))
	repo.Logger = slog.New(slog.NewTextHandler(&out, nil))
	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a")}, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}

	if _, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(alice, "a"), recipient(bob, "b")}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Add key "+bob) {
		t.Errorf("Logger got %q, want a line about adding bob's key", out.String())
	}
}

func TestSetRecipientsLeavesPasswordKeys(t *testing.T) {
	ctx := context.Background()
	age := newFakeAge(alice)
	repo := newRepository(t, age)
	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a"), recipient(bob, "b")}, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	addPasswordKey(t, repo.Location, age.password(alice))

	changes, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(alice, "a")})
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Removed", changes.Removed, bob+" b@test")

	keys, err := repo.Keys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assertLabels(t, "Keys", keys, " plain@test", alice+" a@test")
}

// addPasswordKey adds a plain restic key, as "restic key add" would.
func addPasswordKey(t *testing.T, dir, password string) {
	t.Helper()
	ctx := context.Background()

	cfg := local.NewConfig()
	cfg.Path = dir
	be, err := local.Open(ctx, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = be.Close()
	}()

	repo, err := repository.New(be, repository.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SearchKey(ctx, password, 20, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.AddKey(ctx, repo, "a password", "plain", "test", repo.Key()); err != nil {
		t.Fatal(err)
	}
}

func TestNoUsableKey(t *testing.T) {
	ctx := context.Background()
	repo := newRepository(t, newFakeAge(alice))
	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a")}, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}

	repo.Age = newFakeAge(bob)
	if _, err := repo.Keys(ctx); err == nil {
		t.Fatal("Keys opened the repository without a matching identity")
	}
	if _, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(bob, "b")}); err == nil {
		t.Fatal("SetRecipients opened the repository without a matching identity")
	}
}

func TestInvalidRecipients(t *testing.T) {
	ctx := context.Background()
	repo := newRepository(t, newFakeAge(alice))

	for name, recipients := range map[string][]resticagekey.Recipient{
		"empty list":      nil,
		"no public key":   {{User: "a", Host: "test"}},
		"no user":         {{PublicKey: alice, Host: "test"}},
		"no host":         {{PublicKey: alice, User: "a"}},
		"conflicting":     {recipient(alice, "a"), recipient(alice, "b")},
		"invalid for age": {recipient("not-a-recipient", "a")},
	} {
		if _, err := repo.Init(ctx, recipients, resticagekey.InitOptions{}); err == nil {
			t.Errorf("Init with %s succeeded", name)
		}
	}
	if _, err := repo.Keys(ctx); !errors.Is(err, resticagekey.ErrNoRepository) {
		t.Errorf("a failed Init left something behind: %v", err)
	}

	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a")}, resticagekey.InitOptions{ChunkerPolynomial: "0x1"}); err == nil {
		t.Error("Init with an invalid chunker polynomial succeeded")
	}

	for name, recipients := range map[string][]resticagekey.Recipient{
		"empty list":    nil,
		"no public key": {{User: "a", Host: "test"}},
		"no user":       {{PublicKey: alice, Host: "test"}},
		"no host":       {{PublicKey: alice, User: "a"}},
		"conflicting":   {recipient(alice, "a"), recipient(alice, "b")},
	} {
		// The list is checked before anything is opened, so this is not
		// ErrNoRepository.
		if _, err := repo.SetRecipients(ctx, recipients); err == nil || errors.Is(err, resticagekey.ErrNoRepository) {
			t.Errorf("SetRecipients with %s returned %v", name, err)
		}
	}

	repo.Age = nil
	if _, err := repo.Init(ctx, []resticagekey.Recipient{recipient(alice, "a")}, resticagekey.InitOptions{}); err == nil {
		t.Error("Init without an Age succeeded")
	}
	if _, err := repo.SetRecipients(ctx, []resticagekey.Recipient{recipient(alice, "a")}); err == nil {
		t.Error("SetRecipients without an Age succeeded")
	}
}

func TestInitUnknownBackend(t *testing.T) {
	age := newFakeAge(alice)
	repo := &resticagekey.Repository{Location: "sftp:host:/srv/restic", Age: age}

	if _, err := repo.Init(context.Background(), []resticagekey.Recipient{recipient(alice, "a")}, resticagekey.InitOptions{}); err == nil {
		t.Fatal("Init succeeded on a backend that is not linked in")
	}
	if age.password(alice) != "" {
		t.Error("Init called the Age before finding the backend missing")
	}
}

func TestCancelled(t *testing.T) {
	repo := newRepository(t, newFakeAge(alice))
	recipients := []resticagekey.Recipient{recipient(alice, "a")}
	if _, err := repo.Init(context.Background(), recipients, resticagekey.InitOptions{}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := repo.Keys(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Keys error = %v, want context.Canceled", err)
	}
	if _, err := repo.SetRecipients(ctx, recipients); !errors.Is(err, context.Canceled) {
		t.Errorf("SetRecipients error = %v, want context.Canceled", err)
	}

	other := newRepository(t, newFakeAge(alice))
	if _, err := other.Init(ctx, recipients, resticagekey.InitOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("Init error = %v, want context.Canceled", err)
	}
}

// cancellingAge cancels the operation from inside the first Encrypt and then
// ignores its context, as an Age built on a library without contexts does.
type cancellingAge struct {
	*fakeAge
	cancel   context.CancelFunc
	encrypts int
}

func (a *cancellingAge) Encrypt(_ context.Context, recipient string, plaintext []byte) ([]byte, error) {
	a.encrypts++
	a.cancel()
	return a.fakeAge.Encrypt(context.Background(), recipient, plaintext)
}

func TestCancelledWithoutRepository(t *testing.T) {
	repo := newRepository(t, newFakeAge(alice))
	recipients := []resticagekey.Recipient{recipient(alice, "a"), recipient(bob, "b")}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Nothing exists here, but a cancelled call has not found that out.
	if _, err := repo.Keys(ctx); !errors.Is(err, context.Canceled) || errors.Is(err, resticagekey.ErrNoRepository) {
		t.Errorf("Keys error = %v, want context.Canceled and not ErrNoRepository", err)
	}
	if _, err := repo.SetRecipients(ctx, recipients); !errors.Is(err, context.Canceled) || errors.Is(err, resticagekey.ErrNoRepository) {
		t.Errorf("SetRecipients error = %v, want context.Canceled and not ErrNoRepository", err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	age := &cancellingAge{fakeAge: newFakeAge(alice), cancel: cancel}
	repo.Age = age
	if _, err := repo.Init(ctx, recipients, resticagekey.InitOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("Init error = %v, want context.Canceled", err)
	}
	if age.encrypts != 1 {
		t.Errorf("Init called Encrypt %d times after the context was cancelled, want 1 in all", age.encrypts)
	}
	if _, err := repo.Keys(context.Background()); !errors.Is(err, resticagekey.ErrNoRepository) {
		t.Errorf("a cancelled Init left something behind: %v", err)
	}
}
