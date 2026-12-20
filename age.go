package resticagekey

import (
	"context"

	"github.com/josh/restic-age-key/internal/engine"
)

// Age encrypts a key's password to one recipient and decrypts it again.
//
// Encrypt returns an age file in the binary format, as "age --encrypt
// --recipient" writes it, because other programs have to read it back.
// Decrypt returns an error matching ErrNoIdentityMatch when none of its
// identities can open the data.
//
// To open a repository, its age keys are tried one at a time until one
// opens it. A Decrypt error other than ErrNoIdentityMatch, such as a corrupt
// key file or a failing plugin, does not stop the search: it is returned only
// if no other key opens the repository. A cancelled context stops the search
// at once.
type Age interface {
	Encrypt(ctx context.Context, recipient string, plaintext []byte) ([]byte, error)
	Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error)
}

// ErrNoIdentityMatch is what an Age returns, or wraps, from Decrypt when it
// holds no identity for the data.
var ErrNoIdentityMatch = engine.ErrNoIdentityMatch

// ErrNoRepository reports that nothing exists at the location yet.
var ErrNoRepository = engine.ErrNoRepository
