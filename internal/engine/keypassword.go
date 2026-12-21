package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
)

// Age encrypts a key's password to one recipient and decrypts it again.
// Decrypt returns an error matching ErrNoIdentityMatch when none of its
// identities can open the data.
type Age interface {
	Encrypt(ctx context.Context, recipient string, plaintext []byte) ([]byte, error)
	Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error)
}

// ErrNoIdentityMatch is what an Age returns from Decrypt when it holds no
// identity for the data.
var ErrNoIdentityMatch = errors.New("no identity matched")

// EncryptedPassword is a new key password and its age encryption.
type EncryptedPassword struct {
	Password string
	Data     []byte
}

// EncryptPassword makes a new key password and encrypts it to pubkey. The
// password is the hex form of 32 random bytes, and those bytes are what age
// encrypts, so a key written here opens with "age --decrypt | xxd -p".
func EncryptPassword(ctx context.Context, age Age, pubkey string) (EncryptedPassword, error) {
	// An Age need not watch ctx, so do not start work it would ignore.
	if err := ctx.Err(); err != nil {
		return EncryptedPassword{}, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return EncryptedPassword{}, fmt.Errorf("failed to generate random key: %w", err)
	}

	out, err := age.Encrypt(ctx, pubkey, key)
	if err != nil {
		return EncryptedPassword{}, err
	}
	if len(out) == 0 {
		return EncryptedPassword{}, errors.New("age returned no encrypted data")
	}

	return EncryptedPassword{Password: hex.EncodeToString(key), Data: out}, nil
}

func decryptPassword(ctx context.Context, age Age, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	out, err := age.Decrypt(ctx, data)
	if err != nil {
		return "", err
	}
	if len(out) == 0 {
		return "", errors.New("age returned no decrypted data")
	}

	return hex.EncodeToString(out), nil
}

// DisplayPubkey shortens long recipients, such as the roughly 2000 character
// post-quantum ones, for human-readable output.
func DisplayPubkey(pubkey string) string {
	const head, tail = 40, 10
	if len(pubkey) <= 100 {
		return pubkey
	}
	return pubkey[:head] + "[...]" + pubkey[len(pubkey)-tail:]
}
