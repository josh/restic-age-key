package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/josh/restic-age-key/internal/engine"
)

// ageProgram is engine.Age by running the age program, which plugin identities such
// as hardware keys need.
type ageProgram struct {
	path         string
	identityFile string
}

func (a ageProgram) Encrypt(ctx context.Context, recipient string, plaintext []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, a.path, "--encrypt", "--recipient", recipient)
	cmd.Stdin = bytes.NewReader(plaintext)
	return runAge(ctx, cmd, "encrypt")
}

func (a ageProgram) Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, a.path, "--decrypt", "--identity", a.identityFile)
	cmd.Stdin = bytes.NewReader(ciphertext)
	out, err := runAge(ctx, cmd, "decrypt")
	if err != nil && strings.Contains(err.Error(), "no identity matched any of the recipients") {
		return nil, fmt.Errorf("%w: %v", engine.ErrNoIdentityMatch, err)
	}
	return out, err
}

// runAge runs an age command and returns its stdout. On failure age's stderr
// becomes the error; on success it is relayed, so warnings such as age's
// post-quantum notice still reach the user.
func runAge(ctx context.Context, cmd *exec.Cmd, verb string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Second

	if err := cmd.Run(); err != nil {
		if cerr := helperContextErr(ctx, "timeout exceeded while "+verb+"ing key with age"); cerr != nil {
			return nil, cerr
		}

		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && stderr.Len() > 0 {
			return nil, fmt.Errorf("%s", stderr.String())
		}

		return nil, fmt.Errorf("failed to %s key with age: %w", verb, err)
	}

	forwardAgeStderr(stderr.String())

	return stdout.Bytes(), nil
}

var forwardedAgeStderr = map[string]struct{}{}

// forwardAgeStderr prints each distinct message once per process, so a command
// that runs age for several recipients does not repeat the same warning.
func forwardAgeStderr(text string) {
	if text == "" {
		return
	}
	if _, seen := forwardedAgeStderr[text]; seen {
		return
	}
	forwardedAgeStderr[text] = struct{}{}
	_, _ = io.WriteString(os.Stderr, text)
}
