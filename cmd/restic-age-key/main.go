package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/josh/restic-age-key/internal/engine"
	"github.com/josh/restic-api/api/backend"
	"github.com/josh/restic-api/api/backend/all"
	"github.com/josh/restic-api/api/backend/location"
	"github.com/josh/restic-api/api/errors"
	"github.com/josh/restic-api/api/global"
	"github.com/josh/restic-api/api/options"
	"github.com/josh/restic-api/api/repository"
	"github.com/josh/restic-api/api/restic"
	"github.com/josh/restic-api/api/textfile"
	"github.com/spf13/cobra"
)

// constants settable at build time.
var (
	AgeProgram    = "age"
	RcloneProgram = "rclone"
	Version       = "1.4.0"
)

type globalOptions struct {
	global.Options
	ageProgram      string
	rcloneProgram   string
	identityFile    string
	identityCommand string
	timeout         time.Duration
}

type repoOptions struct {
	repositoryFileFlag string
	repoResolved       bool
}

type passwordSourceOptions struct {
	password string
}

type commonOptions struct {
	globalOptions
	repoOptions
	passwordSourceOptions
}

type addOptions struct {
	commonOptions
	recipient string
	host      string
	user      string
	output    string
	dryRun    bool
}

type setOptions struct {
	commonOptions
	recipientsFile string
	host           string
	user           string
	// output has no set flag; repo-init --if-not-exists passes its --output through.
	output string
	dryRun bool
}

type passwordOptions struct {
	globalOptions
	repoOptions
	fromRepo           string
	fromRepositoryFile string
	output             string
}

type repoInitOptions struct {
	commonOptions
	recipient         string
	recipientsFile    string
	host              string
	user              string
	chunkerPolynomial string
	output            string
	ifNotExists       bool
}

func defaultGlobalOptions() globalOptions {
	opts := globalOptions{
		ageProgram:      AgeProgram,
		rcloneProgram:   RcloneProgram,
		identityFile:    os.Getenv("RESTIC_AGE_IDENTITY_FILE"),
		identityCommand: os.Getenv("RESTIC_AGE_IDENTITY_COMMAND"),
	}
	opts.Backends = all.Backends()

	if timeoutStr := os.Getenv("RESTIC_AGE_TIMEOUT"); timeoutStr != "" {
		if duration, err := time.ParseDuration(timeoutStr); err == nil {
			opts.timeout = duration
		} else {
			fmt.Fprintf(os.Stderr, "warn: invalid timeout format in RESTIC_AGE_TIMEOUT: %s\n", err)
		}
	}

	if program := os.Getenv("RESTIC_AGE_PROGRAM"); program != "" {
		opts.ageProgram = program
	}

	if opts.ageProgram == "" || opts.ageProgram == "age" {
		if path, err := exec.LookPath("age"); err == nil {
			opts.ageProgram = path
		}
	}

	if opts.rcloneProgram == "" || opts.rcloneProgram == "rclone" {
		if path, err := exec.LookPath("rclone"); err == nil {
			opts.rcloneProgram = path
		}
	}

	return opts
}

func defaultRepoOptions() repoOptions {
	return repoOptions{repositoryFileFlag: "--repository-file"}
}

func defaultCommonOptions() commonOptions {
	return commonOptions{repoOptions: defaultRepoOptions()}
}

func newRootCommand() *cobra.Command {
	gopts := defaultGlobalOptions()

	host := os.Getenv("RESTIC_AGE_HOST")
	if host == "" {
		if hostname, err := os.Hostname(); err == nil {
			host = hostname
		}
	}

	username := os.Getenv("RESTIC_AGE_USER")
	if username == "" {
		if u, err := user.Current(); err == nil {
			username = u.Username
		}
	}

	cmd := &cobra.Command{
		Use:   "restic-age-key",
		Short: "Manage age-based encryption keys for restic repositories",
		Long: `restic-age-key allows you to manage age-based encryption keys for restic repositories.
It supports listing existing keys, adding new keys, and retrieving passwords.`,
		SilenceErrors:     true,
		SilenceUsage:      true,
		DisableAutoGenTag: true,
		Version:           Version,
	}

	gopts.AddFlags(cmd.PersistentFlags())
	cmd.PersistentFlags().StringVar(&gopts.ageProgram, "age-program", gopts.ageProgram, "path to age binary (env: RESTIC_AGE_PROGRAM)")
	cmd.PersistentFlags().StringVar(&gopts.rcloneProgram, "rclone-program", gopts.rcloneProgram, "path to rclone")
	cmd.PersistentFlags().StringVar(&gopts.identityFile, "identity-file", gopts.identityFile, "age identity file (env: RESTIC_AGE_IDENTITY_FILE)")
	cmd.PersistentFlags().StringVar(&gopts.identityCommand, "identity-command", gopts.identityCommand, "age identity command (env: RESTIC_AGE_IDENTITY_COMMAND)")
	cmd.PersistentFlags().DurationVar(&gopts.timeout, "timeout", gopts.timeout, "command timeout (env: RESTIC_AGE_TIMEOUT)")

	addDecryptRepoCommands := func(cmd *cobra.Command, opts *commonOptions) {
		cmd.PreRunE = func(*cobra.Command, []string) error {
			return validatePasswordSources(gopts)
		}
		cmd.Flags().StringVar(&opts.password, "password", "", "restic repository password (env: RESTIC_PASSWORD)")
	}

	listOpts := defaultCommonOptions()
	listCommand := &cobra.Command{
		Use:   "list",
		Short: "List all keys in the repository",
		Long: `The list command lists all keys stored in the repository.

EXIT STATUS
===========

Exit status is 0 if the command was successful.
Exit status is 1 if there was any error.
Exit status is 10 if the repository does not exist.
Exit status is 11 if the repository is already locked.
Exit status is 12 if the password is incorrect.
`,
		DisableAutoGenTag: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := listOpts
			opts.globalOptions = gopts
			return runCommand(cmd, args, &opts.globalOptions, func(ctx context.Context) error {
				return runKeyList(ctx, opts)
			})
		},
	}
	addDecryptRepoCommands(listCommand, &listOpts)

	addOpts := addOptions{
		commonOptions: defaultCommonOptions(),
		recipient:     os.Getenv("RESTIC_AGE_RECIPIENT"),
		host:          host,
		user:          username,
	}
	addCommand := &cobra.Command{
		Use:   "add",
		Short: "Add a new key to the repository",
		Long: `The add command adds a new age-encrypted key to the repository.

EXIT STATUS
===========

Exit status is 0 if the command was successful.
Exit status is 1 if there was any error.
Exit status is 10 if the repository does not exist.
Exit status is 11 if the repository is already locked.
Exit status is 12 if the password is incorrect.
`,
		DisableAutoGenTag: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := addOpts
			opts.globalOptions = gopts
			return runCommand(cmd, args, &opts.globalOptions, func(ctx context.Context) error {
				return runKeyAdd(ctx, opts)
			})
		},
	}
	addDecryptRepoCommands(addCommand, &addOpts.commonOptions)
	addCommand.Flags().StringVar(&addOpts.recipient, "recipient", addOpts.recipient, "age recipient public key (env: RESTIC_AGE_RECIPIENT)")
	addCommand.Flags().StringVar(&addOpts.host, "host", addOpts.host, "the hostname for new key")
	addCommand.Flags().StringVar(&addOpts.user, "user", addOpts.user, "the username for new key")
	addCommand.Flags().StringVar(&addOpts.output, "output", "", "output file to write key id to")
	addCommand.Flags().BoolVar(&addOpts.dryRun, "dry-run", false, "do not add key, just show what would be done")

	setOpts := setOptions{
		commonOptions:  defaultCommonOptions(),
		recipientsFile: os.Getenv("RESTIC_AGE_RECIPIENTS_FILE"),
		host:           host,
		user:           username,
	}
	setCommand := &cobra.Command{
		Use:   "set",
		Short: "Set keys in the repository based on a recipients file",
		Long: `The set command adds missing pubkeys, updates user and host metadata for existing
pubkeys, and removes keys that aren't present in the recipients file.

EXIT STATUS
===========

Exit status is 0 if the command was successful.
Exit status is 1 if there was any error.
Exit status is 10 if the repository does not exist.
Exit status is 11 if the repository is already locked.
Exit status is 12 if the password is incorrect.
`,
		DisableAutoGenTag: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := setOpts
			opts.globalOptions = gopts
			return runCommand(cmd, args, &opts.globalOptions, func(ctx context.Context) error {
				return runKeySet(ctx, opts)
			})
		},
	}
	addDecryptRepoCommands(setCommand, &setOpts.commonOptions)
	setCommand.Flags().StringVar(&setOpts.recipientsFile, "recipients-file", setOpts.recipientsFile, "file containing age recipient public keys (env: RESTIC_AGE_RECIPIENTS_FILE)")
	setCommand.Flags().BoolVar(&setOpts.dryRun, "dry-run", false, "do not add or remove keys, just show what would be done")

	passwordOpts := passwordOptions{repoOptions: defaultRepoOptions()}
	passwordCommand := &cobra.Command{
		Use:   "password",
		Short: "Retrieve the password for a key",
		Long: `The password command decrypts and prints the repository password using an age identity.

EXIT STATUS
===========

Exit status is 0 if the command was successful.
Exit status is 1 if there was any error.
Exit status is 10 if the repository does not exist.
Exit status is 11 if the repository is already locked.
Exit status is 12 if the password is incorrect.
`,
		DisableAutoGenTag: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := passwordOpts
			opts.globalOptions = gopts
			return runCommand(cmd, args, &opts.globalOptions, func(ctx context.Context) error {
				return runKeyPassword(ctx, opts)
			})
		},
	}
	passwordCommand.Flags().StringVar(&passwordOpts.output, "output", "", "output file to write password to")

	fromPasswordOpts := passwordOptions{
		repoOptions:        defaultRepoOptions(),
		fromRepo:           os.Getenv("RESTIC_FROM_REPOSITORY"),
		fromRepositoryFile: os.Getenv("RESTIC_FROM_REPOSITORY_FILE"),
	}
	fromPasswordCommand := &cobra.Command{
		Use:   "from-password",
		Short: "Retrieve the password for a key",
		Long: `The from-password command decrypts and prints the password of the repository given by --from-repo.

EXIT STATUS
===========

Exit status is 0 if the command was successful.
Exit status is 1 if there was any error.
Exit status is 10 if the repository does not exist.
Exit status is 11 if the repository is already locked.
Exit status is 12 if the password is incorrect.
`,
		DisableAutoGenTag: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := fromPasswordOpts
			opts.globalOptions = gopts
			return runCommand(cmd, args, &opts.globalOptions, func(ctx context.Context) error {
				if err := resolveFromRepo(&opts); err != nil {
					return err
				}
				return runKeyPassword(ctx, opts)
			})
		},
	}
	fromPasswordCommand.Flags().StringVar(&fromPasswordOpts.fromRepo, "from-repo", fromPasswordOpts.fromRepo, "restic repository location (env: RESTIC_FROM_REPOSITORY)")
	fromPasswordCommand.Flags().StringVar(&fromPasswordOpts.fromRepositoryFile, "from-repository-file", fromPasswordOpts.fromRepositoryFile, "file from which to read the source repository location (env: RESTIC_FROM_REPOSITORY_FILE)")
	fromPasswordCommand.Flags().StringVar(&fromPasswordOpts.output, "output", "", "output file to write password to")

	repoInitOpts := repoInitOptions{
		commonOptions:     defaultCommonOptions(),
		recipient:         os.Getenv("RESTIC_AGE_RECIPIENT"),
		recipientsFile:    os.Getenv("RESTIC_AGE_RECIPIENTS_FILE"),
		host:              host,
		user:              username,
		chunkerPolynomial: os.Getenv("RESTIC_AGE_CHUNKER_POLYNOMIAL"),
	}
	repoInitCommand := &cobra.Command{
		Use:   "repo-init",
		Short: "Initialize a new repository with an age encrypted key",
		Long: `The repo-init command creates a new repository whose key is encrypted to one or more age recipients.

EXIT STATUS
===========

Exit status is 0 if the command was successful.
Exit status is 1 if there was any error.
Exit status is 10 if the repository does not exist.
Exit status is 11 if the repository is already locked.
Exit status is 12 if the password is incorrect.
`,
		DisableAutoGenTag: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := repoInitOpts
			opts.globalOptions = gopts
			return runCommand(cmd, args, &opts.globalOptions, func(ctx context.Context) error {
				return runRepoInit(ctx, opts)
			})
		},
	}
	repoInitCommand.PreRunE = func(*cobra.Command, []string) error {
		return validatePasswordSources(gopts)
	}
	repoInitCommand.Flags().StringVar(&repoInitOpts.recipient, "recipient", repoInitOpts.recipient, "age recipient public key (env: RESTIC_AGE_RECIPIENT)")
	repoInitCommand.Flags().StringVar(&repoInitOpts.recipientsFile, "recipients-file", repoInitOpts.recipientsFile, "file containing age recipient public keys (env: RESTIC_AGE_RECIPIENTS_FILE)")
	repoInitCommand.Flags().StringVar(&repoInitOpts.user, "user", repoInitOpts.user, "username for key (env: RESTIC_AGE_USER)")
	repoInitCommand.Flags().StringVar(&repoInitOpts.host, "host", repoInitOpts.host, "hostname for key (env: RESTIC_AGE_HOST)")
	repoInitCommand.Flags().StringVar(&repoInitOpts.chunkerPolynomial, "chunker-polynomial", repoInitOpts.chunkerPolynomial, "chunker polynomial in hex format (e.g. 0x3DA3358B4DC173) (env: RESTIC_AGE_CHUNKER_POLYNOMIAL)")
	repoInitCommand.Flags().StringVar(&repoInitOpts.output, "output", "", "output file to write key ID to")
	repoInitCommand.Flags().BoolVar(&repoInitOpts.ifNotExists, "if-not-exists", false, "succeed if the repository already exists; --recipient is creation-only, while --recipients-file reconciles existing keys")

	cmd.AddCommand(
		listCommand,
		addCommand,
		setCommand,
		passwordCommand,
		fromPasswordCommand,
		repoInitCommand,
	)

	return cmd
}

// runCommand rejects stray positional arguments the way restic does, then runs
// fn under the configured timeout.
func runCommand(cmd *cobra.Command, args []string, gopts *globalOptions, fn func(context.Context) error) error {
	if len(args) > 0 {
		name := cmd.Name()
		return fmt.Errorf("the %s command expects no arguments, only options - please see `restic-age-key help %s` for usage and flags", name, name)
	}

	if err := gopts.PreRun(false); err != nil {
		return err
	}

	if gopts.timeout < 0 {
		return errors.Fatal("timeout must not be negative")
	}
	if gopts.timeout == 0 {
		return fn(cmd.Context())
	}

	ctx, cancel := context.WithTimeout(cmd.Context(), gopts.timeout)
	defer cancel()
	return fn(ctx)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop)

	err := newRootCommand().ExecuteContext(ctx)
	if err == nil {
		return
	}

	fmt.Fprintf(os.Stderr, "%v\n", err)
	os.Exit(exitCode(err))
}

// exitCode maps errors to the exit codes documented by restic, so scripts can
// tell a missing repository from a locked one or a bad password.
func exitCode(err error) int {
	switch {
	case errors.Is(err, engine.ErrNoRepository):
		return 10
	case repository.IsAlreadyLocked(err):
		return 11
	case errors.Is(err, repository.ErrNoKeyFound):
		return 12
	case errors.Is(err, context.Canceled):
		return 130
	default:
		return 1
	}
}

// engineOptions describes the repository the way the engine takes it. The
// rclone program travels as the rclone.program option, so -o rclone.program
// still overrides --rclone-program.
func (opts globalOptions) engineOptions() *engine.Options {
	extended := maps.Clone(opts.Extended)
	if extended == nil {
		extended = options.Options{}
	}
	if _, ok := extended["rclone.program"]; !ok {
		extended["rclone.program"] = opts.rcloneProgram
	}

	quiet := opts.Quiet
	return &engine.Options{
		Repo:      opts.Repo,
		Backends:  opts.Backends,
		Extended:  extended,
		Transport: opts.TransportOptions,
		Limits:    opts.Limits,
		RetryLock: opts.RetryLock,
		Log: func(level engine.Level, msg string) {
			if level == engine.LevelInfo && quiet {
				return
			}
			fmt.Fprintln(os.Stderr, msg)
		},
	}
}

type ListKey struct {
	IsCurrent bool   `json:"current"`
	ID        string `json:"id"`
	AgePubkey string `json:"agePubkey"`
	Username  string `json:"userName"`
	Hostname  string `json:"hostName"`
	Created   string `json:"created"`
}

func runKeyList(ctx context.Context, opts commonOptions) error {
	if err := resolveRepo(&opts.globalOptions, &opts.repoOptions); err != nil {
		return err
	}

	r, err := openRepositoryWithPassword(ctx, opts)
	if err != nil {
		return err
	}
	defer func() {
		_ = r.Close()
	}()

	keys, err := r.ListKeys(ctx, !opts.NoLock)
	if err != nil {
		return err
	}

	if opts.JSON {
		out := make([]ListKey, 0, len(keys))
		for _, key := range keys {
			out = append(out, ListKey{
				ID:        key.ID.String(),
				IsCurrent: key.Current,
				AgePubkey: key.Pubkey,
				Username:  key.User,
				Hostname:  key.Host,
				Created:   key.Created.Local().Format(global.TimeFormat),
			})
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}

	headers := []string{" ID", "Age Pubkey", "User", "Host", "Created"}
	rows := make([][]string, 0, len(keys))

	for _, key := range keys {
		currentMarker := " "
		if key.Current {
			currentMarker = "*"
		}

		rows = append(rows, []string{
			currentMarker + key.ID.Str(),
			engine.DisplayPubkey(key.Pubkey),
			key.User,
			key.Host,
			key.Created.Local().Format(global.TimeFormat),
		})
	}

	printTable(headers, rows)

	return nil
}

func runKeyAdd(ctx context.Context, opts addOptions) error {
	if err := resolveRepo(&opts.globalOptions, &opts.repoOptions); err != nil {
		return err
	}

	if err := validateOutputPaths(opts.output, []outputInput{
		{flag: "--identity-file", path: opts.identityFile},
		{flag: opts.repositoryFileFlag, path: opts.RepositoryFile},
		{flag: "--password-file", path: opts.PasswordFile},
	}); err != nil {
		return err
	}

	if opts.recipient == "" {
		return errors.Fatal("Please specify recipient (--recipient)")
	}

	r, err := openRepositoryWithPassword(ctx, opts.commonOptions)
	if err != nil {
		return err
	}
	defer func() {
		_ = r.Close()
	}()

	id, err := r.AddKey(ctx, ageProgram{path: opts.ageProgram}, engine.Recipient{Pubkey: opts.recipient, Host: opts.host, User: opts.user}, opts.dryRun)
	if err != nil {
		return err
	}

	if opts.output != "" && !opts.dryRun {
		if err := writeOutputFile(opts.output, id.Str()+"\n", "key id"); err != nil {
			return fmt.Errorf("failed to write key id to file: %w", err)
		}
	}

	return nil
}

func runKeyPassword(ctx context.Context, opts passwordOptions) error {
	if err := resolveRepo(&opts.globalOptions, &opts.repoOptions); err != nil {
		return err
	}

	if err := validateOutputPaths(opts.output, []outputInput{
		{flag: "--identity-file", path: opts.identityFile},
		{flag: opts.repositoryFileFlag, path: opts.RepositoryFile},
	}); err != nil {
		return err
	}

	password, err := readPasswordViaIdentity(ctx, opts)
	if err != nil {
		return err
	}

	if opts.output != "" {
		if err := writeOutputFile(opts.output, password+"\n", "password"); err != nil {
			return fmt.Errorf("failed to write password to file: %w", err)
		}
	} else {
		fmt.Printf("%s\n", password)
	}

	return nil
}

func runRepoInit(ctx context.Context, opts repoInitOptions) error {
	if err := resolveRepo(&opts.globalOptions, &opts.repoOptions); err != nil {
		return err
	}

	if opts.recipient == "" && opts.recipientsFile == "" {
		return errors.Fatal("Please specify recipient (--recipient) or recipients file (--recipients-file)")
	}

	if opts.recipient != "" && opts.recipientsFile != "" {
		return errors.Fatal("Cannot specify both --recipient and --recipients-file")
	}
	if err := validateOutputPaths(opts.output, []outputInput{
		{flag: "--identity-file", path: opts.identityFile},
		{flag: opts.repositoryFileFlag, path: opts.RepositoryFile},
		{flag: "--recipients-file", path: opts.recipientsFile},
		{flag: "--password-file", path: opts.PasswordFile},
	}); err != nil {
		return err
	}

	pol, err := engine.ParsePolynomial(opts.chunkerPolynomial)
	if err != nil {
		return fmt.Errorf("failed to get chunker polynomial: %w", err)
	}

	var recipients []engine.Recipient
	if opts.recipientsFile != "" {
		recipients, err = readRecipientsFile(opts.recipientsFile)
		if err != nil {
			return fmt.Errorf("failed to read recipients file: %w", err)
		}

		if len(recipients) == 0 {
			return errors.Fatal("Recipients file contains no recipients")
		}

		recipients, _, err = engine.PrepareRecipients(recipients)
		if err != nil {
			return errors.Fatalf("Invalid recipients file: %v", err)
		}
	}

	var inspectErr error
	if opts.ifNotExists {
		state, err := engine.Inspect(ctx, opts.engineOptions(), opts.recipientsFile == "")
		if err != nil {
			if ctx.Err() != nil {
				return err
			}
			inspectErr = err
		}

		if err == nil && state.Exists {
			var existingKeyIDs []restic.ID
			if opts.recipientsFile != "" {
				ids, err := reconcileKeys(ctx, setOptions{
					commonOptions:  opts.commonOptions,
					recipientsFile: opts.recipientsFile,
					host:           opts.host,
					user:           opts.user,
					output:         opts.output,
				}, opts.output != "" || opts.JSON)
				if err != nil {
					return err
				}
				existingKeyIDs = ids
			} else {
				if len(state.AgeKeys) == 0 {
					return errors.New("repository is incompletely initialized: no age-encrypted keys found")
				}

				if opts.output != "" || opts.JSON {
					// Both ways of reporting key IDs describe the requested
					// recipient, so a repository without it is an error either
					// way rather than a listing of unrelated keys.
					ids, missing := matchingAgeKeyIDs(state.AgeKeys, []engine.Recipient{{Pubkey: opts.recipient}})
					if len(missing) > 0 {
						return fmt.Errorf("recipient %s is not present in the existing repository", engine.DisplayPubkey(opts.recipient))
					}
					existingKeyIDs = ids

					if opts.output != "" {
						if err := writeRepoInitKeyIDs(opts.output, ids); err != nil {
							return err
						}
					}
				}
			}

			if opts.JSON {
				// The repository is never decrypted on this path, so its ID is
				// unknown; report what is known rather than nothing at all.
				status := repoInitSuccess{
					MessageType: "already_initialized",
					Repository:  repositoryDisplayLocation(opts.globalOptions),
				}
				for _, keyID := range existingKeyIDs {
					status.AgeKeyIDs = append(status.AgeKeyIDs, keyID.String())
				}
				if err := json.NewEncoder(os.Stdout).Encode(status); err != nil {
					return fmt.Errorf("failed to write JSON output: %w", err)
				}
				return nil
			}

			verbosef(opts.globalOptions, "repository already initialized at %s\n", repositoryDisplayLocation(opts.globalOptions))
			return nil
		}
	}

	preflight := recipients
	if opts.recipientsFile == "" {
		preflight = []engine.Recipient{{Pubkey: opts.recipient}}
	}
	encryptedPasswords := make(map[string]engine.EncryptedPassword, len(preflight))
	for i, recipient := range preflight {
		host := recipient.Host
		if host == "" {
			host = opts.host
		}
		if host == "" {
			return errors.New("hostname is empty")
		}

		user := recipient.User
		if user == "" {
			user = opts.user
		}
		if user == "" {
			return errors.New("username is empty")
		}
		preflight[i].Host = host
		preflight[i].User = user

		encrypted, err := engine.EncryptPassword(ctx, ageProgram{path: opts.ageProgram}, recipient.Pubkey)
		if err != nil {
			return fmt.Errorf("invalid age recipient %s: %w", engine.DisplayPubkey(recipient.Pubkey), err)
		}
		encryptedPasswords[recipient.Pubkey] = encrypted
	}

	if inspectErr != nil {
		return inspectErr
	}

	if pol == nil {
		pol, err = engine.RandomPolynomial()
		if err != nil {
			return fmt.Errorf("failed to get chunker polynomial: %w", err)
		}
	}

	repoID, keys, err := engine.CreateRepository(ctx, opts.engineOptions(), preflight, encryptedPasswords, pol, opts.recipientsFile != "")
	if err != nil {
		return err
	}

	ageKeyIDs := make([]restic.ID, 0, len(keys))
	for _, key := range keys {
		ageKeyIDs = append(ageKeyIDs, key.ID)
	}

	// Write the requested file before reporting success, so a failure here
	// cannot follow a machine-readable "initialized" document.
	if opts.output != "" {
		if err := writeRepoInitKeyIDs(opts.output, ageKeyIDs); err != nil {
			return err
		}
	}

	if opts.JSON {
		status := repoInitSuccess{
			MessageType: "initialized",
			ID:          repoID.String(),
			Repository:  repositoryDisplayLocation(opts.globalOptions),
		}
		for _, ageKeyID := range ageKeyIDs {
			status.AgeKeyIDs = append(status.AgeKeyIDs, ageKeyID.String())
		}
		if err := json.NewEncoder(os.Stdout).Encode(status); err != nil {
			return fmt.Errorf("failed to write JSON output: %w", err)
		}
	} else if !opts.Quiet {
		// restic init prints Config().ID[:10]; Str() would show only 8 characters.
		fmt.Fprintf(os.Stderr, "created restic repository %s at %s\n", repoID.String()[:10], repositoryDisplayLocation(opts.globalOptions))
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Please note that knowledge of your age identity is required to access")
		fmt.Fprintln(os.Stderr, "the repository. Losing your identity means that your data is")
		fmt.Fprintln(os.Stderr, "irrecoverably lost.")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "repository version: 2")

		for _, key := range keys {
			fmt.Fprintf(os.Stderr, "  age key %s for %s@%s\n", key.ID.Str(), key.User, key.Host)
		}
	}

	return nil
}

func runKeySet(ctx context.Context, opts setOptions) error {
	_, err := reconcileKeys(ctx, opts, opts.output != "")
	return err
}

func reconcileKeys(ctx context.Context, opts setOptions, wantFinal bool) ([]restic.ID, error) {
	if err := resolveRepo(&opts.globalOptions, &opts.repoOptions); err != nil {
		return nil, err
	}

	if opts.recipientsFile == "" {
		return nil, errors.Fatal("Please specify recipients file (--recipients-file)")
	}

	setRecipients, err := readRecipientsFile(opts.recipientsFile)
	if err != nil {
		return nil, errors.Fatalf("Unable to read recipients file: %v", err)
	}

	setRecipients, desiredByPubkey, err := engine.PrepareRecipients(setRecipients)
	if err != nil {
		return nil, errors.Fatalf("Invalid recipients file: %v", err)
	}

	r, err := openRepositoryWithPasswordPreferring(ctx, opts.commonOptions, desiredByPubkey)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = r.Close()
	}()

	result, err := r.SetRecipients(ctx, ageProgram{path: opts.ageProgram}, setRecipients, engine.Recipient{Host: opts.host, User: opts.user}, opts.dryRun, wantFinal)
	if err != nil {
		return nil, err
	}

	if !wantFinal || opts.dryRun {
		return nil, nil
	}

	ids, missing := matchingAgeKeyIDs(result.Final, setRecipients)
	if len(missing) > 0 {
		return nil, fmt.Errorf("repository is missing age keys for recipients: %s", strings.Join(missing, ", "))
	}
	if opts.output != "" {
		if err := writeRepoInitKeyIDs(opts.output, ids); err != nil {
			return nil, err
		}
	}

	return ids, nil
}

func matchingAgeKeyIDs(ageKeys []engine.Recipient, desired []engine.Recipient) ([]restic.ID, []string) {
	desiredPubkeys := make(map[string]struct{}, len(desired))
	for _, recipient := range desired {
		desiredPubkeys[recipient.Pubkey] = struct{}{}
	}

	found := make(map[string]struct{}, len(desiredPubkeys))
	ids := make([]restic.ID, 0, len(ageKeys))
	for _, key := range ageKeys {
		if _, ok := desiredPubkeys[key.Pubkey]; !ok {
			continue
		}
		found[key.Pubkey] = struct{}{}
		ids = append(ids, key.ID)
	}

	missing := make([]string, 0)
	for pubkey := range desiredPubkeys {
		if _, ok := found[pubkey]; !ok {
			missing = append(missing, engine.DisplayPubkey(pubkey))
		}
	}

	sort.Slice(ids, func(i, j int) bool {
		return ids[i].String() < ids[j].String()
	})
	sort.Strings(missing)
	return ids, missing
}

// writeOutputFile writes data to path in place, the way age's --output does, so
// a destination that is a symlink or a device such as /dev/stdout still works.
// New files are created owner-only, matching age-keygen. The mode only applies
// on creation, so an existing file keeps its own permissions; like age-keygen
// this warns rather than changing permissions the caller chose.
func writeOutputFile(path string, data string, what string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}

	if info, statErr := file.Stat(); statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o004 != 0 {
		fmt.Fprintf(os.Stderr, "warn: writing %s to a world-readable file\n", what)
	}

	if _, err := file.WriteString(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("failed to write to output file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("failed to write to output file: %w", err)
	}
	return nil
}

func writeRepoInitKeyIDs(path string, ids []restic.ID) error {
	if len(ids) == 0 {
		return errors.New("no age key IDs available for output")
	}

	ids = append([]restic.ID(nil), ids...)
	sort.Slice(ids, func(i, j int) bool {
		return ids[i].String() < ids[j].String()
	})

	var out strings.Builder
	lastID := ""
	for _, id := range ids {
		if id.String() == lastID {
			continue
		}
		out.WriteString(id.Str() + "\n")
		lastID = id.String()
	}

	return writeOutputFile(path, out.String(), "key ids")
}

type outputInput struct {
	flag string
	path string
}

func validateOutputPaths(output string, inputs []outputInput) error {
	if output == "" {
		return nil
	}

	for _, input := range inputs {
		if input.path == "" {
			continue
		}

		same, err := sameFilePath(output, input.path)
		if err != nil {
			return fmt.Errorf("failed to compare --output and %s: %w", input.flag, err)
		}
		if same {
			return fmt.Errorf("--output must not refer to the same file as %s", input.flag)
		}
	}
	return nil
}

func sameFilePath(pathA, pathB string) (bool, error) {
	absA, err := filepath.Abs(pathA)
	if err != nil {
		return false, err
	}
	absB, err := filepath.Abs(pathB)
	if err != nil {
		return false, err
	}
	if filepath.Clean(absA) == filepath.Clean(absB) {
		return true, nil
	}

	infoA, errA := os.Stat(absA)
	if errA != nil && !errors.Is(errA, os.ErrNotExist) {
		return false, errA
	}
	infoB, errB := os.Stat(absB)
	if errB != nil && !errors.Is(errB, os.ErrNotExist) {
		return false, errB
	}
	if errA == nil && errB == nil {
		return os.SameFile(infoA, infoB), nil
	}
	return false, nil
}

func readRecipientsFile(path string) ([]engine.Recipient, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var recipients []engine.Recipient
	err = json.Unmarshal(data, &recipients)
	if err != nil {
		return nil, fmt.Errorf("failed to parse recipients file as JSON: %w", err)
	}
	if recipients == nil {
		return nil, errors.New("recipients file must contain a JSON array")
	}

	return recipients, nil
}

// readPasswordViaIdentityPreferring runs the identity command if there is one,
// then decrypts a key's password with the identity file, trying keys for the
// preferred public keys first.
func readPasswordViaIdentityPreferring(ctx context.Context, r *engine.Repo, opts globalOptions, preferredPubkeys map[string]engine.Recipient) (string, restic.ID, error) {
	closeIdentityCommand, err := readIdentityCommand(ctx, &opts)
	if err != nil {
		return "", restic.ID{}, fmt.Errorf("Resolving identity failed: %w", err) //nolint:staticcheck // matches restic's capitalized message
	}
	defer closeIdentityCommand()

	if opts.identityFile == "" {
		return "", restic.ID{}, errors.New("no identity file specified")
	}

	return r.IdentityPassword(ctx, ageProgram{path: opts.ageProgram, identityFile: opts.identityFile}, preferredPubkeys, opts.KeyHint)
}

func readPasswordViaIdentity(ctx context.Context, opts passwordOptions) (string, error) {
	r, err := engine.Open(ctx, opts.engineOptions())
	if err != nil {
		return "", err
	}
	defer func() {
		_ = r.Close()
	}()

	password, _, err := readPasswordViaIdentityPreferring(ctx, r, opts.globalOptions, nil)
	return password, err
}

// helperContextErr reports why a helper command was killed, so an interrupt or
// a timeout is not masked by the process exit status the helper returns.
func helperContextErr(ctx context.Context, timeoutMsg string) error {
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return errors.New(timeoutMsg)
	case context.Canceled:
		return ctx.Err()
	default:
		return nil
	}
}

func runHelperCommand(ctx context.Context, args []string, kind string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stderr = os.Stderr
	cmd.WaitDelay = time.Second

	output, err := cmd.Output()
	if err != nil {
		if cerr := helperContextErr(ctx, fmt.Sprintf("timeout exceeded while executing %s command", kind)); cerr != nil {
			return nil, cerr
		}
		return nil, err
	}
	return output, nil
}

func readIdentityCommand(ctx context.Context, opts *globalOptions) (func(), error) {
	noop := func() {}

	if opts.identityCommand == "" {
		return noop, nil
	}

	if opts.identityFile != "" {
		fmt.Fprintf(os.Stderr, "warn: ignoring identity-command, identity-file already set\n")

		return noop, nil
	}
	if strings.TrimSpace(opts.identityCommand) == "" {
		return noop, errors.New("identity command is empty")
	}

	args, err := backend.SplitShellStrings(opts.identityCommand)
	if err != nil {
		return noop, fmt.Errorf("failed to split shell string: %w", err)
	}
	if len(args) == 0 {
		return noop, errors.New("identity command is empty")
	}

	output, err := runHelperCommand(ctx, args, "identity")
	if err != nil {
		return noop, err
	}

	filename, closeCallback, err := writeTempFile("identity-*", output)
	if err != nil {
		return noop, err
	}

	opts.identityFile = filename

	return closeCallback, nil
}

func writeTempFile(pattern string, data []byte) (string, func(), error) {
	tmpFile, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", nil, fmt.Errorf("failed to create temporary file: %w", err)
	}
	name := tmpFile.Name()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(name)
		return "", nil, fmt.Errorf("failed to write to temporary file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(name)
		return "", nil, fmt.Errorf("failed to close temporary file: %w", err)
	}

	return name, func() { _ = os.Remove(name) }, nil
}

var errNoPassword = errors.New("no password given")

// readPassword resolves the repository password. An explicit --password wins,
// then restic's own order applies: the password command beats a password file,
// which beats RESTIC_PASSWORD.
func readPassword(ctx context.Context, gopts globalOptions, opts passwordSourceOptions) (string, error) {
	if gopts.InsecureNoPassword {
		return "", nil
	}

	switch {
	case opts.password != "":
		return opts.password, nil
	case gopts.PasswordCommand != "":
		return readPasswordFromCommand(ctx, gopts.PasswordCommand)
	case gopts.PasswordFile != "":
		return readPasswordFromFile(gopts.PasswordFile)
	case os.Getenv("RESTIC_PASSWORD") != "":
		return os.Getenv("RESTIC_PASSWORD"), nil
	default:
		return "", errNoPassword
	}
}

// validatePasswordSources rejects conflicting sources before a command runs,
// mirroring where restic validates them in global.Options.PreRun. Commands that
// never consult a password, such as password and from-password, skip it.
func validatePasswordSources(gopts globalOptions) error {
	if gopts.PasswordFile != "" && gopts.PasswordCommand != "" {
		return errors.Fatal("Password file and command are mutually exclusive options")
	}
	return nil
}

func readPasswordFromFile(passwordFile string) (string, error) {
	s, err := textfile.Read(passwordFile)
	if err != nil {
		return "", fmt.Errorf("failed to read password file: %w", err)
	}

	password := strings.TrimSpace(string(s))
	if password == "" {
		return "", errors.New("empty password file")
	}

	return password, nil
}

func readPasswordFromCommand(ctx context.Context, passwordCommand string) (string, error) {
	if strings.TrimSpace(passwordCommand) == "" {
		return "", errors.New("password command is empty")
	}

	args, err := backend.SplitShellStrings(passwordCommand)
	if err != nil {
		return "", err
	}
	if len(args) == 0 {
		return "", errors.New("password command is empty")
	}

	output, err := runHelperCommand(ctx, args, "password")
	if err != nil {
		if ctx.Err() != nil {
			return "", err
		}
		return "", fmt.Errorf("failed to execute password command: %w", err)
	}

	password := strings.TrimSpace(string(output))
	if password == "" {
		return "", errors.New("empty password command output")
	}

	return password, nil
}

func openRepositoryWithPassword(ctx context.Context, opts commonOptions) (*engine.Repo, error) {
	return openRepositoryWithPasswordPreferring(ctx, opts, nil)
}

func openRepositoryWithPasswordPreferring(ctx context.Context, opts commonOptions, preferredPubkeys map[string]engine.Recipient) (*engine.Repo, error) {
	r, err := engine.Open(ctx, opts.engineOptions())
	if err != nil {
		return nil, err
	}

	if opts.InsecureNoPassword && (opts.password != "" || opts.PasswordCommand != "" || opts.PasswordFile != "" || os.Getenv("RESTIC_PASSWORD") != "") {
		_ = r.Close()
		return nil, errors.Fatal("--insecure-no-password must not be specified together with providing a password via a cli option or environment variable")
	}

	var identityKeyID restic.ID
	password, err := readPassword(ctx, opts.globalOptions, opts.passwordSourceOptions)
	if err != nil {
		if errors.Is(err, errNoPassword) && (opts.identityFile != "" || opts.identityCommand != "") {
			password, identityKeyID, err = readPasswordViaIdentityPreferring(ctx, r, opts.globalOptions, preferredPubkeys)
		}

		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("Fatal: Resolving password failed: %w", err)
		}
	}

	if err := r.OpenKey(ctx, password, opts.KeyHint, identityKeyID); err != nil {
		_ = r.Close()
		return nil, err
	}

	return r, nil
}

// repoInitSuccess mirrors restic's init JSON, extended with the age key IDs
// this command writes.
type repoInitSuccess struct {
	MessageType string   `json:"message_type"` // "initialized" or "already_initialized"
	ID          string   `json:"id,omitempty"`
	Repository  string   `json:"repository"`
	AgeKeyIDs   []string `json:"ageKeyIds,omitempty"`
}

// resolveRepo mirrors restic's handling of -r and --repository-file, so a
// repository configured for restic works here without change.
// resolveFromRepo mirrors restic's source-repository handling, so a repository
// configured for restic copy resolves the same way here.
func resolveFromRepo(opts *passwordOptions) error {
	if opts.fromRepo == "" && opts.fromRepositoryFile == "" {
		return errors.Fatal("Please specify a source repository location (--from-repo or --from-repository-file)")
	}
	if opts.fromRepo != "" && opts.fromRepositoryFile != "" {
		return errors.Fatal("Options --from-repo and --from-repository-file are mutually exclusive, please specify only one")
	}

	opts.Repo = opts.fromRepo
	opts.RepositoryFile = opts.fromRepositoryFile
	opts.repositoryFileFlag = "--from-repository-file"
	opts.repoResolved = false
	return resolveRepo(&opts.globalOptions, &opts.repoOptions)
}

func resolveRepo(gopts *globalOptions, opts *repoOptions) error {
	if opts.repoResolved {
		return nil
	}
	opts.repoResolved = true

	if gopts.Repo == "" && gopts.RepositoryFile == "" {
		return errors.Fatal("Please specify repository location (-r or --repository-file)")
	}

	if gopts.RepositoryFile == "" {
		return nil
	}
	if gopts.Repo != "" {
		return errors.Fatal("Options -r and --repository-file are mutually exclusive, please specify only one")
	}

	s, err := textfile.Read(gopts.RepositoryFile)
	if errors.Is(err, os.ErrNotExist) {
		return errors.Fatalf("%s does not exist", gopts.RepositoryFile)
	}
	if err != nil {
		return err
	}

	gopts.Repo = strings.TrimSpace(string(s))
	if gopts.Repo == "" {
		return errors.Fatalf("empty repository file %s", gopts.RepositoryFile)
	}
	return nil
}

func repositoryDisplayLocation(opts globalOptions) string {
	return location.StripPassword(opts.Backends, opts.Repo)
}

func verbosef(gopts globalOptions, format string, args ...interface{}) {
	if gopts.Quiet {
		return
	}
	fmt.Fprintf(os.Stderr, format, args...)
}

func printTable(headers []string, rows [][]string) {
	padding := 2
	numCols := len(headers)

	colWidths := make([]int, numCols)

	for i, h := range headers {
		if i < numCols && len(h) > colWidths[i] {
			colWidths[i] = len(h)
		}
	}

	for _, row := range rows {
		for i, cell := range row {
			if i < numCols && len(cell) > colWidths[i] {
				colWidths[i] = len(cell)
			}
		}
	}

	totalWidth := 0
	for _, w := range colWidths {
		totalWidth += w
	}
	totalWidth += (numCols - 1) * padding

	printRow(headers, colWidths, padding)
	divider := strings.Repeat("-", totalWidth)
	fmt.Println(divider)

	for _, row := range rows {
		printRow(row, colWidths, padding)
	}

	divider = strings.Repeat("-", totalWidth)
	fmt.Println(divider)
}

func printRow(row []string, colWidths []int, padding int) {
	for i, cell := range row {
		if i >= len(colWidths) {
			break
		}
		fmt.Printf("%-*s", colWidths[i], cell)
		if i < len(colWidths)-1 {
			fmt.Print(strings.Repeat(" ", padding))
		}
	}
	fmt.Println()
}
