package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	resticagekey "github.com/josh/restic-age-key"
	_ "github.com/josh/restic-age-key/backend/local"
)

// libraryMain drives the public package the way another program would, with
// the age program as its Age, so scripts can check that the command line and
// restic read what the library writes, and the other way round.
//
//	library init|set|keys <identity file> [recipients file]
//
// The repository is $RESTIC_REPOSITORY. init and set print one line per key
// added or removed; keys prints one line per key.
func libraryMain() {
	if len(os.Args) < 3 {
		fatalf("usage: library init|set|keys <identity file> [recipients file]")
	}

	repo := &resticagekey.Repository{
		Location: os.Getenv("RESTIC_REPOSITORY"),
		Age:      ageProgram{path: "age", identityFile: os.Args[2]},
	}
	ctx := context.Background()

	var recipients []resticagekey.Recipient
	if len(os.Args) > 3 {
		data, err := os.ReadFile(os.Args[3])
		if err != nil {
			fatalf("%v", err)
		}
		if err := json.Unmarshal(data, &recipients); err != nil {
			fatalf("%v", err)
		}
	}

	switch os.Args[1] {
	case "init":
		keys, err := repo.Init(ctx, recipients, resticagekey.InitOptions{})
		exitOn(err)
		for _, key := range keys {
			fmt.Printf("added %s %s@%s\n", key.PublicKey, key.User, key.Host)
		}
	case "set":
		changes, err := repo.SetRecipients(ctx, recipients)
		for _, key := range changes.Added {
			fmt.Printf("added %s %s@%s\n", key.PublicKey, key.User, key.Host)
		}
		for _, key := range changes.Removed {
			fmt.Printf("removed %s %s@%s\n", key.PublicKey, key.User, key.Host)
		}
		exitOn(err)
	case "keys":
		keys, err := repo.Keys(ctx)
		exitOn(err)
		for _, key := range keys {
			current := ""
			if key.Current {
				current = " current"
			}
			fmt.Printf("%s %s %s@%s%s\n", key.ID[:8], key.PublicKey, key.User, key.Host, current)
		}
	default:
		fatalf("unknown library command %q", os.Args[1])
	}
}

// exitOn reports err, with exit status 10 when nothing exists at the
// location, as the command line does.
func exitOn(err error) {
	if err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, err)
	if errors.Is(err, resticagekey.ErrNoRepository) {
		os.Exit(10)
	}
	os.Exit(1)
}
