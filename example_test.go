package resticagekey_test

import (
	"context"
	"errors"
	"log"

	resticagekey "github.com/josh/restic-age-key"
	_ "github.com/josh/restic-age-key/backend/rest"
	_ "github.com/josh/restic-age-key/backend/s3"
)

// This keeps a repository's keys equal to a list of recipients, creating the
// repository first if nothing exists at the location yet. age stands for any
// Age, such as one built on filippo.io/age or one that runs the age program.
func Example() {
	var age resticagekey.Age
	ctx := context.Background()

	repo := &resticagekey.Repository{
		Location: "rest:https://backup.example.com/laptop",
		Age:      age,
	}
	recipients := []resticagekey.Recipient{
		{PublicKey: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p", User: "alice", Host: "laptop"},
		{PublicKey: "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg", User: "backup", Host: "server"},
	}

	changes, err := repo.SetRecipients(ctx, recipients)
	if errors.Is(err, resticagekey.ErrNoRepository) {
		// Every key Init writes is new, so report them as added.
		changes = resticagekey.Changes{}
		changes.Added, err = repo.Init(ctx, recipients, resticagekey.InitOptions{})
	}
	if err != nil {
		log.Fatal(err)
	}
	for _, key := range changes.Added {
		log.Printf("added key %s for %s@%s", key.ID[:8], key.User, key.Host)
	}
	for _, key := range changes.Removed {
		log.Printf("removed key %s for %s@%s", key.ID[:8], key.User, key.Host)
	}
}
