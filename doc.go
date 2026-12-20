// Package resticagekey keeps the keys of a restic repository as age-encrypted
// passwords, so a repository opens with an age identity instead of a shared
// password. It is the library behind the restic-age-key command, and the two
// read and write the same key files.
//
// Each key holds a random password, encrypted to one age recipient. Anyone
// with that recipient's identity can decrypt the password and open the
// repository with restic. The age encryption itself is the caller's: a
// Repository takes an Age, which can run the age program, call the
// filippo.io/age library, or do anything else that writes and reads the age
// format.
//
// # Storage backends
//
// A Repository location uses restic's syntax, and its backend has to be linked
// into the program by importing the matching package under backend/ for its
// side effect:
//
//	import _ "github.com/josh/restic-age-key/backend/s3"
//
// Backends take their credentials from the environment variables restic
// itself reads, such as AWS_ACCESS_KEY_ID or RESTIC_REST_USERNAME. That is the
// only configuration the package reads from the environment: it does not read
// RESTIC_REPOSITORY, RESTIC_PASSWORD or any other restic or restic-age-key
// setting, and it never prints, exits or writes anywhere but the repository.
package resticagekey
