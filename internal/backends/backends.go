// Package backends holds the storage backends a program has linked in by
// importing packages under backend/.
package backends

import "github.com/josh/restic-api/api/backend/location"

var registry = location.NewRegistry()

// Register makes a backend's location scheme usable. It is called from the
// init function of a package under backend/, and panics if the scheme is
// already registered.
func Register(factory location.Factory) {
	registry.Register(factory)
}

// Registry is every backend registered so far.
func Registry() *location.Registry {
	return registry
}
