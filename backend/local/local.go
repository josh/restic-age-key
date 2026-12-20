// Package local links in restic's local backend, so that a Repository
// location may be a directory: "local:/srv/restic" or plain "/srv/restic".
// Import it for its side effect:
//
//	import _ "github.com/josh/restic-age-key/backend/local"
package local

import (
	"github.com/josh/restic-age-key/internal/backends"
	resticlocal "github.com/josh/restic-api/api/backend/local"
)

func init() {
	backends.Register(resticlocal.NewFactory())
}
