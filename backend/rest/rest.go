// Package rest links in restic's REST backend, so that a Repository location
// may be a REST server: "rest:https://user:pass@host:8000/repo". Credentials
// may also come from RESTIC_REST_USERNAME and RESTIC_REST_PASSWORD, as they do
// for restic. Import it for its side effect:
//
//	import _ "github.com/josh/restic-age-key/backend/rest"
package rest

import (
	"github.com/josh/restic-age-key/internal/backends"
	resticrest "github.com/josh/restic-api/api/backend/rest"
)

func init() {
	backends.Register(resticrest.NewFactory())
}
