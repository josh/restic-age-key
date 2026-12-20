// Package s3 links in restic's S3 backend, so that a Repository location may
// be an S3-compatible bucket: "s3:https://host/bucket/prefix". Credentials and
// region come from wherever restic's S3 backend finds them: environment
// variables such as AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and
// AWS_DEFAULT_REGION, AWS credential files, and IAM credentials. Import it for
// its side effect:
//
//	import _ "github.com/josh/restic-age-key/backend/s3"
package s3

import (
	"github.com/josh/restic-age-key/internal/backends"
	resticS3 "github.com/josh/restic-api/api/backend/s3"
)

func init() {
	backends.Register(resticS3.NewFactory())
}
