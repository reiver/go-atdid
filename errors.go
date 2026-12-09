package atdid

import (
	"codeberg.org/reiver/go-erorr"
)

const (
	ErrBadDID            = erorr.Error("atdid: bad DID")
	ErrBadDocument       = erorr.Error("atdid: bad DID document")
	ErrBadKey            = erorr.Error("atdid: bad key")
	ErrBadService        = erorr.Error("atdid: bad service")
	ErrDisallowedTLD     = erorr.Error("atdid: top-level domain not allowed")
	ErrKeyNotFound       = erorr.Error("atdid: key not found")
	ErrNotFound          = erorr.Error("atdid: DID not found")
	ErrResolutionFailed  = erorr.Error("atdid: DID resolution failed")
	ErrServiceNotFound   = erorr.Error("atdid: service not found")
	ErrTombstoned        = erorr.Error("atdid: DID is tombstoned (deactivated)")
	ErrUnsupportedMethod = erorr.Error("atdid: unsupported DID method — ATProto allows only did:plc and did:web")
)
