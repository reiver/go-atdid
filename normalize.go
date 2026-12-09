package atdid

import (
	"strings"

	"github.com/reiver/go-didplc"
	"github.com/reiver/go-didweb"
)

// Normalize returns the canonical form of 'did', and whether 'did' is a DID that ATProto allows once it is in that form.
//
// Use Normalize on a DID that came from a person — a text input field, a URL path component. ATProto allows that:
// "It is permissible to attempt case normalization when receiving user-controlled input, such as when parsing public URL path components, or text input fields."
//
// Do NOT use Normalize on a DID that came from protocol data — a record, a DID document, a token, the firehose.
// ATProto says to reject those: "protocol implementations should reject DIDs with invalid casing". That is what [Validate] does.
//
// And do not compare DIDs by normalizing them. Normalize so that a plain string comparison is correct, then compare exactly:
// the AT-URI specification asks for "strict normalization … so that the representation is reproducible and can be used with simple string equality checks".
//
// Normalizing means (see github.com/reiver/go-didplc and github.com/reiver/go-didweb):
//
//	┌─────────┬──────────────────────────────────────────────────────────────────────────────────────┐
//	│ did:plc │ all of it is made lower-case                                                         │
//	│ did:web │ the "did:" scheme and the hostname are made lower-case; the path is left alone;      │
//	│         │ the hexadecimal digits of any percent-encoding are made upper-case ("%3a" → "%3A")   │
//	└─────────┴──────────────────────────────────────────────────────────────────────────────────────┘
//
// A DID method name is lower-case by definition, so Normalize cannot fix "did:PLC:…" or "did:WEB:…" — it returns false for those.
func Normalize(did string) (string, bool) {
	var normalized string = normalize(did)

	if "" == normalized {
		return "", false
	}
	if err := Validate(normalized); nil != err {
		return "", false
	}

	return normalized, true
}

// normalize returns the canonical form of 'did', or "" if 'did' is not a did:plc or a did:web.
//
// It does not check that the result is a DID ATProto allows — [Normalize] does that.
func normalize(did string) string {
	switch {
	case hasPrefixFold(did, PrefixPLC):
		return didplc.Normalize(did)
	case hasPrefixFold(did, PrefixWeb):
		return didweb.Normalize(did)
	default:
		return ""
	}
}

// hasPrefixFold returns whether 'did' begins with 'prefix', ignoring letter-case.
//
// Only the "did:" scheme of a DID is case-insensitive — a DID method name is not.
// hasPrefixFold is deliberately loose because it only decides which DID method to hand 'did' to;
// didplc.Normalize and didweb.Normalize each check their own method name.
func hasPrefixFold(did string, prefix string) bool {
	if len(did) < len(prefix) {
		return false
	}

	return strings.EqualFold(did[:len(prefix)], prefix)
}
