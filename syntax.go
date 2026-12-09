package atdid

import (
	"strconv"
	"strings"

	"codeberg.org/reiver/go-erorr"
	"codeberg.org/reiver/go-field"
)

// MaxLength is the longest a DID may be, in ATProto.
const MaxLength = 2048

const (
	PrefixPLC = "did:plc:"
	PrefixWeb = "did:web:"
)

const plcLength = len(PrefixPLC) + 24

// MaxHostnameLength is the longest a did:web's hostname may be — the same as a handle's.
const MaxHostnameLength = 253

// maxLabelLength is the longest one label of a hostname may be.
const maxLabelLength = 63

// localhostHost is the one host, other than a hostname, that ATProto allows in a did:web (for testing and development).
const localhostHost = "localhost"

// localhostPortPrefix is how a did:web for localhost gives a port ("%3A" is an encoded ":").
const localhostPortPrefix = localhostHost + "%3A"

// IsValid returns whether 'did' has ATProto's DID syntax — with any DID method.
//
// That is: "did:", a method of lower-case letters, ":", then one or more of [a-zA-Z0-9._:%-], not ending in ":" or "%"; at most [MaxLength] characters.
// (Percent-encoding is not checked.)
//
// The "did:" must be lower case. Note that this is ATProto's rule, and NOT how a URI scheme works:
// RFC 3986 §3.1 says a scheme is case-insensitive, and that an implementation "should accept uppercase letters
// as equivalent to lowercase in scheme names". But ATProto's own test vectors list "DID:method:val" as invalid
// (testdata/did_syntax_invalid.txt), and IsValid is what those vectors are run against, so IsValid follows them.
//
// [Validate] does NOT follow them on this point — it accepts a "did:" scheme in any letter-case. So
// IsValid("DID:plc:…") is false while Validate("DID:plc:…") is nil. That is deliberate: IsValid answers
// "is this ATProto's syntax", and Validate answers "will this package work with this DID".
//
// See also [Validate], which also requires one of the DID methods ATProto allows.
func IsValid(did string) bool {
	if MaxLength < len(did) {
		return false
	}

	rest, found := strings.CutPrefix(did, "did:")
	if !found {
		return false
	}

	method, msid, found := strings.Cut(rest, ":")
	if !found || "" == method || "" == msid {
		return false
	}

	for index := 0; index < len(method); index++ {
		var c byte = method[index]
		if c < 'a' || 'z' < c {
			return false
		}
	}

	for index := 0; index < len(msid); index++ {
		var c byte = msid[index]
		switch {
		case 'a' <= c && c <= 'z':
		case 'A' <= c && c <= 'Z':
		case '0' <= c && c <= '9':
		case '.' == c, '_' == c, ':' == c, '%' == c, '-' == c:
		default:
			return false
		}
	}

	switch msid[len(msid)-1] {
	case ':', '%':
		return false
	}

	return true
}

// IsPLC returns whether 'did' is a did:plc — "did:plc:" then 24 characters of [a-z2-7].
func IsPLC(did string) bool {
	if plcLength != len(did) {
		return false
	}
	if !strings.HasPrefix(did, PrefixPLC) {
		return false
	}

	for index := len(PrefixPLC); index < len(did); index++ {
		var c byte = did[index]
		switch {
		case 'a' <= c && c <= 'z':
		case '2' <= c && c <= '7':
		default:
			return false
		}
	}

	return true
}

// IsWeb returns whether 'did' is a did:web that ATProto allows — a hostname only (ex: "did:web:example.com").
//
// The hostname has the same syntax as an ATProto handle (see [isHostname]).
// ATProto does not allow paths. And it allows localhost (ex: "did:web:localhost"), with an optional port (ex: "did:web:localhost%3A8080"), only for testing and development.
func IsWeb(did string) bool {
	if !IsValid(did) {
		return false
	}

	msid, found := strings.CutPrefix(did, PrefixWeb)
	if !found {
		return false
	}

	if port, found := strings.CutPrefix(msid, localhostPortPrefix); found {
		return isPort(port)
	}
	if localhostHost == msid {
		return true
	}

	return isHostname(msid)
}

// isHostname returns whether 's' is a hostname that ATProto allows — the same syntax as an ATProto handle.
//
// That is: two or more labels (see [isHostnameLabel]) separated by "."; the last label — the top-level domain — begins with a letter;
// and at most [MaxHostnameLength] characters in all.
//
// (Which top-level domains ATProto allows is a separate question; this only checks the syntax.)
func isHostname(s string) bool {
	if MaxHostnameLength < len(s) {
		return false
	}

	var labels int
	var begin int
	var last string

	for index := 0; index <= len(s); index++ {
		if index < len(s) && '.' != s[index] {
			continue
		}

		last = s[begin:index]
		if !isHostnameLabel(last) {
			return false
		}
		labels++
		begin = index + 1
	}

	if labels < 2 {
		return false
	}

	// The top-level domain must begin with a letter. (That is also what makes an IP address not a hostname.)
	switch c := last[0]; {
	case 'a' <= c && c <= 'z':
	case 'A' <= c && c <= 'Z':
	default:
		return false
	}

	return true
}

// isHostnameLabel returns whether 'label' is one label of a hostname — 1 to [maxLabelLength] characters of [a-zA-Z0-9-], not beginning or ending with "-".
func isHostnameLabel(label string) bool {
	if "" == label || maxLabelLength < len(label) {
		return false
	}

	if '-' == label[0] || '-' == label[len(label)-1] {
		return false
	}

	for index := 0; index < len(label); index++ {
		var c byte = label[index]
		switch {
		case 'a' <= c && c <= 'z':
		case 'A' <= c && c <= 'Z':
		case '0' <= c && c <= '9':
		case '-' == c:
		default:
			return false
		}
	}

	return true
}

func isPort(s string) bool {
	if "" == s || 5 < len(s) {
		return false
	}
	for index := 0; index < len(s); index++ {
		if s[index] < '0' || '9' < s[index] {
			return false
		}
	}

	port, err := strconv.Atoi(s)
	return nil == err && port <= 65535
}

// Validate returns an error unless 'did' is a valid DID whose DID method ATProto allows — a did:plc (see [IsPLC]) or a did:web (see [IsWeb]).
//
// The "did:" scheme may be in any letter-case: "DID:plc:…" and "did:plc:…" are the same DID.
// RFC 3986 §3.1 says a URI scheme is case-insensitive, and that an implementation "should accept uppercase
// letters as equivalent to lowercase in scheme names".
//
// This is where Validate and [IsValid] part company — IsValid("DID:plc:…") is false, because ATProto's test
// vectors say so, and IsValid is the function those vectors are run against. Validate is this package's own
// gate, and no test vector covers it, so it can be correct about URIs instead.
//
// The DID METHOD name is a different matter, and is lower-case only: DID Core's ABNF is
// method-char = %x61-7A / DIGIT. So "did:PLC:…" and "did:WEB:…" are not valid, in either function.
func Validate(did string) error {
	var candidate string = lowerScheme(did)

	if !IsValid(candidate) {
		return erorr.Wrap(ErrBadDID, "bad DID syntax", field.String("did", did))
	}

	switch {
	case strings.HasPrefix(candidate, PrefixPLC):
		if !IsPLC(candidate) {
			return erorr.Wrap(ErrBadDID, "bad did:plc — must be \"did:plc:\" then 24 characters of [a-z2-7]", field.String("did", did))
		}
	case strings.HasPrefix(candidate, PrefixWeb):
		if !IsWeb(candidate) {
			return erorr.Wrap(ErrBadDID, "bad did:web — must be a hostname only (a port only for localhost)", field.String("did", did))
		}
	default:
		return erorr.Wrap(ErrUnsupportedMethod, "unsupported DID method", field.String("did", did))
	}

	return nil
}

// lowerScheme returns 'did' with its "did:" scheme in lower case.
//
// A URI scheme is case-insensitive (RFC 3986 §3.1), so "DID:", "Did:" and "did:" are the same scheme.
// Only the scheme is touched — the DID method name and the method-specific identifier are left exactly as they are.
//
// It returns 'did' unchanged, and without allocating, when the scheme is already lower case, or when 'did' does
// not begin with a "did:" scheme at all.
func lowerScheme(did string) string {
	const scheme string = "did:"

	if len(did) < len(scheme) {
		return did
	}

	var prefix string = did[:len(scheme)]

	if scheme == prefix {
		return did
	}
	if !strings.EqualFold(prefix, scheme) {
		return did
	}

	return scheme + did[len(scheme):]
}

// webDocumentURL returns where a did:web's DID document is — "https://<host>/.well-known/did.json" (or "http://" for localhost).
//
// 'did' must already have passed [IsWeb].
func webDocumentURL(did string) string {
	var host string = strings.Replace(strings.TrimPrefix(did, PrefixWeb), "%3A", ":", 1)

	var scheme string = "https"
	if "localhost" == host || strings.HasPrefix(host, "localhost:") {
		scheme = "http"
	}

	return scheme + "://" + host + "/.well-known/did.json"
}
