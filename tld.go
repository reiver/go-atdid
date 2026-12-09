package atdid

import (
	"strings"
)

// disallowedTLDs are the top-level domains ATProto does not allow — in a handle, and in a did:web alike.
//
// From the handle specification: "To summarize the above, the initial list of disallowed TLDs includes: …"
//
// Note that "test" is NOT on this list. It "is intended for examples, testing, and development.
// It may be used in atproto development, but should fail in real-world environments."
var disallowedTLDs = [...]string{
	"alt",
	"arpa",
	"example",
	"internal",
	"invalid",
	"local",
	"localhost",
	"onion",
}

// IsAllowedTLD returns whether 'did' avoids the top-level domains ATProto does not allow:
// "alt", "arpa", "example", "internal", "invalid", "local", "localhost", and "onion".
//
// This is deliberately NOT part of [IsValid], [IsWeb] or [Validate]. ATProto's handle specification files these
// under "Additional Non-Syntax Restrictions", and says a reserved top-level domain
// "should not fail syntax validation (eg, in atproto Lexicon validation), but they must immediately fail
// any attempt at registration, resolution, etc."
//
// So a DID with one of these top-level domains is still a syntactically valid DID — and [Resolver.Resolve]
// still refuses to resolve it.
//
// IsAllowedTLD returns true for anything that is not a did:web, because nothing else has a top-level domain.
// It also returns true for "did:web:localhost" (with or without a port): that is a bare name with no
// top-level domain at all, and ATProto allows it for testing and development.
//
// See: https://atproto.com/specs/handle
func IsAllowedTLD(did string) bool {
	if !IsWeb(did) {
		return true
	}

	msid, found := strings.CutPrefix(did, PrefixWeb)
	if !found {
		return true
	}

	// "localhost", with or without a port, has no top-level domain.
	if localhostHost == msid || strings.HasPrefix(msid, localhostPortPrefix) {
		return true
	}

	var tld string = msid
	if index := strings.LastIndexByte(msid, '.'); 0 <= index {
		tld = msid[index+1:]
	}

	return isAllowedTLDName(tld)
}

// isAllowedTLDName returns whether 'tld' — one top-level domain, on its own — is one ATProto allows.
//
// A top-level domain is compared without regard to letter-case, so that casing cannot be used to get around the list.
func isAllowedTLDName(tld string) bool {
	for _, disallowed := range disallowedTLDs {
		if strings.EqualFold(tld, disallowed) {
			return false
		}
	}

	return true
}
