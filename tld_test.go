package atdid_test

import (
	"testing"

	"github.com/reiver/go-atdid"
)

// TestIsAllowedTLD checks the top-level domains ATProto does not allow.
//
// These are not a syntax rule. The handle specification puts them under "Additional Non-Syntax Restrictions":
// a reserved top-level domain "should not fail syntax validation (eg, in atproto Lexicon validation),
// but they must immediately fail any attempt at registration, resolution, etc."
//
// So IsValid, IsWeb and Validate accept them, and only Resolve refuses them.
//
// See: https://atproto.com/specs/handle
func TestIsAllowedTLD(t *testing.T) {
	tests := []struct {
		DID      string
		Expected bool
	}{
		{DID: "did:web:example.com", Expected: true},
		{DID: "did:web:mirror.example.com", Expected: true},
		{DID: "did:web:xn--bcher-kva.org", Expected: true},

		// ".test" is for testing and development, and is allowed.
		{DID: "did:web:john.test", Expected: true},
		{DID: "did:web:xn--ls8h.test", Expected: true},

		// "localhost" is a bare name with no top-level domain. ATProto allows it, for testing and development.
		{DID: "did:web:localhost", Expected: true},
		{DID: "did:web:localhost%3A2583", Expected: true},

		// A did:plc has no top-level domain.
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: true},
		{DID: "did:key:zQ3shunBKsXixLxKtC5qeSG9E4J5RkGN57im31pcTzbNQnm5w", Expected: true},
		{DID: "", Expected: true},

		// The 8 top-level domains ATProto disallows.
		{DID: "did:web:something.alt", Expected: false},
		{DID: "did:web:blah.arpa", Expected: false},
		{DID: "did:web:x.example", Expected: false},
		{DID: "did:web:host.internal", Expected: false},
		{DID: "did:web:handle.invalid", Expected: false},
		{DID: "did:web:laptop.local", Expected: false},
		{DID: "did:web:x.localhost", Expected: false},
		{DID: "did:web:2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion", Expected: false},

		// Letter-case must not be a way around it.
		{DID: "did:web:blah.ARPA", Expected: false},
		{DID: "did:web:Laptop.Local", Expected: false},
		{DID: "did:web:X.OnIoN", Expected: false},

		// Only the last label is the top-level domain.
		{DID: "did:web:arpa.example.com", Expected: true},
		{DID: "did:web:local.example.com", Expected: true},
		{DID: "did:web:onion.example.com", Expected: true},
	}

	for _, test := range tests {
		if actual := atdid.IsAllowedTLD(test.DID); test.Expected != actual {
			t.Errorf("For %q, expected %t but actually got %t.", test.DID, test.Expected, actual)
		}
	}
}

// TestIsAllowedTLD_isNotSyntax checks that a disallowed top-level domain still passes syntax validation,
// as the handle specification requires.
func TestIsAllowedTLD_isNotSyntax(t *testing.T) {
	for _, did := range []string{
		"did:web:something.alt",
		"did:web:blah.arpa",
		"did:web:laptop.local",
		"did:web:2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
	} {
		if !atdid.IsValid(did) {
			t.Errorf("Expected %q to pass IsValid, but it did not.", did)
		}
		if !atdid.IsWeb(did) {
			t.Errorf("Expected %q to pass IsWeb, but it did not.", did)
		}
		if err := atdid.Validate(did); nil != err {
			t.Errorf("Expected %q to pass Validate, but it did not: (%T) %s", did, err, err)
		}
	}
}
