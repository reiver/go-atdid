package atdid_test

import (
	"testing"

	"github.com/reiver/go-atdid"
)

func TestNormalize(t *testing.T) {
	tests := []struct {
		DID      string
		Expected string
		Found    bool
	}{
		// Already normalized.
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Found: true},
		{DID: "did:web:example.com", Expected: "did:web:example.com", Found: true},
		{DID: "did:web:localhost", Expected: "did:web:localhost", Found: true},
		{DID: "did:web:localhost%3A2583", Expected: "did:web:localhost%3A2583", Found: true},

		// The "did:" scheme is case-insensitive.
		{DID: "DID:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Found: true},
		{DID: "DiD:web:example.com", Expected: "did:web:example.com", Found: true},

		// A did:plc identifier is lower-case.
		{DID: "did:plc:EWVI7NXZYOUN6ZHXRHS64OIZ", Expected: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Found: true},
		{DID: "DID:plc:EwVi7NxZyOuN6ZhXrHs64OiZ", Expected: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Found: true},

		// A did:web hostname is case-insensitive.
		{DID: "did:web:Example.COM", Expected: "did:web:example.com", Found: true},
		{DID: "DID:web:MiRrOr.ExAmPlE.cOm", Expected: "did:web:mirror.example.com", Found: true},

		// The hexadecimal digits of a percent-encoding are upper-case.
		{DID: "did:web:localhost%3a2583", Expected: "did:web:localhost%3A2583", Found: true},
		{DID: "did:web:LocalHost%3a2583", Expected: "did:web:localhost%3A2583", Found: true},

		// A DID method name is lower-case by definition — normalizing cannot fix it.
		{DID: "did:PLC:ewvi7nxzyoun6zhxrhs64oiz", Found: false},
		{DID: "did:WEB:example.com", Found: false},
		{DID: "DID:PLC:EWVI7NXZYOUN6ZHXRHS64OIZ", Found: false},

		// Normalized, but still not a DID ATProto allows.
		{DID: "did:web:example.com:users:alice", Found: false}, // a path
		{DID: "did:web:Example.COM%3A8080", Found: false},      // a port, and not localhost
		{DID: "did:plc:nope", Found: false},                    // not 24 characters of [a-z2-7]
		{DID: "did:plc:EWVI7NXZYOUN6ZHXRHS64OI", Found: false}, // 23 characters
		{DID: "did:web:NOT A HOSTNAME", Found: false},

		// Not a DID method ATProto allows.
		{DID: "did:key:zQ3shunBKsXixLxKtC5qeSG9E4J5RkGN57im31pcTzbNQnm5w", Found: false},
		{DID: "did:example:123456789abcdefghi", Found: false},
		{DID: "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz", Found: false},
		{DID: "example.com", Found: false},
		{DID: "", Found: false},
	}

	for _, test := range tests {
		normalized, found := atdid.Normalize(test.DID)

		if test.Found != found {
			t.Errorf("For %q, expected found=%t but actually got found=%t (normalized=%q).", test.DID, test.Found, found, normalized)
			continue
		}
		if !found {
			continue
		}
		if test.Expected != normalized {
			t.Errorf("For %q, expected %q but actually got %q.", test.DID, test.Expected, normalized)
		}
	}
}

// TestNormalize_isValid checks that whatever Normalize returns passes [atdid.Validate].
//
// That is the point of Normalize: normalize once, at the edge, and then a plain string comparison is correct.
func TestNormalize_isValid(t *testing.T) {
	for _, did := range []string{
		"did:plc:ewvi7nxzyoun6zhxrhs64oiz",
		"DID:plc:EWVI7NXZYOUN6ZHXRHS64OIZ",
		"did:web:Example.COM",
		"DiD:web:MiRrOr.ExAmPlE.cOm",
		"did:web:LocalHost%3a2583",
	} {
		normalized, found := atdid.Normalize(did)
		if !found {
			t.Errorf("For %q, expected it to normalize, but it did not.", did)
			continue
		}
		if err := atdid.Validate(normalized); nil != err {
			t.Errorf("For %q, the normalized DID %q did not validate: (%T) %s", did, normalized, err, err)
		}
	}
}

// TestNormalize_idempotent checks that normalizing an already normalized DID changes nothing.
func TestNormalize_idempotent(t *testing.T) {
	for _, did := range []string{
		"did:plc:ewvi7nxzyoun6zhxrhs64oiz",
		"DID:plc:EWVI7NXZYOUN6ZHXRHS64OIZ",
		"did:web:Example.COM",
		"did:web:LocalHost%3a2583",
		"did:web:localhost",
	} {
		once, found := atdid.Normalize(did)
		if !found {
			t.Errorf("For %q, expected it to normalize, but it did not.", did)
			continue
		}

		twice, found := atdid.Normalize(once)
		if !found {
			t.Errorf("For %q, the normalized DID %q did not normalize again.", did, once)
			continue
		}
		if once != twice {
			t.Errorf("For %q, normalizing twice gave %q but normalizing once gave %q.", did, twice, once)
		}
	}
}
