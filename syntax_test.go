package atdid_test

import (
	"bufio"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/reiver/go-atdid"
)

// readLines returns a fixture file's lines, without blank lines and "#" comments.
func readLines(t *testing.T, path string) []string {
	t.Helper()

	file, err := os.Open(path)
	if nil != err {
		t.Fatalf("Did not expect an error but actually got one: (%T) %s", err, err)
	}
	defer file.Close()

	var lines []string
	var scanner *bufio.Scanner = bufio.NewScanner(file)
	for scanner.Scan() {
		var line string = scanner.Text()
		if "" == strings.TrimSpace(line) || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); nil != err {
		t.Fatalf("Did not expect an error but actually got one: (%T) %s", err, err)
	}
	if len(lines) < 1 {
		t.Fatalf("Expected some lines in %q, but there were none.", path)
	}
	return lines
}

func TestIsValid_interop(t *testing.T) {
	for _, did := range readLines(t, "testdata/did_syntax_valid.txt") {
		if !atdid.IsValid(did) {
			t.Errorf("Expected %q to be valid, but it was not.", did)
		}
	}

	for _, did := range readLines(t, "testdata/did_syntax_invalid.txt") {
		if atdid.IsValid(did) {
			t.Errorf("Expected %q to not be valid, but it was.", did)
		}
	}
}

func TestIsValid_length(t *testing.T) {
	var did string = "did:method:" + strings.Repeat("v", atdid.MaxLength-len("did:method:"))
	if !atdid.IsValid(did) {
		t.Errorf("Expected a %d-character DID to be valid, but it was not.", len(did))
	}
	if atdid.IsValid(did + "v") {
		t.Errorf("Expected a %d-character DID to not be valid, but it was.", len(did)+1)
	}
}

func TestIsPLC(t *testing.T) {
	tests := []struct {
		DID      string
		Expected bool
	}{
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: true},
		{DID: "did:plc:7iza6de2dwap2sbkpav7c6c6", Expected: true},
		{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Expected: true},
		{DID: "did:plc:222222222222222222222222", Expected: true},

		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oi", Expected: false},   // 23
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oizz", Expected: false}, // 25
		{DID: "did:plc:Ewvi7nxzyoun6zhxrhs64oiz", Expected: false},  // upper-case
		{DID: "did:plc:ewvi1nxzyoun6zhxrhs64oiz", Expected: false},  // "1" is not base32
		{DID: "did:plc:ewvi8nxzyoun6zhxrhs64oiz", Expected: false},  // "8" is not base32
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oi:", Expected: false},
		{DID: "did:PLC:ewvi7nxzyoun6zhxrhs64oiz", Expected: false},
		{DID: "did:web:ewvi7nxzyoun6zhxrhs64oiz", Expected: false},
		{DID: "", Expected: false},
	}

	for _, test := range tests {
		if actual := atdid.IsPLC(test.DID); test.Expected != actual {
			t.Errorf("For %q, expected %t but actually got %t.", test.DID, test.Expected, actual)
		}
	}
}

func TestIsWeb(t *testing.T) {
	tests := []struct {
		DID      string
		Expected bool
	}{
		{DID: "did:web:example.com", Expected: true},
		{DID: "did:web:mirror.example.com", Expected: true},
		{DID: "did:web:Example.COM", Expected: true},
		{DID: "did:web:xn--bcher-kva.example", Expected: true},
		{DID: "did:web:localhost", Expected: true},
		{DID: "did:web:localhost%3A1234", Expected: true},
		{DID: "did:web:localhost%3A65535", Expected: true},

		{DID: "did:web:example.com%3A8080", Expected: false},     // a port, not localhost
		{DID: "did:web:localhost%3A65536", Expected: false},      // not a port
		{DID: "did:web:localhost%3A", Expected: false},           // no port
		{DID: "did:web:localhost%3Ax", Expected: false},          // not a port
		{DID: "did:web:localhost%3a1234", Expected: false},       // only "%3A"
		{DID: "did:web:example.com:user:alice", Expected: false}, // a path
		{DID: "did:web:localhost:user", Expected: false},         // a path
		{DID: "did:web::example.com", Expected: false},
		{DID: "did:web:exa%6Dple.com", Expected: false},
		{DID: "did:web:", Expected: false},
		{DID: "did:web:example.com:", Expected: false},
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: false},
		{DID: "did:webs:example.com", Expected: false},
		{DID: "", Expected: false},
	}

	for _, test := range tests {
		if actual := atdid.IsWeb(test.DID); test.Expected != actual {
			t.Errorf("For %q, expected %t but actually got %t.", test.DID, test.Expected, actual)
		}
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		DID      string
		Expected error
	}{
		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: nil},
		{DID: "did:web:example.com", Expected: nil},
		{DID: "did:web:localhost%3A1234", Expected: nil},

		{DID: "did:plc:ewvi7nxzyoun6zhxrhs64oi", Expected: atdid.ErrBadDID},
		{DID: "did:web:example.com:user", Expected: atdid.ErrBadDID},
		{DID: "did:web:example.com%3A443", Expected: atdid.ErrBadDID},
		{DID: "did:key:zQ3shunBKsXixLxKtC5qeSG9E4J5RkGN57im31pcTzbNQnm5w", Expected: atdid.ErrUnsupportedMethod},
		{DID: "did:example:123456789abcdefghi", Expected: atdid.ErrUnsupportedMethod},
		// "DID:plc:…" used to be ErrBadDID here. It is now accepted — a URI scheme is case-insensitive
		// (RFC 3986 §3.1). See TestValidate_schemeCaseInsensitive, and note that IsValid still rejects it
		// so that the interop vectors keep passing unchanged.
		{DID: "DID:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: nil},
		{DID: "at://did:plc:ewvi7nxzyoun6zhxrhs64oiz", Expected: atdid.ErrBadDID},
		{DID: "", Expected: atdid.ErrBadDID},
	}

	for _, test := range tests {
		err := atdid.Validate(test.DID)
		if nil == test.Expected {
			if nil != err {
				t.Errorf("For %q, did not expect an error but actually got one: (%T) %s", test.DID, err, err)
			}
			continue
		}
		if !errors.Is(err, test.Expected) {
			t.Errorf("For %q, expected an error wrapping %q but actually got: %v", test.DID, test.Expected, err)
		}
	}
}

// TestIsWeb_hostname checks that a did:web's identifier is an actual hostname.
//
// ATProto gives a did:web the same hostname syntax as a handle: two or more labels separated by ".";
// each label 1 to 63 characters of [a-zA-Z0-9-], not beginning or ending with "-"; the last label beginning with a letter;
// and at most atdid.MaxHostnameLength characters in all.
//
// "localhost" (with an optional port) is the one exception.
//
// See: https://atproto.com/specs/did and https://atproto.com/specs/handle
func TestIsWeb_hostname(t *testing.T) {
	tests := []struct {
		DID      string
		Expected bool
	}{
		{DID: "did:web:example.com", Expected: true},
		{DID: "did:web:mirror.example.com", Expected: true},
		{DID: "did:web:xn--bcher-kva.example", Expected: true},
		{DID: "did:web:a-b.example.com", Expected: true},
		{DID: "did:web:1.example.com", Expected: true},
		{DID: "did:web:" + strings.Repeat("a", 63) + ".com", Expected: true},
		{DID: "did:web:localhost", Expected: true},
		{DID: "did:web:localhost%3A2583", Expected: true},

		{DID: "did:web:.", Expected: false},
		{DID: "did:web:..", Expected: false},
		{DID: "did:web:-", Expected: false},
		{DID: "did:web:example.com.", Expected: false},                        // a trailing "."
		{DID: "did:web:.example.com", Expected: false},                        // a leading "."
		{DID: "did:web:exa..mple.com", Expected: false},                       // an empty label
		{DID: "did:web:com", Expected: false},                                 // only one label
		{DID: "did:web:a_b.example.com", Expected: false},                     // "_" is not allowed in a hostname
		{DID: "did:web:-example.com", Expected: false},                        // a label begins with "-"
		{DID: "did:web:example-.com", Expected: false},                        // a label ends with "-"
		{DID: "did:web:255.255.255.255", Expected: false},                     // an IP address, not a hostname
		{DID: "did:web:example.123", Expected: false},                         // the last label must begin with a letter
		{DID: "did:web:" + strings.Repeat("a", 64) + ".com", Expected: false}, // a label is at most 63 characters
	}

	for _, test := range tests {
		if actual := atdid.IsWeb(test.DID); test.Expected != actual {
			t.Errorf("For %q, expected %t but actually got %t.", test.DID, test.Expected, actual)
		}
	}
}

func TestIsWeb_hostnameLength(t *testing.T) {
	// 125 "a." labels (250 characters) then "com" — 253 characters in all, the longest a hostname may be.
	var longest string = strings.Repeat("a.", 125) + "com"
	if 253 != len(longest) {
		t.Fatalf("Expected a 253-character hostname but actually built a %d-character one.", len(longest))
	}

	if !atdid.IsWeb("did:web:" + longest) {
		t.Errorf("Expected a %d-character hostname to be valid, but it was not.", len(longest))
	}
	if atdid.IsWeb("did:web:" + longest + "m") {
		t.Errorf("Expected a %d-character hostname to not be valid, but it was.", len(longest)+1)
	}
}

// TestValidate_schemeCaseInsensitive checks that Validate accepts a "did:" scheme in any letter-case.
//
// RFC 3986 §3.1: "Although schemes are case-insensitive, the canonical form is lowercase ... an implementation
// should accept uppercase letters as equivalent to lowercase in scheme names."
//
// The DID method name is a different matter: DID Core's ABNF is method-char = %x61-7A / DIGIT, so the method
// really is lower-case only, and "did:WEB:" and "did:PLC:" stay invalid.
func TestValidate_schemeCaseInsensitive(t *testing.T) {
	for _, did := range []string{
		"DID:plc:ewvi7nxzyoun6zhxrhs64oiz",
		"Did:plc:ewvi7nxzyoun6zhxrhs64oiz",
		"dId:plc:ewvi7nxzyoun6zhxrhs64oiz",
		"DID:web:example.com",
		"DID:web:Example.COM",
	} {
		if err := atdid.Validate(did); nil != err {
			t.Errorf("Expected %q to validate, but actually got an error: (%T) %s", did, err, err)
		}
	}

	for _, did := range []string{
		"did:PLC:ewvi7nxzyoun6zhxrhs64oiz",
		"did:Plc:ewvi7nxzyoun6zhxrhs64oiz",
		"did:WEB:example.com",
		"DID:PLC:ewvi7nxzyoun6zhxrhs64oiz",
	} {
		if err := atdid.Validate(did); nil == err {
			t.Errorf("Expected %q to NOT validate, because a DID method name is lower-case only, but it did.", did)
		}
	}
}

// TestIsValid_schemeStaysStrict pins IsValid to ATProto's syntax, which is NOT case-insensitive about "did:".
//
// "DID:method:val" is line 11 of testdata/did_syntax_invalid.txt. IsValid is the function the interop vectors
// are run against, so it must keep rejecting it — even though RFC 3986 says a "DID:" scheme is the same scheme,
// and even though [Validate] accepts it.
func TestIsValid_schemeStaysStrict(t *testing.T) {
	for _, did := range []string{
		"DID:method:val",
		"DID:plc:ewvi7nxzyoun6zhxrhs64oiz",
		"DID:web:example.com",
	} {
		if atdid.IsValid(did) {
			t.Errorf("Expected IsValid(%q) to be false, to match the interop vectors, but it was true.", did)
		}
	}
}
