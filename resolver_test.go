package atdid_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/reiver/go-atdid"
)

// fakeTransport answers every request with a canned response, and remembers the request.
type fakeTransport struct {
	Status   int
	Header   http.Header
	Body     string
	Err      error
	Requests []*http.Request
}

func (receiver *fakeTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	receiver.Requests = append(receiver.Requests, request)
	if err := request.Context().Err(); nil != err {
		return nil, err
	}
	if nil != receiver.Err {
		return nil, receiver.Err
	}

	var header http.Header = receiver.Header
	if nil == header {
		header = http.Header{}
	}
	var contentLength int64 = -1
	if value := header.Get("Content-Length"); "" != value {
		contentLength, _ = strconv.ParseInt(value, 10, 64)
	}
	return &http.Response{
		StatusCode:    receiver.Status,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(receiver.Body)),
		ContentLength: contentLength,
		Request:       request,
	}, nil
}

func minimalDocument(id string) string {
	return fmt.Sprintf(`{"id":%q,"alsoKnownAs":["at://alice.example.com"]}`, id)
}

func TestResolver_Resolve(t *testing.T) {
	tests := []struct {
		Name        string
		Resolver    atdid.Resolver
		DID         string
		ExpectedURL string
	}{
		{Name: "did:plc default directory", DID: testDID, ExpectedURL: "https://plc.directory/" + testDID},
		{Name: "did:plc other directory", Resolver: atdid.Resolver{PLCDirectory: "https://plc.example.com/"}, DID: testDID, ExpectedURL: "https://plc.example.com/" + testDID},
		{Name: "did:web", DID: "did:web:example.com", ExpectedURL: "https://example.com/.well-known/did.json"},
		{Name: "did:web localhost", DID: "did:web:localhost", ExpectedURL: "http://localhost/.well-known/did.json"},
		{Name: "did:web localhost port", DID: "did:web:localhost%3A2583", ExpectedURL: "http://localhost:2583/.well-known/did.json"},
	}

	for _, test := range tests {
		transport := &fakeTransport{Status: http.StatusOK, Body: minimalDocument(test.DID)}
		var resolver atdid.Resolver = test.Resolver
		resolver.HTTPClient = &http.Client{Transport: transport}

		document, err := resolver.Resolve(context.Background(), test.DID)
		if nil != err {
			t.Errorf("For %s, did not expect an error but actually got one: (%T) %s", test.Name, err, err)
			continue
		}
		if test.DID != document.ID {
			t.Errorf("For %s, expected the document for %q but actually got one for %q.", test.Name, test.DID, document.ID)
		}

		if 1 != len(transport.Requests) {
			t.Errorf("For %s, expected 1 request but actually got %d.", test.Name, len(transport.Requests))
			continue
		}
		var request *http.Request = transport.Requests[0]
		if actual := request.URL.String(); test.ExpectedURL != actual {
			t.Errorf("For %s, expected the URL %q but actually got %q.", test.Name, test.ExpectedURL, actual)
		}
		if http.MethodGet != request.Method {
			t.Errorf("For %s, expected the method %q but actually got %q.", test.Name, http.MethodGet, request.Method)
		}
		if actual := request.Header.Get("Accept"); atdid.Accept != actual {
			t.Errorf("For %s, expected the Accept header %q but actually got %q.", test.Name, atdid.Accept, actual)
		}
	}
}

func TestResolver_Resolve_errors(t *testing.T) {
	const webDID = "did:web:example.com"

	tests := []struct {
		Name      string
		DID       string
		Transport fakeTransport
		MaxSize   int64
		Expected  error
		Requests  int
	}{
		{Name: "bad DID", DID: "did:plc:short", Expected: atdid.ErrBadDID},
		{Name: "unsupported method", DID: "did:key:" + secp256k1Multikey, Expected: atdid.ErrUnsupportedMethod},

		{Name: "plc 404", DID: testDID, Transport: fakeTransport{Status: http.StatusNotFound}, Expected: atdid.ErrNotFound, Requests: 1},
		{Name: "plc 410", DID: testDID, Transport: fakeTransport{Status: http.StatusGone}, Expected: atdid.ErrTombstoned, Requests: 1},
		{Name: "plc 410 is not found", DID: testDID, Transport: fakeTransport{Status: http.StatusGone}, Expected: atdid.ErrNotFound, Requests: 1},
		{Name: "plc 500", DID: testDID, Transport: fakeTransport{Status: http.StatusInternalServerError}, Expected: atdid.ErrResolutionFailed, Requests: 1},
		{Name: "web 404", DID: webDID, Transport: fakeTransport{Status: http.StatusNotFound}, Expected: atdid.ErrNotFound, Requests: 1},
		{Name: "web 410", DID: webDID, Transport: fakeTransport{Status: http.StatusGone}, Expected: atdid.ErrNotFound, Requests: 1},
		{Name: "web 403", DID: webDID, Transport: fakeTransport{Status: http.StatusForbidden}, Expected: atdid.ErrResolutionFailed, Requests: 1},
		{Name: "web 429", DID: webDID, Transport: fakeTransport{Status: http.StatusTooManyRequests}, Expected: atdid.ErrResolutionFailed, Requests: 1},
		{Name: "web 500", DID: webDID, Transport: fakeTransport{Status: http.StatusInternalServerError}, Expected: atdid.ErrResolutionFailed, Requests: 1},
		{Name: "web 503", DID: webDID, Transport: fakeTransport{Status: http.StatusServiceUnavailable}, Expected: atdid.ErrResolutionFailed, Requests: 1},

		{Name: "plc redirect", DID: testDID, Transport: fakeTransport{Status: http.StatusFound, Header: http.Header{"Location": {"https://elsewhere.example.com/"}}}, Expected: atdid.ErrResolutionFailed, Requests: 1},
		{Name: "web redirect", DID: webDID, Transport: fakeTransport{Status: http.StatusMovedPermanently, Header: http.Header{"Location": {"https://elsewhere.example.com/did.json"}}}, Expected: atdid.ErrResolutionFailed, Requests: 1},
		{Name: "network error", DID: testDID, Transport: fakeTransport{Err: errors.New("connection refused")}, Expected: atdid.ErrResolutionFailed, Requests: 1},

		{Name: "too large", DID: testDID, Transport: fakeTransport{Status: http.StatusOK, Body: minimalDocument(testDID)}, MaxSize: int64(len(minimalDocument(testDID)) - 1), Expected: atdid.ErrResolutionFailed, Requests: 1},
		{Name: "too large, by header", DID: testDID, Transport: fakeTransport{Status: http.StatusOK, Header: http.Header{"Content-Length": {"999999999"}}, Body: minimalDocument(testDID)}, Expected: atdid.ErrResolutionFailed, Requests: 1},

		{Name: "not JSON", DID: testDID, Transport: fakeTransport{Status: http.StatusOK, Body: "<html></html>"}, Expected: atdid.ErrBadDocument, Requests: 1},
		{Name: "other DID", DID: testDID, Transport: fakeTransport{Status: http.StatusOK, Body: minimalDocument("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")}, Expected: atdid.ErrBadDocument, Requests: 1},
		{Name: "other did:web", DID: webDID, Transport: fakeTransport{Status: http.StatusOK, Body: minimalDocument("did:web:example.org")}, Expected: atdid.ErrBadDocument, Requests: 1},
	}

	for _, test := range tests {
		var transport *fakeTransport = &test.Transport
		var resolver atdid.Resolver = atdid.Resolver{
			HTTPClient:      &http.Client{Transport: transport},
			MaxDocumentSize: test.MaxSize,
		}

		_, err := resolver.Resolve(context.Background(), test.DID)
		if !errors.Is(err, test.Expected) {
			t.Errorf("For %s, expected an error wrapping %q but actually got: %v", test.Name, test.Expected, err)
		}
		if test.Requests != len(transport.Requests) {
			t.Errorf("For %s, expected %d request(s) but actually got %d.", test.Name, test.Requests, len(transport.Requests))
		}
	}
}

func TestResolver_Resolve_maxSize(t *testing.T) {
	var body string = minimalDocument(testDID)
	transport := &fakeTransport{Status: http.StatusOK, Body: body}
	var resolver atdid.Resolver = atdid.Resolver{
		HTTPClient:      &http.Client{Transport: transport},
		MaxDocumentSize: int64(len(body)),
	}

	if _, err := resolver.Resolve(context.Background(), testDID); nil != err {
		t.Errorf("Did not expect an error for a document of exactly the maximum size, but actually got one: (%T) %s", err, err)
	}
}

func TestResolver_Resolve_doesNotChangeClient(t *testing.T) {
	transport := &fakeTransport{Status: http.StatusFound, Header: http.Header{"Location": {"https://elsewhere.example.com/"}}}
	var client *http.Client = &http.Client{Transport: transport}
	var resolver atdid.Resolver = atdid.Resolver{HTTPClient: client}

	if _, err := resolver.Resolve(context.Background(), testDID); !errors.Is(err, atdid.ErrResolutionFailed) {
		t.Errorf("Expected an error wrapping %q but actually got: %v", atdid.ErrResolutionFailed, err)
	}
	if nil != client.CheckRedirect {
		t.Errorf("Expected the caller's client to be left unchanged, but its CheckRedirect was set.")
	}
}

func TestResolver_Resolve_context(t *testing.T) {
	transport := &fakeTransport{Status: http.StatusOK, Body: minimalDocument(testDID)}
	var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := resolver.Resolve(ctx, testDID); !errors.Is(err, atdid.ErrResolutionFailed) {
		t.Errorf("Expected an error wrapping %q but actually got: %v", atdid.ErrResolutionFailed, err)
	}
}

func TestResolver_Resolve_notFoundIsNotTombstoned(t *testing.T) {
	transport := &fakeTransport{Status: http.StatusNotFound}
	var resolver atdid.Resolver = atdid.Resolver{
		HTTPClient: &http.Client{Transport: transport},
	}

	if _, err := resolver.Resolve(context.Background(), testDID); errors.Is(err, atdid.ErrTombstoned) {
		t.Errorf("Did not expect a 404 to be an error wrapping %q, but it was: %v", atdid.ErrTombstoned, err)
	}
}

// TestResolver_Resolve_webErrorIsNotNotFound checks that an error from a did:web host is not mistaken for the DID not existing.
//
// Only a 404 or a 410 says the DID is not there. Anything else — the host is down, is rate-limiting, is behind a broken proxy —
// means resolution failed, and a caller must not treat it as the account being gone.
func TestResolver_Resolve_webErrorIsNotNotFound(t *testing.T) {
	const webDID = "did:web:example.com"

	for _, status := range []int{
		http.StatusUnauthorized,
		http.StatusForbidden,
		http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
	} {
		transport := &fakeTransport{Status: status}
		var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

		_, err := resolver.Resolve(context.Background(), webDID)
		if !errors.Is(err, atdid.ErrResolutionFailed) {
			t.Errorf("For HTTP status %d, expected an error wrapping %q but actually got: %v", status, atdid.ErrResolutionFailed, err)
		}
		if errors.Is(err, atdid.ErrNotFound) {
			t.Errorf("For HTTP status %d, did not expect an error wrapping %q, but it was: %v", status, atdid.ErrNotFound, err)
		}
	}
}

// TestResolver_Resolve_webGoneIsNotTombstoned checks that a 410 from a did:web host is not reported as a tombstone.
//
// Only the PLC directory tombstones a DID; a did:web host has no such mechanism, so its 410 means only that the document is not there.
func TestResolver_Resolve_webGoneIsNotTombstoned(t *testing.T) {
	transport := &fakeTransport{Status: http.StatusGone}
	var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

	_, err := resolver.Resolve(context.Background(), "did:web:example.com")
	if !errors.Is(err, atdid.ErrNotFound) {
		t.Errorf("Expected an error wrapping %q but actually got: %v", atdid.ErrNotFound, err)
	}
	if errors.Is(err, atdid.ErrTombstoned) {
		t.Errorf("Did not expect a did:web 410 to be an error wrapping %q, but it was: %v", atdid.ErrTombstoned, err)
	}
}

// TestResolver_Resolve_disallowedTLD checks that Resolve refuses a did:web whose top-level domain ATProto disallows,
// and that it does so without making a request.
//
// The handle specification says a reserved top-level domain "must immediately fail any attempt at registration, resolution, etc."
// Resolving one would also mean an HTTP request to an internal, mDNS, or Tor name.
func TestResolver_Resolve_disallowedTLD(t *testing.T) {
	for _, did := range []string{
		"did:web:something.alt",
		"did:web:blah.arpa",
		"did:web:x.example",
		"did:web:host.internal",
		"did:web:handle.invalid",
		"did:web:laptop.local",
		"did:web:x.localhost",
		"did:web:2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
		"did:web:blah.ARPA",
	} {
		transport := &fakeTransport{Status: http.StatusOK, Body: minimalDocument(did)}
		var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

		_, err := resolver.Resolve(context.Background(), did)

		if !errors.Is(err, atdid.ErrDisallowedTLD) {
			t.Errorf("For %q, expected an error wrapping %q but actually got: %v", did, atdid.ErrDisallowedTLD, err)
		}
		if !errors.Is(err, atdid.ErrBadDID) {
			t.Errorf("For %q, expected an error wrapping %q but actually got: %v", did, atdid.ErrBadDID, err)
		}
		if 0 != len(transport.Requests) {
			t.Errorf("For %q, expected no request to be made but actually got %d.", did, len(transport.Requests))
		}
	}
}

// TestResolver_Resolve_allowedTLD checks that the top-level domains ATProto does allow still resolve.
func TestResolver_Resolve_allowedTLD(t *testing.T) {
	for _, did := range []string{
		"did:web:example.com",
		"did:web:john.test",
		"did:web:localhost",
		"did:web:localhost%3A2583",
		"did:web:arpa.example.com",
	} {
		transport := &fakeTransport{Status: http.StatusOK, Body: minimalDocument(did)}
		var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

		if _, err := resolver.Resolve(context.Background(), did); nil != err {
			t.Errorf("For %q, did not expect an error but actually got one: (%T) %s", did, err, err)
		}
	}
}

// TestResolver_Resolve_normalizes checks that Resolve compares the DID it was asked for with the DID document's "id"
// as identifiers, rather than as bytes.
//
// The "did:" scheme is case-insensitive (RFC 3986 §3.1), and an Internet domain name is case-insensitive too, so
// "did:web:Example.COM" and "did:web:example.com" are the same DID. Resolve normalizes both sides before comparing.
//
// It also normalizes before building the URL, so that the request does not carry the odd letter-case in the
// "Host" header or in the TLS SNI.
func TestResolver_Resolve_normalizes(t *testing.T) {
	tests := []struct {
		Name        string
		DID         string
		DocumentID  string
		ExpectedURL string
	}{
		{
			Name:        "uppercase hostname",
			DID:         "did:web:Example.COM",
			DocumentID:  "did:web:example.com",
			ExpectedURL: "https://example.com/.well-known/did.json",
		},
		{
			Name:        "uppercase scheme",
			DID:         "DID:web:example.com",
			DocumentID:  "did:web:example.com",
			ExpectedURL: "https://example.com/.well-known/did.json",
		},
		{
			Name:        "uppercase in the document, not in the request",
			DID:         "did:web:example.com",
			DocumentID:  "did:web:EXAMPLE.com",
			ExpectedURL: "https://example.com/.well-known/did.json",
		},
		{
			Name:        "non-ASCII hostname becomes punycode",
			DID:         "did:web:BÜCHER.com",
			DocumentID:  "did:web:xn--bcher-kva.com",
			ExpectedURL: "https://xn--bcher-kva.com/.well-known/did.json",
		},
		{
			Name:        "lowercase percent-encoded port separator",
			DID:         "did:web:localhost%3a2583",
			DocumentID:  "did:web:localhost%3A2583",
			ExpectedURL: "http://localhost:2583/.well-known/did.json",
		},
		{
			Name:        "uppercase scheme on a did:plc",
			DID:         "DID:plc:EWVI7NXZYOUN6ZHXRHS64OIZ",
			DocumentID:  testDID,
			ExpectedURL: "https://plc.directory/" + testDID,
		},
	}

	for _, test := range tests {
		transport := &fakeTransport{Status: http.StatusOK, Body: minimalDocument(test.DocumentID)}
		var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

		document, err := resolver.Resolve(context.Background(), test.DID)
		if nil != err {
			t.Errorf("For %s (%q), did not expect an error but actually got one: (%T) %s", test.Name, test.DID, err, err)
			continue
		}

		// The document is the host's — Resolve returns it byte-for-byte as it was served.
		if test.DocumentID != document.ID {
			t.Errorf("For %s, expected the document's ID to be left alone as %q but actually got %q.", test.Name, test.DocumentID, document.ID)
		}

		if 1 != len(transport.Requests) {
			t.Errorf("For %s, expected 1 request but actually got %d.", test.Name, len(transport.Requests))
			continue
		}
		if actual := transport.Requests[0].URL.String(); test.ExpectedURL != actual {
			t.Errorf("For %s, expected the URL %q but actually got %q.", test.Name, test.ExpectedURL, actual)
		}
	}
}

// TestResolver_Resolve_normalizedTLDCheck checks that the disallowed top-level domain list is applied to the
// NORMALIZED DID.
//
// Without this, the list is trivially avoided: IDNA maps the fullwidth "ＡＲＰＡ" to "arpa", so a check made
// before normalizing would see a top-level domain that is not on the list and let the request out.
func TestResolver_Resolve_normalizedTLDCheck(t *testing.T) {
	for _, did := range []string{
		"did:web:blah.ＡＲＰＡ", // fullwidth "ARPA"
		"did:web:blah.ARPA",
		"DID:web:laptop.LOCAL",
	} {
		transport := &fakeTransport{Status: http.StatusOK, Body: minimalDocument(did)}
		var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

		_, err := resolver.Resolve(context.Background(), did)

		if !errors.Is(err, atdid.ErrDisallowedTLD) {
			t.Errorf("For %q, expected an error wrapping %q but actually got: %v", did, atdid.ErrDisallowedTLD, err)
		}
		if 0 != len(transport.Requests) {
			t.Errorf("For %q, expected no request to be made but actually got %d.", did, len(transport.Requests))
		}
	}
}

// TestResolver_Resolve_documentIDStillChecked checks that normalizing the comparison did not make it toothless.
//
// A document whose "id" is a DIFFERENT DID is still refused — including one that cannot be normalized at all,
// where the comparison falls back to comparing the bytes.
func TestResolver_Resolve_documentIDStillChecked(t *testing.T) {
	tests := []struct {
		Name       string
		DID        string
		DocumentID string
	}{
		{Name: "a different host", DID: "did:web:example.com", DocumentID: "did:web:evil.example.com"},
		{Name: "a different did:plc", DID: testDID, DocumentID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"},
		{Name: "a different method", DID: "did:web:example.com", DocumentID: "did:plc:ewvi7nxzyoun6zhxrhs64oiz"},
		{Name: "an id that cannot be normalized", DID: "did:web:example.com", DocumentID: "did:key:" + secp256k1Multikey},
		{Name: "an empty id", DID: "did:web:example.com", DocumentID: ""},
	}

	for _, test := range tests {
		transport := &fakeTransport{Status: http.StatusOK, Body: minimalDocument(test.DocumentID)}
		var resolver atdid.Resolver = atdid.Resolver{HTTPClient: &http.Client{Transport: transport}}

		_, err := resolver.Resolve(context.Background(), test.DID)

		if !errors.Is(err, atdid.ErrBadDocument) {
			t.Errorf("For %s, expected an error wrapping %q but actually got: %v", test.Name, atdid.ErrBadDocument, err)
		}
	}
}
