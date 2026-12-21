package ember

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

const (
	// keyPrefix starts the text form of a connection key (docs/contract.md, "Connection key").
	keyPrefix = "emberkey1_"
	// maxKeyText bounds the text form of a connection key, surrounding whitespace excluded.
	maxKeyText = 4096
	// maxTokenFile bounds the token file path of a connection key.
	maxTokenFile = 4096
	// maxEnrollmentToken bounds a federated identity token (docs/contract.md, "Edge API", "Enrollment").
	maxEnrollmentToken = 8 << 10
)

// errKeyNotSet is what parseKey returns for empty text; callers say where the key was expected.
var errKeyNotSet = errors.New("connection key is not set")

// Key is a connection key (ADR 0010; docs/contract.md, "Connection key"):
// what a client needs to reach the platform, the base URL of its edge API and
// the enrollment credential its instances register with (an enrollment key or
// a federated identity). Read it with ParseKey or ReadKeyFile. The zero value
// holds no key. A Key holds its own copy of the enrollment key, and fmt and
// slog print only its credential id and platform URL, never key bytes or
// tokens.
type Key struct {
	platformURL *url.URL
	enrollment  enrollment
	tokenFile   string // a federated identity's token file; "" otherwise and after WithToken
}

// enrollment is the credential a client registers its instances with
// (docs/contract.md, "Edge API"): an enrollment key, whose private key signs
// the registration, or a federated identity, whose token the registration
// carries.
type enrollment struct {
	credential string                                // UUID in canonical lowercase text form
	key        ed25519.PrivateKey                    // enrollment key; nil for a federated identity
	token      func(context.Context) (string, error) // federated identity; nil for an enrollment key and
	// for a federated identity whose key names no token file, until WithToken
}

// ParseKey decodes and validates a connection key in its text form
// (`emberkey1_…`), surrounding whitespace ignored, such as
// os.Getenv("EMBER_KEY"). Errors never quote the text.
func ParseKey(text string) (Key, error) {
	b := []byte(text)
	defer clear(b)
	k, err := parseKey(b)
	switch {
	case errors.Is(err, errKeyNotSet):
		return Key{}, errors.New("ember: connection key is not set (empty text)")
	case err != nil:
		return Key{}, fmt.Errorf("ember: connection key: %w", err)
	}
	return k, nil
}

// ReadKeyFile reads a connection key file holding the text form ParseKey
// accepts. Errors name the file, never its contents.
func ReadKeyFile(path string) (Key, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Key{}, fmt.Errorf("ember: read connection key: %w", err)
	}
	defer clear(b)
	k, err := parseKey(b)
	switch {
	case errors.Is(err, errKeyNotSet):
		return Key{}, fmt.Errorf("ember: connection key file %s is empty", path)
	case err != nil:
		return Key{}, fmt.Errorf("ember: connection key file %s: %w", path, err)
	}
	return k, nil
}

// parseKey decodes the text form of a connection key. Its errors never quote
// the text.
func parseKey(text []byte) (Key, error) {
	text = bytes.TrimSpace(text)
	if len(text) == 0 {
		return Key{}, errKeyNotSet
	}
	if len(text) > maxKeyText {
		return Key{}, fmt.Errorf("longer than %d bytes", maxKeyText)
	}
	b64, ok := bytes.CutPrefix(text, []byte(keyPrefix))
	if !ok {
		return Key{}, fmt.Errorf("does not start with %s", keyPrefix)
	}
	// The decoder skips newlines; the text form has none.
	for _, c := range b64 {
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return Key{}, errors.New("not unpadded base64url")
		}
	}
	raw := make([]byte, base64.RawURLEncoding.DecodedLen(len(b64)))
	defer clear(raw)
	n, err := base64.RawURLEncoding.Strict().Decode(raw, b64)
	if err != nil {
		return Key{}, errors.New("not unpadded base64url")
	}
	raw = raw[:n]
	if len(raw) < 4 {
		return Key{}, errors.New("truncated")
	}
	msg := raw[:len(raw)-4]
	if crc32.ChecksumIEEE(msg) != binary.BigEndian.Uint32(raw[len(raw)-4:]) {
		return Key{}, errors.New("checksum mismatch")
	}
	var m emberpb.ConnectionKey
	err = proto.Unmarshal(msg, &m)
	defer clear(m.GetEnrollmentSeed())
	if err != nil {
		return Key{}, errors.New("message does not decode")
	}
	return keyFromMessage(&m)
}

// keyFromMessage validates a decoded connection key. The seed is copied.
func keyFromMessage(m *emberpb.ConnectionKey) (Key, error) {
	var k Key
	if m.PlatformUrl == "" {
		return Key{}, errors.New("no platform URL")
	}
	u, err := parsePlatformURL(m.PlatformUrl)
	if err != nil {
		return Key{}, err
	}
	k.platformURL = u

	c := m.Credential
	if len(c) != 16 {
		return Key{}, fmt.Errorf("credential has %d bytes, want 16", len(c))
	}
	k.enrollment.credential = fmt.Sprintf("%x-%x-%x-%x-%x", c[0:4], c[4:6], c[6:8], c[8:10], c[10:16])

	switch e := m.Enrollment.(type) {
	case *emberpb.ConnectionKey_EnrollmentSeed:
		if len(e.EnrollmentSeed) != ed25519.SeedSize {
			return Key{}, fmt.Errorf("enrollment seed has %d bytes, want %d", len(e.EnrollmentSeed), ed25519.SeedSize)
		}
		k.enrollment.key = ed25519.NewKeyFromSeed(e.EnrollmentSeed)
	case *emberpb.ConnectionKey_Federated:
		path := e.Federated.GetTokenFile()
		switch {
		case len(path) > maxTokenFile:
			return Key{}, fmt.Errorf("token file is longer than %d bytes", maxTokenFile)
		case strings.IndexByte(path, 0) >= 0:
			return Key{}, errors.New("token file contains NUL")
		case path != "":
			k.tokenFile = path
			k.enrollment.token = tokenFile(path)
		}
	default:
		return Key{}, errors.New("no enrollment credential")
	}
	return k, nil
}

// WithToken returns k, a federated identity's connection key, with its
// tokens from token instead of its token file: for tokens that are not in a
// file, such as those of a cloud metadata endpoint. token must return a JWT
// of at most 8 KiB its issuer signed for the credential's audience. It is
// called for every registration, so that it can return a fresh token, and
// never concurrently.
func (k Key) WithToken(token func(context.Context) (string, error)) (Key, error) {
	switch {
	case k.platformURL == nil:
		return Key{}, errors.New("ember: WithToken on no connection key")
	case k.enrollment.key != nil:
		return Key{}, errors.New("ember: WithToken needs a federated identity's connection key, not an enrollment key's")
	case token == nil:
		return Key{}, errors.New("ember: WithToken: token function is nil")
	}
	k.enrollment.token, k.tokenFile = token, ""
	return k, nil
}

// tokenFile returns a token function that reads the file at path on every
// call and returns its contents without surrounding whitespace, such as a
// Kubernetes projected service account token, which the kubelet rotates in
// place. Errors name the file, never its contents.
func tokenFile(path string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) {
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("read enrollment token: %w", err)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxEnrollmentToken+512))
		defer clear(b)
		if err != nil {
			return "", fmt.Errorf("read enrollment token: %w", err)
		}
		token := bytes.TrimSpace(b)
		switch {
		case len(token) == 0:
			return "", fmt.Errorf("enrollment token file %s is empty", path)
		case len(token) > maxEnrollmentToken:
			return "", fmt.Errorf("enrollment token file %s holds more than %d bytes", path, maxEnrollmentToken)
		}
		return string(token), nil
	}
}

// Credential returns the id of the key's enrollment credential, "" for the
// zero Key.
func (k Key) Credential() string { return k.enrollment.credential }

// PlatformURL returns the base URL of the platform's edge API, "" for the
// zero Key.
func (k Key) PlatformURL() string {
	if k.platformURL == nil {
		return ""
	}
	return k.platformURL.String()
}

// String returns "connection key for credential ID at URL", or "no
// connection key".
func (k Key) String() string {
	if k.platformURL == nil {
		return "no connection key"
	}
	return "connection key for credential " + k.enrollment.credential + " at " + k.platformURL.String()
}

// Format prints String for every verb, so that printing a Config or a Key
// never shows key bytes or the token function.
func (k Key) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }

// parsePlatformURL validates the base URL of the platform's edge API, from a
// connection key or Config.APIURL: http or https with a host, and no user
// information, query or fragment.
func parsePlatformURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return nil, errors.New("platform URL does not parse")
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, errors.New("platform URL is not http or https")
	case u.Host == "":
		return nil, errors.New("platform URL has no host")
	case u.User != nil:
		return nil, errors.New("platform URL has user information")
	case u.RawQuery != "" || u.ForceQuery:
		return nil, errors.New("platform URL has a query")
	case u.Fragment != "" || strings.Contains(s, "#"):
		return nil, errors.New("platform URL has a fragment")
	}
	return u, nil
}

// LogValue logs String only.
func (k Key) LogValue() slog.Value { return slog.StringValue(k.String()) }

// validUUID reports whether s is a UUID in canonical lowercase text form.
func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range []byte(s) {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
				return false
			}
		}
	}
	return true
}
