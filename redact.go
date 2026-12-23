package ember

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

// Identity key limits (docs/contract.md, "Redaction").
const (
	minIdentityKey = 32
	maxIdentityKey = 1024
)

// asciiSpace is the whitespace every Ember producer trims from an identity
// key, so that one key gives the same hashes everywhere.
const asciiSpace = " \t\n\f\r"

// errRedaction is a producer's refusal of the redaction settings.
var errRedaction = errors.New("redaction settings refused")

// IdentityKey is the operator's secret HMAC key for identities
// (Config.IdentityKey). fmt, slog and encoding/json never show its bytes.
type IdentityKey []byte

// String returns "identity key", or "no identity key" when k is empty.
func (k IdentityKey) String() string {
	if len(k) == 0 {
		return "no identity key"
	}
	return "identity key"
}

// Format prints String for every verb, so that printing a Config never shows
// key bytes.
func (k IdentityKey) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }

// LogValue logs String only.
func (k IdentityKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// MarshalText returns String, which is what encoding/json shows.
func (k IdentityKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// redaction returns the encoded Redaction every producer of the client gets,
// from the configuration or else the environment; empty when nothing is set.
// It holds a copy of the identity key. The rules are left to edge-core.
func redaction(rules string, key IdentityKey) ([]byte, error) {
	rules = strings.TrimSpace(rules)
	if rules == "" {
		rules = strings.TrimSpace(os.Getenv("EMBER_REDACT"))
	}
	k := bytes.Trim(key, asciiSpace)
	if len(k) == 0 {
		var err error
		if k, err = envIdentityKey(); err != nil {
			return nil, err
		}
		defer clear(k)
	}
	if len(k) != 0 && (len(k) < minIdentityKey || len(k) > maxIdentityKey) {
		return nil, fmt.Errorf("ember: identity key (IdentityKey, EMBER_IDENTITY_KEY or EMBER_IDENTITY_KEY_FILE) "+
			"is not %d-%d bytes", minIdentityKey, maxIdentityKey)
	}
	settings, err := proto.Marshal(&emberpb.Redaction{Rules: rules, IdentityKey: k})
	if err != nil {
		return nil, errors.New("ember: redaction rules (Redact or EMBER_REDACT) are not UTF-8")
	}
	return settings, nil
}

// envIdentityKey reads the identity key the environment holds or names, nil
// when there is none. Errors name the file, never its contents.
func envIdentityKey() ([]byte, error) {
	key := strings.Trim(os.Getenv("EMBER_IDENTITY_KEY"), asciiSpace)
	path := strings.TrimSpace(os.Getenv("EMBER_IDENTITY_KEY_FILE"))
	switch {
	case key != "" && path != "":
		return nil, errors.New("ember: EMBER_IDENTITY_KEY and EMBER_IDENTITY_KEY_FILE are both set; set one")
	case path == "":
		return []byte(key), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		clear(b)
		return nil, fmt.Errorf("ember: read EMBER_IDENTITY_KEY_FILE: %w", err)
	}
	b = bytes.Trim(b, asciiSpace)
	if len(b) == 0 {
		return nil, fmt.Errorf("ember: EMBER_IDENTITY_KEY_FILE %s is empty", path)
	}
	return b, nil
}
