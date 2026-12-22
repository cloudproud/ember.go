package ember

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/cloudproud/ember.go/emberpb"
)

// keyText encodes m in the text form of a connection key, fields in field
// number order (proto.Marshal writes oneof fields last).
func keyText(m *emberpb.ConnectionKey) string {
	var b []byte
	field := func(num protowire.Number, v []byte) {
		b = protowire.AppendTag(b, num, protowire.BytesType)
		b = protowire.AppendBytes(b, v)
	}
	if m.PlatformUrl != "" {
		field(1, []byte(m.PlatformUrl))
	}
	if len(m.Credential) > 0 {
		field(2, m.Credential)
	}
	switch e := m.Enrollment.(type) {
	case *emberpb.ConnectionKey_EnrollmentSeed:
		field(3, e.EnrollmentSeed)
	case *emberpb.ConnectionKey_Federated:
		var f []byte
		if p := e.Federated.GetTokenFile(); p != "" {
			f = protowire.AppendTag(f, 1, protowire.BytesType)
			f = protowire.AppendString(f, p)
		}
		field(4, f)
	}
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	return keyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// keyVectors are the connection key vectors.
type keyVectors struct {
	Valid []struct {
		Name                string  `json:"name"`
		Text                string  `json:"text"`
		PlatformURL         string  `json:"platform_url"`
		Credential          string  `json:"credential"`
		EnrollmentSeed      string  `json:"enrollment_seed"`
		EnrollmentPublicKey string  `json:"enrollment_public_key"`
		TokenFile           *string `json:"token_file"`
	} `json:"valid"`
	Invalid []struct {
		Name string `json:"name"`
		Text string `json:"text"`
	} `json:"invalid"`
}

func readKeyVectors(t *testing.T) keyVectors {
	t.Helper()
	b, err := os.ReadFile("data/runtime/proto/vectors/keys.json")
	if err != nil {
		t.Fatal(err)
	}
	var v keyVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Valid) == 0 || len(v.Invalid) == 0 {
		t.Fatal("no key vectors")
	}
	return v
}

func TestKeyVectors(t *testing.T) {
	v := readKeyVectors(t)
	for _, tc := range v.Valid {
		t.Run(tc.Name, func(t *testing.T) {
			for _, text := range []string{tc.Text, " \n" + tc.Text + "\n", "\t" + tc.Text + " \r\n"} {
				k, err := ParseKey(text)
				if err != nil {
					t.Fatal(err)
				}
				if k.PlatformURL() != tc.PlatformURL || k.Credential() != tc.Credential {
					t.Fatalf("platform URL %q credential %q", k.PlatformURL(), k.Credential())
				}
				if tc.TokenFile == nil {
					if k.enrollment.key == nil || k.enrollment.token != nil {
						t.Fatal("not an enrollment key")
					}
					pub := hex.EncodeToString(k.enrollment.key.Public().(ed25519.PublicKey))
					if hex.EncodeToString(k.enrollment.key.Seed()) != tc.EnrollmentSeed || pub != tc.EnrollmentPublicKey {
						t.Fatalf("enrollment key %s, want %s", pub, tc.EnrollmentPublicKey)
					}
				} else if k.enrollment.key != nil || k.tokenFile != *tc.TokenFile ||
					(k.enrollment.token != nil) != (*tc.TokenFile != "") {
					t.Fatalf("token file %q, want %q", k.tokenFile, *tc.TokenFile)
				}
			}
			path := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(path, []byte(tc.Text+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if k, err := ReadKeyFile(path); err != nil || k.PlatformURL() != tc.PlatformURL ||
				k.Credential() != tc.Credential {
				t.Fatalf("ReadKeyFile: %v", err)
			}
		})
	}
	for _, tc := range v.Invalid {
		t.Run(tc.Name, func(t *testing.T) {
			k, err := ParseKey(tc.Text)
			if err == nil {
				t.Fatalf("accepted as %v", k)
			}
			body := strings.TrimPrefix(strings.TrimSpace(tc.Text), keyPrefix)
			if len(body) > len(keyPrefix) && strings.Contains(err.Error(), body[:len(keyPrefix)]) {
				t.Fatalf("error quotes the text: %v", err)
			}
			if !strings.HasPrefix(err.Error(), "ember: connection key") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestKeyErrors(t *testing.T) {
	if _, err := ParseKey(" \n"); err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("empty text: err = %v", err)
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "none.key")
	if _, err := ReadKeyFile(missing); err == nil || !strings.Contains(err.Error(), missing) {
		t.Fatalf("missing file: err = %v", err)
	}
	empty := filepath.Join(dir, "empty.key")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKeyFile(empty); err == nil || !strings.Contains(err.Error(), "file "+empty+" is empty") {
		t.Fatalf("empty file: err = %v", err)
	}
	// A key whose checksum fails names the file without its contents.
	bad := filepath.Join(dir, "bad.key")
	text := keyText(testKeyMessage("https://ember.example.com"))
	corrupt := []byte(text)
	corrupt[len(keyPrefix)+20] ^= 1
	if err := os.WriteFile(bad, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadKeyFile(bad); err == nil || !strings.Contains(err.Error(), "file "+bad+": ") ||
		strings.Contains(err.Error(), text[len(keyPrefix):len(keyPrefix)+8]) {
		t.Fatalf("bad file: err = %v", err)
	}
}

func TestKeyNeverPrintsSecrets(t *testing.T) {
	const token = "eyJhbGciOiJFZERTQSJ9.secret-claims.secret-signature"
	keyed := testKey("https://ember.example.com")
	tokens, err := testTokenKey("https://ember.example.com", "").WithToken(func(context.Context) (string, error) {
		return token, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	text := keyText(testKeyMessage("https://ember.example.com"))
	for _, k := range []Key{keyed, tokens, {}} {
		var logs bytes.Buffer
		slog.New(slog.NewTextHandler(&logs, nil)).Info("text", "key", k, "config", Config{Key: k})
		slog.New(slog.NewJSONHandler(&logs, nil)).Info("json", "key", k)
		out := fmt.Sprintf("%v %+v %#v %s %q %x %v %+v", k, k, k, k, k, k, Config{Key: k}, &k) + logs.String()
		want := "connection key for credential " + k.Credential() + " at https://ember.example.com"
		if k.Credential() == "" {
			want = "no connection key"
		}
		if !strings.Contains(out, want) {
			t.Fatalf("output does not name %q:\n%s", want, out)
		}
		for _, s := range []string{hex.EncodeToString(testEnrollSeed), hex.EncodeToString(keyed.enrollment.key),
			text[len(keyPrefix):], "secret", "0x"} {
			if strings.Contains(out, s) {
				t.Fatalf("output shows %q:\n%s", s, out)
			}
		}
	}
}

func TestKeyWithToken(t *testing.T) {
	token := func(context.Context) (string, error) { return "jwt", nil }
	for _, tc := range []struct {
		name string
		key  Key
		tok  func(context.Context) (string, error)
		err  string
	}{
		{"no key", Key{}, token, "no connection key"},
		{"enrollment key", testKey("https://ember.example.com"), token, "not an enrollment key's"},
		{"nil function", testTokenKey("https://ember.example.com", ""), nil, "nil"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.key.WithToken(tc.tok); err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want containing %q", err, tc.err)
			}
		})
	}
	// WithToken replaces a token file and leaves the key it was called on unchanged.
	fromFile := testTokenKey("https://ember.example.com", "/run/secrets/ember-token")
	k, err := fromFile.WithToken(token)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.enrollment.token(context.Background()); got != "jwt" || err != nil || k.tokenFile != "" {
		t.Fatalf("token %q, %v; token file %q", got, err, k.tokenFile)
	}
	if fromFile.tokenFile == "" || k.Credential() != testTokenCredential {
		t.Fatal("WithToken changed the original key or lost fields")
	}
}

func TestKeyConfigErrors(t *testing.T) {
	key := testKey("http://127.0.0.1:1")
	for _, tc := range []struct {
		name string
		cfg  Config
		err  string
	}{
		{"no service", Config{Key: key}, "Key needs Service"},
		{"federated without tokens", Config{Service: "shop", Key: testTokenKey("http://127.0.0.1:1", "")}, "Key.WithToken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(context.Background(), tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want containing %q", err, tc.err)
			}
		})
	}
}
