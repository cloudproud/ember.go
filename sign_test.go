package ember

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cloudproud/ember.go/emberpb"
)

// signatureInput is the form of a Signature-Input the edge API accepts.
var signatureInput = regexp.MustCompile(`^edge=\(([^()]*)\);created=([0-9]+);keyid="([^"]*)";alg="ed25519"$`)

// verifySigned checks the signature of r, whose body is body, as the edge API
// does (docs/contract.md, "Edge API", "Signatures") at platform time now, and
// returns its keyid. key returns the public key of a keyid, nil when it is
// unknown. It is written apart from signRequest so that each checks the other.
func verifySigned(r *http.Request, body []byte, now time.Time, key func(keyid string) ed25519.PublicKey) (string, error) {
	if r.Method != http.MethodPost {
		return "", fmt.Errorf("method %s", r.Method)
	}
	want := []string{"@method", "@path", "content-digest"}
	if r.URL.Path != "/v1/instances" {
		want = append(want, "idempotency-key")
	}
	single := func(name string) (string, error) {
		vs := r.Header.Values(name)
		if len(vs) != 1 {
			return "", fmt.Errorf("%d %s headers, want one", len(vs), name)
		}
		return strings.TrimSpace(vs[0]), nil
	}
	input, err := single("Signature-Input")
	if err != nil {
		return "", err
	}
	m := signatureInput.FindStringSubmatch(input)
	if m == nil {
		return "", fmt.Errorf("signature input %q is not in the edge form", input)
	}
	quoted := make([]string, len(want))
	for i, c := range want {
		quoted[i] = `"` + c + `"`
	}
	if m[1] != strings.Join(quoted, " ") {
		return "", fmt.Errorf("components (%s), want (%s)", m[1], strings.Join(quoted, " "))
	}
	created, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil || now.Sub(time.Unix(created, 0)).Abs() > 300*time.Second {
		return "", fmt.Errorf("created %s lies more than 300 s from platform time %d", m[2], now.Unix())
	}
	keyid := m[3]
	pub := key(keyid)
	if pub == nil {
		return "", fmt.Errorf("unknown keyid %q", keyid)
	}
	sigText, err := single("Signature")
	if err != nil {
		return "", err
	}
	b64, ok := strings.CutPrefix(sigText, "edge=:")
	if b64, ok2 := strings.CutSuffix(b64, ":"); ok && ok2 {
		sigText = b64
	} else {
		return "", fmt.Errorf("signature %q is not in the edge form", sigText)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(sigText)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return "", errors.New("signature is not 64 bytes of base64")
	}
	var base strings.Builder
	for _, c := range want {
		var v string
		switch c {
		case "@method":
			v = r.Method
		case "@path":
			v = r.URL.EscapedPath()
		default:
			if v, err = single(c); err != nil {
				return "", err
			}
		}
		if c == "content-digest" {
			d := sha256.Sum256(body)
			if digest := "sha-256=:" + base64.StdEncoding.EncodeToString(d[:]) + ":"; v != digest {
				return "", fmt.Errorf("content digest %q, want %q", v, digest)
			}
		}
		fmt.Fprintf(&base, "%q: %s\n", c, v)
	}
	base.WriteString(`"@signature-params": ` + strings.TrimPrefix(input, "edge="))
	if ed25519.VerifyWithOptions(pub, []byte(base.String()), sig, &ed25519.Options{}) != nil {
		return "", errors.New("signature does not verify")
	}
	return keyid, nil
}

// TestSignatureVectors runs the shared signature vectors
// (proto/vectors/signatures.json) of POST requests, the only ones the client
// sends: the same seed and time reproduce every header byte for byte, and the
// platform-side verifier accepts the request.
func TestSignatureVectors(t *testing.T) {
	raw, err := os.ReadFile("data/runtime/proto/vectors/signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name, Seed, Method, Path, Query, Keyid string
			PublicKey                              string            `json:"public_key"`
			Headers                                map[string]string `json:"headers"`
			BodyHex                                string            `json:"body_hex"`
			Created                                int64             `json:"created"`
			Expect                                 map[string]string `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	capture := false
	for _, c := range vectors.Cases {
		if c.Method != http.MethodPost {
			continue
		}
		capture = capture || c.Path == "/v1/capture"
		t.Run(c.Name, func(t *testing.T) {
			seed, err := hex.DecodeString(c.Seed)
			if err != nil {
				t.Fatal(err)
			}
			body, err := hex.DecodeString(c.BodyHex)
			if err != nil {
				t.Fatal(err)
			}
			key := ed25519.NewKeyFromSeed(seed)
			if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != c.PublicKey {
				t.Fatal("public key does not match the seed")
			}
			target := "https://platform.example" + c.Path
			if c.Query != "" {
				target += "?" + c.Query
			}
			req, err := http.NewRequest(c.Method, target, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range c.Headers {
				req.Header.Set(k, v)
			}
			signRequest(req, body, c.Keyid, key, c.Created)
			for _, h := range []string{"content-digest", "signature-input", "signature"} {
				if got, want := req.Header.Get(h), c.Expect[h]; got != want {
					t.Errorf("%s = %q, want %q", h, got, want)
				}
			}
			pub := key.Public().(ed25519.PublicKey)
			keyid, err := verifySigned(req, body, time.Unix(c.Created, 0), func(id string) ed25519.PublicKey {
				if id == c.Keyid {
					return pub
				}
				return nil
			})
			if err != nil || keyid != c.Keyid {
				t.Fatalf("verifier: keyid %q, %v", keyid, err)
			}
			// A changed body or a late clock fails.
			if len(body) > 0 {
				tampered := bytes.Clone(body)
				tampered[0] ^= 1
				if _, err := verifySigned(req, tampered, time.Unix(c.Created, 0), func(string) ed25519.PublicKey {
					return pub
				}); err == nil {
					t.Fatal("verifier accepted a changed body")
				}
			}
			if _, err := verifySigned(req, body, time.Unix(c.Created+301, 0), func(string) ed25519.PublicKey {
				return pub
			}); err == nil {
				t.Fatal("verifier accepted a stale signature")
			}
		})
	}
	if !capture {
		t.Fatal("no vector of POST /v1/capture")
	}
}

const (
	testKeyCredential   = "019b0f4e-7c1a-7d2e-9f3a-5b6c7d8e9f01" // an enrollment key
	testTokenCredential = "019b0f4e-7c1a-7d2e-9f3a-5b6c7d8e9f02" // a federated identity
)

// testEnrollSeed is the seed of the enrollment key of testKeyCredential.
var testEnrollSeed = bytes.Repeat([]byte{0x5a}, ed25519.SeedSize)

// testKeyMessage returns the connection key message of testKeyCredential for
// the platform at platformURL.
func testKeyMessage(platformURL string) *emberpb.ConnectionKey {
	return &emberpb.ConnectionKey{PlatformUrl: platformURL, Credential: uuidBytes(testKeyCredential),
		Enrollment: &emberpb.ConnectionKey_EnrollmentSeed{EnrollmentSeed: testEnrollSeed}}
}

// testKey returns the connection key of testKeyCredential for the platform at
// platformURL.
func testKey(platformURL string) Key { return parseTestKey(testKeyMessage(platformURL)) }

// testTokenKey returns the connection key of testTokenCredential for the
// platform at platformURL, whose tokens are in tokenFile ("": none).
func testTokenKey(platformURL, tokenFile string) Key {
	return parseTestKey(&emberpb.ConnectionKey{PlatformUrl: platformURL, Credential: uuidBytes(testTokenCredential),
		Enrollment: &emberpb.ConnectionKey_Federated{Federated: &emberpb.FederatedEnrollment{TokenFile: tokenFile}}})
}

// parseTestKey encodes m in the text form and parses it.
func parseTestKey(m *emberpb.ConnectionKey) Key {
	k, err := ParseKey(keyText(m))
	if err != nil {
		panic(fmt.Sprintf("bad test key: %v", err))
	}
	return k
}

// uuidBytes returns the 16 bytes of the UUID s.
func uuidBytes(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		panic(fmt.Sprintf("bad test UUID %q", s))
	}
	return b
}

func TestTokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	token := tokenFile(path)
	if _, err := token(context.Background()); err == nil || !strings.Contains(err.Error(), "read enrollment token") {
		t.Fatalf("missing file: err = %v", err)
	}
	for _, tc := range []struct{ content, want, err string }{
		{" jwt-1\n", "jwt-1", ""},
		{"jwt-2", "jwt-2", ""}, // rotated in place: read again on every call
		{"\n", "", "is empty"},
		{strings.Repeat("a", maxEnrollmentToken) + "\n", strings.Repeat("a", maxEnrollmentToken), ""},
		{strings.Repeat("a", maxEnrollmentToken+1), "", "more than 8192 bytes"},
	} {
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := token(context.Background())
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) || strings.Contains(err.Error(), "aaaa") {
				t.Fatalf("err = %v, want containing %q", err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("token %.16q, %v; want %.16q", got, err, tc.want)
		}
	}
}
