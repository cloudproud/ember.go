package ember

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

const testNodeID = "018e8a56-45dd-78e1-b18b-c3d41584c76b"

// Only the test that opens the envelope sees the private half. The SDK gets
// the same SubjectPublicKeyInfo PEM that enrollment with Transit returns.
var testSealingKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072)
})

func testRegistration(t *testing.T) *emberpb.InstanceRegistered {
	t.Helper()
	key, err := testSealingKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hashKey := make([]byte, 32)
	rand.Read(hashKey)
	return &emberpb.InstanceRegistered{
		Id: testInstanceID(1), NodeId: testNodeID, HashKey: hashKey, KeyVersion: 3,
		SealingPublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}
}

// openEvidence independently checks the SDK's wire format, including the
// node, batch and item ordinal in the authenticated data (ADR 0020).
func openEvidence(t *testing.T, batch *emberpb.SealedBatch) func(uint32, []byte, proto.Message) {
	t.Helper()
	key, err := testSealingKey()
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := rsa.DecryptOAEP(sha256.New(), nil, key, batch.WrappedKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(dataKey) })
	return func(ordinal uint32, sealed []byte, dest proto.Message) {
		t.Helper()
		info := binary.BigEndian.AppendUint32([]byte("ember/v1/seal/item"), ordinal)
		itemKey, err := hkdf.Key(sha256.New, dataKey, nil, string(info), 32)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(itemKey)
		block, err := aes.NewCipher(itemKey)
		if err != nil {
			t.Fatal(err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		aad := append(uuidBytes(testNodeID), batch.SealId...)
		aad = binary.BigEndian.AppendUint32(aad, ordinal)
		raw, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), sealed, aad)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		if err := proto.Unmarshal(raw, dest); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRuntimeSelection(t *testing.T) {
	invalid := []Runtime{255}
	if nativeFactory == nil {
		invalid = append(invalid, RuntimeNative)
	}
	for _, runtime := range invalid {
		if _, err := New(t.Context(), Config{Runtime: runtime}); err == nil {
			t.Fatalf("accepted unavailable runtime %d", runtime)
		}
	}
}

// A fresh WASI module must not restart a deterministic random stream. Compare
// independently opened data keys, not ciphertext (the batch ID also changes).
func TestWasmRegistrationIsolation(t *testing.T) {
	reg, err := proto.Marshal(testRegistration(t))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(reg)
	raw, err := proto.Marshal(&emberpb.CaptureBatch{Items: []*emberpb.Capture{
		{Item: &emberpb.Capture_Event{Event: &emberpb.Event{Source: "http", Operation: []*emberpb.KeyValue{{Key: "method", Value: "GET"}, {Key: "route", Value: "/"}}, Id: "private"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := testSealingKey()
	if err != nil {
		t.Fatal(err)
	}
	var first *emberpb.SealedBatch
	var firstKey []byte
	for _, factory := range []producerFactory{defaultWasm, defaultWasm, interpretedWasm} {
		p := factory(reg)
		if p == nil {
			t.Fatal("could not initialize guest")
		}
		var buf bytes.Buffer
		err := p.seal(raw, &buf)
		p.close()
		if err != nil {
			t.Fatal(err)
		}
		var batch emberpb.SealedBatch
		if err := proto.Unmarshal(buf.Bytes(), &batch); err != nil || len(batch.Events) != 1 {
			t.Fatal("missing sealed event")
		}
		dataKey, err := rsa.DecryptOAEP(sha256.New(), nil, key, batch.WrappedKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(dataKey)
		if first == nil {
			first, firstKey = &batch, dataKey
			continue
		}
		if bytes.Equal(firstKey, dataKey) || bytes.Equal(first.SealId, batch.SealId) {
			t.Fatal("guest reused envelope material across registrations")
		}
		if !proto.Equal(first.Events[0].Observation, batch.Events[0].Observation) {
			t.Fatal("same event and registration produced different observations")
		}
	}
}

func TestEnrollmentRequiresSecureTransport(t *testing.T) {
	t.Setenv("EMBER_ALLOW_INSECURE_HTTP", "")
	for _, host := range []string{"localhost", "127.0.0.1.example.org", "192.0.2.1", "[2001:db8::1]"} {
		c, err := New(t.Context(), Config{Service: "shop", Key: testKey("http://" + host)})
		if err == nil {
			c.Close(t.Context())
			t.Fatalf("accepted insecure registration with %s", host)
		}
	}
}

func TestRegistrationFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		change func(*emberpb.InstanceRegistered)
	}{
		{"refused", http.StatusForbidden, nil},
		{"missing node", http.StatusCreated, func(r *emberpb.InstanceRegistered) { r.NodeId = "" }},
		{"short hash key", http.StatusCreated, func(r *emberpb.InstanceRegistered) { r.HashKey = r.HashKey[:31] }},
		{"bad PEM", http.StatusCreated, func(r *emberpb.InstanceRegistered) { r.SealingPublicKey = "bad PEM" }},
		{"missing version", http.StatusCreated, func(r *emberpb.InstanceRegistered) { r.KeyVersion = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := testRegistration(t)
			marker := rand.Text()
			copy(reg.HashKey, marker)
			if tc.change != nil {
				tc.change(reg)
			}
			body, err := proto.Marshal(reg)
			if err != nil {
				t.Fatal(err)
			}
			var captures atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/instances" {
					captures.Add(1)
					return
				}
				w.WriteHeader(tc.status)
				w.Write(body)
			}))
			defer srv.Close()
			var logs bytes.Buffer
			c := newPlatformClient(t, Config{Key: testKey(srv.URL), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			serve(c, 1)
			eventually(t, "registration response", func() bool { return c.Stats().Errors > 0 || c.InstanceID() != "" })
			closeClient(t, c)
			if c.InstanceID() != "" || c.Stats().Unsent != 1 || captures.Load() != 0 {
				t.Fatal("an unusable registration allowed capture")
			}
			if strings.Contains(logs.String(), marker) {
				t.Fatal("registration material reached the logs")
			}
		})
	}
}
