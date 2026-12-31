package dbtest

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go"
	"github.com/cloudproud/ember.go/emberpb"
)

const nodeID = "018e8a56-45dd-78e1-b18b-c3d41584c76b"

var sealingKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 3072) })

// receiver is the platform's edge API as far as these tests need it: it takes
// every registration and batch.
type receiver struct {
	mu      sync.Mutex
	batches []*emberpb.SealedBatch
	raw     []byte // everything received, unpacked
}

func newReceiver(t testing.TB) (*receiver, ember.Key) {
	key, err := sealingKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := proto.Marshal(&emberpb.InstanceRegistered{Id: "00000000-0000-4000-8000-000000000001", NodeId: nodeID,
		HashKey: bytes.Repeat([]byte{7}, 32), KeyVersion: 1,
		SealingPublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	r := &receiver{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/instances", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.Write(registered)
	})
	mux.HandleFunc("POST /v1/capture", func(w http.ResponseWriter, req *http.Request) {
		zip, err := gzip.NewReader(req.Body)
		if err != nil {
			t.Error(err)
			return
		}
		body, err := io.ReadAll(zip)
		batch := &emberpb.SealedBatch{}
		if err == nil {
			err = proto.Unmarshal(body, batch)
		}
		if err != nil {
			t.Error(err)
			return
		}
		r.mu.Lock()
		r.batches, r.raw = append(r.batches, batch), append(r.raw, body...)
		r.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// The text form of a connection key (docs/contract.md, "Connection key").
	var b []byte
	for i, v := range [][]byte{[]byte(srv.URL), bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 32)} {
		b = protowire.AppendBytes(protowire.AppendTag(b, protowire.Number(i+1), protowire.BytesType), v)
	}
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	parsed, err := ember.ParseKey("emberkey1_" + base64.RawURLEncoding.EncodeToString(b))
	if err != nil {
		t.Fatal(err)
	}
	return r, parsed
}

// client returns a client that sends to a receiver of its own, and what gives
// the events received, which closes it.
func client(t testing.TB, cfg ember.Config) (*ember.Client, func() []*emberpb.SealedEvent, *receiver) {
	r, key := newReceiver(t)
	cfg.Service, cfg.Key, cfg.Logger = "shop", key, slog.New(slog.DiscardHandler)
	c, err := ember.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	for deadline := time.Now().Add(20 * time.Second); c.InstanceID() == ""; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not registered")
		}
	}
	return c, func() []*emberpb.SealedEvent {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := c.Close(ctx); err != nil {
			t.Fatal(err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		var events []*emberpb.SealedEvent
		for _, batch := range r.batches {
			events = append(events, batch.Events...)
		}
		return events
	}, r
}

// holdsNone fails when what was received has one of values, as it was sent or in
// an event that is opened.
func (r *receiver) holdsNone(t *testing.T, values ...string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	key, err := sealingKey()
	if err != nil {
		t.Fatal(err)
	}
	all := string(r.raw)
	for _, batch := range r.batches {
		dataKey, err := rsa.DecryptOAEP(sha256.New(), nil, key, batch.WrappedKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range batch.Events {
			ordinal := binary.BigEndian.AppendUint32(nil, ev.Ordinal)
			itemKey, err := hkdf.Key(sha256.New, dataKey, nil, "ember/v1/seal/item"+string(ordinal), 32)
			if err != nil {
				t.Fatal(err)
			}
			block, _ := aes.NewCipher(itemKey)
			gcm, _ := cipher.NewGCM(block)
			node := make([]byte, 16)
			fmt.Sscanf(strings.ReplaceAll(nodeID, "-", ""), "%x", &node)
			opened, err := gcm.Open(nil, make([]byte, gcm.NonceSize()), ev.Sealed, slices.Concat(node, batch.SealId, ordinal))
			if err != nil {
				t.Fatal(err)
			}
			var event emberpb.Event
			if err := proto.Unmarshal(opened, &event); err != nil {
				t.Fatal(err)
			}
			if event.Access != nil {
				t.Error("the sealed event has access")
			}
			all += string(opened)
		}
	}
	for _, value := range values {
		if strings.Contains(all, value) {
			t.Errorf("what is sent holds %q", value)
		}
	}
	if !strings.Contains(all, "/orders/{id}") {
		t.Error("nothing was opened")
	}
}

// described writes what the platform reads of a request, a line for the person,
// each deed and each claim: a column with = holds what the person's column does,
// one with := was given.
func described(a *emberpb.ObservedAccess) string {
	if a == nil {
		return "nothing"
	}
	form := func(f emberpb.Form) string { return strings.ToLower(strings.TrimPrefix(f.String(), "FORM_")) }
	var b strings.Builder
	b.WriteString("who")
	for _, trait := range a.Who {
		fmt.Fprintf(&b, " %s:%s", trait.Name, form(trait.Form))
	}
	for _, touched := range a.Touched {
		fmt.Fprintf(&b, "\n%s %s %d", strings.ToLower(strings.TrimPrefix(touched.Did.String(), "DID_")), touched.Kind, touched.Count)
		for i := range touched.Records {
			b.WriteString(" [")
			for j, column := range touched.Columns {
				at := touched.Cells[i*len(touched.Columns)+j]
				if at == 0 {
					continue
				}
				same, of := touched.Same[at-1], touched.Forms[at-1]
				fmt.Fprintf(&b, " %s", column)
				if uint32(j) < touched.Given {
					b.WriteString(":")
				}
				for i, trait := range a.Who {
					if same&(1<<i) != 0 {
						fmt.Fprintf(&b, "=%s", trait.Name)
					}
				}
				if same == 0 {
					fmt.Fprintf(&b, ":%s", form(of))
				}
			}
			b.WriteString(" ]")
		}
	}
	for _, claim := range a.Claims {
		fmt.Fprintf(&b, "\nclaim %s %t %s", claim.Name, claim.Allowed, claim.Kind)
	}
	if a.Partial {
		b.WriteString("\npartial")
	}
	return b.String()
}
