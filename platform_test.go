package ember

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

// testInstanceID is the id the fake platform assigns to its nth instance.
func testInstanceID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// testPlatform records the requests of a fake edge API. It registers
// instances signed by the enrollment key of testKeyCredential (testEnrollSeed)
// or carrying a token "jwt-…" of the federated identity testTokenCredential,
// assigning the ids testInstanceID(1), testInstanceID(2), …, and answers 401
// to every capture post whose signature does not verify (verifySigned) with
// the key of an instance it registered and did not revoke. Its clock runs
// skew ahead of the local one, for signatures and the Date of its answers.
type testPlatform struct {
	mu        sync.Mutex
	skew      time.Duration
	regs      []*emberpb.InstanceRegistration
	tokens    []string                     // of the registrations with a federated identity
	instances map[string]ed25519.PublicKey // live instances by id
	seen      map[string]bool              // every registered instance key, hex
	refused   []string                     // why the platform answered 401
	posts     []capturePost                // accepted capture posts
	hang      bool                         // capture posts get no answer until the client gives up
}

// capturePost is an accepted capture post and the status it was answered with.
type capturePost struct {
	key, keyid string
	status     int
	body       []byte // as sent
	batch      *emberpb.SealedBatch
}

func (p *testPlatform) capturePosts() []capturePost {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]capturePost(nil), p.posts...)
}

func (p *testPlatform) registrations() []*emberpb.InstanceRegistration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*emberpb.InstanceRegistration(nil), p.regs...)
}

// always answers every capture post with status.
func always(status int) func(post int) int { return func(int) int { return status } }

// newTestPlatform answers accepted capture posts with status(post), counting
// posts from 0; a 401 revokes the posting instance.
func newTestPlatform(t *testing.T, status func(post int) int) (*httptest.Server, *testPlatform) {
	p := &testPlatform{instances: map[string]ed25519.PublicKey{}, seen: map[string]bool{}}
	registration := testRegistration(t)
	enrollKey := ed25519.NewKeyFromSeed(testEnrollSeed).Public().(ed25519.PublicKey)
	refuse := func(w http.ResponseWriter, why string) {
		p.mu.Lock()
		p.refused = append(p.refused, why)
		p.mu.Unlock()
		http.Error(w, why, http.StatusUnauthorized)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/instances", func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/x-protobuf" {
			t.Errorf("registration content type %q", ct)
		}
		reg := &emberpb.InstanceRegistration{}
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = proto.Unmarshal(body, reg)
		}
		if err != nil {
			t.Errorf("registration: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		now := time.Now().Add(p.skew)
		p.mu.Unlock()
		var token string
		switch reg.Credential {
		case testKeyCredential:
			if r.Header.Get("Authorization") != "" {
				refuse(w, "a signed registration carries Authorization")
				return
			}
			if _, err := verifySigned(r, body, now, func(id string) ed25519.PublicKey {
				if id == reg.Credential {
					return enrollKey
				}
				return nil
			}); err != nil {
				refuse(w, err.Error())
				return
			}
		case testTokenCredential:
			var ok bool
			token, ok = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || !strings.HasPrefix(token, "jwt-") {
				refuse(w, "invalid token")
				return
			}
		default:
			refuse(w, "unknown credential")
			return
		}
		if len(reg.PublicKey) != ed25519.PublicKeySize {
			http.Error(w, "public key is not 32 bytes", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		if pk := hex.EncodeToString(reg.PublicKey); p.seen[pk] {
			p.mu.Unlock()
			http.Error(w, "instance key already registered", http.StatusConflict)
			return
		} else {
			p.seen[pk] = true
		}
		p.regs = append(p.regs, reg)
		if token != "" {
			p.tokens = append(p.tokens, token)
		}
		id := testInstanceID(len(p.regs))
		p.instances[id] = ed25519.PublicKey(reg.PublicKey)
		p.mu.Unlock()
		answer := proto.CloneOf(registration)
		answer.Id = id
		b, err := proto.Marshal(answer)
		if err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusCreated)
		w.Write(b)
	})
	mux.HandleFunc("POST /v1/capture", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		hang := p.hang
		p.mu.Unlock()
		if hang {
			// Once the body is read, the server notices the client hanging up.
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
		if err != nil {
			t.Errorf("capture body: %v", err)
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		batch, err := decodeCapture(r.Header, body, registration.HashKey)
		if err != nil {
			t.Errorf("capture: %v", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		keyid, err := verifySigned(r, body, time.Now().Add(p.skew), func(id string) ed25519.PublicKey {
			return p.instances[id]
		})
		if err != nil {
			p.refused = append(p.refused, err.Error())
			p.mu.Unlock()
			http.Error(w, "signature refused", http.StatusUnauthorized)
			return
		}
		code := status(len(p.posts))
		if code == http.StatusUnauthorized {
			delete(p.instances, keyid)
		}
		p.posts = append(p.posts, capturePost{r.Header.Get("Idempotency-Key"), keyid, code, body, batch})
		p.mu.Unlock()
		w.WriteHeader(code)
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		now := time.Now().Add(p.skew)
		p.mu.Unlock()
		w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, p
}

// decodeCapture checks a capture body against docs/contract.md, "Capture", as
// far as the client is concerned, and decodes it.
func decodeCapture(h http.Header, body, hashKey []byte) (*emberpb.SealedBatch, error) {
	if ct := h.Get("Content-Type"); ct != "application/x-protobuf" {
		return nil, fmt.Errorf("content type %q", ct)
	}
	if ce := h.Get("Content-Encoding"); ce != "gzip" {
		return nil, fmt.Errorf("content encoding %q", ce)
	}
	if k := h.Get("Idempotency-Key"); len(k) != 36 || k[14] != '4' {
		return nil, fmt.Errorf("idempotency key %q is not a UUIDv4", k)
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(zr, 16<<20+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 16<<20 {
		return nil, errors.New("over 16 MiB decoded")
	}
	if bytes.Contains(raw, hashKey) || bytes.Contains(raw, []byte("private-event")) ||
		bytes.Contains(raw, []byte("private-span")) || bytes.Contains(raw, []byte("secret-token")) {
		return nil, errors.New("unsealed client or registration data on the wire")
	}
	var batch emberpb.SealedBatch
	if err := proto.Unmarshal(raw, &batch); err != nil {
		return nil, err
	}
	if !bytes.Equal(batch.Node, uuidBytes(testNodeID)) || len(batch.SealId) != 16 || len(batch.WrappedKey) != 384 ||
		batch.KeyVersion != 3 || batch.HashKeyId == "" || batch.Dropped != 0 || len(batch.ProtoReflect().GetUnknown()) != 0 {
		return nil, errors.New("invalid capture envelope")
	}
	seen := make([]bool, len(batch.Events)+len(batch.Spans))
	valid := func(ordinal uint32, sealed []byte) bool {
		if int(ordinal) >= len(seen) || seen[ordinal] || len(sealed) <= 16 {
			return false
		}
		seen[ordinal] = true
		return true
	}
	if len(seen) == 0 || len(batch.Events) > batchItems {
		return nil, errors.New("invalid number of sealed items")
	}
	for _, event := range batch.Events {
		if !valid(event.Ordinal, event.Sealed) || event.Observation.GetHashKeyId() != batch.HashKeyId {
			return nil, errors.New("invalid sealed event")
		}
	}
	for _, span := range batch.Spans {
		if !valid(span.Ordinal, span.Sealed) || span.Span.GetHashKeyId() != batch.HashKeyId ||
			len(span.ResourceDigest) != 32 || span.Pid != nil || span.Span.RequestHash != "" {
			return nil, errors.New("invalid sealed span")
		}
	}
	return &batch, nil
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newPlatformClient(t *testing.T, cfg Config) *Client {
	t.Helper()
	if cfg.Service == "" {
		cfg.Service = "shop"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(context.Background()) })
	return c
}

// registered waits until c registered its instance.
func registered(t *testing.T, c *Client) {
	t.Helper()
	eventually(t, "the instance registration", func() bool { return c.InstanceID() != "" })
}

// serve sends n requests GET /items/{i} through c's Middleware.
func serve(c *Client, n int) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(http.ResponseWriter, *http.Request) {})
	h := c.Middleware(mux)
	for i := range n {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/items/"+strconv.Itoa(i), nil))
	}
}

// closeClient closes c within 5 s.
func closeClient(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

// noSecrets fails when logs show the enrollment key, an instance key or a
// token.
func noSecrets(t *testing.T, logs string, tokens ...string) {
	t.Helper()
	secrets := append([]string{hex.EncodeToString(testEnrollSeed),
		base64Std(ed25519.NewKeyFromSeed(testEnrollSeed))}, tokens...)
	for _, s := range secrets {
		if strings.Contains(logs, s) {
			t.Fatal("logs show a key or token")
		}
	}
}

// base64Std is the standard base64 of b.
func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// TestCaptureBatchSignedWithEventsAndTraces runs a request through the real
// OpenTelemetry SDK. The observation and redacted spans join without opening
// the encrypted HTTP event or the individual OTLP ResourceSpans.
func TestCaptureBatchSignedWithEventsAndTraces(t *testing.T) {
	t.Run("wazero", func(t *testing.T) { captureWithRuntime(t, RuntimeWazero) })
	t.Run("interpreter", func(t *testing.T) { captureWithRuntime(t, RuntimeInterpreter) })
	if nativeFactory != nil {
		t.Run("native", func(t *testing.T) { captureWithRuntime(t, RuntimeNative) })
	}
}

func captureWithRuntime(t *testing.T, runtime Runtime) {
	t.Helper()
	srv, p := newTestPlatform(t, always(http.StatusNoContent))
	c := newPlatformClient(t, Config{Key: testKey(srv.URL), Runtime: runtime})
	registered(t, c)
	exporter, err := otlptrace.New(t.Context(), c.TraceClient())
	if err != nil {
		t.Fatal(err)
	}
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	tracer := provider.Tracer("test")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		SetPrincipal(r.Context(), "private-event-principal")
		// Only an INTERNAL span's name stays readable.
		_, span := tracer.Start(r.Context(), "private-span-name", trace.WithSpanKind(trace.SpanKindClient))
		span.End()
	})
	var server trace.SpanContext
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := tracer.Start(r.Context(), "GET /items/{id}", trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(attribute.String("http.route", "/items/{id}")))
		server = span.SpanContext()
		c.Middleware(mux).ServeHTTP(w, r.WithContext(ctx))
		span.End()
	})
	req := httptest.NewRequest("GET", "/items/7?q=private-event-query", nil)
	req.Header.Set("X-Request-Id", "private-event-id")
	req.Header.Set("Authorization", "Bearer secret-token")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if err := provider.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	closeClient(t, c)

	posts := p.capturePosts()
	if len(posts) != 1 || posts[0].keyid != testInstanceID(1) || posts[0].status != http.StatusNoContent {
		t.Fatalf("%d capture posts, want one signed by the instance", len(posts))
	}
	batch := posts[0].batch
	if len(batch.Events) != 1 || len(batch.Spans) != 2 || len(batch.Resources) != 1 {
		t.Fatalf("got %d events, %d spans and %d resources", len(batch.Events), len(batch.Spans), len(batch.Resources))
	}
	event := batch.Events[0]
	obs := event.Observation
	if obs.TraceId != server.TraceID().String() || obs.SpanId != server.SpanID().String() || !obs.TraceSampled ||
		len(obs.EventId) != 32 || len(obs.PrincipalHash) != 32 || len(obs.RequestHash) != 32 {
		t.Fatal("missing server span correlation or hashed identifiers")
	}
	if got := operationText(obs); obs.Schema != 2 || got != "method=GET route=/items/{id}" {
		t.Fatalf("observation of schema %d, operation %q", obs.Schema, got)
	}
	open := openEvidence(t, batch)
	var ev emberpb.Event
	open(event.Ordinal, event.Sealed, &ev)
	if operationText(&ev) != "method=GET route=/items/{id}" || ev.TraceId != obs.TraceId || ev.SpanId != obs.SpanId || !ev.TraceSampled ||
		ev.Id != "private-event-id" || ev.Principal != "private-event-principal" {
		t.Fatal("wrong HTTP evidence")
	}
	if v := ev.Parts[2].Pairs[0]; v.Key != "authorization" || v.Value != "19" {
		t.Fatal("authorization not replaced by its byte length")
	}
	var serverFound, childFound bool
	for _, sealed := range batch.Spans {
		var rs tracepb.ResourceSpans
		open(sealed.Ordinal, sealed.Sealed, &rs)
		if len(rs.ScopeSpans) != 1 || len(rs.ScopeSpans[0].Spans) != 1 {
			t.Fatal("want one OTLP span per sealed item")
		}
		span := rs.ScopeSpans[0].Spans[0]
		if !bytes.Equal(span.TraceId, sealed.Span.TraceId) || !bytes.Equal(span.SpanId, sealed.Span.SpanId) ||
			hex.EncodeToString(span.TraceId) != obs.TraceId || sealed.Span.NameHash == "" {
			t.Fatal("redacted span does not match the OTLP evidence")
		}
		if span.Kind == tracepb.Span_SPAN_KIND_SERVER {
			serverFound = span.Name == "GET /items/{id}" && hex.EncodeToString(span.SpanId) == obs.SpanId
		} else {
			childFound = span.Name == "private-span-name" && hex.EncodeToString(span.ParentSpanId) == obs.SpanId
		}
	}
	if !serverFound || !childFound {
		t.Fatal("the server span and its child do not join the event")
	}
	if s := c.Stats(); s.Events != 1 || s.Traces != 2 || s.Sent != 3 || s.Errors != 0 {
		t.Fatalf("stats = %+v", s)
	}
}

// Two small OTLP uploads can exceed the batch limit once each span gets
// a separate envelope item. A single oversized upload must not poison either.
func TestCaptureBatchSplitsAtSpanLimit(t *testing.T) {
	srv, p := newTestPlatform(t, always(http.StatusNoContent))
	c := newPlatformClient(t, Config{Key: testKey(srv.URL)})
	registered(t, c)
	spans := make([]*tracepb.Span, 4097)
	for i := range spans {
		spans[i] = &tracepb.Span{
			TraceId: bytes.Repeat([]byte{1}, 16), SpanId: binary.BigEndian.AppendUint64(nil, uint64(i+1)),
			Name: "private-span", StartTimeUnixNano: 1, EndTimeUnixNano: 2,
		}
	}
	for _, group := range [][]*tracepb.Span{spans[:2048], spans, spans[2048:]} {
		upload := []*tracepb.ResourceSpans{{ScopeSpans: []*tracepb.ScopeSpans{{Spans: group}}}}
		if err := c.TraceClient().UploadTraces(t.Context(), upload); err != nil {
			t.Fatal(err)
		}
	}
	closeClient(t, c)
	posts := p.capturePosts()
	if len(posts) != 2 || len(posts[0].batch.Spans) != 2048 || len(posts[1].batch.Spans) != 2049 {
		t.Fatal("expected separate sealed batches for the two valid uploads")
	}
	if s := c.Stats(); s.Oversize != 1 || s.Sent != 2 || s.Errors != 0 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestCaptureQueueFullDropsAndCounts(t *testing.T) {
	srv, _ := newTestPlatform(t, always(http.StatusNoContent))
	// An unknown credential never registers: everything waits in the queue.
	unknown := testKeyMessage(srv.URL)
	unknown.Credential = uuidBytes("019b0f4e-7c1a-7d2e-9f3a-5b6c7d8e9fff")
	c := newPlatformClient(t, Config{Key: parseTestKey(unknown), QueueBytes: 4 << 10})
	serve(c, 100)
	huge := []*tracepb.ResourceSpans{{ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{{
		TraceId: bytes.Repeat([]byte{1}, 16), SpanId: bytes.Repeat([]byte{2}, 8), Name: strings.Repeat("x", 1<<20),
	}}}}}}
	if err := c.TraceClient().UploadTraces(t.Context(), huge); err != nil {
		t.Fatal(err)
	}
	queued := c.Stats()
	if queued.Full == 0 || queued.Full == 100 || queued.Oversize != 1 || queued.Events != 100 || queued.Traces != 1 {
		t.Fatalf("stats = %+v, want some events queued and the rest dropped as full", queued)
	}
	closeClient(t, c)
	if s := c.Stats(); s.Sent != 0 || s.Unsent != 100-queued.Full {
		t.Fatalf("stats = %+v, want every queued event unsent", s)
	}
	serve(c, 1) // after Close: recorded at most, never queued
	if s := c.Stats(); s.Unsent != 101-queued.Full {
		t.Fatalf("stats = %+v, want the event after Close unsent", s)
	}
}

func TestCaptureNeverBlocksWhilePlatformHangs(t *testing.T) {
	srv, p := newTestPlatform(t, always(http.StatusNoContent))
	p.mu.Lock()
	p.hang = true
	p.mu.Unlock()
	c := newPlatformClient(t, Config{Key: testKey(srv.URL), QueueBytes: 64 << 10})
	registered(t, c)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(http.ResponseWriter, *http.Request) {})
	h := c.Middleware(mux)
	var slowest time.Duration
	start := time.Now()
	for i := range 2000 {
		t0 := time.Now()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/items/"+strconv.Itoa(i), nil))
		slowest = max(slowest, time.Since(t0))
	}
	if total := time.Since(start); total > 2*time.Second || slowest > 250*time.Millisecond {
		t.Fatalf("2000 requests took %s, the slowest %s, while the platform hangs", total, slowest)
	}
	if s := c.Stats(); s.Full == 0 {
		t.Fatalf("stats = %+v, want a full queue", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if err := c.Close(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(t0) > 2*time.Second {
		t.Fatalf("Close = %v after %s, want its context's error at once", err, time.Since(t0))
	}
	if s := c.Stats(); s.Sent != 0 || s.Full+s.Unsent != 2000 {
		t.Fatalf("stats = %+v, want every event dropped and counted", s)
	}
}

func TestCaptureRetryKeepsKeyAndBatch(t *testing.T) {
	srv, p := newTestPlatform(t, func(post int) int {
		if post == 0 {
			return http.StatusServiceUnavailable
		}
		return http.StatusNoContent
	})
	c := newPlatformClient(t, Config{Key: testKey(srv.URL)})
	registered(t, c)
	serve(c, batchItems) // a full batch is cut at once
	eventually(t, "the retried capture post", func() bool { return len(p.capturePosts()) >= 2 })
	serve(c, 3)
	closeClient(t, c)

	posts := p.capturePosts()
	if len(posts) != 3 {
		t.Fatalf("%d capture posts, want the failed one, its retry and a later batch", len(posts))
	}
	first, retry, later := posts[0], posts[1], posts[2]
	if first.status != http.StatusServiceUnavailable || retry.status != http.StatusNoContent {
		t.Fatalf("statuses %d, %d", first.status, retry.status)
	}
	if retry.key != first.key || !bytes.Equal(retry.body, first.body) || len(first.batch.Events) != batchItems {
		t.Fatal("the retry changed its key or its batch")
	}
	if later.key == first.key || len(later.batch.Events) != 3 || bytes.Equal(later.batch.SealId, first.batch.SealId) ||
		bytes.Equal(later.batch.WrappedKey, first.batch.WrappedKey) {
		t.Fatal("want three later events with a fresh envelope and idempotency key")
	}
	if s := c.Stats(); s.Sent != batchItems+3 || s.Unsent != 0 || s.Errors != 1 {
		t.Fatalf("stats = %+v, want everything sent and one error (the 503)", s)
	}
}

func TestCaptureRefusedBatchDropped(t *testing.T) {
	srv, p := newTestPlatform(t, always(http.StatusBadRequest))
	c := newPlatformClient(t, Config{Key: testKey(srv.URL)})
	registered(t, c)
	serve(c, 5)
	closeClient(t, c)
	if len(p.capturePosts()) != 1 {
		t.Fatalf("%d capture posts, want the refused batch sent once", len(p.capturePosts()))
	}
	if s := c.Stats(); s.Refused != 5 || s.Sent != 0 || s.Unsent != 0 {
		t.Fatalf("stats = %+v, want the batch refused", s)
	}
}

func TestCaptureBatchLimits(t *testing.T) {
	upload := func(c *Client, n int) {
		mux := http.NewServeMux()
		mux.HandleFunc("POST /upload", func(http.ResponseWriter, *http.Request) {})
		h := c.Middleware(mux)
		for range n {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/upload", bytes.NewReader(make([]byte, 200<<10))))
		}
	}
	for _, tc := range []struct {
		name    string
		capture func(*Client)
		want    string
	}{
		{"items", func(c *Client) { serve(c, batchItems+44) }, "[256 44]"},
		{"bytes", func(c *Client) { upload(c, 10) }, "[5 5]"}, // about 205 KB each
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, p := newTestPlatform(t, always(http.StatusNoContent))
			c := newPlatformClient(t, Config{Key: testKey(srv.URL), MaxBodyBytes: 200 << 10})
			registered(t, c)
			tc.capture(c)
			closeClient(t, c)
			counts := []int{}
			for _, post := range p.capturePosts() {
				counts = append(counts, len(post.batch.Events))
			}
			if fmt.Sprint(counts) != tc.want {
				t.Fatalf("batches of %v items, want %s", counts, tc.want)
			}
			if s := c.Stats(); s.Sent != s.Events || s.Unsent != 0 {
				t.Fatalf("stats = %+v", s)
			}
		})
	}
}

func TestPlatformRegistersInstance(t *testing.T) {
	srv, p := newTestPlatform(t, always(http.StatusNoContent))
	started := time.Now().Truncate(time.Second)
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := newPlatformClient(t, Config{Key: testKey(srv.URL), Logger: log})
	registered(t, c)
	inst, _ := c.platform.instance()
	public := inst.key.Public().(ed25519.PublicKey)
	seed, private := hex.EncodeToString(inst.key.Seed()), base64Std(inst.key)
	serve(c, 5)
	closeClient(t, c)
	custom := map[string]string{"region": "eu-west-1", "deployment": "v7", "ip": "10.0.0.7"}
	c2 := newPlatformClient(t, Config{Key: testKey(srv.URL), InstanceName: "web-1", InstanceParams: custom})
	custom["region"] = "changed after New"
	registered(t, c2)
	closeClient(t, c2)

	regs := p.registrations()
	if len(regs) != 2 || c.InstanceID() != testInstanceID(1) || c2.InstanceID() != testInstanceID(2) {
		t.Fatalf("%d registrations, instance ids %q and %q", len(regs), c.InstanceID(), c2.InstanceID())
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	r := regs[0]
	if r.Node != "shop" || r.Kind != "service" || r.Name != host || r.Credential != testKeyCredential {
		t.Fatalf("registration node %q kind %q name %q credential %q, want shop, service, the hostname %q and %s",
			r.Node, r.Kind, r.Name, r.Credential, host, testKeyCredential)
	}
	if !bytes.Equal(r.PublicKey, public) {
		t.Fatal("registered public key is not the instance key's")
	}
	if bytes.Equal(regs[0].PublicKey, regs[1].PublicKey) {
		t.Fatal("two clients registered the same instance key")
	}
	ps := r.Params
	if ps["host"] != host || ps["pid"] != strconv.Itoa(os.Getpid()) || ps["sdk"] != "go" {
		t.Fatalf("default params %q", ps)
	}
	// The local address of the route to the platform, in canonical form.
	if ip, err := netip.ParseAddr(ps["ip"]); err != nil || ip.String() != ps["ip"] || ps["ip"] != u.Hostname() {
		t.Fatalf("ip param %q, want %q", ps["ip"], u.Hostname())
	}
	at, err := time.Parse(time.RFC3339, ps["started_at"])
	if err != nil || at.Before(started) || at.After(time.Now()) || !strings.HasSuffix(ps["started_at"], "Z") {
		t.Fatalf("started_at %q, want the client's creation in UTC", ps["started_at"])
	}
	if v := ps["sdk_version"]; checkParam("sdk_version", v) != nil {
		t.Fatalf("sdk_version %q", v)
	}
	if _, ok := ps["commit"]; ok {
		t.Fatalf("commit %q, but test binaries carry no vcs.revision", ps["commit"])
	}
	if _, ok := ps["deployment"]; ok || len(ps) != 6 {
		t.Fatalf("params %q, want only the six defaults", ps)
	}

	r = regs[1]
	ps = r.Params
	if r.Name != "web-1" || ps["region"] != "eu-west-1" || ps["deployment"] != "v7" || ps["ip"] != "10.0.0.7" ||
		ps["sdk"] != "go" || ps["pid"] == "" || len(ps) != 8 {
		t.Fatalf("registration name %q params %q, want the configured ones over the defaults", r.Name, ps)
	}

	out := logs.String()
	if !strings.Contains(out, "instance="+testInstanceID(1)) ||
		!strings.Contains(out, `key="connection key for credential `+testKeyCredential+` at `+srv.URL+`"`) {
		t.Fatal("logs do not name the instance id and the credential")
	}
	noSecrets(t, out, seed, private)
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.refused) != 0 || len(p.posts) != 1 {
		t.Fatalf("%d capture posts accepted, refused: %q", len(p.posts), p.refused)
	}
}

// refusedFirst answers the first capture post 401, then 204.
func refusedFirst(post int) int {
	if post == 0 {
		return http.StatusUnauthorized
	}
	return http.StatusNoContent
}

func TestPlatformRegistersWithToken(t *testing.T) {
	srv, p := newTestPlatform(t, refusedFirst)
	var calls atomic.Int32
	key, err := testTokenKey(srv.URL, "").WithToken(func(ctx context.Context) (string, error) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return fmt.Sprintf("jwt-%d", calls.Add(1)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	c := newPlatformClient(t, Config{Key: key, Logger: log})
	registered(t, c)
	serve(c, batchItems)
	// The first post is refused; the client registers again with a new token and instance key.
	eventually(t, "the resent capture post", func() bool { return len(p.capturePosts()) >= 2 })
	closeClient(t, c)

	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.regs) != 2 || calls.Load() != 2 || p.tokens[0] != "jwt-1" || p.tokens[1] != "jwt-2" {
		t.Fatalf("%d registrations after %d token calls; want a new token per registration",
			len(p.regs), calls.Load())
	}
	for _, r := range p.regs {
		if r.Credential != testTokenCredential {
			t.Fatalf("registration credential %q", r.Credential)
		}
	}
	if bytes.Equal(p.regs[0].PublicKey, p.regs[1].PublicKey) {
		t.Fatal("registered again with the same instance key")
	}
	if p.posts[0].keyid != testInstanceID(1) || p.posts[1].keyid != testInstanceID(2) {
		t.Fatalf("capture posts signed by %q and %q", p.posts[0].keyid, p.posts[1].keyid)
	}
	noSecrets(t, logs.String(), "jwt-1", "jwt-2")
}

func TestPlatformRegistersAgainOn401(t *testing.T) {
	srv, p := newTestPlatform(t, refusedFirst)
	c := newPlatformClient(t, Config{Key: testKey(srv.URL)})
	registered(t, c)
	serve(c, batchItems)
	// The first post is refused; the shipper resends it after registering again.
	eventually(t, "the resent capture post", func() bool { return len(p.capturePosts()) >= 2 })
	closeClient(t, c)

	posts := p.capturePosts()
	first, resent := posts[0], posts[1]
	if first.status != http.StatusUnauthorized || first.keyid != testInstanceID(1) ||
		resent.status != http.StatusNoContent || resent.keyid != testInstanceID(2) {
		t.Fatalf("posts %d by %q, then %d by %q; want the resend by the new instance", first.status, first.keyid,
			resent.status, resent.keyid)
	}
	if resent.key != first.key || !bytes.Equal(resent.body, first.body) {
		t.Fatal("the resend changed its key or its batch")
	}
	regs := p.registrations()
	if len(regs) != 2 || c.InstanceID() != testInstanceID(2) || bytes.Equal(regs[0].PublicKey, regs[1].PublicKey) {
		t.Fatalf("%d registrations, instance %q; want one registration again with a new key", len(regs),
			c.InstanceID())
	}
	if s := c.Stats(); s.Sent != batchItems || len(posts) != 2 || len(resent.batch.Events) != batchItems {
		t.Fatalf("stats = %+v, want the batch sent once accepted", s)
	}
}

func TestPlatformCorrectsClock(t *testing.T) {
	for _, tc := range []struct {
		name    string
		skew    time.Duration
		adopted bool
	}{
		{"an hour ahead", time.Hour, true},
		{"ten minutes behind", -10 * time.Minute, true},
		{"within the slack", time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, p := newTestPlatform(t, always(http.StatusNoContent))
			p.mu.Lock()
			p.skew = tc.skew
			p.mu.Unlock()
			c := newPlatformClient(t, Config{Key: testKey(srv.URL)})
			// Off by more than 300 s, the first registration is refused; its answer's Date sets the clock.
			registered(t, c)
			serve(c, 5)
			closeClient(t, c)
			offset := time.Duration(c.platform.offset.Load())
			if tc.adopted && (offset-tc.skew).Abs() > clockSlack || !tc.adopted && offset != 0 {
				t.Fatalf("clock offset %s for a platform %s ahead", offset, tc.skew)
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if len(p.posts) != 1 || len(p.regs) != 1 {
				t.Fatalf("%d capture posts and %d registrations, want the signed requests accepted", len(p.posts),
					len(p.regs))
			}
			if refused := len(p.refused); tc.adopted && refused != 1 || !tc.adopted && refused != 0 {
				t.Fatalf("refused %q; want only the registration before the clock was corrected", p.refused)
			}
		})
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", 0},
		{"120", 2 * time.Minute},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		{now.Add(-time.Minute).Format(http.TimeFormat), 0},
		{"soon", 0},
	} {
		if got := retryAfter(tc.value, now); got != tc.want {
			t.Errorf("retryAfter(%q) = %s, want %s", tc.value, got, tc.want)
		}
	}
}

// params returns n distinct custom instance params.
func params(n int) map[string]string {
	m := make(map[string]string, n)
	for i := range n {
		m["p"+strconv.Itoa(i)] = "v"
	}
	return m
}

func TestConfigErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		err  string
	}{
		{"negative body limit", Config{MaxBodyBytes: -1}, "negative MaxBodyBytes"},
		{"negative queue", Config{QueueBytes: -1}, "negative QueueBytes"},
		{"invalid trusted proxy", Config{TrustedProxies: []netip.Prefix{{}}}, "trusted proxy 1"},
		{"control character in name", Config{InstanceName: "web\n1"}, "InstanceName"},
		{"long name", Config{InstanceName: strings.Repeat("a", 257)}, "InstanceName"},
		{"too many params", Config{InstanceParams: params(33)}, "more than 32"},
		{"too many params with the SDK's", Config{InstanceParams: params(27)}, "33 params"},
		{"upper-case key", Config{InstanceParams: map[string]string{"Region": "eu"}}, `key "Region"`},
		{"long key", Config{InstanceParams: map[string]string{strings.Repeat("k", 65): "v"}}, "key"},
		{"empty value", Config{InstanceParams: map[string]string{"region": ""}}, "region is not 1-256 bytes"},
		{"control character in value", Config{InstanceParams: map[string]string{"region": "eu\x00"}}, "region is not"},
		{"pid 0", Config{InstanceParams: map[string]string{"pid": "0"}}, "pid is not in its well-known format"},
		{"pid with leading zero", Config{InstanceParams: map[string]string{"pid": "042"}}, "pid is not"},
		{"pid beyond 32 bits", Config{InstanceParams: map[string]string{"pid": "4294967296"}}, "pid is not"},
		{"ip with leading zero", Config{InstanceParams: map[string]string{"ip": "010.0.0.1"}}, "ip is not"},
		{"ip mapped", Config{InstanceParams: map[string]string{"ip": "::ffff:10.0.0.1"}}, "ip is not"},
		{"ip not canonical", Config{InstanceParams: map[string]string{"ip": "2001:DB8::1"}}, "ip is not"},
		{"ip with zone", Config{InstanceParams: map[string]string{"ip": "fe80::1%eth0"}}, "ip is not"},
		{"host with space", Config{InstanceParams: map[string]string{"host": "web 1"}}, "host is not"},
		{"started_at", Config{InstanceParams: map[string]string{"started_at": "yesterday"}}, "started_at is not"},
		{"sdk", Config{InstanceParams: map[string]string{"sdk": "Go"}}, "sdk is not"},
		{"machine_id", Config{InstanceParams: map[string]string{"machine_id": strings.Repeat("A", 32)}}, "machine_id is not"},
		{"commit upper-case", Config{InstanceParams: map[string]string{"commit": strings.Repeat("A", 40)}}, "commit is not"},
		{"commit short", Config{InstanceParams: map[string]string{"commit": "0123abc"}}, "commit is not"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(context.Background(), tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want containing %q", err, tc.err)
			}
		})
	}
}
