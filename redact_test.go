package ember

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

const testIdentityKey = "an-identity-key-of-over-32-bytes!"

// eachRuntime runs f with every sealing runtime of this build.
func eachRuntime(t *testing.T, f func(*testing.T, Runtime)) {
	t.Run("wazero", func(t *testing.T) { f(t, RuntimeWazero) })
	t.Run("interpreter", func(t *testing.T) { f(t, RuntimeInterpreter) })
	if nativeFactory != nil {
		t.Run("native", func(t *testing.T) { f(t, RuntimeNative) })
	}
}

// The 401 makes the client register again: the new producer must redact too.
func TestRedactsEvidenceOfEveryRegistration(t *testing.T) {
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		srv, p := newTestPlatform(t, refusedFirst)
		c := newPlatformClient(t, Config{Key: testKey(srv.URL), Runtime: runtime, Actor: ActorHeader("X-Tenant"),
			Redact: "query.*, !query.limit", IdentityKey: []byte(testIdentityKey + "\n")})
		registered(t, c)
		mux := http.NewServeMux()
		mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
			r.ParseForm()
			SetPrincipal(r.Context(), "alice")
		})
		h := c.Middleware(mux)
		login := func() {
			r := httptest.NewRequest("POST", "/login?q=ruled-value&limit=25", strings.NewReader("name=kept&password=secret-value"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("X-Tenant", "acme")
			h.ServeHTTP(httptest.NewRecorder(), r)
		}
		login()
		eventually(t, "the resent capture post", func() bool { return len(p.capturePosts()) >= 2 })
		login()
		closeClient(t, c)

		posts := p.capturePosts()
		if len(posts) != 3 || posts[2].keyid != testInstanceID(2) {
			t.Fatalf("%d capture posts, want the last sealed by the second registration", len(posts))
		}
		hash := func(value string) string {
			mac := hmac.New(sha256.New, []byte(testIdentityKey))
			mac.Write([]byte(value))
			return hex.EncodeToString(mac.Sum(nil))
		}
		for _, post := range posts[1:] {
			sealed := post.batch.Events[0]
			var ev emberpb.Event
			openEvidence(t, post.batch)(sealed.Ordinal, sealed.Sealed, &ev)
			got := ev.String()
			for _, value := range []string{"ruled-value", "secret-value"} {
				if strings.Contains(got, value) {
					t.Errorf("the evidence holds %s", value)
				}
			}
			for _, value := range []string{"kept", "25"} {
				if !strings.Contains(got, value) {
					t.Errorf("the evidence lost %s", value)
				}
			}
			if ev.Principal != hash("user:alice") || ev.ClientAddress != hash("address:192.0.2.1") ||
				ev.Actor != hash("actor:acme") {
				t.Errorf("identities %q, %q, %q are not hashed with the identity key", ev.Principal, ev.ClientAddress, ev.Actor)
			}
		}
	})
}

// TestRedactionVectors runs the shared redaction vectors (proto/vectors/redact.json
// and redact-spans.json) through the producer of every runtime: what is sealed is
// the redacted event or span. A service's producer does not take database events.
func TestRedactionVectors(t *testing.T) {
	type vector struct {
		Name        string          `json:"name"`
		Rules       string          `json:"rules"`
		IdentityKey string          `json:"identity_key"`
		Event       json.RawMessage `json:"event"`
		Spans       json.RawMessage `json:"spans"`
		Sealed      json.RawMessage `json:"sealed"`
	}
	read := func(name string) (cases []vector) {
		raw, err := os.ReadFile("data/runtime/proto/vectors/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
			t.Fatalf("%s: %d cases, %v", name, len(cases), err)
		}
		return cases
	}
	events, spans := read("redact.json"), read("redact-spans.json")
	reg, err := proto.Marshal(testRegistration(t))
	if err != nil {
		t.Fatal(err)
	}
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		factory, err := runtime.factory()
		if err != nil {
			t.Fatal(err)
		}
		// check seals item under tc's settings and compares the evidence, read into got, with want.
		check := func(t *testing.T, tc vector, item *emberpb.Capture, got, want proto.Message) {
			settings, err := redaction(tc.Rules, IdentityKey(tc.IdentityKey))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := proto.Marshal(&emberpb.CaptureBatch{Items: []*emberpb.Capture{item}})
			if err != nil {
				t.Fatal(err)
			}
			p := factory(reg)
			if p == nil {
				t.Fatal("no producer")
			}
			defer p.close()
			if len(settings) != 0 && !p.redact(settings) {
				t.Fatal("settings refused")
			}
			var out bytes.Buffer
			if err := p.seal(raw, &out); err != nil {
				t.Fatal(err)
			}
			var batch emberpb.SealedBatch
			if err := proto.Unmarshal(out.Bytes(), &batch); err != nil || len(batch.Events)+len(batch.Spans) != 1 {
				t.Fatalf("%d sealed events, %d sealed spans, %v", len(batch.Events), len(batch.Spans), err)
			}
			for _, sealed := range batch.Events {
				openEvidence(t, &batch)(sealed.Ordinal, sealed.Sealed, got)
			}
			for _, sealed := range batch.Spans {
				openEvidence(t, &batch)(sealed.Ordinal, sealed.Sealed, got)
			}
			if !proto.Equal(got, want) {
				t.Errorf("sealed\n got %v\nwant %v", protojson.Format(got), protojson.Format(want))
			}
		}
		for _, tc := range events {
			t.Run(tc.Name, func(t *testing.T) {
				var ev, got, want emberpb.Event
				if err := protojson.Unmarshal(tc.Event, &ev); err != nil {
					t.Fatal(err)
				}
				if ev.Source != httpSource {
					t.Skipf("source %s", ev.Source)
				}
				if err := protojson.Unmarshal(tc.Sealed, &want); err != nil {
					t.Fatal(err)
				}
				check(t, tc, &emberpb.Capture{Item: &emberpb.Capture_Event{Event: &ev}}, &got, &want)
			})
		}
		for _, tc := range spans {
			t.Run("spans: "+tc.Name, func(t *testing.T) {
				var rs, got, want tracepb.ResourceSpans
				if err := protojson.Unmarshal(tc.Spans, &rs); err != nil {
					t.Fatal(err)
				}
				// The producer drops spans without ids; the vectors leave them out.
				span := rs.ScopeSpans[0].Spans[0]
				span.TraceId, span.SpanId = bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 8)
				otlp, err := proto.Marshal(&coltracepb.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{&rs}})
				if err != nil {
					t.Fatal(err)
				}
				if err := protojson.Unmarshal(tc.Sealed, &want); err != nil {
					t.Fatal(err)
				}
				want.ScopeSpans[0].Spans[0].TraceId, want.ScopeSpans[0].Spans[0].SpanId = span.TraceId, span.SpanId
				check(t, tc, &emberpb.Capture{Item: &emberpb.Capture_Traces{Traces: &emberpb.TraceExport{Otlp: otlp}}},
					&got, &want)
			})
		}
	})
}

// TestRedactsWhatIsExported captures a request with its spans through the
// OpenTelemetry exporter and opens everything the platform received. Values
// named kept-* must arrive and those named secret-* or ruled-* must not.
func TestRedactsWhatIsExported(t *testing.T) {
	const body = `{"note":"kept-note","user":{"name":"kept-name","email":"ruled-email","password":"secret-1",` +
		`"keys":[{"api_key":"secret-2","label":"kept-label"}]},"tokens":["secret-3",{"id":"secret-4"}],"max_items":25,` +
		`"value":"kept-value","token":{"value":"secret-12"},"credential":{"value":"secret-13"},` +
		`"setting":{"value":"ruled-value","type":"kept-type"},"next":"https://shop.test/?page=kept-page&sig=secret-14"}`
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		srv, p := newTestPlatform(t, always(http.StatusNoContent))
		c := newPlatformClient(t, Config{Key: testKey(srv.URL), Runtime: runtime,
			Redact: "body.**.email, body.setting.value, header.x-internal, span.app.items, " +
				"event.*, !event.kind, span.status.message, *password*"})
		registered(t, c)
		exporter, err := otlptrace.New(t.Context(), c.TraceClient())
		if err != nil {
			t.Fatal(err)
		}
		provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter), sdktrace.WithResource(resource.NewSchemaless(
			attribute.String("service.name", "kept-service"), attribute.String("deploy.token", "secret-5"))))
		tracer := provider.Tracer("test")
		mux := http.NewServeMux()
		mux.HandleFunc("POST /items/{id}", func(_ http.ResponseWriter, r *http.Request) {
			// The handler sees the request as sent: only the capture is redacted.
			if got, _ := io.ReadAll(r.Body); string(got) != body {
				t.Errorf("the handler read %s", got)
			}
		})
		ctx, span := tracer.Start(t.Context(), "POST /items/{id}", trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(
			attribute.String("http.route", "/items/{id}"),
			attribute.String("app.plan", "kept-plan"),
			attribute.String("http.request.header.x-api-key", "secret-6"),
			attribute.StringSlice("session.ids", []string{"secret-7"}),
			attribute.StringSlice("app.items", []string{"ruled-item"}),
			attribute.String("url.full", "https://ann:secret-16@shop.test/items/7?q=kept-url&otp=secret-17"),
			attribute.String("db.query.text", "UPDATE users SET password = 'secret-18' WHERE city = 'kept-city'")))
		req := httptest.NewRequest("POST", "/items/7?q=kept-query&access_token=secret-8", strings.NewReader(body))
		for name, value := range map[string]string{
			"Content-Type": "application/json", "User-Agent": "kept-agent", "X-Api-Key": "secret-9", "X-Internal": "ruled-header",
			"Authorization": "Bearer secret-10", "Cookie": "sid=secret-11", "Referer": "https://shop.test/?ref=kept-ref&jwt=secret-15",
		} {
			req.Header.Set(name, value)
		}
		c.Middleware(mux).ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))
		span.AddEvent("retry", trace.WithAttributes(attribute.String("detail", "ruled-event"), attribute.String("kind", "kept-kind")))
		span.SetStatus(codes.Error, "ruled-status")
		span.End()
		if err := provider.Shutdown(t.Context()); err != nil {
			t.Fatal(err)
		}
		closeClient(t, c)

		var got strings.Builder
		for _, post := range p.capturePosts() {
			open := openEvidence(t, post.batch)
			for _, sealed := range post.batch.Events {
				var ev emberpb.Event
				open(sealed.Ordinal, sealed.Sealed, &ev)
				fmt.Fprintln(&got, &ev)
			}
			for _, sealed := range post.batch.Spans {
				var rs tracepb.ResourceSpans
				open(sealed.Ordinal, sealed.Sealed, &rs)
				fmt.Fprintln(&got, &rs)
			}
			// What the platform reads without opening the evidence.
			for _, sealed := range post.batch.Events {
				sealed.Sealed = nil
			}
			for _, sealed := range post.batch.Spans {
				sealed.Sealed = nil
			}
			fmt.Fprintln(&got, post.batch)
		}
		out := got.String()
		if s := c.Stats(); s.Sent != 2 {
			t.Fatalf("stats = %+v, want the event and its span sent", s)
		}
		for _, leak := range []string{"secret-", "ruled-"} {
			if i := strings.Index(out, leak); i >= 0 {
				t.Errorf("the export holds …%s…", out[max(0, i-60):min(len(out), i+20)])
			}
		}
		for _, value := range []string{"kept-note", "kept-name", "kept-label", "kept-value", "kept-type", "kept-page",
			"kept-ref", "kept-url", "kept-city", "kept-query",
			"kept-agent", "kept-service", "kept-plan", "kept-kind", "/items/{id}", "max_items", "25", "[redacted]"} {
			if !strings.Contains(out, value) {
				t.Errorf("the export lost %s", value)
			}
		}
	})
}

func TestInvalidRedactionSendsNothing(t *testing.T) {
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		srv, p := newTestPlatform(t, always(http.StatusNoContent))
		var logs bytes.Buffer
		c := newPlatformClient(t, Config{Key: testKey(srv.URL), Runtime: runtime, Redact: "query.q, !!nonsense",
			IdentityKey: []byte(testIdentityKey), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
		eventually(t, "the end of registrations", func() bool {
			select {
			case <-c.platform.done:
				return true
			default:
				return false
			}
		})
		served := false
		c.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })).
			ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/?q=1", nil))
		closeClient(t, c)
		if !served || c.InstanceID() != "" || c.Stats().Unsent != 1 || len(p.capturePosts()) != 0 ||
			len(p.registrations()) != 1 {
			t.Fatalf("served %t, instance %q, stats %+v, %d posts, %d registrations", served, c.InstanceID(), c.Stats(),
				len(p.capturePosts()), len(p.registrations()))
		}
		out := logs.String()
		if strings.Count(out, "EMBER_REDACT") != 1 || strings.Contains(out, "nonsense") ||
			strings.Contains(out, testIdentityKey) {
			t.Fatalf("logs do not name the setting once, or show its value: %s", out)
		}
	})
}

func TestRedactionSettings(t *testing.T) {
	dir := t.TempDir()
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key, other := strings.Repeat("k", 32), strings.Repeat("o", 1024)
	for _, tc := range []struct {
		name                       string
		rules, key                 string
		envRules, envKey, envFile  string
		wantRules, wantKey, errMsg string
	}{
		{name: "unset"},
		{name: "environment", envRules: " query.q ", envKey: key + "\n", wantRules: "query.q", wantKey: key},
		{name: "file", envFile: file("key", "\n"+other+"\r\n"), wantKey: other},
		{name: "config wins", rules: "body", key: key, envRules: "query.q", envKey: other, envFile: "missing",
			wantRules: "body", wantKey: key},
		{name: "both", envKey: key, envFile: file("both", key), errMsg: "both set"},
		{name: "unreadable file", envFile: filepath.Join(dir, "missing"), errMsg: "EMBER_IDENTITY_KEY_FILE"},
		{name: "empty file", envFile: file("empty", " \n"), errMsg: "is empty"},
		{name: "short", key: key[1:] + "\n", errMsg: "32-1024"},
		{name: "long", envKey: other + "o", errMsg: "32-1024"},
		{name: "rules not UTF-8", rules: "query.\xff", errMsg: "EMBER_REDACT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EMBER_REDACT", tc.envRules)
			t.Setenv("EMBER_IDENTITY_KEY", tc.envKey)
			t.Setenv("EMBER_IDENTITY_KEY_FILE", tc.envFile)
			c, err := New(t.Context(), Config{Service: "shop", Key: testKey("https://key.example.com"), Redact: tc.rules,
				IdentityKey: []byte(tc.key)})
			if tc.errMsg != "" {
				if err == nil {
					c.Close(t.Context())
					t.Fatal("New accepted invalid redaction settings")
				}
				if msg := err.Error(); !strings.Contains(msg, tc.errMsg) || strings.Contains(msg, "kkk") || strings.Contains(msg, "ooo") {
					t.Fatalf("err = %v, want containing %q and no key", err, tc.errMsg)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c.Close(t.Context())
			settings, err := redaction(c.cfg.Redact, IdentityKey(tc.key))
			if err != nil {
				t.Fatal(err)
			}
			var got emberpb.Redaction
			if err := proto.Unmarshal(settings, &got); err != nil {
				t.Fatal(err)
			}
			if got.Rules != tc.wantRules || string(got.IdentityKey) != tc.wantKey || (len(settings) == 0) != (tc.name == "unset") {
				t.Fatalf("got rules %q and a key of %d bytes", got.Rules, len(got.IdentityKey))
			}
		})
	}
}

func TestIdentityKeyIsNeverPrinted(t *testing.T) {
	cfg := Config{IdentityKey: []byte(testIdentityKey)}
	var out bytes.Buffer
	fmt.Fprintf(&out, "%v %+v %#v %s %x %d", cfg, cfg, cfg, cfg.IdentityKey, cfg.IdentityKey, cfg.IdentityKey)
	for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
		slog.New(h).Info("config", "key", cfg.IdentityKey, "nested", struct{ Key IdentityKey }{cfg.IdentityKey})
	}
	bytesOf := strings.Trim(fmt.Sprint([]byte(testIdentityKey)), "[]")
	for _, form := range []string{testIdentityKey, hex.EncodeToString([]byte(testIdentityKey)), base64Std([]byte(testIdentityKey)), bytesOf} {
		if strings.Contains(out.String(), form) {
			t.Fatal("printing shows the identity key")
		}
	}
}
