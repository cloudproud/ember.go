package ember

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/encoding/protodelim"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

// TestMain silences the clients that log to slog.Default, the default Logger.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

func TestLoggerDefaultsToSlogDefault(t *testing.T) {
	var logs bytes.Buffer
	saved := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(saved)
	c, err := New(t.Context(), Config{Service: "shop", Key: testKey("http://127.0.0.1:1")})
	if err != nil {
		t.Fatal(err)
	}
	c.Close(t.Context())
	if !strings.Contains(logs.String(), "ember: platform") {
		t.Fatalf("slog.Default received %q", logs.String())
	}
}

// recorded decodes the next event written to rec.
func recorded(t *testing.T, rec *bytes.Buffer) *emberpb.Event {
	t.Helper()
	var ev emberpb.Event
	if err := protodelim.UnmarshalFrom(rec, &ev); err != nil {
		t.Fatal(err)
	}
	return &ev
}

func TestRouteFromPattern(t *testing.T) {
	for _, tc := range []struct{ pattern, want string }{
		{"", ""},
		{"/", "/"},
		{"/api/users/{id}", "/api/users/{id}"},
		{"GET /api/users/{id}", "/api/users/{id}"},
		{"POST\t /api/orders", "/api/orders"},
		{"example.com/static/", "/static/"},
		{"GET example.com/api/{path...}", "/api/{path...}"},
		{"/api/{$}", "/api/{$}"},
	} {
		if got := routeFromPattern(tc.pattern); got != tc.want {
			t.Errorf("routeFromPattern(%q) = %q, want %q", tc.pattern, got, tc.want)
		}
	}
}

func TestRouteFromServeMux(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/users/{id}", func(http.ResponseWriter, *http.Request) {})
	var got string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.WithContext(r.Context())
		mux.ServeHTTP(w, r2)
		got = routeFromPattern(r2.Pattern)
	})
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/users/42", nil))
	if got != "/api/users/{id}" {
		t.Fatalf("route = %q", got)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/nope", nil))
	if got != "" {
		t.Fatalf("unmatched route = %q", got)
	}
}

func TestParseQueryOrdered(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want [][2]string
	}{
		{"", [][2]string{}},
		{"q=red+shoes&page=2", [][2]string{{"q", "red shoes"}, {"page", "2"}}},
		{"z=1&a=2&z=3", [][2]string{{"z", "1"}, {"a", "2"}, {"z", "3"}}},
		{"flag&&empty=&=v", [][2]string{{"flag", ""}, {"empty", ""}, {"", "v"}}},
		{"name=..%2f..%2fetc%2fpasswd", [][2]string{{"name", "../../etc/passwd"}}},
		{"q=shoes%27+OR+%271%27%3D%271", [][2]string{{"q", "shoes' OR '1'='1"}}},
		{"limit=10;DROP", [][2]string{{"limit", "10;DROP"}}},
		{"bad=%zz&ok=%41", [][2]string{{"bad", "%zz"}, {"ok", "A"}}},
		{"a=b=c", [][2]string{{"a", "b=c"}}},
		{"q=%ff%41&%c3=x", [][2]string{{"q", "\uFFFDA"}, {"\uFFFD", "x"}}},
	} {
		got := pairs(parseQuery(tc.raw))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseQuery(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestCaptureBodyReplaysFullBody(t *testing.T) {
	full := strings.Repeat("x", 100)
	for _, tc := range []struct {
		name     string
		max      int
		cl       int64
		consumed int // bytes the handler reads; -1 = all
		wantSize int64
	}{
		{"fits", 200, 100, -1, 100},
		{"truncated all read", 10, -1, -1, 100},
		{"truncated partial read, unknown length", 10, -1, 20, 20},
		{"truncated partial read, known length", 10, 100, 20, 100},
		{"exact", 100, 100, -1, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := captureBody(io.NopCloser(strings.NewReader(full)), tc.max, tc.cl)
			var got []byte
			var err error
			if tc.consumed < 0 {
				got, err = io.ReadAll(b)
			} else {
				got = make([]byte, tc.consumed)
				_, err = io.ReadFull(b, got)
			}
			if err != nil {
				t.Fatal(err)
			}
			if want := full[:len(got)]; string(got) != want || (tc.consumed < 0 && len(got) != len(full)) {
				t.Fatalf("handler read %d bytes, want full body", len(got))
			}
			if size := max(b.size(), tc.cl); size != tc.wantSize {
				t.Fatalf("size = %d, want %d", size, tc.wantSize)
			}
			if !bytes.HasPrefix([]byte(full), b.prefix) || len(b.prefix) > tc.max+1 {
				t.Fatalf("prefix len %d", len(b.prefix))
			}
		})
	}
}

func pairs(kvs []*emberpb.KeyValue) [][2]string {
	out := make([][2]string, len(kvs))
	for i, kv := range kvs {
		out[i] = [2]string{kv.Key, kv.Value}
	}
	return out
}

func TestHeaderPairs(t *testing.T) {
	r := httptest.NewRequest("GET", "http://shop.test/", nil)
	r.Header.Add("X-B", "2")
	r.Header.Add("Accept", "a")
	r.Header.Add("X-B", "1")
	// Credentials become their byte length as received, per value.
	r.Header.Add("Cookie", "a=\xff\xfe")
	r.Header.Add("Cookie", "")
	r.Header.Add("Authorization", "Bearer abc")
	r.Header.Add("X-Authorization", "kept")
	want := [][2]string{{"accept", "a"}, {"authorization", "10"}, {"cookie", "4"}, {"cookie", "0"}, {"host", "shop.test"},
		{"x-authorization", "kept"}, {"x-b", "2"}, {"x-b", "1"}}
	if got := pairs(headerPairs(r)); !reflect.DeepEqual(got, want) {
		t.Fatalf("headerPairs = %q, want %q", got, want)
	}
}

// TestHTTPMappingVectors runs the shared HTTP mapping vectors (proto/vectors/http.json).
func TestHTTPMappingVectors(t *testing.T) {
	raw, err := os.ReadFile("data/runtime/proto/vectors/http.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name           string   `json:"name"`
			Route          string   `json:"route"`
			MaxBodyBytes   int      `json:"max_body_bytes"`
			TrustedProxies []string `json:"trusted_proxies"`
			Request        struct {
				Method     string      `json:"method"`
				Target     string      `json:"target"`
				RemoteAddr string      `json:"remote_addr"`
				Headers    [][2]string `json:"headers"`
				Body       string      `json:"body"`
			} `json:"request"`
			Response struct {
				Status int    `json:"status"`
				Body   string `json:"body"`
			} `json:"response"`
			Event json.RawMessage `json:"event"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var want emberpb.Event
			if err := protojson.Unmarshal(v.Event, &want); err != nil {
				t.Fatal(err)
			}
			var rec bytes.Buffer
			var proxies []netip.Prefix
			for _, p := range v.TrustedProxies {
				proxies = append(proxies, netip.MustParsePrefix(p))
			}
			c, err := New(t.Context(), Config{MaxBodyBytes: v.MaxBodyBytes, Recorder: &rec, TrustedProxies: proxies})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			if v.Route != "" {
				mux.HandleFunc(v.Route, func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					if v.Response.Status != 0 {
						w.WriteHeader(v.Response.Status)
					}
					io.WriteString(w, v.Response.Body)
				})
			}
			var body io.Reader
			if v.Request.Body != "" {
				body = strings.NewReader(v.Request.Body)
			}
			req := httptest.NewRequest(v.Request.Method, v.Request.Target, body)
			if v.Request.RemoteAddr != "" {
				req.RemoteAddr = v.Request.RemoteAddr
			}
			for _, h := range v.Request.Headers {
				req.Header.Add(h[0], h[1])
			}
			c.Middleware(mux).ServeHTTP(httptest.NewRecorder(), req)

			ev := recorded(t, &rec)
			if rec.Len() != 0 || c.Stats().Events != 1 {
				t.Fatal("want exactly one event per request")
			}
			if ev.Ts == 0 {
				t.Fatal("event without timestamp")
			}
			// The vectors leave these out: fingerprint.json holds the pairs.
			ev.Ts, ev.DurationUs, ev.Fingerprint = 0, 0, nil
			if !proto.Equal(ev, &want) {
				t.Fatalf("event\n got %v\nwant %v", protojson.Format(ev), protojson.Format(&want))
			}
		})
	}
}

// operationText is the pairs of an event's or observation's operation as sent, KEY=VALUE each.
func operationText(m interface{ GetOperation() []*emberpb.KeyValue }) string {
	var out []string
	for _, p := range m.GetOperation() {
		out = append(out, p.Key+"="+p.Value)
	}
	return strings.Join(out, " ")
}

func TestMiddlewareEmptyPath(t *testing.T) {
	var rec bytes.Buffer
	c, err := New(t.Context(), Config{Service: "shop", Recorder: &rec})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "CONNECT"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Method, req.URL.Path = method, "" // "GET http://shop.test HTTP/1.1", "CONNECT shop.test:443 HTTP/1.1"
		c.Middleware(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), req)
		if got, want := operationText(recorded(t, &rec)), "method="+method+" route=/"; got != want {
			t.Fatalf("operation = %q, want %q", got, want)
		}
	}
}

func TestTraceParent(t *testing.T) {
	const id, parent = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	for _, tc := range []struct {
		header, want string
		sampled      bool
	}{
		{"00-" + id + "-00f067aa0ba902b7-01", id, true},
		{" 00-" + id + "-00f067aa0ba902b7-00 ", id, false},
		{"00-" + id + "-00f067aa0ba902b7-03", id, true},
		{"01-" + id + "-00f067aa0ba902b7-01-future", id, true},
		{"", "", false},
		{"00-" + id + "-00f067aa0ba902b7-01-extra", "", false},
		{"ff-" + id + "-00f067aa0ba902b7-01", "", false},
		{"00-" + strings.ToUpper(id) + "-00f067aa0ba902b7-01", "", false},
		{"00-00000000000000000000000000000000-00f067aa0ba902b7-01", "", false},
		{"00-" + id + "-0000000000000000-01", "", false},
		{"00-" + id[1:] + "-00f067aa0ba902b7-01", "", false},
	} {
		wantParent := ""
		if tc.want != "" {
			wantParent = parent
		}
		if got, span, sampled := traceParent(tc.header); got != tc.want || span != wantParent || sampled != tc.sampled {
			t.Errorf("traceParent(%q) = %q, %q, %v; want %q, %q, %v", tc.header, got, span, sampled, tc.want, wantParent, tc.sampled)
		}
	}
}

// TestMiddlewareTraceSpanAndPrincipal checks what the HTTP vectors cannot: an
// active OpenTelemetry span wins over traceparent, and SetPrincipal from a
// handler reaches the event.
func TestMiddlewareTraceSpanAndPrincipal(t *testing.T) {
	var rec bytes.Buffer
	c, err := New(t.Context(), Config{MaxBodyBytes: 64, Recorder: &rec})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    trace.TraceID{1, 2, 3},
		SpanID:     trace.SpanID{4, 5, 6},
		TraceFlags: trace.FlagsSampled,
	})
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		if !trace.SpanContextFromContext(r.Context()).Equal(sc) {
			t.Fatal("Middleware replaced the service's active span")
		}
		SetPrincipal(r.Context(), "user-42")
	})
	req := httptest.NewRequest("GET", "/me", nil)
	req.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
	req = req.WithContext(trace.ContextWithSpanContext(req.Context(), sc))
	w := httptest.NewRecorder()
	c.Middleware(mux).ServeHTTP(w, req)

	ev := recorded(t, &rec)
	if ev.TraceId != sc.TraceID().String() || ev.SpanId != sc.SpanID().String() || ev.ParentSpanId != "" || !ev.TraceSampled ||
		ev.Request != "" {
		t.Fatal("expected only the active span's context and no request key")
	}
	if ev.Id == "" || w.Header().Get("X-Request-Id") != ev.Id || len(w.Header()) != 1 {
		t.Fatal("expected only the request ID in the response")
	}
	if ev.Principal != "user-42" {
		t.Fatalf("principal = %q", ev.Principal)
	}
	SetPrincipal(context.Background(), "ignored") // outside Middleware: no effect, no panic
}

// TestMiddlewareActor checks every Config.Actor strategy, SetActor and the
// cap: Authorization and Cookie are read raw for the actor while the header
// part keeps their length.
func TestMiddlewareActor(t *testing.T) {
	long := strings.Repeat("a", maxActorBytes-1) + "é" // 257 bytes: é is cut whole
	for _, tc := range []struct {
		name   string
		actor  Actor
		set    string // SetActor's value, unless ""
		header [][2]string
		want   string
	}{
		{"none", Actor{}, "", [][2]string{{"X-Api-Key", "k1"}}, ""},
		{"client address", ActorClientAddress(), "", [][2]string{{"X-Forwarded-For", "198.51.100.7"}}, "198.51.100.7"},
		{"header", ActorHeader("x-api-key"), "", [][2]string{{"X-Api-Key", "k1"}, {"X-Api-Key", "k2"}}, "k1"},
		{"authorization header", ActorHeader("Authorization"), "", [][2]string{{"Authorization", "Bearer t0k"}}, "Bearer t0k"},
		{"missing header", ActorHeader("X-Api-Key"), "", nil, ""},
		{"cookie", ActorCookie("sid"), "", [][2]string{{"Cookie", "theme=dark; sid=s3cr3t"}}, "s3cr3t"},
		{"missing cookie", ActorCookie("sid"), "", [][2]string{{"Cookie", "theme=dark"}}, ""},
		{"function", ActorFunc(func(r *http.Request) string { return "tenant-" + r.PathValue("tenant") }), "", nil, "tenant-acme"},
		{"SetActor wins", ActorCookie("sid"), "claim-7", [][2]string{{"Cookie", "sid=s3cr3t"}}, "claim-7"},
		{"SetActor without strategy", Actor{}, "claim-7", nil, "claim-7"},
		{"capped", ActorHeader("X-Api-Key"), "", [][2]string{{"X-Api-Key", long}}, long[:maxActorBytes-1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rec bytes.Buffer
			c, err := New(t.Context(), Config{
				Recorder:       &rec,
				Actor:          tc.actor,
				TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
			})
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("GET /t/{tenant}", func(w http.ResponseWriter, r *http.Request) {
				if tc.set != "" {
					SetActor(r.Context(), tc.set)
				}
			})
			req := httptest.NewRequest("GET", "/t/acme", nil)
			req.RemoteAddr = "10.0.0.2:5555"
			for _, h := range tc.header {
				req.Header.Add(h[0], h[1])
			}
			c.Middleware(mux).ServeHTTP(httptest.NewRecorder(), req)
			ev := recorded(t, &rec)
			if ev.Actor != tc.want {
				t.Fatalf("actor = %q, want %q", ev.Actor, tc.want)
			}
			for _, kv := range ev.Parts[2].Pairs {
				if (kv.Key == "authorization" || kv.Key == "cookie") && strings.Trim(kv.Value, "0123456789") != "" {
					t.Fatalf("header %s = %q, want its length", kv.Key, kv.Value)
				}
			}
		})
	}
	SetActor(context.Background(), "ignored") // outside Middleware: no effect, no panic
	for _, a := range []Actor{ActorHeader(""), ActorCookie(""), ActorFunc(nil)} {
		if _, err := New(t.Context(), Config{Actor: a}); err == nil {
			t.Fatalf("New accepted %+v", a)
		}
	}
}

func TestClientAddress(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	for _, tc := range []struct {
		name, remote string
		headers      [][2]string
		want         string
	}{
		{"peer without port", "192.0.2.1", nil, "192.0.2.1"},
		{"unparseable peer", "@", [][2]string{{"X-Forwarded-For", "198.51.100.7"}}, ""},
		{"ipv4-mapped peer", "[::ffff:192.0.2.1]:80", nil, "192.0.2.1"},
		{"untrusted peer ignores headers", "192.0.2.1:80", [][2]string{{"Forwarded", "for=198.51.100.7"}}, "192.0.2.1"},
		{"trusted peer without headers", "10.0.0.2:80", nil, "10.0.0.2"},
		{"every hop trusted: the oldest", "10.0.0.2:80", [][2]string{{"X-Forwarded-For", "10.1.1.1, 10.0.0.9"}}, "10.1.1.1"},
		{"spoofed leftmost hop is skipped", "10.0.0.2:80", [][2]string{{"X-Forwarded-For", "1.1.1.1, 198.51.100.7"}}, "198.51.100.7"},
		{"hop with port", "10.0.0.2:80", [][2]string{{"X-Forwarded-For", "198.51.100.7:5555"}}, "198.51.100.7"},
		{"unknown hop stops at the last address", "10.0.0.2:80", [][2]string{{"Forwarded", "for=unknown, for=10.0.0.7"}}, "10.0.0.7"},
		{"obfuscated hop", "10.0.0.2:80", [][2]string{{"Forwarded", "for=_hidden"}}, "10.0.0.2"},
		{"element without for", "10.0.0.2:80", [][2]string{{"Forwarded", "proto=https"}}, "10.0.0.2"},
		{"bracketed ipv6 without port", "[fd00::1]:80", [][2]string{{"Forwarded", `for="[2001:db8::1]"`}}, "2001:db8::1"},
		{"zone dropped", "10.0.0.2:80", [][2]string{{"X-Forwarded-For", "fe80::1%eth0"}}, "fe80::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tc.remote
			for _, h := range tc.headers {
				r.Header.Add(h[0], h[1])
			}
			if got, _ := clientAddress(r, trusted); got != tc.want {
				t.Fatalf("clientAddress = %q, want %q", got, tc.want)
			}
		})
	}
}
