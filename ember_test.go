package ember

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// The platform drops a trace whose server span has no route, and its creator
// (otelhttp) starts it before the mux matches one.
func TestMiddlewarePutsTheMatchedRouteOnTheServerSpan(t *testing.T) {
	c, err := New(context.Background(), Config{Service: "shop", Key: testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	mux := http.NewServeMux()
	ok := func(http.ResponseWriter, *http.Request) {}
	mux.HandleFunc("GET /{$}", ok)
	mux.HandleFunc("GET /items/{id}", ok)
	mux.HandleFunc("GET example.com/files/{path...}", ok)
	handler := c.Middleware(mux)

	for _, tc := range []struct{ method, target, want string }{
		{"GET", "/", "/"},
		{"GET", "/items/42?q=1", "/items/{id}"},
		{"GET", "http://example.com/files/a/b", "/files/{path...}"},
		{"GET", "/missing/42", ""},
		{"POST", "/items/42", ""},
	} {
		spans := tracetest.NewSpanRecorder()
		provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
		ctx, span := provider.Tracer("test").Start(context.Background(), "server", trace.WithSpanKind(trace.SpanKindServer))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, tc.target, nil).WithContext(ctx))
		span.End()
		attrs := attribute.NewSet(spans.Ended()[0].Attributes()...)
		got, found := attrs.Value("http.route")
		if got.AsString() != tc.want || found != (tc.want != "") {
			t.Errorf("%s %s: http.route %q (set %t), want %q", tc.method, tc.target, got.AsString(), found, tc.want)
		}
	}
}

func TestMiddlewareCapturesAPanickingRequestAndLetsThePanicContinue(t *testing.T) {
	var raw bytes.Buffer
	c, err := New(context.Background(), Config{Service: "shop", Key: testKey(t), Recorder: &raw})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(http.ResponseWriter, *http.Request) { panic("boom") })
	// The caller's span, extracted by a propagator: not this request's.
	remote := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}, Remote: true})
	r := httptest.NewRequest("GET", "/items/42", nil)
	r = r.WithContext(trace.ContextWithRemoteSpanContext(context.Background(), remote))
	func() {
		defer func() {
			if v := recover(); v != "boom" {
				t.Errorf("recovered %v, want the handler's panic", v)
			}
		}()
		c.Middleware(mux).ServeHTTP(httptest.NewRecorder(), r)
	}()
	got := raw.String()
	for _, want := range []string{`GET /items/{id}`, `500`} {
		if !strings.Contains(got, want) {
			t.Errorf("recorded %s, want it to contain %q", got, want)
		}
	}
	if strings.Contains(got, remote.SpanID().String()) {
		t.Errorf("recorded the caller's span id as the request's: %s", got)
	}
}

func testKey(t *testing.T) Key {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Key{
		platformURL: &url.URL{Scheme: "https", Host: "key.example.com"},
		enrollment:  enrollment{credential: "00000000-0000-0000-0000-000000000001", key: priv},
	}
}

func TestAPIURL(t *testing.T) {
	for _, tc := range []struct {
		name, apiURL, env, want string
	}{
		{name: "unset", want: "https://key.example.com/v1/capture"},
		{name: "empty", apiURL: "  ", want: "https://key.example.com/v1/capture"},
		{name: "override", apiURL: " https://api.example.com/base ", want: "https://api.example.com/base/v1/capture"},
		{name: "env", env: "https://env.example.com", want: "https://env.example.com/v1/capture"},
		{name: "config beats env", apiURL: "https://api.example.com", env: "https://env.example.com",
			want: "https://api.example.com/v1/capture"},
		{name: "not http", apiURL: "ftp://api.example.com"},
		{name: "query", apiURL: "https://api.example.com/?a=b"},
		{name: "user", apiURL: "https://u:p@api.example.com"},
		{name: "plain http outside loopback", apiURL: "http://api.example.com"},
		{name: "invalid env", env: "api.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("EMBER_API_URL", tc.env)
			t.Setenv("EMBER_ALLOW_INSECURE_HTTP", "")
			c, err := New(context.Background(), Config{Service: "shop", Key: testKey(t), APIURL: tc.apiURL})
			if tc.want == "" {
				if err == nil {
					c.Close(context.Background())
					t.Fatal("New accepted an invalid API URL")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(context.Background())
			if got := c.platform.captureURL; got != tc.want {
				t.Fatalf("capture URL %s, want %s", got, tc.want)
			}
		})
	}
}
