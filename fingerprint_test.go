package ember

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cloudproud/ember.go/emberpb"
)

// TestFingerprintVectors runs the shared vectors (proto/vectors/fingerprint.json)
// without http.headers, whose order net/http does not tell, and without the
// http.user_agent that the header part gives.
func TestFingerprintVectors(t *testing.T) {
	raw, err := os.ReadFile("data/runtime/proto/vectors/fingerprint.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name           string                        `json:"name"`
			TrustedProxies []netip.Prefix                `json:"trusted_proxies"`
			JA4Header      string                        `json:"ja4_header"`
			Set            [][2]string                   `json:"set"`
			Headers        [][2]string                   `json:"headers"`
			Fingerprint    []struct{ Key, Value string } `json:"fingerprint"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("%d vectors, %v", len(file.Vectors), err)
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			set := map[string]bool{}
			for _, kv := range v.Set {
				set[kv[0]] = true
			}
			want := [][2]string{}
			for _, kv := range v.Fingerprint {
				if kv.Key == "http.headers" || kv.Key == "http.user_agent" && !set[kv.Key] {
					continue
				}
				want = append(want, [2]string{kv.Key, kv.Value})
			}
			var rec bytes.Buffer
			c, err := New(t.Context(), Config{Recorder: &rec, TrustedProxies: v.TrustedProxies, JA4Header: v.JA4Header})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = "10.0.0.1:5555"
			for _, h := range v.Headers {
				req.Header.Add(h[0], h[1])
			}
			c.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				for _, kv := range v.Set {
					SetFingerprint(r.Context(), kv[0], kv[1])
				}
			})).ServeHTTP(httptest.NewRecorder(), req)
			if got := pairs(recorded(t, &rec).Fingerprint); !reflect.DeepEqual(got, want) {
				t.Fatalf("fingerprint = %q, want %q", got, want)
			}
		})
	}
}

func TestSetFingerprintBounds(t *testing.T) {
	var rec bytes.Buffer
	c, err := New(t.Context(), Config{Recorder: &rec})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", maxFingerprintValue)
	c.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		for i := 99; i >= 10; i-- {
			SetFingerprint(ctx, fmt.Sprintf("k%d", i), "v")
		}
		SetFingerprint(ctx, "k10", "\xff")
		SetFingerprint(ctx, "k11", long)
		SetFingerprint(ctx, "k12", long+"a")
		SetFingerprint(ctx, "k13", long[1:]+"\xff") // too long once the byte is replaced
		SetFingerprint(ctx, strings.Repeat("a", maxFingerprintKey+1), "v")
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	got := recorded(t, &rec).Fingerprint
	if len(got) != maxFingerprint {
		t.Fatalf("%d pairs, want %d", len(got), maxFingerprint)
	}
	for i, kv := range got {
		want := "v"
		switch i {
		case 0:
			want = "\uFFFD"
		case 1:
			want = long
		}
		if key := fmt.Sprintf("k%d", 10+i); kv.Key != key || kv.Value != want {
			t.Errorf("pair %d = %s: %d bytes, want %s: %d bytes", i, kv.Key, len(kv.Value), key, len(want))
		}
	}
	SetFingerprint(context.Background(), "app.version", "1") // outside Middleware: no effect, no panic
}

// The whole way to the platform: what it reads, and that the rule fingerprint
// leaves none of it.
func TestFingerprintReachesThePlatformUnlessRedacted(t *testing.T) {
	const took = 20 * time.Millisecond
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		for _, tc := range []struct {
			redact string
			want   []string
		}{
			{"", []string{"app.version", "http.user_agent"}},
			{"fingerprint", []string{"http.user_agent"}}, // of the header part
			{"fingerprint, header.user-agent", nil},
		} {
			t.Run(tc.redact, func(t *testing.T) {
				srv, p := newTestPlatform(t, always(http.StatusNoContent))
				c := newPlatformClient(t, Config{Key: testKey(srv.URL), Runtime: runtime, Redact: tc.redact})
				registered(t, c)
				req := httptest.NewRequest("GET", "/", nil)
				req.Header.Set("User-Agent", "agent-value")
				start := time.Now()
				c.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					SetFingerprint(r.Context(), "app.version", "version-value")
					time.Sleep(took)
				})).ServeHTTP(httptest.NewRecorder(), req)
				most := time.Since(start)
				closeClient(t, c)

				batch := p.capturePosts()[0].batch
				sealed := batch.Events[0]
				var keys []string
				for _, trait := range sealed.Observation.Fingerprint {
					keys = append(keys, trait.Key)
				}
				if !reflect.DeepEqual(keys, tc.want) {
					t.Errorf("the platform reads %q, want %q", keys, tc.want)
				}
				if us := sealed.Observation.DurationUs; us < uint64(took.Microseconds()) || us > uint64(most.Microseconds()) {
					t.Errorf("duration = %d us, want between %v and %v", us, took, most)
				}
				var ev emberpb.Event
				openEvidence(t, batch)(sealed.Ordinal, sealed.Sealed, &ev)
				if got := strings.Contains(ev.String(), "version-value"); got != (tc.redact == "") {
					t.Errorf("the evidence holds the value: %t", got)
				}
			})
		}
	})
}

// The example of the JA4 specification, with GREASE and in the order a browser sends.
func TestJA4(t *testing.T) {
	hello := tls.ClientHelloInfo{
		CipherSuites: []uint16{0x3a3a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
			0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x8a8a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
			0x002b, 0xff01, 0x000b, 0x000a, 0xfafa, 0x0015},
		SignatureSchemes:  []tls.SignatureScheme{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		SupportedVersions: []uint16{0xdada, tls.VersionTLS13, tls.VersionTLS12},
		SupportedProtos:   []string{"h2", "http/1.1"},
	}
	for _, tc := range []struct {
		name   string
		change func(*tls.ClientHelloInfo)
		want   string
	}{
		{"browser", func(*tls.ClientHelloInfo) {}, "t13d1516h2_8daaf6152771_e5627efa2ab1"},
		{"no signature algorithms", func(h *tls.ClientHelloInfo) { h.SignatureSchemes = nil }, "t13d1516h2_8daaf6152771_6d807ffa2a79"},
		{"one ALPN character", func(h *tls.ClientHelloInfo) { h.SupportedProtos = []string{"a"} }, "t13d1516aa_8daaf6152771_e5627efa2ab1"},
		{"ALPN of other bytes", func(h *tls.ClientHelloInfo) { h.SupportedProtos = []string{"0\xab"} }, "t13d15163b_8daaf6152771_e5627efa2ab1"},
		{"nothing", func(h *tls.ClientHelloInfo) { *h = tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS12}} },
			"t12i000000_000000000000_000000000000"},
	} {
		h := hello
		tc.change(&h)
		if got := ja4(&h); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestIsJA4(t *testing.T) {
	const digest = "t13d1516h2_8daaf6152771_02713d6af862"
	for s, want := range map[string]bool{
		digest: true, "": false, digest + "0": false, digest[1:]: false, "T" + digest[1:]: false,
		digest[:35] + "g": false, strings.Replace(digest, "_", "0", 1): false, digest + ", " + digest: false,
	} {
		if isJA4(s) != want {
			t.Errorf("isJA4(%q) = %t", s, !want)
		}
	}
}

// A real server that ends TLS itself: the digest is the client's, unless the
// client is a proxy.
func TestFingerprintTLS(t *testing.T) {
	certs := httptest.NewTLSServer(nil)
	defer certs.Close()
	for _, tc := range []struct {
		name    string
		http2   bool
		trusted []netip.Prefix
		want    string // the first part of the digest, whose counts depend on the Go version
	}{
		{"HTTP/1.1", false, nil, "00_"},
		{"HTTP/2", true, nil, "h2_"},
		{"a trusted proxy", false, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rec bytes.Buffer
			c, err := New(t.Context(), Config{Recorder: &rec, TrustedProxies: tc.trusted})
			if err != nil {
				t.Fatal(err)
			}
			type key struct{}
			asked := false
			srv := &http.Server{
				ErrorLog: log.New(&bytes.Buffer{}, "", 0),
				TLSConfig: &tls.Config{Certificates: certs.TLS.Certificates,
					GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { asked = true; return nil, nil }},
				ConnContext: func(ctx context.Context, _ net.Conn) context.Context { return context.WithValue(ctx, key{}, true) },
				Handler: c.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					if r.Context().Value(key{}) == nil || !asked {
						t.Error("the server's own hooks did not run")
					}
				})),
			}
			FingerprintTLS(srv)
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			go srv.ServeTLS(l, "", "")
			protocols := new(http.Protocols)
			protocols.SetHTTP1(!tc.http2)
			protocols.SetHTTP2(tc.http2)
			client := http.Client{Transport: &http.Transport{Protocols: protocols,
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
			resp, err := client.Get("https://" + l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if err := srv.Shutdown(t.Context()); err != nil { // the event is recorded once the handler returned
				t.Fatal(err)
			}
			got := recorded(t, &rec).Fingerprint
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("the proxy's handshake counts as the client's: %v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Key != "tls.ja4" || !isJA4(got[0].Value) ||
				!strings.HasPrefix(got[0].Value, "t13i") || !strings.Contains(got[0].Value, tc.want) {
				t.Fatalf("fingerprint = %v", got)
			}
		})
	}
}
