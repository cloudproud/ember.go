package ember

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
			settings, err := redaction(tc.rules, IdentityKey(tc.key))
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
