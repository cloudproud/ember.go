package ember

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
)

// TestOperationStandard runs every HTTP case of the operation standard through
// Middleware and a ServeMux, and has the standard's own checker judge the
// events (data/runtime/proto/conformance/operations.py, needs Python 3).
func TestOperationStandard(t *testing.T) {
	raw, err := os.ReadFile("data/runtime/proto/vectors/operations.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name    string  `json:"name"`
			Route   *string `json:"route"`
			Mount   string  `json:"mount"`
			Request struct {
				Method string `json:"method"`
				Target string `json:"target"`
			} `json:"request"`
			Response int    `json:"response"`
			Ends     string `json:"ends"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	results := map[string]json.RawMessage{}
	for _, tc := range file.Cases {
		var rec bytes.Buffer
		c, err := New(t.Context(), Config{Recorder: &rec})
		if err != nil {
			t.Fatal(err)
		}
		ctx, leave := context.WithCancel(t.Context())
		answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch tc.Ends {
			case "handler_failed":
				panic(http.ErrAbortHandler)
			case "aborted_before_response":
				leave()
				<-r.Context().Done()
				return
			}
			w.WriteHeader(tc.Response)
			if tc.Ends == "aborted_after_headers" {
				panic(http.ErrAbortHandler)
			}
		})
		var next http.Handler = answer // a fallback without a router
		if tc.Route != nil || tc.Response == http.StatusNotFound {
			mux := http.NewServeMux()
			if tc.Route != nil {
				mux.Handle(*tc.Route, answer)
			}
			next = mux
		}
		if tc.Mount != "" {
			outer := http.NewServeMux()
			outer.Handle(tc.Mount+"/", next)
			next = outer
		}
		func() {
			defer func() { recover() }()
			req := httptest.NewRequest(tc.Request.Method, tc.Request.Target, nil).WithContext(ctx)
			c.Middleware(next).ServeHTTP(httptest.NewRecorder(), req)
		}()
		leave()
		results[tc.Name] = json.RawMessage("null")
		if rec.Len() > 0 {
			ev, err := protojson.Marshal(recorded(t, &rec))
			if err != nil {
				t.Fatal(err)
			}
			results[tc.Name] = ev
		}
	}
	out, err := json.Marshal(results)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "results.json")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := exec.Command("python3", "data/runtime/proto/conformance/operations.py", "cases", path).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, report)
	}
	t.Log(strings.TrimSpace(string(report)))
}
