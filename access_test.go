package ember

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

// TestAccessVectors runs the shared vectors (proto/vectors/access.json): what
// the platform reads of an event's access, and that nothing of it is sealed.
func TestAccessVectors(t *testing.T) {
	raw, err := os.ReadFile("data/runtime/proto/vectors/access.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		HashKey string `json:"hash_key"`
		Vectors []struct {
			Name     string          `json:"name"`
			Rules    string          `json:"rules"`
			Key      string          `json:"identity_key"`
			Access   json.RawMessage `json:"access"`
			Observed json.RawMessage `json:"observed"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("%d vectors, %v", len(file.Vectors), err)
	}
	registration := testRegistration(t)
	if registration.HashKey, err = hex.DecodeString(file.HashKey); err != nil {
		t.Fatal(err)
	}
	reg, err := proto.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		factory, err := runtime.factory()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range file.Vectors {
			t.Run(v.Name, func(t *testing.T) {
				ev := &emberpb.Event{Id: "1", Source: httpSource, Access: &emberpb.Access{},
					Operation: []*emberpb.KeyValue{{Key: "method", Value: "GET"}, {Key: "route", Value: "/"}}}
				if err := protojson.Unmarshal(v.Access, ev.Access); err != nil {
					t.Fatal(err)
				}
				settings, err := redaction(v.Rules, IdentityKey(v.Key))
				if err != nil {
					t.Fatal(err)
				}
				item, err := proto.Marshal(&emberpb.CaptureBatch{Items: []*emberpb.Capture{{Item: &emberpb.Capture_Event{Event: ev}}}})
				if err != nil {
					t.Fatal(err)
				}
				p := factory(reg)
				defer p.close()
				if len(settings) != 0 && !p.redact(settings) {
					t.Fatal("settings refused")
				}
				var out bytes.Buffer
				if err := p.seal(item, &out); err != nil {
					t.Fatal(err)
				}
				var batch emberpb.SealedBatch
				if err := proto.Unmarshal(out.Bytes(), &batch); err != nil || len(batch.Events) != 1 {
					t.Fatalf("%d events, %v", len(batch.Events), err)
				}
				got := batch.Events[0].Observation.Access
				if string(v.Observed) == "null" {
					if got != nil {
						t.Errorf("observed %v, want nothing", got)
					}
				} else {
					var want emberpb.ObservedAccess
					if err := protojson.Unmarshal(v.Observed, &want); err != nil {
						t.Fatal(err)
					}
					if !proto.Equal(got, &want) {
						t.Errorf("observed\n got %v\nwant %v", protojson.Format(got), protojson.Format(&want))
					}
				}
				var sealed emberpb.Event
				openEvidence(t, &batch)(batch.Events[0].Ordinal, batch.Events[0].Sealed, &sealed)
				if sealed.Access != nil {
					t.Error("the sealed event has access")
				}
			})
		}
	})
}

// cellValue is what a Cell holds: nil, a bool, an int64 or a string.
func cellValue(c *emberpb.Cell) any {
	switch v := c.Value.(type) {
	case *emberpb.Cell_Truth:
		return v.Truth
	case *emberpb.Cell_Number:
		return v.Number
	case *emberpb.Cell_Text:
		return v.Text
	}
	return nil
}

func cellValues(cells []*emberpb.Cell) []any {
	out := make([]any, len(cells))
	for i, c := range cells {
		out[i] = cellValue(c)
	}
	return out
}

// took is what a request whose handler is work carries.
func took(t *testing.T, cfg Config, work func(ctx context.Context)) *emberpb.Event {
	t.Helper()
	var rec bytes.Buffer
	cfg.Recorder = &rec
	c, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /known", func(_ http.ResponseWriter, r *http.Request) { work(r.Context()) })
	c.Middleware(mux).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/known", nil))
	return recorded(t, &rec)
}

func signedIn(ctx context.Context) { SetPerson(ctx, map[string]any{"id": 7}) }

type stateType string

type orderID int32

type rowScanner struct{ id int }

func (rowScanner) Value() (driver.Value, error) { panic("a method of a value was called") }

type valued int

func (valued) Value() (driver.Value, error) { panic("a method of a value was called") }

func TestAccessValues(t *testing.T) {
	number, null := 5, (*int)(nil)
	text := "draft"
	short, long := strings.Repeat("x", 64), strings.Repeat("x", 65)
	for _, tc := range []struct{ value, want any }{
		{nil, nil}, {null, nil}, {[]byte(nil), ""}, {json.RawMessage(nil), nil},
		{true, true}, {false, false},
		{5, int64(5)}, {int64(math.MinInt64), int64(math.MinInt64)}, {int64(math.MaxInt64), int64(math.MaxInt64)}, {uint8(200), int64(200)},
		{orderID(-3), int64(-3)}, {&number, int64(5)}, {uint64(math.MaxUint64), "18446744073709551615"},
		{"", ""}, {"draft", "draft"}, {stateType("draft"), "draft"}, {&text, "draft"}, {[]byte("draft"), "draft"},
		{sql.RawBytes("draft"), "draft"}, {json.Number("12"), "12"},
		{short, short}, {long, "…"}, {[]byte(long), "…"}, {"é", "é"}, {"\xff", "…"}, {[]byte{0xff}, "…"},
		{[16]byte{0x01, 0x8e, 0x8a, 0x56, 0x45, 0xdd, 0x78, 0xe1, 0xb1, 0x8b, 0xc3, 0xd4, 0x15, 0x84, 0xc7, 0x6b}, "018e8a56-45dd-78e1-b18b-c3d41584c76b"},
		{1.5, "…"}, {float32(2), "…"}, {time.Now(), "…"}, {[]int{1}, "…"}, {[4]byte{}, "…"}, {map[string]any{}, "…"},
		{struct{}{}, "…"}, {rowScanner{1}, "…"}, {valued(1), "…"}, {sql.NullString{String: "x", Valid: true}, "…"}, {errors.New("x"), "…"},
	} {
		ev := took(t, Config{}, func(ctx context.Context) {
			signedIn(ctx)
			RecordStatement(ctx, Statement{Text: "select * from t where a = $1", Args: []any{tc.value}, Columns: []string{"a"},
				Rows: [][]any{{tc.value}}})
		})
		st := ev.Access.Statements[0]
		if got := append(cellValues(st.Bound), cellValues(st.Rows.Cells)...); !reflect.DeepEqual(got, []any{tc.want, tc.want}) {
			t.Errorf("%T(%v) = %#v, want %#v", tc.value, tc.value, got, tc.want)
		}
	}
}

func TestAccessPerson(t *testing.T) {
	uuid := [16]byte{1}
	for _, tc := range []struct {
		name      string
		set       func(ctx context.Context)
		principal string
		who       []any // names and values in turn
	}{
		{"nobody", func(context.Context) {}, "", nil},
		{"a row", func(ctx context.Context) {
			SetPerson(ctx, map[string]any{"role": "doctor", "id": int64(7), "boss": nil, "admin": false, "name": "", "price": 1.5,
				"bio": strings.Repeat("x", 65)})
		}, "7", []any{"id", int64(7), "admin", false, "role", "doctor", "boss", nil, "name", ""}},
		{"the last", func(ctx context.Context) {
			SetPerson(ctx, map[string]any{"id": 1})
			SetPerson(ctx, map[string]any{"ID": []byte("two")})
		}, "two", []any{"ID", "two"}},
		{"forgotten", func(ctx context.Context) { signedIn(ctx); SetPerson(ctx, nil) }, "", nil},
		{"without an id", func(ctx context.Context) { SetPerson(ctx, map[string]any{"role": "doctor", "id": 7.0}) }, "", nil},
		{"a UUID", func(ctx context.Context) { SetPerson(ctx, map[string]any{"id": uuid}) },
			"01000000-0000-0000-0000-000000000000", []any{"id", "01000000-0000-0000-0000-000000000000"}},
		{"a long id", func(ctx context.Context) {
			SetPerson(ctx, map[string]any{"id": strings.Repeat("x", 65), "role": "doctor"})
		}, strings.Repeat("x", 65), []any{"role", "doctor"}},
		{"a principal of its own", func(ctx context.Context) { SetPrincipal(ctx, "ann"); signedIn(ctx) }, "ann", []any{"id", int64(7)}},
		{"an empty principal", func(ctx context.Context) { SetPrincipal(ctx, ""); signedIn(ctx) }, "7", []any{"id", int64(7)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := took(t, Config{}, tc.set)
			if ev.Principal != tc.principal {
				t.Errorf("principal %q, want %q", ev.Principal, tc.principal)
			}
			if tc.who == nil {
				if ev.Access != nil {
					t.Errorf("access %v, want none", ev.Access)
				}
				return
			}
			var got []any
			for i, name := range ev.Access.Who.Columns {
				got = append(got, name, cellValue(ev.Access.Who.Cells[i]))
			}
			if !reflect.DeepEqual(got, tc.who) || len(ev.Access.Who.Cells) != len(ev.Access.Who.Columns) {
				t.Errorf("who %v, want %v", got, tc.who)
			}
		})
	}
	// The record is the service's: it can change it at once.
	ev := took(t, Config{}, func(ctx context.Context) {
		record := map[string]any{"id": []byte("ann")}
		SetPerson(ctx, record)
		copy(record["id"].([]byte), "bob")
		delete(record, "id")
	})
	if ev.Principal != "ann" || cellValue(ev.Access.Who.Cells[0]) != "ann" {
		t.Errorf("a later change shows: %v", ev)
	}
	// Outside a request: no effect, no panic.
	signedIn(t.Context())
	Claim(t.Context(), "x", true, "")
	RecordStatement(t.Context(), Statement{Text: "select 1"})
}

func TestAccessStatements(t *testing.T) {
	texts := func(dialect Dialect, tables []string, texts ...string) []string {
		ev := took(t, Config{FrameworkTables: tables}, func(ctx context.Context) {
			signedIn(ctx)
			for _, text := range texts {
				RecordStatement(ctx, Statement{Text: text, Dialect: dialect})
			}
		})
		out := []string{}
		for _, st := range ev.Access.Statements {
			out = append(out, st.Text)
			if st.Mysql != (dialect == DialectMySQL) {
				t.Errorf("%s: mysql %t", st.Text, st.Mysql)
			}
		}
		return out
	}
	for text, kept := range map[string]bool{
		"select 1": true, " \n(SELECT * from a)": true, "/* a */ -- b\n update a set b = 1": true, "insert into a values (1)": true,
		"Delete from a": true, "replace into a values (1)": true, "/* /* a */ */ select 1": true, "/**/select 1": true, "/***/select 1": true,
		"": false, "begin": false, "set names utf8": false, "selected": false, "with a as (select 1) select * from a": true, "WITH\nt AS (delete from a) select 1": true, "within": false,
		"/* select 1": false, "-- select 1": false, "/* /* a */ select 1 */": false, "# a\nselect 1": false, "create table a (b int)": false,
	} {
		if got := len(texts(DialectStandard, nil, text)) == 1; got != kept {
			t.Errorf("%q kept: %t", text, got)
		}
	}
	for text, kept := range map[string]bool{"# a\nselect 1": true, "/* /* a */ select 1": true} {
		if got := len(texts(DialectMySQL, nil, text)) == 1; got != kept {
			t.Errorf("MySQL: %q kept: %t", text, got)
		}
	}
	for text, kept := range map[string]bool{
		"select * from sessions where id = ?": false, `SELECT * FROM "sessions" WHERE id = ?`: false,
		"update `app`.`Sessions` set x = 1": false, "insert into cache(k) values (1)": false, "delete from public.cache": false,
		"delete from only sessions": false, "select * from [sessions]": false, "/* from letters */ select * from sessions": false,
		"select * from user_sessions": true, "select * from sessions_old": true, `select * from "sessions-old"`: true,
		`select * from "sessions old"`: true, "select * from letters join sessions on 1 = 1": true, "select 1": true, "select x from": true,
		"with s as (select id from sessions) select id from s": true,
	} {
		if got := len(texts(DialectStandard, []string{"sessions", " Cache "}, text)) == 1; got != kept {
			t.Errorf("%q kept: %t", text, got)
		}
	}
	// The default, the environment, and a list that is empty.
	all := []string{"select * from session", "select * from sessions", "select * from cache"}
	if got := texts(DialectStandard, nil, all...); !reflect.DeepEqual(got, all[2:]) {
		t.Errorf("by default %q", got)
	}
	t.Setenv("EMBER_FRAMEWORK_TABLES", "cache, sessions")
	if got := texts(DialectStandard, nil, all...); !reflect.DeepEqual(got, all[:1]) {
		t.Errorf("by the environment %q", got)
	}
	if got := texts(DialectStandard, []string{}, all...); !reflect.DeepEqual(got, all) {
		t.Errorf("with an empty list %q", got)
	}
}

func TestAccessStatementFields(t *testing.T) {
	ev := took(t, Config{}, func(ctx context.Context) {
		signedIn(ctx)
		row := []any{[]byte("draft"), 3}
		RecordStatement(ctx, Statement{Text: "select state, id from a where id = ? and b = :b", Args: []any{1, sql.Named("b", "x")},
			Columns: []string{"state", "id"}, Rows: [][]any{row, {"signed", 4}}})
		copy(row[0].([]byte), "xxxxx")
		row[1] = 9
		RecordStatement(ctx, Statement{Text: "update a set b = 1", Count: 5})
		RecordStatement(ctx, Statement{Text: "select a.id, b.ID from a, b", Count: 1, Columns: []string{"id", "ID"}, Rows: [][]any{{1, 2}}})
		Claim(ctx, "read-a", true, "a")
		Claim(ctx, "read-a", true, "a")
		Claim(ctx, "read-a", false, "")
		Claim(ctx, "", true, "")
	})
	sts := ev.Access.Statements
	if len(sts) != 3 || sts[0].Count != 2 || !reflect.DeepEqual(cellValues(sts[0].Rows.Cells), []any{"draft", int64(3), "signed", int64(4)}) ||
		!reflect.DeepEqual(sts[0].Rows.Columns, []string{"state", "id"}) || !reflect.DeepEqual(sts[0].Names, []string{"", "b"}) ||
		!reflect.DeepEqual(cellValues(sts[0].Bound), []any{int64(1), "x"}) {
		t.Errorf("statements %v", sts)
	}
	if sts[1].Count != 5 || sts[1].Rows != nil {
		t.Errorf("an update %v", sts[1])
	}
	if sts[2].Count != 1 || !reflect.DeepEqual(sts[2].Rows.GetColumns(), []string{"id", "ID"}) ||
		!reflect.DeepEqual(cellValues(sts[2].Rows.GetCells()), []any{int64(1), int64(2)}) || ev.Access.Partial {
		t.Errorf("two columns of one name %v, partial %t", sts[2], ev.Access.Partial)
	}
	claims := ev.Access.Claims
	if len(claims) != 2 || claims[0].Name != "read-a" || !claims[0].Allowed || claims[0].Kind != "a" || claims[1].Allowed || claims[1].Kind != "" {
		t.Errorf("claims %v", claims)
	}
}

func TestAccessBindingOrder(t *testing.T) {
	ev := took(t, Config{}, func(ctx context.Context) {
		signedIn(ctx)
		RecordStatement(ctx, Statement{
			Text: "select id from memberships where role = :role and user_id = ? and active = :active",
			Args: []any{sql.Named("role", "manager"), 7, sql.Named("active", true)},
		})
	})
	reg, err := proto.Marshal(testRegistration(t))
	if err != nil {
		t.Fatal(err)
	}
	item, err := proto.Marshal(&emberpb.CaptureBatch{Items: []*emberpb.Capture{{Item: &emberpb.Capture_Event{Event: ev}}}})
	if err != nil {
		t.Fatal(err)
	}
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		factory, err := runtime.factory()
		if err != nil {
			t.Fatal(err)
		}
		p := factory(reg)
		defer p.close()
		var out bytes.Buffer
		if err := p.seal(item, &out); err != nil {
			t.Fatal(err)
		}
		var batch emberpb.SealedBatch
		if err := proto.Unmarshal(out.Bytes(), &batch); err != nil {
			t.Fatal(err)
		}
		got := batch.Events[0].Observation.Access.Touched[0].Missing
		if len(got) != 1 || got[0].By != "user_id" || len(got[0].With) != 2 ||
			got[0].With[0].Column != "active" || got[0].With[1].Column != "role" {
			t.Errorf("missing membership lookup: %v", got)
		}
	})
}

func TestAccessIncompleteReturnedRow(t *testing.T) {
	ev := took(t, Config{}, func(ctx context.Context) {
		signedIn(ctx)
		RecordStatement(ctx, Statement{Text: "insert into orders (team_id) values (1), (2) returning id",
			Columns: []string{"id"}, Rows: [][]any{{}, {42}}})
	})
	if st := ev.Access.Statements[0]; st.Count != 2 || st.Rows != nil || !ev.Access.Partial {
		t.Error("the second order's id must not be attributed to the first")
	}
}

func TestAccessBounds(t *testing.T) {
	filled := func(name string, partial bool, fill func(ctx context.Context)) *emberpb.Access {
		t.Helper()
		a := took(t, Config{}, func(ctx context.Context) { signedIn(ctx); fill(ctx) }).Access
		if n := proto.Size(a); n > maxAccessBytes {
			t.Errorf("%s: %d bytes", name, n)
		}
		if a.Partial != partial {
			t.Errorf("%s: partial %t", name, a.Partial)
		}
		return a
	}
	last := func(a *emberpb.Access) string { return a.Statements[len(a.Statements)-1].Text }
	record := func(ctx context.Context, format string, i int) {
		RecordStatement(ctx, Statement{Text: fmt.Sprintf(format, i), Count: 1})
	}
	a := filled("48 reads and 16 writes", false, func(ctx context.Context) {
		for i := range 48 {
			record(ctx, "select %d", i)
			if i%3 == 0 {
				record(ctx, "update a set b = %d", i)
			}
		}
	})
	if len(a.Statements) != 64 || a.Statements[1].Text != "update a set b = 0" || a.Statements[2].Text != "select 1" {
		t.Errorf("%d statements, or not in the order they ran", len(a.Statements))
	}
	a = filled("WITH is a read", true, func(ctx context.Context) {
		for i := range 49 {
			record(ctx, "with a as (select %d) select * from a", i)
		}
	})
	if len(a.Statements) != 48 {
		t.Errorf("%d statements", len(a.Statements))
	}
	a = filled("a write after many reads", true, func(ctx context.Context) {
		for i := range 60 {
			record(ctx, "select %d", i)
		}
		record(ctx, "delete from a where b = %d", 1)
	})
	if len(a.Statements) != 49 || last(a) != "delete from a where b = 1" {
		t.Errorf("%d statements, the last %s", len(a.Statements), last(a))
	}
	a = filled("65 writes", true, func(ctx context.Context) {
		for i := range 65 {
			record(ctx, "delete from a where b = %d", i)
		}
	})
	if len(a.Statements) != 64 {
		t.Errorf("%d statements", len(a.Statements))
	}
	a = filled("many rows", true, func(ctx context.Context) {
		RecordStatement(ctx, Statement{Text: "select b from a", Columns: []string{"b"}, Rows: make([][]any, 20)})
		rows := [][]any{}
		for i := range 20 {
			rows = append(rows, []any{i})
		}
		RecordStatement(ctx, Statement{Text: "select b from a", Columns: []string{"b"}, Rows: rows})
	})
	if st := a.Statements[1]; st.Count != 20 || len(st.Rows.Cells) != 12 {
		t.Errorf("%d rows of %d", len(st.Rows.Cells), st.Count)
	}
	a = filled("claims", true, func(ctx context.Context) {
		for i := range 40 {
			Claim(ctx, fmt.Sprint(i), true, "")
		}
	})
	if len(a.Claims) != 32 {
		t.Errorf("%d claims", len(a.Claims))
	}
	a = filled("a long statement", true, func(ctx context.Context) {
		RecordStatement(ctx, Statement{Text: "select '" + strings.Repeat("x", maxAccessBytes) + "'"})
		record(ctx, "select %d", 1)
	})
	if len(a.Statements) != 1 {
		t.Errorf("%d statements", len(a.Statements))
	}
	filled("many values", true, func(ctx context.Context) {
		RecordStatement(ctx, Statement{Text: "select 1", Args: make([]any, 5000)})
	})
	a = filled("many bytes", true, func(ctx context.Context) {
		for range 48 {
			RecordStatement(ctx, Statement{Text: "select '" + strings.Repeat("x", 5000) + "'"})
		}
		record(ctx, "delete from a where b = %d", 1)
	})
	if len(a.Statements) != 14 || last(a) != "delete from a where b = 1" {
		t.Errorf("%d statements, the last %s", len(a.Statements), last(a))
	}
	// The largest that fits, to the byte.
	size := proto.Size(filled("room", false, func(ctx context.Context) { record(ctx, "select '%d'", 1) }))
	fits := strings.Repeat("x", maxAccessBytes-2-size-4+1) // of partial, and longer lengths
	if n := proto.Size(filled("full", false, func(ctx context.Context) { RecordStatement(ctx, Statement{Text: "select '" + fits + "'", Count: 1}) })); n < maxAccessBytes-4 {
		t.Errorf("%d bytes fit", n)
	}
}

func TestAccessSwitch(t *testing.T) {
	for _, tc := range []struct {
		access Access
		env    string
		on     bool
		err    string
	}{
		{AccessOn, "", true, ""}, {AccessOn, " 1 ", true, ""}, {AccessOn, "True", true, ""}, {AccessOn, "0", false, ""}, {AccessOn, "off", false, ""},
		{AccessOff, "", false, ""}, {AccessOff, "1", false, ""}, {AccessOn, "nope", false, "EMBER_ACCESS"}, {7, "", false, "Access"},
	} {
		t.Setenv("EMBER_ACCESS", tc.env)
		if tc.err != "" {
			if _, err := New(t.Context(), Config{Access: tc.access}); err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%d, %q: %v", tc.access, tc.env, err)
			}
			continue
		}
		ev := took(t, Config{Access: tc.access}, func(ctx context.Context) { signedIn(ctx); RecordStatement(ctx, Statement{Text: "select 1"}) })
		if (ev.Access != nil) != tc.on || (ev.Principal != "") != tc.on {
			t.Errorf("%d, %q: access %v, principal %q", tc.access, tc.env, ev.Access, ev.Principal)
		}
	}
}

// Of a request without a known route only the principal is told.
func TestAccessNeedsARoute(t *testing.T) {
	var rec bytes.Buffer
	c, err := New(t.Context(), Config{Recorder: &rec})
	if err != nil {
		t.Fatal(err)
	}
	c.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { signedIn(r.Context()) })).
		ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if ev := recorded(t, &rec); ev.Access != nil || ev.Principal != "7" {
		t.Errorf("access %v, principal %q", ev.Access, ev.Principal)
	}
}

// Many goroutines of one request, and what they do after it ended.
func TestAccessConcurrentUse(t *testing.T) {
	var during, after sync.WaitGroup
	ended := make(chan struct{})
	var ctx context.Context
	ev := took(t, Config{}, func(c context.Context) {
		ctx = c
		db := sql.OpenDB(WrapConnector(fakeConnector{}, DialectStandard))
		signedIn(ctx)
		left, err := db.QueryContext(ctx, "select id, state from orders")
		if err != nil {
			t.Fatal(err)
		}
		for range 8 {
			during.Go(func() {
				if n := readAll(t, db, ctx); n != 3 {
					t.Errorf("%d rows", n)
				}
			})
			after.Go(func() {
				<-ended
				signedIn(ctx)
				Claim(ctx, "late", true, "")
				readAll(t, db, ctx)
			})
		}
		during.Wait()
		after.Go(func() {
			<-ended
			for left.Next() {
			}
			left.Close()
		})
	})
	close(ended)
	after.Wait()
	if len(ev.Access.Statements) != 9 || len(ev.Access.Claims) != 0 {
		t.Errorf("%d statements, %d claims", len(ev.Access.Statements), len(ev.Access.Claims))
	}
	if a := accessOf(ctx); a.statements != nil || a.claims != nil {
		t.Error("collected after the end")
	}
}

func readAll(t *testing.T, db *sql.DB, ctx context.Context) (n int) {
	rows, err := db.QueryContext(ctx, "select id, state from orders")
	if err != nil {
		t.Error(err)
		return 0
	}
	defer rows.Close()
	for ; rows.Next(); n++ {
		var id int
		var state string
		if err := rows.Scan(&id, &state); err != nil {
			t.Error(err)
		}
	}
	return n
}

// fakeConn is a driver without any optional interface: database/sql prepares
// every statement and calls its methods without a context.
type fakeConnector struct{ conn driver.Conn }

func (c fakeConnector) Connect(context.Context) (driver.Conn, error) {
	if c.conn == nil {
		return fakeConn{}, nil
	}
	return c.conn, nil
}
func (fakeConnector) Driver() driver.Driver { return nil }

type fakeConn struct{}

func (fakeConn) Prepare(query string) (driver.Stmt, error) { return fakeStmt{query}, nil }
func (fakeConn) Close() error                              { return nil }
func (fakeConn) Begin() (driver.Tx, error)                 { return nil, errors.New("no transactions") }

type fakeStmt struct{ query string }

func (fakeStmt) Close() error  { return nil }
func (fakeStmt) NumInput() int { return -1 }
func (s fakeStmt) Exec([]driver.Value) (driver.Result, error) {
	if strings.Contains(s.query, "fail") {
		return nil, errors.New("failed")
	}
	return driver.RowsAffected(2), nil
}
func (s fakeStmt) Query([]driver.Value) (driver.Rows, error) { return &fakeRows{}, nil }

type fakeRows struct{ n int }

func (*fakeRows) Columns() []string { return []string{"id", "state"} }
func (*fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.n == 3 {
		return io.EOF
	}
	r.n++
	dest[0], dest[1] = int64(r.n), []byte("draft")
	return nil
}

func (*fakeRows) ColumnTypeScanType(int) reflect.Type { return reflect.TypeFor[int]() }

// legacyConn runs statements without preparing them, and without a context.
type legacyConn struct{ fakeConn }

func (legacyConn) Exec(query string, args []driver.Value) (driver.Result, error) {
	return fakeStmt{query}.Exec(args)
}
func (legacyConn) Query(string, []driver.Value) (driver.Rows, error) { return &fakeRows{}, nil }

func TestWrapperOfOldDrivers(t *testing.T) {
	for _, conn := range []driver.Conn{fakeConn{}, legacyConn{}} {
		db := sql.OpenDB(WrapConnector(fakeConnector{conn}, DialectMySQL))
		ev := took(t, Config{}, func(ctx context.Context) {
			signedIn(ctx)
			if n := readAll(t, db, ctx); n != 3 {
				t.Errorf("%d rows", n)
			}
			if res, err := db.ExecContext(ctx, "delete from orders where id = ?", 5); err != nil {
				t.Error(err)
			} else if n, _ := res.RowsAffected(); n != 2 {
				t.Errorf("%d rows affected", n)
			}
			if _, err := db.ExecContext(ctx, "delete from fail"); err == nil || err.Error() != "failed" {
				t.Errorf("the driver's error became %v", err)
			}
			if _, err := db.ExecContext(ctx, "delete from orders where id = :id", sql.Named("id", 5)); err == nil {
				t.Error("a driver without names took one")
			}
			ended, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := db.ExecContext(ended, "delete from orders"); !errors.Is(err, context.Canceled) {
				t.Errorf("an ended context gives %v", err)
			}
			readAll(t, db, context.Background())
		})
		if len(ev.Access.Statements) != 2 {
			t.Fatalf("%T: statements %v", conn, ev.Access.Statements)
		}
		read, deleted := ev.Access.Statements[0], ev.Access.Statements[1]
		if read.Count != 3 || !reflect.DeepEqual(cellValues(read.Rows.Cells), []any{int64(1), "draft", int64(2), "draft", int64(3), "draft"}) {
			t.Errorf("%T: read %v", conn, read)
		}
		if deleted.Count != 2 || deleted.Rows != nil || !reflect.DeepEqual(cellValues(deleted.Bound), []any{int64(5)}) || !deleted.Mysql {
			t.Errorf("%T: deleted %v", conn, deleted)
		}
		db.Close()
	}
}

// A type whose method set is one optional interface, or all of them.
type (
	onlyConn struct{ driver.Conn }
	optConn  struct {
		driver.Conn
		driver.Pinger
		driver.ExecerContext
		driver.QueryerContext
		driver.ConnPrepareContext
		driver.ConnBeginTx
		driver.SessionResetter
		driver.Validator
		driver.NamedValueChecker
	}
	onlyRows struct{ driver.Rows }
	optRows  struct {
		driver.Rows
		resultSets
		scanTypes
		typeNames
		typeLengths
		nullables
		precisionScales
	}
	optStmt struct {
		driver.Stmt
		driver.NamedValueChecker
		driver.ColumnConverter
	}
)

func (optRows) Columns() []string { return nil }

// The wrapper has the optional interfaces of what it wraps, no more and no less:
// each alone, all but one, all, and none.
func TestWrapperHasTheDriversInterfaces(t *testing.T) {
	implements := func(v any, all []reflect.Type) (out []string) {
		for _, i := range all {
			if reflect.TypeOf(v).Implements(i) {
				out = append(out, i.String())
			}
		}
		return out
	}
	check := func(inner, wrapped any, all ...reflect.Type) {
		t.Helper()
		if want, got := implements(inner, all), implements(wrapped, all); !reflect.DeepEqual(got, want) {
			t.Errorf("%T: has %v, want %v", inner, got, want)
		}
	}
	conns := []reflect.Type{reflect.TypeFor[driver.Pinger](), reflect.TypeFor[driver.ExecerContext](), reflect.TypeFor[driver.QueryerContext](),
		reflect.TypeFor[driver.ConnPrepareContext](), reflect.TypeFor[driver.ConnBeginTx](), reflect.TypeFor[driver.SessionResetter](),
		reflect.TypeFor[driver.Validator](), reflect.TypeFor[driver.NamedValueChecker]()}
	for _, inner := range []driver.Conn{onlyConn{}, optConn{},
		struct {
			driver.Conn
			driver.Pinger
		}{},
		struct {
			driver.Conn
			driver.ExecerContext
		}{},
		struct {
			driver.Conn
			driver.QueryerContext
		}{},
		struct {
			driver.Conn
			driver.ConnPrepareContext
		}{},
		struct {
			driver.Conn
			driver.ConnBeginTx
		}{},
		struct {
			driver.Conn
			driver.SessionResetter
		}{},
		struct {
			driver.Conn
			driver.Validator
		}{},
		struct {
			driver.Conn
			driver.NamedValueChecker
		}{},
		struct {
			driver.Conn
			driver.ExecerContext
			driver.QueryerContext
			driver.ConnPrepareContext
			driver.ConnBeginTx
			driver.SessionResetter
			driver.Validator
		}{},
	} {
		check(inner, wrapConn(inner, DialectStandard), conns...)
		if raw := wrapConn(inner, DialectStandard).(interface{ Raw() driver.Conn }).Raw(); raw != inner {
			t.Errorf("%T: Raw gives %T", inner, raw)
		}
	}
	for _, inner := range []driver.Rows{onlyRows{}, optRows{},
		struct {
			driver.Rows
			resultSets
		}{},
		struct {
			driver.Rows
			scanTypes
		}{},
		struct {
			driver.Rows
			typeNames
		}{},
		struct {
			driver.Rows
			typeLengths
		}{},
		struct {
			driver.Rows
			nullables
		}{},
		struct {
			driver.Rows
			precisionScales
		}{},
		struct {
			driver.Rows
			resultSets
			scanTypes
			typeNames
		}{},
	} {
		check(inner, wrapRows(&rows{Rows: inner}), reflect.TypeFor[driver.RowsNextResultSet](), reflect.TypeFor[driver.RowsColumnTypeScanType](),
			reflect.TypeFor[driver.RowsColumnTypeDatabaseTypeName](), reflect.TypeFor[driver.RowsColumnTypeLength](),
			reflect.TypeFor[driver.RowsColumnTypeNullable](), reflect.TypeFor[driver.RowsColumnTypePrecisionScale]())
	}
	for _, inner := range []driver.Stmt{fakeStmt{}, optStmt{},
		struct {
			driver.Stmt
			driver.NamedValueChecker
		}{},
		struct {
			driver.Stmt
			driver.ColumnConverter
		}{},
	} {
		wrapped, err := (&conn{}).wrapStmt(inner, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		check(inner, wrapped, reflect.TypeFor[driver.NamedValueChecker](), reflect.TypeFor[driver.ColumnConverter]())
	}
	closing := struct {
		driver.Connector
		io.Closer
	}{Connector: fakeConnector{}}
	for _, inner := range []driver.Connector{fakeConnector{}, closing} {
		check(inner, WrapConnector(inner, DialectStandard), reflect.TypeFor[io.Closer]())
	}
	contexts := struct {
		driver.Driver
		driver.DriverContext
	}{}
	for _, inner := range []driver.Driver{struct{ driver.Driver }{}, contexts} {
		check(inner, WrapDriver(inner, DialectStandard), reflect.TypeFor[driver.DriverContext]())
	}
}
