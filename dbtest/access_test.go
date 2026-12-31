package dbtest

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/XSAM/otelsql"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/lib/pq"
	"modernc.org/sqlite"

	"github.com/cloudproud/ember.go"
)

// database is a server or file with a driver for it.
type database struct {
	name    string
	driver  driver.Driver
	dialect ember.Dialect
	dsn     string
	// yes is what a boolean column holds, as the platform reads it.
	yes string
}

// databases gives each driver an empty database. EMBER_TEST_PGSQL and
// EMBER_TEST_MYSQL name servers, by the DSN of pgx and of go-sql-driver.
func databases(t testing.TB) []database {
	out := []database{{"sqlite", &sqlite.Driver{}, ember.DialectStandard, "file:" + filepath.Join(t.TempDir(), "shop.db"), "number"}}
	if dsn := os.Getenv("EMBER_TEST_PGSQL"); dsn != "" {
		out = append(out, database{"pgx", stdlib.GetDefaultDriver(), ember.DialectStandard, dsn, "true"},
			database{"pq", &pq.Driver{}, ember.DialectStandard, dsn, "true"})
	}
	if dsn := os.Getenv("EMBER_TEST_MYSQL"); dsn != "" {
		out = append(out, database{"mysql", &mysql.MySQLDriver{}, ember.DialectMySQL, dsn, "number"})
	}
	if len(out) == 1 {
		t.Log("only SQLite: set EMBER_TEST_PGSQL and EMBER_TEST_MYSQL for the others")
	}
	for _, d := range out {
		db := d.open(t, "plain")
		for _, statement := range []string{
			"drop table if exists users",
			"create table users (id integer, " + d.quoted("otpCode") + " varchar(20))", "insert into users values (1, 'privateotp')",
			"drop table if exists orders", "drop table if exists customers",
			"create table customers (id integer, role varchar(20), shop_id integer, email varchar(50), api_token varchar(50))",
			"insert into customers values (7012345, 'member', 31, 'ann@private.example', 'privatetoken1'), (8012345, 'member', 32, 'bob@private.example', 'privatetoken2')",
			"create table orders (id integer, customer_id integer, state varchar(20), note text, amount decimal(10,2), is_open boolean, ref " +
				map[ember.Dialect]string{ember.DialectStandard: "uuid", ember.DialectMySQL: "varchar(36)"}[d.dialect] +
				", delivery_token varchar(50), sent_at timestamp null)",
			"insert into orders values (51234567, 7012345, 'privatedraft', 'a private note', 98765.43, true, '018e8a56-45dd-78e1-b18b-c3d41584c76c', 'privatetoken3', '2026-12-31 01:02:03')," +
				" (61234567, 8012345, 'privatedraft', null, 1.50, false, '018e8a56-45dd-78e1-b18b-c3d41584c76d', '', null)",
		} {
			if _, err := db.Exec(statement); err != nil {
				t.Fatalf("%s: %s: %v", d.name, statement, err)
			}
		}
	}
	return out
}

// private are the values in the tables and those the service sends.
var private = []string{"7012345", "8012345", "51234567", "61234567", "privatedraft", "privatepaid", "a private note", "98765", "018e8a56",
	"privatetoken", "private.example", "member"}

var wrappings = []string{"connector", "driver", "otelsql around it", "it around otelsql", "otelsql.Open"}

var drivers int

// open opens d as wrapping says; plain is without the SDK.
func (d database) open(t testing.TB, wrapping string) *sql.DB {
	t.Helper()
	register := func(with driver.Driver) string {
		drivers++
		name := fmt.Sprintf("test-%d", drivers)
		sql.Register(name, with)
		return name
	}
	connector := func(from driver.Driver) driver.Connector {
		dc, ok := from.(driver.DriverContext)
		if !ok {
			return dsnConnector{d.dsn, from}
		}
		c, err := dc.OpenConnector(d.dsn)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var db *sql.DB
	var err error
	switch wrapping {
	case "plain":
		db = sql.OpenDB(connector(d.driver))
	case "connector":
		db = sql.OpenDB(ember.WrapConnector(connector(d.driver), d.dialect))
	case "driver":
		db, err = sql.Open(register(ember.WrapDriver(d.driver, d.dialect)), d.dsn)
	case "otelsql around it":
		db = otelsql.OpenDB(ember.WrapConnector(connector(d.driver), d.dialect))
	case "it around otelsql":
		db = sql.OpenDB(ember.WrapConnector(connector(otelsql.WrapDriver(d.driver)), d.dialect))
	case "otelsql.Open":
		db, err = otelsql.Open(register(ember.WrapDriver(d.driver, d.dialect)), d.dsn)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

type dsnConnector struct {
	dsn    string
	driver driver.Driver
}

func (c dsnConnector) Connect(context.Context) (driver.Conn, error) { return c.driver.Open(c.dsn) }
func (c dsnConnector) Driver() driver.Driver                        { return c.driver }

// sql writes the ? of query as d wants them.
func (d database) sql(query string) string {
	if d.name != "pgx" && d.name != "pq" {
		return query
	}
	for i := 1; strings.Contains(query, "?"); i++ {
		query = strings.Replace(query, "?", fmt.Sprintf("$%d", i), 1)
	}
	return query
}

func (d database) quoted(name string) string {
	if d.dialect == ember.DialectMySQL {
		return "`" + name + "`"
	}
	return `"` + name + `"`
}

type order struct {
	ID, CustomerID int64
	State          string
	Note           sql.NullString
	Amount         float64
	Open           bool
	Ref            []byte
	Token          *string
	SentAt         any
}

const orderColumns = "id, customer_id, state, note, amount, is_open, ref, delivery_token, sent_at"

// service is a small shop. Who is signed in is in the header X-User.
func service(t testing.TB, d database, db *sql.DB) http.Handler {
	check := func(err error) {
		if err != nil {
			t.Error(err)
		}
	}
	signIn := func(r *http.Request) {
		id := r.Header.Get("X-User")
		if id == "" {
			return
		}
		var user, shop int64
		var role, email, token string
		check(db.QueryRowContext(r.Context(), d.sql("select id, role, shop_id, email, api_token from customers where id = ?"), number(t, id)).
			Scan(&user, &role, &shop, &email, &token))
		ember.SetPerson(r.Context(), map[string]any{"id": user, "role": role, "shop_id": shop, "email": email, "api_token": token})
	}
	mux := http.NewServeMux()
	handle := func(pattern string, work func(r *http.Request, id int64)) {
		mux.HandleFunc(pattern, func(_ http.ResponseWriter, r *http.Request) {
			signIn(r)
			id := int64(0)
			if r.PathValue("id") != "" {
				id = number(t, r.PathValue("id"))
			}
			work(r, id)
		})
	}
	handle("GET /orders/{id}", func(r *http.Request, id int64) {
		var o order
		check(db.QueryRowContext(r.Context(), d.sql("select "+orderColumns+" from orders where id = ?"), id).
			Scan(&o.ID, &o.CustomerID, &o.State, &o.Note, &o.Amount, &o.Open, &o.Ref, &o.Token, &o.SentAt))
		if o.ID != id || o.State != "privatedraft" || len(o.Ref) != 36 {
			t.Errorf("the service got %+v", o)
		}
		ember.Claim(r.Context(), "read-order", true, "orders")
	})
	handle("GET /orders", func(r *http.Request, _ int64) { // a prepared statement, into the driver's own values
		s, err := db.PrepareContext(r.Context(), "select "+orderColumns+" from orders order by id")
		check(err)
		defer s.Close()
		rows, err := s.QueryContext(r.Context())
		check(err)
		defer rows.Close()
		n := 0
		for ; rows.Next(); n++ {
			values, dest := make([]any, 9), make([]any, 9)
			for i := range values {
				dest[i] = &values[i]
			}
			check(rows.Scan(dest...))
			for i := range values { // the service does with them what it wants
				if b, ok := values[i].([]byte); ok {
					clear(b)
				}
				values[i] = "changed"
			}
		}
		if n != 2 {
			t.Errorf("%d rows", n)
		}
	})
	handle("PUT /orders/{id}", func(r *http.Request, id int64) { // in a transaction
		tx, err := db.BeginTx(r.Context(), nil)
		check(err)
		res, err := tx.ExecContext(r.Context(), d.sql("update orders set state = ?, note = ? where id = ?"), "privatepaid", "a private note", id)
		check(err)
		if n, err := res.RowsAffected(); n != 1 || err != nil {
			t.Errorf("%d rows changed, %v", n, err)
		}
		check(tx.Rollback())
	})
	handle("DELETE /orders/{id}", func(r *http.Request, id int64) {
		_, err := db.ExecContext(r.Context(), d.sql("delete from orders where id = ? and 1 = 0"), id)
		check(err)
		_, err = db.ExecContext(r.Context(), d.sql("delete from no_such_table where id = ?"), id)
		if err == nil {
			t.Error("the driver's error is gone")
		}
		if err := db.QueryRowContext(r.Context(), d.sql("select id from orders where id = ?"), 5).Scan(&id); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("no rows gives %v", err)
		}
	})
	return mux
}

func number(t testing.TB, s string) (n int64) {
	if _, err := fmt.Sscan(s, &n); err != nil {
		t.Error(err)
	}
	return n
}

func serve(h http.Handler, method, path, user string) {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("X-User", user)
	h.ServeHTTP(httptest.NewRecorder(), r)
}

// The service's requests with every driver and wrapping: what the platform reads
// of them, and that it gets no value.
func TestObserved(t *testing.T) {
	const signedIn = "who id:number role:word shop_id:number"
	for _, d := range databases(t) {
		// The own row, which the service reads first.
		person := signedIn + "\nread customers 1 [ id=id role:word shop_id=shop_id email:something api_token:something ]"
		row := func(owner, note, open, token, sent string) string {
			return " [ id:number customer_id" + owner + " state:word note:" + note + " amount:something is_open:" + open +
				" ref:key delivery_token:" + token + " sent_at:" + sent + " ]"
		}
		no := strings.Replace(d.yes, "true", "false", 1)
		mine, other := row("=id", "something", d.yes, "something", "something"), row(":number", "empty", no, "empty", "empty")
		for _, wrapping := range wrappings {
			t.Run(d.name+"/"+wrapping, func(t *testing.T) {
				c, received, r := client(t, ember.Config{})
				h := c.Middleware(service(t, d, d.open(t, wrapping)))
				requests := []struct{ name, method, path, user, want string }{
					{"an own order", "GET", "/orders/51234567", "7012345", person + "\nread orders 1" + mine + "\nclaim read-order true orders"},
					{"another's", "GET", "/orders/61234567", "7012345", person + "\nread orders 1" + other + "\nclaim read-order true orders"},
					{"all", "GET", "/orders", "7012345", person + "\nread orders 2" + mine + other},
					{"a change", "PUT", "/orders/61234567", "7012345", person + "\nchanged orders 1 [ state::word note::something id:number ]"},
					{"no record", "DELETE", "/orders/61234567", "7012345", person + "\nread orders 0"},
					{"nobody", "GET", "/orders/61234567", "", "nothing"},
				}
				for _, request := range requests {
					serve(h, request.method, request.path, request.user)
				}
				events := received()
				if len(events) != len(requests) {
					t.Fatalf("%d events", len(events))
				}
				for i, request := range requests {
					if got := described(events[i].Observation.Access); got != request.want {
						t.Errorf("%s:\n got %s\nwant %s", request.name, got, request.want)
					}
					if signed := events[i].Observation.PrincipalHash != ""; signed != (request.user != "") {
						t.Errorf("%s: a principal: %t", request.name, signed)
					}
				}
				// The path and the principal are sealed; what only the database gave is nowhere.
				r.holdsNone(t, "8012345", "privatedraft", "privatepaid", "a private note", "98765", "018e8a56", "privatetoken", "private.example", "member")
			})
		}
	}
}

func TestRuntimesSwitchAndRules(t *testing.T) {
	d := databases(t)[0]
	runtimes := map[string]ember.Runtime{"wazero": ember.RuntimeWazero, "interpreter": ember.RuntimeInterpreter, "native": ember.RuntimeNative}
	for name, runtime := range runtimes {
		if c, err := ember.New(t.Context(), ember.Config{Runtime: runtime}); err != nil {
			if name != "native" {
				t.Fatal(err)
			}
			continue // not in this build
		} else {
			c.Close(t.Context())
		}
		for _, tc := range []struct {
			name   string
			cfg    ember.Config
			want   string
			signed bool
		}{
			{"off", ember.Config{Access: ember.AccessOff}, "nothing", false},
			{"rules", ember.Config{Redact: "access.orders.state, access.who.role, access.*.ref"}, "who id:number shop_id:number\n" +
				"read orders 1 [ id:number customer_id=id state:something note:something amount:something is_open:number" +
				" ref:something delivery_token:something sent_at:something ]\nclaim read-order true orders", true},
			{"all of it hidden", ember.Config{Redact: "access"}, "nothing", true},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				tc.cfg.Runtime, tc.cfg.FrameworkTables = runtime, []string{"customers"}
				c, received, r := client(t, tc.cfg)
				serve(c.Middleware(service(t, d, d.open(t, "connector"))), "GET", "/orders/51234567", "7012345")
				observation := received()[0].Observation
				if got := described(observation.Access); got != tc.want {
					t.Errorf("got %s\nwant %s", got, tc.want)
				}
				if signed := observation.PrincipalHash != ""; signed != tc.signed {
					t.Errorf("a principal: %t", signed)
				}
				r.holdsNone(t, private[4:]...)
			})
		}
	}
}

// Requests at once keep to themselves.
func TestRequestsAtOnce(t *testing.T) {
	for _, d := range databases(t) {
		c, received, _ := client(t, ember.Config{})
		h := c.Middleware(service(t, d, d.open(t, "connector")))
		var all sync.WaitGroup
		for i := range 40 {
			all.Go(func() {
				if i%2 == 0 {
					serve(h, "GET", "/orders/51234567", "7012345")
				} else {
					serve(h, "GET", "/orders/51234567", "8012345")
				}
			})
		}
		all.Wait()
		own := 0
		for _, ev := range received() {
			got := described(ev.Observation.Access)
			if strings.Contains(got, "customer_id=id") {
				own++
			}
			if strings.Count(got, "\n") != 3 {
				t.Errorf("%s: %s", d.name, got)
			}
		}
		if own != 20 {
			t.Errorf("%s: %d of 20 read an order of their own", d.name, own)
		}
	}
}

// Whatever the service reads into, the platform reads the same: what the database
// gave. And the service gets what it gets without the SDK.
func TestDestinations(t *testing.T) {
	type state string
	destinations := map[string]func() []any{
		"any": func() []any {
			return []any{new(any), new(any), new(any), new(any), new(any), new(any), new(any), new(any), new(any)}
		},
		"strings": func() []any {
			return []any{new(string), new(string), new(string), new(sql.NullString), new(string), new(string), new(string), new(string), new(sql.NullString)}
		},
		"bytes": func() []any {
			return []any{new([]byte), new([]byte), new([]byte), new([]byte), new([]byte), new([]byte), new([]byte), new([]byte), new([]byte)}
		},
		"raw": func() []any {
			return []any{new(sql.RawBytes), new(int), new(sql.RawBytes), new(sql.RawBytes), new(sql.RawBytes), new(bool), new(sql.RawBytes), new(sql.RawBytes), new(sql.RawBytes)}
		},
		"others": func() []any {
			return []any{new(int32), new(*int64), new(state), new(*string), new(float64), new(sql.NullBool), new(pgtype.Text), new(sql.Null[string]), new(any)}
		},
	}
	for _, d := range databases(t) {
		plain, wrapped := d.open(t, "plain"), d.open(t, "connector")
		query := "select " + orderColumns + " from orders order by id"
		for name, dest := range destinations {
			t.Run(d.name+"/"+name, func(t *testing.T) {
				read := func(ctx context.Context, db *sql.DB) (out []string) {
					rows, err := db.QueryContext(ctx, query)
					if err != nil {
						t.Fatal(err)
					}
					defer rows.Close()
					for rows.Next() {
						into := dest()
						if err := rows.Scan(into...); err != nil {
							t.Fatal(err)
						}
						for i := range into {
							out = append(out, fmt.Sprintf("%#v", reflect.Indirect(reflect.ValueOf(into[i])).Interface()))
							if p := reflect.ValueOf(into[i]).Elem(); p.Kind() == reflect.Pointer && !p.IsNil() {
								out[len(out)-1] = fmt.Sprintf("%#v", p.Elem().Interface())
							}
						}
					}
					if err := rows.Err(); err != nil {
						t.Error(err)
					}
					return out
				}
				c, received, _ := client(t, ember.Config{})
				mux := http.NewServeMux()
				mux.HandleFunc("GET /orders/{id}", func(_ http.ResponseWriter, r *http.Request) {
					ember.SetPerson(r.Context(), map[string]any{"id": 7012345})
					want := read(context.Background(), plain)
					if got := read(r.Context(), wrapped); !reflect.DeepEqual(got, want) || len(got) != 18 {
						t.Errorf("the service got\n%v, without the SDK\n%v", got, want)
					}
				})
				serve(c.Middleware(mux), "GET", "/orders/1", "")
				no := strings.Replace(d.yes, "true", "false", 1)
				want := "who id:number\nread orders 2" +
					" [ id:number customer_id=id state:word note:something amount:something is_open:" + d.yes + " ref:key delivery_token:something sent_at:something ]" +
					" [ id:number customer_id:number state:word note:empty amount:something is_open:" + no + " ref:key delivery_token:empty sent_at:empty ]"
				if got := described(received()[0].Observation.Access); got != want {
					t.Errorf("got %s\nwant %s", got, want)
				}
			})
		}
	}
}

// What else a service does with a database gives the same with the SDK.
func TestBehavesAsTheDriver(t *testing.T) {
	for _, d := range databases(t) {
		for _, wrapping := range wrappings[:2] {
			t.Run(d.name+"/"+wrapping, func(t *testing.T) {
				tell := func(db *sql.DB) (out []string) {
					say := func(what string, values ...any) {
						out = append(out, what+": "+strings.TrimSpace(fmt.Sprintln(values...)))
					}
					ctx := t.Context()
					say("ping", db.PingContext(ctx))
					rows, err := db.QueryContext(ctx, "select "+orderColumns+" from orders order by id")
					if err != nil {
						t.Fatal(err)
					}
					rows.Next()
					types, err := rows.ColumnTypes()
					for _, c := range types {
						length, hasLength := c.Length()
						precision, scale, hasScale := c.DecimalSize()
						nullable, known := c.Nullable()
						say(c.Name(), c.DatabaseTypeName(), length, hasLength, precision, scale, hasScale, nullable, known, c.ScanType())
					}
					say("more", rows.NextResultSet(), rows.Err(), rows.Close(), err)
					for _, opts := range []*sql.TxOptions{nil, {ReadOnly: true}, {Isolation: sql.LevelSerializable}, {Isolation: sql.LevelLinearizable}} {
						tx, err := db.BeginTx(ctx, opts)
						say("begin", err)
						if err == nil {
							_, err := tx.ExecContext(ctx, d.sql("update orders set state = ? where id = ?"), "x", int64(1))
							say("update", err != nil, tx.Rollback())
						}
					}
					var x string
					say("named", db.QueryRowContext(ctx, "select state from orders where id = :id", sql.Named("id", 51234567)).Scan(&x) != nil, x)
					say("too many", db.QueryRowContext(ctx, d.sql("select state from orders where id = ?"), 1, 2).Scan(&x) != nil)
					say("a struct", db.QueryRowContext(ctx, d.sql("select state from orders where id = ?"), struct{}{}).Scan(&x) != nil)
					say("a list", db.QueryRowContext(ctx, d.sql("select ?"), []string{"a"}).Scan(new(any)) != nil)
					say("a time", db.QueryRowContext(ctx, d.sql("select count(*) from orders where sent_at < ?"), time.Now()).Scan(&x), x)
					ended, cancel := context.WithCancel(ctx)
					cancel()
					_, err = db.ExecContext(ended, "delete from orders where id = 1")
					say("ended", errors.Is(err, context.Canceled))
					conn, err := db.Conn(ctx)
					if err != nil {
						t.Fatal(err)
					}
					say("raw", conn.Raw(func(c any) error {
						if raw, ok := c.(interface{ Raw() driver.Conn }); ok {
							c = raw.Raw()
						}
						say("connection", fmt.Sprintf("%T", c))
						return nil
					}), conn.Close())
					say("open", db.Stats().OpenConnections, db.Stats().InUse)
					return out
				}
				want, got := tell(d.open(t, "plain")), tell(d.open(t, wrapping))
				for i := range want {
					if i >= len(got) || got[i] != want[i] {
						t.Fatalf("with the SDK\n%s\nwithout\n%s", strings.Join(got[min(i, len(got)):], "\n"), strings.Join(want[i:], "\n"))
					}
				}
			})
		}
	}
}

// The service gets every result of a text of several statements, which itself
// says nothing.
func TestSeveralResults(t *testing.T) {
	for _, d := range databases(t) {
		if d.name != "mysql" && d.name != "pq" {
			continue
		}
		if d.name == "mysql" {
			d.dsn += "?multiStatements=true"
		}
		t.Run(d.name, func(t *testing.T) {
			c, received, _ := client(t, ember.Config{})
			db := d.open(t, "connector")
			mux := http.NewServeMux()
			mux.HandleFunc("GET /orders/{id}", func(_ http.ResponseWriter, r *http.Request) {
				ember.SetPerson(r.Context(), map[string]any{"id": 7012345})
				rows, err := db.QueryContext(r.Context(), "select id from orders order by id; select role, id from customers")
				if err != nil {
					t.Error(err)
					return
				}
				defer rows.Close()
				var id int64
				var role string
				n := 0
				for ; rows.Next(); n++ {
					if err := rows.Scan(&id); err != nil {
						t.Error(err)
					}
				}
				if !rows.NextResultSet() {
					t.Error("no second result")
				}
				for ; rows.Next(); n++ {
					if err := rows.Scan(&role, &id); err != nil {
						t.Error(err)
					}
				}
				if n != 4 {
					t.Errorf("%d rows", n)
				}
			})
			serve(c.Middleware(mux), "GET", "/orders/1", "")
			if got, want := described(received()[0].Observation.Access), "who id:number\npartial"; got != want {
				t.Errorf("got %s\nwant %s", got, want)
			}
		})
	}
}

// one is what the platform reads of a request in which the person reads query,
// and who sent it.
func (d database) one(t *testing.T, wrapping string, person map[string]any, query string, rows int) string {
	t.Helper()
	c, received, r := client(t, ember.Config{})
	db := d.open(t, wrapping)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orders/{id}", func(_ http.ResponseWriter, r *http.Request) {
		ember.SetPerson(r.Context(), person)
		rs, err := db.QueryContext(r.Context(), query)
		if err != nil {
			t.Error(err)
			return
		}
		defer rs.Close()
		columns, err := rs.Columns()
		if err != nil {
			t.Error(err)
		}
		n := 0
		for ; rs.Next(); n++ {
			dest := make([]any, len(columns))
			for i := range dest {
				dest[i] = new(any)
			}
			if err := rs.Scan(dest...); err != nil {
				t.Error(err)
			}
		}
		if n != rows {
			t.Errorf("%d rows, want %d", n, rows)
		}
	})
	serve(c.Middleware(mux), "GET", "/orders/1", "")
	got := described(received()[0].Observation.Access)
	r.holdsNone(t, "privateotp", "privatedraft", "privatecode")
	return got
}

// Rows come by position, so of two columns with one name the platform reads whose
// each is.
func TestTwoColumnsOfOneName(t *testing.T) {
	const from = " from orders o join customers c on c.id = o.customer_id order by o.id"
	for _, d := range databases(t) {
		for _, wrapping := range wrappings {
			t.Run(d.name+"/"+wrapping, func(t *testing.T) {
				for columns, want := range map[string]string{
					"o.id, c.id, o.customer_id":                "[ id:number customers_id=id customer_id=id ] [ id:number customers_id:number customer_id:number ]",
					"c.id, o.state, o.id as " + d.quoted("ID"): "[ customers_id=id state:word id:number ] [ customers_id:number state:word id:number ]",
				} {
					got := d.one(t, wrapping, map[string]any{"id": 7012345}, "select "+columns+from, 2)
					if want = "who id:number\nread orders 2 " + want; got != want {
						t.Errorf("%s: got %s\nwant %s", columns, got, want)
					}
				}
			})
		}
	}
}

// A statement that begins with WITH tells of no record, but the name it gives a
// secret column is not told of the person either.
func TestWithHidesWhatItNames(t *testing.T) {
	person := map[string]any{"id": 7012345, "role": "member", "code": "privatecode"}
	for _, d := range databases(t) {
		t.Run(d.name, func(t *testing.T) {
			got := d.one(t, "connector", person, "with u as (select id, "+d.quoted("otpCode")+" as code from users) select id, code from u", 1)
			if want := "who id:number role:word"; got != want {
				t.Errorf("got %s\nwant %s", got, want)
			}
			got = d.one(t, "connector", person, "with u as (select id from users) select id from u", 1)
			if want := "who id:number code:word role:word"; got != want {
				t.Errorf("without the secret column: got %s\nwant %s", got, want)
			}
		})
	}
}

// pgx's own interface, as the README shows it.
func TestRecordStatementOfPgx(t *testing.T) {
	for _, d := range databases(t) {
		if d.name != "pgx" {
			continue
		}
		pool, err := pgxpool.New(t.Context(), d.dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		c, received, r := client(t, ember.Config{})
		mux := http.NewServeMux()
		mux.HandleFunc("PUT /orders/{id}", func(_ http.ResponseWriter, r *http.Request) {
			ctx, id := r.Context(), number(t, r.PathValue("id"))
			ember.SetPerson(ctx, map[string]any{"id": 7012345})
			const query = "select customer_id, state, ref from orders where id = $1"
			var customer int64
			var state string
			var ref [16]byte
			if err := pool.QueryRow(ctx, query, id).Scan(&customer, &state, &ref); err != nil {
				t.Error(err)
			}
			ember.RecordStatement(ctx, ember.Statement{Text: query, Args: []any{id},
				Columns: []string{"customer_id", "state", "ref"}, Rows: [][]any{{customer, state, ref}}})
			const update = "update orders set state = $1 where id = $2"
			tag, err := pool.Exec(ctx, update, "privatepaid", id)
			if err != nil {
				t.Error(err)
			}
			ember.RecordStatement(ctx, ember.Statement{Text: update, Args: []any{"privatepaid", id}, Count: tag.RowsAffected()})
		})
		serve(c.Middleware(mux), "PUT", "/orders/61234567", "")
		want := "who id:number\nread orders 1 [ customer_id:number state:word ref:key id:number ]\n" +
			"changed orders 1 [ state::word id:number customer_id:number state:word ref:key ]"
		if got := described(received()[0].Observation.Access); got != want {
			t.Errorf("got %s\nwant %s", got, want)
		}
		r.holdsNone(t, "8012345", "privatedraft", "privatepaid", "018e8a56")
	}
}
