package dbtest

import (
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/cloudproud/ember.go"
)

// What a request with 5 statements of 10 rows costs the service: without the
// wrapper, with it but switched off, and with it. Sealing, in the background, is
// not part of it.
func BenchmarkRequest(b *testing.B) {
	for _, d := range databases(b) {
		plain := d.open(b, "plain")
		if _, err := plain.Exec("delete from orders where id < 10"); err != nil {
			b.Fatal(err)
		}
		for i := range 10 {
			if _, err := plain.Exec(d.sql("insert into orders values (?, 7012345, 'draft', 'a note', 98.43, true, '018e8a56-45dd-78e1-b18b-c3d41584c76c', 'token', '2026-12-31 01:02:03')"), i); err != nil {
				b.Fatal(err)
			}
		}
		for _, tc := range []struct {
			name, wrapping string
			access         ember.Access
		}{{"without", "plain", ember.AccessOff}, {"off", "connector", ember.AccessOff}, {"on", "connector", ember.AccessOn}} {
			b.Run(d.name+"/"+tc.name, func(b *testing.B) {
				c, err := ember.New(b.Context(), ember.Config{Access: tc.access, Recorder: io.Discard, Logger: slog.New(slog.DiscardHandler)})
				if err != nil {
					b.Fatal(err)
				}
				db := d.open(b, tc.wrapping)
				query := d.sql("select " + orderColumns + " from orders where id < ? order by id")
				mux := http.NewServeMux()
				mux.HandleFunc("GET /orders/{id}", func(_ http.ResponseWriter, r *http.Request) {
					ember.SetPerson(r.Context(), map[string]any{"id": 7012345, "role": "member", "shop_id": 31})
					for range 5 {
						rows, err := db.QueryContext(r.Context(), query, 10)
						if err != nil {
							b.Fatal(err)
						}
						n := 0
						for ; rows.Next(); n++ {
							var o order
							if err := rows.Scan(&o.ID, &o.CustomerID, &o.State, &o.Note, &o.Amount, &o.Open, &o.Ref, &o.Token, &o.SentAt); err != nil {
								b.Fatal(err)
							}
						}
						if rows.Close(); n != 10 {
							b.Fatalf("%d rows", n)
						}
					}
				})
				h := c.Middleware(mux)
				b.ReportAllocs()
				for b.Loop() {
					serve(h, "GET", "/orders/1", "")
				}
			})
		}
	}
}
