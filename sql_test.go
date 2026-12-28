package ember

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

func sqlText(key, value string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: key, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: value}}}
}

func sqlInt(key string, value int64) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: key, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: value}}}
}

func TestSQLTraceExport(t *testing.T) {
	t.Setenv("EMBER_REDACT", "span.**.db.*, !span.db.*, span.**.STATEM*nt")
	eachRuntime(t, func(t *testing.T, runtime Runtime) {
		srv, platform := newTestPlatform(t, always(http.StatusNoContent))
		c := newPlatformClient(t, Config{Key: testKey(srv.URL), Runtime: runtime})
		registered(t, c)
		span := func(id byte, attrs ...*commonpb.KeyValue) *tracepb.Span {
			return &tracepb.Span{Kind: tracepb.Span_SPAN_KIND_CLIENT, Name: "query", TraceId: bytes.Repeat([]byte{1}, 16),
				SpanId: bytes.Repeat([]byte{id}, 8), StartTimeUnixNano: 1, EndTimeUnixNano: 2, Attributes: attrs}
		}
		pg := sqlText("db.system.name", "postgresql")
		server, port := sqlText("server.address", "db.internal"), sqlInt("server.port", 5432)
		ns, conn := sqlText("db.namespace", "shop"), sqlText("db.connection.id", "72")
		rows := sqlInt("db.response.returned_rows", 0)
		legacy, op := sqlText("db.system", "mysql"), sqlText("db.operation", "UPDATE")
		db, affected := sqlText("db.name", "shop"), sqlInt("db.response.affected_rows", 3)
		query := sqlText("db.query.text", "/* private-note */ select id from orders where email = $$private-value$$")
		in := &tracepb.ResourceSpans{ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{
			span(1, pg, server, port, ns, conn, rows, query, sqlText("db.query.parameter.1", "private-bind")),
			span(2, legacy, op, db, affected, sqlText("db.statement", "UPDATE private_table SET name = 'private-name'")),
		}}}}
		before := proto.CloneOf(in)
		if err := c.TraceClient().UploadTraces(t.Context(), []*tracepb.ResourceSpans{in}); err != nil {
			t.Fatal(err)
		}
		closeClient(t, c)
		if !proto.Equal(in, before) {
			t.Fatal("export changed the caller's spans")
		}
		posts := platform.capturePosts()
		if len(posts) != 1 || len(posts[0].batch.Spans) != 2 {
			t.Fatalf("expected two sealed spans, stats %+v", c.Stats())
		}
		want := []*tracepb.Span{
			span(1, pg, server, port, ns, conn, rows, sqlText("db.operation.name", "SELECT"),
				sqlText("db.query.template", "SELECT id FROM orders WHERE email = ?")),
			span(2, legacy, op, db, affected),
		}
		batch := posts[0].batch
		open := openEvidence(t, batch)
		for i, sealed := range batch.Spans {
			var rs tracepb.ResourceSpans
			open(sealed.Ordinal, sealed.Sealed, &rs)
			if got := rs.ScopeSpans[0].Spans[0]; !proto.Equal(got, want[i]) {
				t.Errorf("sealed span = %v, want %v", got, want[i])
			}
		}
	})
}

func TestSQLTemplateRule(t *testing.T) {
	srv, platform := newTestPlatform(t, always(http.StatusNoContent))
	c := newPlatformClient(t, Config{Key: testKey(srv.URL), Redact: "span.db.query.template"})
	registered(t, c)
	span := &tracepb.Span{Kind: tracepb.Span_SPAN_KIND_CLIENT, TraceId: bytes.Repeat([]byte{1}, 16),
		SpanId: bytes.Repeat([]byte{2}, 8), Name: "query", Attributes: []*commonpb.KeyValue{
			sqlText("db.system", "mariadb"), sqlText("db.statement", `SELECT "private-value" FROM private_table`),
		}}
	if err := c.TraceClient().UploadTraces(t.Context(), []*tracepb.ResourceSpans{{ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{span}}}}}); err != nil {
		t.Fatal(err)
	}
	closeClient(t, c)
	posts := platform.capturePosts()
	if len(posts) != 1 || len(posts[0].batch.Spans) != 1 {
		t.Fatalf("expected one sealed span, stats %+v", c.Stats())
	}
	batch := posts[0].batch
	sealed := batch.Spans[0]
	var rs tracepb.ResourceSpans
	openEvidence(t, batch)(sealed.Ordinal, sealed.Sealed, &rs)
	if got := rs.String(); strings.Contains(got, "private") || !strings.Contains(got, "[redacted]") {
		t.Fatalf("template rule failed: %s", got)
	}
}

func TestSQLBeforeQueue(t *testing.T) {
	var p sqlParser
	p.configure(RuntimeWazero, "span.**.query.*, !SPAN.db.query.text")
	defer p.close()
	selectOp := sqlText("db.operation.name", "SELECT")
	template := sqlText("db.query.template", "SELECT ?")
	atLimit := "SELECT '" + strings.Repeat("é", 4091) + "x'"
	for _, tc := range []struct {
		name   string
		attrs  []*commonpb.KeyValue
		result []*commonpb.KeyValue
	}{
		{"legacy", []*commonpb.KeyValue{sqlText("db.statement", `SELECT "private-value"`)}, []*commonpb.KeyValue{selectOp, template}},
		{"both", []*commonpb.KeyValue{sqlText("db.statement", "UPDATE private_table"), sqlText("db.query.text", "select 42"),
			sqlText("db.query.parameter.1", "private"), sqlInt("db.query.parameter.2", 99)}, []*commonpb.KeyValue{selectOp, template}},
		{"instrumented", []*commonpb.KeyValue{sqlText("db.operation.name", "QUERY"), sqlText("db.query.text", "select 1")},
			[]*commonpb.KeyValue{sqlText("db.operation.name", "QUERY"), template}},
		{"limit", []*commonpb.KeyValue{sqlText("db.query.text", atLimit)}, []*commonpb.KeyValue{selectOp, template}},
		{"too long", []*commonpb.KeyValue{sqlText("db.query.text", atLimit+" ")}, nil},
		{"unterminated", []*commonpb.KeyValue{sqlText("db.query.text", "SELECT 'private-value")}, []*commonpb.KeyValue{selectOp}},
		{"untrusted", []*commonpb.KeyValue{sqlText("db.query.text", "private_command"), sqlText("db.query.template", "private-value")}, nil},
		{"bind only", []*commonpb.KeyValue{sqlText("db.query.parameter.id", "private-value")}, nil},
		{"non-string", []*commonpb.KeyValue{sqlInt("db.statement", 123)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			span := func(attrs []*commonpb.KeyValue) *tracepb.Span {
				return &tracepb.Span{Kind: tracepb.Span_SPAN_KIND_CLIENT,
					Attributes: append([]*commonpb.KeyValue{sqlText("db.system", "mariadb")}, attrs...)}
			}
			if got, want := p.sqlSpan(span(tc.attrs)), span(tc.result); !proto.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
	query := sqlText("db.query.text", "select 42")
	in := &tracepb.ResourceSpans{ScopeSpans: []*tracepb.ScopeSpans{{Spans: []*tracepb.Span{
		{Kind: tracepb.Span_SPAN_KIND_SERVER, Attributes: []*commonpb.KeyValue{query, sqlText("db.system", "mysql")}},
		{Kind: tracepb.Span_SPAN_KIND_CLIENT, Attributes: []*commonpb.KeyValue{query, sqlText("db.system.name", "redis")}},
		{Kind: tracepb.Span_SPAN_KIND_CLIENT, Attributes: []*commonpb.KeyValue{query}},
	}}}}
	before := proto.CloneOf(in)
	if got := p.sanitize([]*tracepb.ResourceSpans{in}); !proto.Equal(got[0], before) {
		t.Fatalf("unrelated spans changed: %v", got)
	}
}
