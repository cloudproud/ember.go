package ember

import (
	"context"
	"slices"
	"strings"

	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

// TraceClient returns an otlptrace.Client that queues the service's spans.
// The background shipper redacts each span and encrypts its full record, less
// secret fields and what Config.Redact removes, with its resource and scope
// before sending it. Wire it into the official exporter:
//
//	exporter, err := otlptrace.New(ctx, client.TraceClient())
//	provider := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter), sdktrace.WithSampler(sdktrace.AlwaysSample()))
//
// An upload never waits on the platform. Uploads over 1 MiB encoded or 4096
// spans are dropped and counted. Keep the batch processor near its default size.
// Wrap Middleware in the server span (otelhttp or your own), so the HTTP event
// carries that span's ids, which join it to the span on the platform, and the
// span gets the matched route. Instrument the service's database and HTTP
// clients too: the platform learns which calls a request makes from their spans.
func (c *Client) TraceClient() otlptrace.Client { return traceClient{c} }

type traceClient struct{ c *Client }

// Start does nothing: the Client is already running.
func (traceClient) Start(context.Context) error { return nil }

// Stop does nothing: Client.Close sends what is queued.
func (traceClient) Stop(context.Context) error { return nil }

// UploadTraces queues spans as one TraceExport without blocking. Failures are
// counted, never returned.
func (t traceClient) UploadTraces(_ context.Context, spans []*tracepb.ResourceSpans) error {
	c := t.c
	if len(spans) == 0 {
		return nil
	}
	c.counts.traces.Add(1)
	if c.shipper == nil {
		return nil
	}
	records := 0
	for _, rs := range spans {
		for _, scope := range rs.GetScopeSpans() {
			records += len(scope.GetSpans())
			if records > batchRecords {
				c.counts.oversize.Add(1)
				return nil
			}
		}
	}
	spans = c.sql.sanitize(spans)
	item, _, err := captureItem(captureTraces, &coltracepb.ExportTraceServiceRequest{ResourceSpans: spans}, exportOTLP)
	if err != nil {
		c.counts.errors.Add(1)
		c.log.Error("ember: encode spans", "err", err)
		return nil
	}
	c.shipper.enqueue(item, records)
	return nil
}

// Copy only the affected spans and their enclosing lists. The exporter
// borrows the caller's messages, including any spans shared between scopes.
func (p *sqlParser) sanitize(in []*tracepb.ResourceSpans) []*tracepb.ResourceSpans {
	var out []*tracepb.ResourceSpans
	for i, rs := range in {
		for j, scope := range rs.GetScopeSpans() {
			for k, span := range scope.GetSpans() {
				if span.GetKind() != tracepb.Span_SPAN_KIND_CLIENT {
					continue
				}
				clean := p.sqlSpan(span)
				if clean == span {
					continue
				}
				if out == nil {
					out = slices.Clone(in)
				}
				if out[i] == rs {
					out[i] = &tracepb.ResourceSpans{Resource: rs.Resource, SchemaUrl: rs.SchemaUrl, ScopeSpans: slices.Clone(rs.ScopeSpans)}
				}
				scopes := out[i].ScopeSpans
				if scopes[j] == scope {
					scopes[j] = &tracepb.ScopeSpans{Scope: scope.Scope, SchemaUrl: scope.SchemaUrl, Spans: slices.Clone(scope.Spans)}
				}
				scopes[j].Spans[k] = clean
			}
		}
	}
	if out != nil {
		return out
	}
	return in
}

func (p *sqlParser) sqlSpan(span *tracepb.Span) *tracepb.Span {
	var system, legacy string
	var text, statement *commonpb.KeyValue
	var operation, parameters bool
	for _, a := range span.Attributes {
		switch a.GetKey() {
		case "db.system.name":
			system = a.GetValue().GetStringValue()
		case "db.system":
			legacy = a.GetValue().GetStringValue()
		case "db.operation.name", "db.operation":
			// Edge-core understands both names, also db.namespace and db.name.
			operation = operation || a.GetValue().GetStringValue() != ""
		case "db.query.text":
			text = a
		case "db.statement":
			statement = a
		default:
			parameters = parameters || strings.HasPrefix(a.GetKey(), "db.query.parameter.")
		}
	}
	if system == "" {
		system = legacy
	}
	if system != "postgresql" && system != "mysql" && system != "mariadb" || text == nil && statement == nil && !parameters {
		return span
	}
	clean := proto.CloneOf(span)
	clean.Attributes = slices.DeleteFunc(clean.Attributes, func(a *commonpb.KeyValue) bool {
		switch a.GetKey() {
		case "db.query.text", "db.statement":
			return true
		case "db.query.template":
			return text != nil || statement != nil
		case "db.operation.name":
			return !operation
		}
		return strings.HasPrefix(a.GetKey(), "db.query.parameter.")
	})
	source, omit := text, p.omitText
	if source == nil {
		source, omit = statement, p.omitStatement
	}
	if source == nil || omit {
		return clean
	}
	command, template := p.parse(source.GetValue().GetStringValue(), system != "postgresql")
	add := func(key, value string) {
		clean.Attributes = append(clean.Attributes, &commonpb.KeyValue{Key: key,
			Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: value}}})
	}
	if !operation && command != "" {
		add("db.operation.name", command)
	}
	if template != "" {
		add("db.query.template", template)
	}
	return clean
}
