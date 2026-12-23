package ember

import (
	"context"

	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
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
	item, _, err := captureItem(captureTraces, &coltracepb.ExportTraceServiceRequest{ResourceSpans: spans}, exportOTLP)
	if err != nil {
		c.counts.errors.Add(1)
		c.log.Error("ember: encode spans", "err", err)
		return nil
	}
	c.shipper.enqueue(item, records)
	return nil
}
