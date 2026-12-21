// Command smoke sends one HTTP event and its server span through the Go SDK
// to the platform named by EMBER_KEY_FILE, without a local agent or collector.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/cloudproud/ember.go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	file, service := os.Getenv("EMBER_KEY_FILE"), os.Getenv("EMBER_SERVICE")
	if file == "" || service == "" {
		return errors.New("set EMBER_KEY_FILE and EMBER_SERVICE")
	}
	key, err := ember.ReadKeyFile(file)
	if err != nil {
		return err
	}
	client, err := ember.New(ctx, ember.Config{Service: service, Key: key})
	if err != nil {
		return err
	}
	defer client.Close(ctx)
	exporter, err := otlptrace.New(ctx, client.TraceClient())
	if err != nil {
		return err
	}
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter), sdktrace.WithResource(
		resource.NewSchemaless(attribute.String("service.name", service))))
	spanCtx, span := provider.Tracer("smoke").Start(ctx, "GET /items/{id}", trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(attribute.String("http.route", "/items/{id}"), attribute.String("http.request.method", "GET"),
			attribute.String("smoke.value", "private-go-span")))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /items/{id}", func(w http.ResponseWriter, r *http.Request) {
		ember.SetPrincipal(r.Context(), "private-go-principal")
		w.WriteHeader(http.StatusNoContent)
	})
	client.Middleware(mux).ServeHTTP(httptest.NewRecorder(),
		httptest.NewRequestWithContext(spanCtx, "GET", "/items/7?q=private-go-query", nil))
	span.End()
	if err := provider.Shutdown(ctx); err != nil {
		return err
	}
	// Let the background shipper handle enrollment and any transient retries.
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		stats := client.Stats()
		if stats.Sent == 2 {
			fmt.Printf("instance=%s trace=%s sent=%d\n", client.InstanceID(), span.SpanContext().TraceID(), stats.Sent)
			return nil
		}
		if stats.Full+stats.Refused+stats.Unsent+stats.Oversize != 0 {
			return fmt.Errorf("capture dropped: %+v", stats)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %+v", ctx.Err(), client.Stats())
		case <-ticker.C:
		}
	}
}
