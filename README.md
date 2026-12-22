# Ember for Go

Capture HTTP requests with `net/http` middleware and send OpenTelemetry spans through the same client. A background
worker seals evidence locally and uploads signed batches. No agent or collector is required. A full queue drops
telemetry, not requests.

## Install

From your service's module with Go 1.25 or newer:

```sh
go get github.com/cloudproud/ember.go@v0.3.0
```

The SDK embeds the sealing module and runs it with [wazero](https://wazero.io/). No cgo, C compiler, Rust
toolchain or separate downloads are required. You can build with `CGO_ENABLED=0 go build ./...`.

Upgrading from v0.1.0? Remove the SDK's `CGO_LDFLAGS` and archive download unless you opt into native sealing.

## Capture requests

Create one client per service process. Read a connection key from a private file, wrap the handler and close the
client on shutdown. Replace `shop` with the service node name.

```go
package main

import (
    "context"
    "log"
    "net/http"

    "github.com/cloudproud/ember.go"
)

func main() {
    ctx := context.Background()
    key, err := ember.ReadKeyFile("/etc/ember/shop.key")
    if err != nil {
        log.Fatal(err)
    }
    client, err := ember.New(ctx, ember.Config{Service: "shop", Key: key})
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close(ctx)
    if err := http.ListenAndServe(":8080", client.Middleware(http.DefaultServeMux)); err != nil {
        log.Print(err)
    }
}
```

To export spans, pass `client.TraceClient()` to `otlptrace.New` and put the server span around the middleware:

```go
exporter, err := otlptrace.New(ctx, client.TraceClient())
if err != nil {
    log.Fatal(err)
}
provider := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter), sdktrace.WithSampler(sdktrace.AlwaysSample()))
defer provider.Shutdown(ctx)
otel.SetTracerProvider(provider)
otel.SetTextMapPropagator(propagation.TraceContext{})

handler := otelhttp.NewHandler(client.Middleware(http.DefaultServeMux), "server")
```

Keep `AlwaysSample`: the default sampler lets a caller turn off a request's trace with its `traceparent` header.
The middleware adds the matched route to the server span; Ember ignores traces without one. Ember also learns which
calls each request makes, from the spans of your database and HTTP clients. Use `otelhttp.NewTransport` for HTTP
clients, and a `database/sql` wrapper such as [otelsql](https://github.com/XSAM/otelsql) that sets `db.system.name` and
`db.operation.name` (`SELECT`, `INSERT`, …). Pass the request's context to every call, or its span leaves the trace.

Name background work to have Ember learn it as well: start a consumer or internal root span with a static
`ember.job`, never an id or an argument, in at most 128 of `A-Za-z0-9_./{}:*$[]-`:

```go
ctx, span := otel.Tracer("worker").Start(ctx, "job", trace.WithSpanKind(trace.SpanKindConsumer),
    trace.WithAttributes(attribute.String("ember.job", "orders.close")))
defer span.End()
```

To reach the edge API at another URL than the key's, set `ember.Config.APIURL` (for example `https://edge.example.com`)
or the environment variable `EMBER_API_URL`; the configured value wins. It follows the same rules as the key's URL
(HTTPS outside loopback unless `EMBER_ALLOW_INSECURE_HTTP=1`), and `ember.New` refuses an invalid one.
`client.Stats()` reports queued items sent or dropped. Leave `Config.Recorder` unset in production: it writes raw events.

With a disposable service and a private key file, `EMBER_SERVICE=shop EMBER_KEY_FILE=/etc/ember/shop.key go run ./cmd/smoke`
from this repository sends one synthetic request and one span and waits for acceptance.

## Choose a runtime

Set `ember.Config.Runtime` per client. All options use the same local extraction, redaction and sealing code.

| Value | When to use it |
|---|---|
| `ember.RuntimeWazero` (default) | Choose automatically: wazero compiles where supported and interprets elsewhere. |
| `ember.RuntimeInterpreter` | Run without generating executable code, for example on a restricted host. |
| `ember.RuntimeNative` | Link the native Rust library using cgo. Requires the build steps below. |

```go
client, err := ember.New(ctx, ember.Config{Service: "shop", Key: key, Runtime: ember.RuntimeInterpreter})
```

Each registration gets isolated WebAssembly memory. Compilation runs once per engine in the background,
not on the request path. Sealing failures drop the batch; no runtime sends unsealed data.

### Optional native build

On Linux x86-64 with glibc and a C compiler, download the archive for the installed SDK version:

```sh
mkdir -p .ember/v0.3.0
curl -fsSL https://github.com/cloudproud/ember.go/releases/download/v0.3.0/libedge_core-linux-amd64.a \
  -o .ember/v0.3.0/libedge_core.a
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$PWD/.ember/v0.3.0 ${CGO_LDFLAGS:-}"
go build -tags ember_native ./...
```

The tag makes native sealing available; set `Runtime: ember.RuntimeNative` to select it.
`ember.New` rejects that choice if native support was not built in. Other targets need their own matching archive.
