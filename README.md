# Ember for Go

Capture HTTP requests with `net/http` middleware and send OpenTelemetry spans through the same client. A background
worker seals evidence locally and uploads signed batches. No agent or collector is required. A full queue drops
telemetry, not requests.

## Install

From your service's module with Go 1.25 or newer:

```sh
go get github.com/cloudproud/ember.go@v0.8.0
```

The SDK embeds the sealing module and runs it with [wazero](https://wazero.io/). No cgo, C compiler, Rust
toolchain or separate downloads are required. You can build with `CGO_ENABLED=0 go build ./...`.

Upgrading from v0.1.0? Remove the SDK's `CGO_LDFLAGS` and archive download unless you opt into native sealing.

Upgrading from v0.6.0? No code changes are needed. Events now also carry the request's duration, the caller's span id and,
if you set it up, a [client fingerprint](#recognize-clients-that-change-address).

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

Events follow Ember's operation standard 1.0 with full capture: an operation is the method and the pattern
`http.ServeMux` matched. A nested mux keeps the full pattern when you register it there
(`outer.Handle("/api/", inner)` with `inner.HandleFunc("GET /api/orders/{id}", …)`). `http.StripPrefix` hides the inner
match from the middleware, so every request below it is learned as `/api/`. Without a match, the request path is the
route.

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

## Capture SQL templates

For PostgreSQL, MySQL, or MariaDB, configure your instrumentation to set `db.system.name` to `postgresql`, `mysql`,
or `mariadb` on `CLIENT` spans. When a span includes `db.query.text`, Ember replaces literals with `?` and sends
the result as `db.query.template`. It drops the original SQL and `db.query.parameter.*` before queuing the span,
even if it can't produce a template. It skips statements longer than 8,192 bytes rather than cutting them short.

Ember keeps your `db.operation.name` or derives a known command such as `SELECT` from the statement. It also
accepts the older `db.system`, `db.statement`, `db.operation`, and `db.name` attributes. It preserves `db.namespace`,
the server address and port, `db.connection.id`, `db.response.returned_rows`, and `db.response.affected_rows`
when your driver reports them. It doesn't query the database or assume a missing count is zero.

Templates retain identifiers such as table and column names. To hide them, set `EMBER_REDACT=span.db.query.template`.
A rule that removes the source statement also prevents Ember from deriving a template from it. Keep SQL out of
span names and error messages: the template conversion applies only to the statement attributes above.

## Recognize clients that change address

A scanner that changes its address often keeps its software. Ember compares what that software shows of itself, each
item separately. It receives every value as a keyed hash and inside the sealed evidence. The event of a request carries:

| Key | Value |
|---|---|
| `http.user_agent` | The `User-Agent` header, taken from the captured headers. |
| `tls.ja4` | The [JA4](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) digest of the client's TLS handshake, once you set it up as below. |
| Your own | What you pass to `ember.SetFingerprint`. |

The event also carries how long the handler took and, when no route matched, the path the client asked for. The order of the
request's headers, which other Ember SDKs send, is missing: `net/http` does not keep it.

**Behind a proxy that ends TLS**, name the header in which it puts the digest. It counts only from a trusted proxy, and
the proxy must overwrite what a client sends under that name:

```go
client, err := ember.New(ctx, ember.Config{Service: "shop", Key: key,
    TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
    JA4Header:      "Client-JA4"})
```

**When clients connect to the service itself over TLS**, let the server compute the digest:

```go
srv := &http.Server{Addr: ":8443", Handler: client.Middleware(http.DefaultServeMux)}
ember.FingerprintTLS(srv) // after setting srv.TLSConfig and srv.ConnContext
err := srv.ListenAndServeTLS("cert.pem", "key.pem")
```

**Add what you know** of the client's software in a handler, never what identifies a person:

```go
ember.SetFingerprint(r.Context(), "app.version", r.Header.Get("X-App-Version"))
```

A key is 1–64 of `a-z0-9._-`, a value 1–1024 bytes; other pairs are dropped. The last value of a key wins, and an event
keeps at most 32 pairs.

To send none of this, set `Redact` or `EMBER_REDACT` to `fingerprint, header.user-agent`, with `header.client-ja4` for a
header you named. `fingerprint.app.version` removes one pair.

## Redact values

Secret fields are removed before anything is sealed or sent, without any setting: query parameters, headers, path
values, body fields and span attributes, at any depth, whose name or the name of a field around them contains, in any
case:

- `pass`, `pwd`, `secret`, `token`, `authorization`, `cookie`, `session`, `credential`, `signature`, `jwt`, `csrf`,
  `xsrf`, `cvv`, `x-auth`, `x_auth`;
- `api`, `private`, `access`, `signing` or `encryption` followed by `key`, `_key` or `-key`;
- `otp`, `totp`, `cvc` or `sig` as a word of its own.

Secrets inside other values go too: passwords in URLs (`https://ann:…@host`), `NAME=VALUE` with a secret name in URLs
and connection strings, secret fields of JSON in a string, and SQL literals of secret columns in `db.query.text` and
`db.statement`. The rest of the value stays. Of the `Authorization` and `Cookie` headers only the length is captured.

Name other values to remove, or hash identities with a key only you hold:

| `ember.Config` | Environment | |
|---|---|---|
| `Redact` | `EMBER_REDACT` | Rules separated by commas or whitespace, at most 128 of 256 bytes. |
| `IdentityKey` | `EMBER_IDENTITY_KEY` or `EMBER_IDENTITY_KEY_FILE` | A secret of 32–1024 bytes; surrounding whitespace is ignored. |

```sh
EMBER_REDACT="query.*, !query.limit, header.referer, body.**.email"
```

A rule is a path such as `query.q`, `header.referer`, `path.id`, `body.user.email` or, for spans, `span.url.full`.
`*` matches any characters, `**.` any number of segments, and `!` keeps what a rule matches. The last matching rule
wins. A removed value becomes `[redacted]`; field names stay. Route patterns, the paths of requests no route matches,
field names and span names are never redacted, so keep secrets out of them. Bodies other than JSON, forms and
`multipart/form-data` have no fields: they stay whole unless a rule such as `body` or `body.**.email` removes them.

Maps and lists in span attributes have paths like JSON's: `span.app.config.value`, `span.app.items[].sku`.

A secret that nothing names needs a rule: a generic field such as `value` (`body.setting.value`), a token in a path
(`path.id`, `span.url.path`) or in free text such as `Bearer …` in an error (`event.exception.message`), and SQL
outside the client spans above that gives a secret no column name (`span.db.query.text`). Name only what your
service needs: Ember sees `[redacted]` for a value a rule removes, so it can no longer learn from it or detect an
attack in it. To keep a value the defaults remove, except it: `!query.session_id`.

With an identity key, principals, client addresses and actors become `HMAC-SHA256(key, "user:" + value)` (`address:`
and `actor:` for the others) in hex, and headers that carry a client address are removed. Ember never receives the
key; compute the same hash to find a user. A new key makes every identity new. Without one, the sealed evidence holds
these values as captured: set a key if `Config.Actor` reads a credential, such as `ActorCookie` with a session cookie.

The configured value wins over the environment. `ember.New` refuses an identity key of the wrong length, an unreadable
or empty key file and both key variables at once. Invalid rules (over the limits, or `!` without a path) are logged once
the instance registers: the client then sends nothing, and the service keeps working. A misspelled path is a valid rule
that matches nothing.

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
not on the request path. Sealing failures drop the batch; no runtime sends unsealed data. All three options use
the embedded WebAssembly SQL parser on the first SQL export, including when you choose native sealing.

### Optional native build

On Linux x86-64 with glibc and a C compiler, download the archive for the installed SDK version:

```sh
mkdir -p .ember/v0.8.0
curl -fsSL https://github.com/cloudproud/ember.go/releases/download/v0.8.0/libedge_core-linux-amd64.a \
  -o .ember/v0.8.0/libedge_core.a
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$PWD/.ember/v0.8.0 ${CGO_LDFLAGS:-}"
go build -tags ember_native ./...
```

The tag makes native sealing available; set `Runtime: ember.RuntimeNative` to select it.
`ember.New` rejects that choice if native support was not built in. Other targets need their own matching archive.

## Development

Use Go, GNU Make, curl, tar and sha256sum on Linux:

```sh
make lint test           # both WebAssembly engines, without cgo
make lint-all test-all   # also native sealing; needs a C compiler and glibc
make check-gen           # compares emberpb/ with the pinned protos; needs protoc 36.2
```

`make runtime` runs automatically. It verifies the [Ember runtime](https://github.com/cloudproud/ember.runtime/releases)
assets pinned by `runtime.version` and `runtime.sha256` and installs them in `data/runtime/`. To update, run
`make runtime-update VERSION=vX.Y.Z` with Cosign installed, then `make refresh gen`, and commit the pins,
`edge_core.wasm`, `ember_sql.wasm`, and `emberpb/` together. Set `RUNTIME_SOURCE` to the absolute path of a local release directory to
use its files instead of downloading them.

Pull requests test the default build. Pushes to `main` and version tags also test native sealing. Pushing a `vX.Y.Z`
tag creates the GitHub release with the native archive and `SHA256SUMS` once the tests pass.
