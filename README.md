# Ember for Go

Capture HTTP requests with `net/http` middleware and send OpenTelemetry spans through the same client. A background
worker seals evidence locally and uploads signed batches. No agent or collector is required. A full queue drops
telemetry, not requests.

## Install

Use Go 1.25 or newer, cgo, a C compiler and Git access to this private repository. For HTTPS access with an
authenticated GitHub CLI, run `gh auth setup-git` if Git is not already configured.

From the service's Go module on Linux x86-64 with glibc:

```sh
export GOPRIVATE="github.com/cloudproud/ember.go${GOPRIVATE:+,$GOPRIVATE}"
go get github.com/cloudproud/ember.go@v0.1.0
mkdir -p .ember/v0.1.0
gh release download v0.1.0 -R cloudproud/ember.go -p libedge_core-linux-amd64.a -O .ember/v0.1.0/libedge_core.a
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$PWD/.ember/v0.1.0 ${CGO_LDFLAGS:-}"
```

Keep the cgo settings in your build environment. The archive is linked into the executable, not needed at runtime.
Always use the archive from the same release as the Go module. On other targets, build `edge-core` with the
`native` profile in the matching Ember source checkout and point `CGO_LDFLAGS` at its output directory.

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

To export spans, pass `client.TraceClient()` to `otlptrace.New` and put the server span around the middleware.
`client.Stats()` reports queued items sent or dropped. Leave `Config.Recorder` unset in production: it writes raw events.

With a disposable service and a private key file, `EMBER_SERVICE=shop EMBER_KEY_FILE=/etc/ember/shop.key go run ./cmd/smoke`
from this repository sends one synthetic request and one span and waits for acceptance.
