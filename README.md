# Ember for Go

Capture HTTP requests with `net/http` middleware and send OpenTelemetry spans through the same client. A background
worker seals evidence locally and uploads signed batches. No agent or collector is required. A full queue drops
telemetry, not requests.

## Install

From your service's module with Go 1.25 or newer:

```sh
go get github.com/cloudproud/ember.go@latest
```

The SDK embeds the sealing module and runs it with [wazero](https://wazero.io/). No cgo, C compiler, Rust
toolchain or separate downloads are required. You can build with `CGO_ENABLED=0 go build ./...`.

Upgrading from v0.1.0? Remove the SDK's `CGO_LDFLAGS` and archive download unless you opt into native sealing.

## Capture requests

Create one client per service process. Read a connection key from a private file, wrap the handler and close the
client on shutdown. Replace `shop` with the service node name. The SDK uses the edge API in the key.
New keys default to `https://edge.lab.ember.cloudproud.io`; use `ember key new --platform URL` for another deployment.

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

On Linux x86-64 with glibc and a C compiler, use the [Ember runtime](https://github.com/cloudproud/ember.runtime/releases)
version pinned by your installed Go module. SDK and runtime versions are independent. From your service's module:

```sh
set -eu
sdk=$(go list -m -f '{{.Dir}}' github.com/cloudproud/ember.go)
runtime=$(cat "$sdk/runtime.version")
native="$PWD/.ember/$runtime"
mkdir -p "$native"
(
  cd "$native"
  asset=libedge_core-linux-amd64.a
  curl -fsSLo "$asset" "https://github.com/cloudproud/ember.runtime/releases/download/$runtime/$asset"
  sha256sum --check --ignore-missing "$sdk/runtime.sha256"
  mv "$asset" libedge_core.a
)
export CGO_ENABLED=1
export CGO_LDFLAGS="-L$native ${CGO_LDFLAGS:-}"
go build -tags ember_native ./...
```

The tag makes native sealing available; set `Runtime: ember.RuntimeNative` to select it.
`ember.New` rejects that choice if native support was not built in. Other targets need their own matching archive.
For SDK v0.2.0 and earlier, use the archive and instructions from that SDK tag instead.

## Develop the SDK

The Go module includes `edge_core.wasm` and `emberpb/`. A service using the default runtime does not run Make.
To work on the SDK, use Go, GNU Make, curl, tar and sha256sum. The Make targets fetch and verify pinned artifacts
in `data/runtime/`; no Rust toolchain or private checkout is needed.

```sh
make build lint test                 # cgo off; exercises both wazero engines
make build-all lint-all test-all     # also cgo on Linux x86-64 with glibc and a C compiler
make check-gen                       # compare generated bindings; requires protoc 36.2
```

To update the runtime, run `make runtime-update VERSION=vX.Y.Z` with the desired runtime release tag, then
`make refresh gen`. `refresh` replaces the embedded WASM and `gen` regenerates the Go bindings using protoc
and the Go plugin version in `go.mod`. Review and commit `runtime.version`, `runtime.sha256`, `edge_core.wasm`
and `emberpb/` together. For a local release directory, pass `RUNTIME_SOURCE=/absolute/path` to Make.

Pull requests run the default checks. Pushes to `main` and SDK version tags run the native checks too.
Push a Go module tag such as `v0.3.0` to create a GitHub release after the checks pass. Native archives are
published only by `ember.runtime`.
