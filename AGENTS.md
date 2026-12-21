# Go SDK

This repository owns the Go SDK, its tests and generated Go protocol bindings. References to `docs/contract.md`
and ADRs are to the upstream Ember specification. The public `cloudproud/ember.runtime` release pinned in
`runtime.version` and `runtime.sha256` supplies the runtime, schemas and test vectors. No Ember checkout is needed.

## Responsibility

The SDK is a standalone producer (ADR 0020). It uses shared `edge-core` via embedded WebAssembly or opt-in cgo to extract
observations, redact spans and encrypt original records on the service host. No agent or collector is required.
`ember.New` returns a `Client`; `Client.Middleware` captures requests per docs/contract.md,
"HTTP mapping", masking `authorization` and `cookie` values to their byte length, and fills `Event.actor` with the
service's actor key (`Config.Actor`: `ActorClientAddress`, `ActorHeader`, `ActorCookie` or `ActorFunc`; zero:
none), which a handler's `SetActor` replaces; header and cookie actors are read raw, before masking, and every actor
is cut to 256 bytes at a UTF-8 boundary; `Client.TraceClient` is an `otlptrace.Client` that queues
each `ExportTraceServiceRequest` as a `TraceExport`. Both feed one local capture queue per client. Only the
sealed batches leave the shipper, as gzipped, signed `POST /v1/capture` requests (docs/contract.md, "Capture").
An optional `Config.Recorder` receives every raw HTTP event, length-delimited (docs/contract.md, "Streams");
it is a local debugging aid, not an encrypted output. Keep it off in production.

The platform is configured by one value, `Config.Key`, an `ember.Key` read with `ember.ParseKey` (from
`EMBER_KEY`) or `ember.ReadKeyFile` (docs/contract.md, "Connection key"): the edge API's URL and the enrollment
credential (an enrollment key's seed, or a federated identity's token file, or tokens from `Key.WithToken`). The
client registers as an instance of the service node `Config.Service` (`kind` `service`, ADR 0021) with the
enrollment credential, generating a new Ed25519 instance key in memory for each registration, and signs
every other request with the instance key (docs/contract.md, "Signatures"), registering again with a new key after
a `401` (ADR 0009, ADR 0010). Registration requires HTTPS outside literal loopback IPs; only isolated tests may
set `EMBER_ALLOW_INSECURE_HTTP=1`. Enrollment returns the node id, tenant hash key and versioned public sealing
key. The client erases the reply after creating its producer and releases the producer on refusal or `Close`.
It never holds the private sealing key. Registration bodies, keys and tokens must not appear in logs or errors;
`ember.Key` formats (fmt, slog) as its credential id and platform URL only. Detection stays on the platform.

## Boundaries

- The request path never waits on the platform. Capture (the body prefix, encoding the event), an optional
  `Recorder` write and enqueueing run in the request goroutine; enqueueing takes a short lock and never blocks.
  A full queue drops the new item. Items over 1 MiB and uploads over 4096 spans count as `Oversize`.
- Only the background shipper seals. Failed sealing counts as `Errors` and `Unsent`, never a raw fallback.
  Retries resend the same sealed bytes under the same `Idempotency-Key`, including after re-registration.
  Error bodies are never logged because they may echo captured data or key material.
- `Config.Logger` defaults to `slog.Default()`, so registration refusals and an unreachable platform show without
  configuration. Nothing on the request path logs at Info or above. Tests silence the default logger in
  `TestMain`.
- Ember failures are logged and counted, never returned to the service. `New` returns an error only for
  invalid configuration.

## Generated files

- `make gen` regenerates `emberpb/` from `data/runtime/proto/ember/v1/` using protoc 36.2 and the Go plugin
  from `go.mod`. OTLP types come from the module `go.opentelemetry.io/proto/otlp`.
- `make runtime` installs the pinned artifacts under `data/runtime/`. The `proto/vectors/` paths below are
  relative to that directory. Never commit `data/`, credentials or captured traffic.

## Go rules

- The HTTP mapping (docs/contract.md, "HTTP mapping") is checked by `TestHTTPMappingVectors` against
  `proto/vectors/http.json`; change the mapping, the vectors and the contract together.
- Connection keys (docs/contract.md, "Connection key") are checked by `TestKeyVectors` against
  `proto/vectors/keys.json`. The SDK only reads keys; the test encoder `keyText` writes fields in field number
  order by hand, because `proto.Marshal` writes oneof fields last.
- Request signatures (docs/contract.md, "Signatures") are checked by `TestSignatureVectors` against the `POST`
  cases of `proto/vectors/signatures.json`; the fake platform in `platform_test.go` verifies every request it
  accepts with a verifier written apart from `signRequest`, decodes every capture body as the platform does, and
  so proves the SDK signs and frames everything it sends.
- `TestMiddlewareActor` covers every actor strategy, `SetActor`, the cap and raw reading next to masking.
- Shipper behavior (batch limits, retries, full queues, a hanging platform, span export through the real
  OpenTelemetry SDK) is tested against that fake platform; keep such tests in seconds, cutting batches by count
  or with `Close` rather than waiting for the batch delay.

## Building and validating

Consumers get `edge_core.wasm` in the Go module. `make wasm` verifies it without changing the file.
After `make runtime-update VERSION=vX.Y.Z`, run `make refresh gen` and commit the pins, embedded WASM and
generated bindings together. Never share guest memory between registrations. WASI must use
`crypto/rand.Reader` and the real wall clock, not wazero's deterministic defaults. Discard a trapped guest.

`Config.Runtime` defaults to wazero, with an explicit interpreter option. Only `RuntimeNative` needs the
`ember_native` build tag, cgo and a matching `libedge_core.a` (native profile with panic unwinding).
The component tests exercise both WASM engines and the native archive. From the repository root:

```shell
make build lint test
make build-all lint-all test-all check-gen  # Linux x86-64, glibc, C compiler and protoc
# Only with a disposable test service and a connection key file (absolute path):
EMBER_KEY_FILE=/path/to/key EMBER_SERVICE=shop make smoke
```

The smoke client sends one HTTP event and its server span through the real exporter and waits for acceptance.
The SDK tests generate a temporary RSA key pair, check the sealed wire data and independently open the event
and spans to verify the evidence and trace correlation.
