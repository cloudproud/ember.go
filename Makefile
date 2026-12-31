.DEFAULT_GOAL := build
RUNTIME_ASSETS := edge_core.wasm ember_sql.wasm libedge_core-linux-amd64.a ember-proto.tar.gz
include runtime.mk

.PHONY: build package lint test test-databases smoke build-all lint-all test-all wasm native refresh gen check-gen generate

# Build exactly what a module consumer gets. Only refresh changes the embedded runtime.
wasm: runtime
	cmp edge_core.wasm "$(RUNTIME_DIR)/edge_core.wasm" || { echo 'Run make refresh to update edge_core.wasm.' >&2; exit 1; }
	cmp ember_sql.wasm "$(RUNTIME_DIR)/ember_sql.wasm" || { echo 'Run make refresh to update ember_sql.wasm.' >&2; exit 1; }

refresh: runtime
	cp "$(RUNTIME_DIR)/edge_core.wasm" edge_core.wasm
	cp "$(RUNTIME_DIR)/ember_sql.wasm" ember_sql.wasm

build: wasm
	CGO_ENABLED=0 go build ./...

# The archive for native builds that a release attaches (README.md, "Optional native build").
package: runtime
	mkdir -p data/dist
	cp "$(RUNTIME_DIR)/libedge_core-linux-amd64.a" data/dist/

lint: wasm
	test -z "$$(gofmt -l *.go cmd emberpb dbtest)"
	CGO_ENABLED=0 go vet ./...
	cd dbtest && GOTOOLCHAIN=$(DBTEST_GO) CGO_ENABLED=0 go vet ./...

test: wasm test-databases
	CGO_ENABLED=0 go test -count=1 ./...

# The database/sql wrapper with real drivers, in a module of its own that can need a newer Go than the SDK. SQLite needs
# no server; EMBER_TEST_PGSQL and EMBER_TEST_MYSQL name an empty database of the others.
DBTEST_GO := auto

test-databases: wasm
	cd dbtest && GOTOOLCHAIN=$(DBTEST_GO) CGO_ENABLED=0 go test -count=1 ./...

smoke: wasm
	CGO_ENABLED=0 go run ./cmd/smoke

# The cgo adapter links -ledge_core. Keep the platform-specific asset out of the module.
NATIVE := CGO_ENABLED=1 CGO_LDFLAGS="-L$(CURDIR)/data/native $(CGO_LDFLAGS)"

native: runtime
	mkdir -p data/native
	ln -sf "$(RUNTIME_DIR)/libedge_core-linux-amd64.a" data/native/libedge_core.a

build-all: build native
	$(NATIVE) go build -tags ember_native ./...

lint-all: lint native
	$(NATIVE) go vet -tags ember_native ./...

test-all: test native
	$(NATIVE) go test -tags ember_native -count=1 ./...
	cd dbtest && GOTOOLCHAIN=$(DBTEST_GO) $(NATIVE) go test -tags ember_native -count=1 ./...

# Use the protoc-gen-go version in go.mod. Keep temporary packages out of go list ./...
generate: runtime
	rm -rf data/.generated
	mkdir -p data/.generated
	go build -o data/.generated/protoc-gen-go google.golang.org/protobuf/cmd/protoc-gen-go
	protoc -I "$(RUNTIME_DIR)/proto" --plugin=protoc-gen-go=data/.generated/protoc-gen-go \
		--go_out=data/.generated --go_opt=module=github.com/cloudproud/ember.go "$(RUNTIME_DIR)"/proto/ember/v1/*.proto

gen: generate
	rm -f emberpb/*.pb.go
	cp data/.generated/emberpb/*.pb.go emberpb/

check-gen: generate
	diff -ru emberpb data/.generated/emberpb
