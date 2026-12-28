package ember

import (
	"context"
	"crypto/rand"
	_ "embed"
	"errors"
	"io"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// Runtime selects the implementation of local extraction and sealing for one client.
type Runtime uint8

const (
	// RuntimeWazero uses wazero's compiler where supported and interpreter elsewhere.
	RuntimeWazero Runtime = iota
	// RuntimeInterpreter avoids generating executable code at runtime.
	RuntimeInterpreter
	// RuntimeNative requires cgo, -tags ember_native and the matching edge-core archive.
	RuntimeNative
)

type producer interface {
	// redact applies an encoded Redaction before the first seal. After false
	// the producer must not seal.
	redact(settings []byte) bool
	seal([]byte, io.Writer) error
	close()
}

type producerFactory func(registration []byte) producer

var (
	nativeFactory  producerFactory // set only by the optional cgo build
	errSeal        = errors.New("ember: sealing failed")
	errRuntimeTrap = errors.New("ember: sealing runtime trapped")
)

func (r Runtime) factory() (producerFactory, error) {
	switch r {
	case RuntimeWazero:
		return defaultWasm, nil
	case RuntimeInterpreter:
		return interpretedWasm, nil
	case RuntimeNative:
		if nativeFactory == nil {
			return nil, errors.New("ember: RuntimeNative requires CGO_ENABLED=1 and -tags ember_native")
		}
		return nativeFactory, nil
	default:
		return nil, errors.New("ember: unknown sealing runtime")
	}
}

//go:embed edge_core.wasm
var coreWasm []byte

var (
	defaultWasm     = wasmFactory(wazero.NewRuntimeConfig)
	interpretedWasm = wasmFactory(wazero.NewRuntimeConfigInterpreter)
)

// Only immutable code is shared; each guest owns its memory.
func wasmCompiler(config func() wazero.RuntimeConfig, wasm []byte, pages uint32) func() (wazero.Runtime, wazero.CompiledModule) {
	ctx := context.Background()
	return sync.OnceValues(func() (wazero.Runtime, wazero.CompiledModule) {
		r := wazero.NewRuntimeWithConfig(ctx, config().WithMemoryLimitPages(pages))
		if _, err := wasi_snapshot_preview1.Instantiate(ctx, r); err == nil {
			if code, err := r.CompileModule(ctx, wasm); err == nil {
				return r, code
			}
		}
		r.Close(ctx)
		return nil, nil
	})
}

// Compile lazily on the registration worker, once per engine.
func wasmFactory(config func() wazero.RuntimeConfig) producerFactory {
	ctx := context.Background()
	compile := wasmCompiler(config, coreWasm, 4096) // 256 MiB per guest
	return func(registration []byte) producer {
		r, code := compile()
		if r == nil {
			return nil
		}
		// WASI defaults to deterministic randomness and a fake clock. The
		// producer needs real entropy for every envelope and time for UUIDv7.
		cfg := wazero.NewModuleConfig().WithName("").WithStartFunctions("_initialize").
			WithRandSource(rand.Reader).WithSysWalltime()
		mod, err := r.InstantiateModule(ctx, code, cfg)
		if err != nil {
			return nil
		}
		p := &wasmProducer{mod: mod, alloc: mod.ExportedFunction("ember_alloc"),
			sealBatch: mod.ExportedFunction("ember_service_seal"), free: mod.ExportedFunction("ember_bytes_free")}
		ptr := p.input(registration)
		if ptr != 0 {
			result, err := mod.ExportedFunction("ember_service_new").Call(ctx, ptr, uint64(len(registration)))
			if err == nil && result[0] != 0 {
				p.handle = result[0]
				return p
			}
		}
		p.close()
		return nil
	}
}

// The shipper alone calls the guest. The scratch stack never contains keys.
type wasmProducer struct {
	mod                    api.Module
	alloc, sealBatch, free api.Function
	handle                 uint64
	stack                  [3]uint64
}

// Rust consumes, erases and frees this allocation in the next call.
func (p *wasmProducer) input(raw []byte) uint64 {
	p.stack[0] = uint64(len(raw))
	if p.alloc.CallWithStack(context.Background(), p.stack[:1]) != nil {
		return 0
	}
	ptr := p.stack[0]
	if ptr == 0 || !p.mod.Memory().Write(uint32(ptr), raw) {
		return 0
	}
	return ptr
}

func (p *wasmProducer) redact(settings []byte) bool {
	set := p.mod.ExportedFunction("ember_service_redact")
	if set == nil {
		return false
	}
	ptr := p.input(settings)
	if ptr == 0 {
		return false
	}
	result, err := set.Call(context.Background(), p.handle, ptr, uint64(len(settings)))
	return err == nil && uint32(result[0]) == 1
}

func (p *wasmProducer) seal(raw []byte, w io.Writer) error {
	ptr := p.input(raw)
	if ptr == 0 {
		return errRuntimeTrap
	}
	ctx := context.Background()
	p.stack = [3]uint64{p.handle, ptr, uint64(len(raw))}
	if p.sealBatch.CallWithStack(ctx, p.stack[:]) != nil {
		return errRuntimeTrap
	}
	result := p.stack[0]
	if result == 0 {
		return errSeal
	}
	out, size := uint32(result), uint32(result>>32)
	// Read after the call: guest allocations can grow and relocate memory.
	sealed, ok := p.mod.Memory().Read(out, size)
	if !ok {
		return errRuntimeTrap
	}
	_, err := w.Write(sealed)
	p.stack[0], p.stack[1] = uint64(out), uint64(size)
	if p.free.CallWithStack(ctx, p.stack[:2]) != nil {
		return errRuntimeTrap
	}
	return err
}

func (p *wasmProducer) close() { closeWasm(p.mod) }

func closeWasm(mod api.Module) {
	// Discard the whole guest, including allocator slack and the Rust stack.
	mem := mod.Memory()
	data, _ := mem.Read(0, mem.Size())
	clear(data)
	mod.Close(context.Background())
}
