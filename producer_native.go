//go:build ember_native && cgo

package ember

/*
#cgo LDFLAGS: -ledge_core
#cgo linux LDFLAGS: -ldl -lm -lpthread
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation -framework SystemConfiguration
#include <stddef.h>

void *ember_producer_new(const unsigned char *, size_t, const char *);
int ember_producer_redact(void *, const unsigned char *, size_t);
int ember_producer_seal(const void *, const unsigned char *, size_t, unsigned char **, size_t *);
void ember_producer_free(void *);
void ember_bytes_free(unsigned char *, size_t);
int ember_producer_reads_access(void);

static inline void *service_producer(const unsigned char *registration, size_t len) {
	// An older library lacks the symbol, so it does not link: it would seal the
	// database's values in Event.access instead of dropping them.
	return ember_producer_reads_access() ? ember_producer_new(registration, len, "service") : NULL;
}
*/
import "C"

import (
	"io"
	"unsafe"
)

// nativeProducer owns the registered node's edge-core handle. Only the shipper uses
// it, until a 401 or Close. Rust borrows the Go buffers only during the calls.
type nativeProducer struct{ ptr unsafe.Pointer }

func init() {
	nativeFactory = newNativeProducer
}

func newNativeProducer(registration []byte) producer {
	ptr := C.service_producer((*C.uchar)(unsafe.SliceData(registration)), C.size_t(len(registration)))
	if ptr == nil {
		return nil
	}
	return &nativeProducer{ptr}
}

func (p *nativeProducer) redact(settings []byte) bool {
	return C.ember_producer_redact(p.ptr, (*C.uchar)(unsafe.SliceData(settings)), C.size_t(len(settings))) == 1
}

func (p *nativeProducer) close() {
	C.ember_producer_free(p.ptr)
	p.ptr = nil
}

// seal writes a SealedBatch, never the local CaptureBatch. Write does not
// retain its argument, so compression can read directly from Rust's allocation.
func (p *nativeProducer) seal(raw []byte, w io.Writer) error {
	var out *C.uchar
	var n C.size_t
	if C.ember_producer_seal(p.ptr, (*C.uchar)(unsafe.SliceData(raw)), C.size_t(len(raw)), &out, &n) != 1 {
		return errSeal
	}
	defer C.ember_bytes_free(out, n)
	_, err := w.Write(unsafe.Slice((*byte)(out), n))
	return err
}
