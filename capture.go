package ember

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// Capture batching and retries (docs/contract.md, "Capture", "Senders").
const (
	maxItemBytes    = 1 << 20 // an encoded Capture item, at most
	batchItems      = 256     // items per batch, at most
	batchRecords    = 4096    // edge-core's limit after splitting OTLP exports into spans
	batchBytes      = 1 << 20 // encoded items per batch, at most (a larger single item goes alone)
	batchDelay      = time.Second
	backoffMin      = time.Second
	backoffMax      = 60 * time.Second
	batchItemsField = 1 // CaptureBatch.items
)

type queuedItem struct {
	raw     []byte // encoded Capture
	records int    // one event, or the number of spans in a TraceExport
}

// shipper forwards captured items to POST /v1/capture. enqueue never blocks:
// items wait in a queue bounded by bytes, and one goroutine cuts them into
// batches and sends one batch at a time, in order, sealed, gzipped and signed
// with the instance key. It waits while not registered and retries
// with backoff while the platform is unreachable or busy. A batch is fixed when
// first sent: every retry sends the same bytes under the same
// Idempotency-Key, also from a newly registered instance, so that the platform
// stores it once.
type shipper struct {
	p        *platform
	url      string
	log      *slog.Logger
	counts   *counters
	maxBytes int

	mu      sync.Mutex
	items   []queuedItem // oldest first, not yet in a batch
	waiting int          // encoded bytes of items
	records int          // event and span count of items
	bytes   int          // encoded bytes of items and of the batch in flight
	since   time.Time    // when the queue last became non-empty
	closed  bool
	wake    chan struct{} // buffered: a batch may be due

	stop   chan context.Context // Close's context; buffered
	ctx    context.Context      // cancelled when Close's context expires
	cancel context.CancelFunc
	done   chan struct{}
	err    error // set by run before done closes

	batch *batch       // owned by run; nil while none is in flight
	gz    *gzip.Writer // owned by run
}

// batch is a batch in flight: sent at least once, or about to be.
type batch struct {
	raw   []byte // local CaptureBatch, cleared after the first seal
	body  []byte // gzipped SealedBatch, immutable across retries
	key   string // Idempotency-Key
	items int
	bytes int // encoded bytes of its items, released from the queue when done
}

func newShipper(p *platform, maxBytes int, counts *counters) *shipper {
	ctx, cancel := context.WithCancel(context.Background())
	return &shipper{
		p: p, url: p.captureURL, log: p.log, counts: counts, maxBytes: maxBytes,
		wake:   make(chan struct{}, 1),
		stop:   make(chan context.Context, 1),
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
		gz:     gzip.NewWriter(io.Discard),
	}
}

// enqueue queues an encoded Capture item without blocking. An item over 1 MiB,
// one that does not fit the queue and any after close are dropped and counted.
func (s *shipper) enqueue(item []byte, records int) {
	if len(item) > maxItemBytes {
		s.counts.oversize.Add(1)
		s.log.Debug("ember: capture item over 1 MiB; dropped", "bytes", len(item))
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.counts.unsent.Add(1)
		return
	}
	if s.bytes+len(item) > s.maxBytes {
		s.mu.Unlock()
		s.counts.full.Add(1)
		s.log.Debug("ember: capture queue full; dropped")
		return
	}
	s.items = append(s.items, queuedItem{raw: item, records: records})
	s.bytes += len(item)
	s.waiting += len(item)
	s.records += records
	n := len(s.items)
	if n == 1 {
		s.since = time.Now()
	}
	// Wake the shipper only when the batch timer starts or a size limit is reached.
	wake := n == 1 || n == batchItems || s.waiting >= batchBytes && s.waiting-len(item) < batchBytes ||
		s.records >= batchRecords && s.records-records < batchRecords
	s.mu.Unlock()
	if wake {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// close sends what is queued once more, bounded by ctx, and stops the
// shipper. It returns ctx's error if ctx expired first.
func (s *shipper) close(ctx context.Context) error {
	s.stop <- ctx
	stop := context.AfterFunc(ctx, s.cancel)
	<-s.done
	stop()
	s.cancel()
	return s.err
}

// outcome is what sending a batch led to.
type outcome int

const (
	finished   outcome = iota // accepted, or refused and dropped
	retryLater                // unreachable or busy: back off and resend
	reregister                // the instance was refused: resend once registered again
)

func (s *shipper) run() {
	defer close(s.done)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	var (
		retry   <-chan time.Time // non-nil while backing off
		backoff time.Duration
	)
	for {
		var (
			cut   <-chan time.Time // non-nil while waiting for the batch delay
			ready <-chan struct{}  // non-nil while waiting for the instance to register
		)
		if s.batch == nil {
			if wait := s.due(); wait <= 0 {
				s.cut()
			} else if wait < time.Hour {
				timer.Reset(wait)
				cut = timer.C
			}
		}
		if s.batch != nil && retry == nil {
			inst, r := s.p.instance()
			if inst != nil {
				switch o, after := s.send(s.ctx, inst); o {
				case finished:
					backoff = 0
				case retryLater:
					backoff = min(max(2*backoff, backoffMin), backoffMax)
					timer.Reset(max(rand.N(backoff), after)) // full jitter
					retry = timer.C
				}
				continue
			}
			ready = r
		}
		select {
		case <-s.wake:
		case <-cut:
		case <-retry:
			retry = nil
		case <-ready:
		case ctx := <-s.stop:
			timer.Stop()
			s.err = s.final(ctx)
			return
		}
	}
}

// due returns how long until a batch is due: at most 0 when one is, an hour
// when nothing is queued.
func (s *shipper) due() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case len(s.items) == 0:
		return time.Hour
	case len(s.items) >= batchItems || s.waiting >= batchBytes || s.records >= batchRecords:
		return 0
	}
	return time.Until(s.since.Add(batchDelay))
}

// cut makes the oldest queued items the batch in flight under a new
// Idempotency-Key. It reports whether any item was queued.
func (s *shipper) cut() bool {
	s.mu.Lock()
	n, size, records := 0, 0, 0
	for _, item := range s.items[:min(len(s.items), batchItems)] {
		if size+len(item.raw) > batchBytes || records+item.records > batchRecords {
			break
		}
		n, size, records = n+1, size+len(item.raw), records+item.records
	}
	items := s.items[:n:n]
	s.items = s.items[n:]
	s.waiting -= size
	s.records -= records
	s.mu.Unlock()
	if n == 0 {
		return false
	}
	// A one-byte tag and at most three length bytes per item (1 MiB).
	raw := make([]byte, 0, size+4*n)
	for _, item := range items {
		raw = protowire.AppendTag(raw, batchItemsField, protowire.BytesType)
		raw = protowire.AppendBytes(raw, item.raw)
		clear(item.raw)
	}
	clear(items)
	s.batch = &batch{raw: raw, key: newRequestID(), items: n, bytes: size}
	return true
}

// finish releases the batch in flight from the queue.
func (s *shipper) finish() {
	clear(s.batch.raw)
	s.mu.Lock()
	s.bytes -= s.batch.bytes
	s.mu.Unlock()
	s.batch = nil
}

// send posts the batch in flight signed by the instance inst. After a
// retryLater outcome, after is the delay the platform asked for (Retry-After),
// 0 when none. A refused instance is dropped, so the client registers again
// before the resend.
func (s *shipper) send(ctx context.Context, inst *instanceKey) (o outcome, after time.Duration) {
	b := s.batch
	if b.raw != nil {
		var body bytes.Buffer
		body.Grow(len(b.raw))
		s.gz.Reset(&body)
		if err := inst.producer.seal(b.raw, s.gz); err != nil || s.gz.Close() != nil {
			if err == errRuntimeTrap {
				// A trapped guest may have partially changed its allocator or producer.
				s.p.drop(inst)
			}
			s.counts.errors.Add(1)
			s.counts.unsent.Add(uint64(b.items))
			s.log.Error("ember: could not seal capture batch; dropped", "items", b.items)
			s.finish()
			return finished, 0
		}
		clear(b.raw)
		b.raw = nil
		b.body = body.Bytes()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(b.body))
	if err != nil {
		s.counts.errors.Add(1)
		s.log.Error("ember: capture request", "err", err)
		return retryLater, 0
	}
	req.Header.Set("Content-Type", mediaProtobuf)
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Idempotency-Key", b.key)
	resp, err := s.p.do(req, b.body, inst)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			s.counts.errors.Add(1)
			s.log.Warn("ember: capture delivery failed; retrying", "items", b.items, "err", err)
		}
		return retryLater, 0
	}
	// Error bodies may echo captured data: never log them.
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()
	switch c := resp.StatusCode; {
	case c >= 200 && c < 300:
		s.counts.sent.Add(uint64(b.items))
		s.log.Debug("ember: capture sent", "items", b.items, "bytes", len(b.body))
	case c == http.StatusUnauthorized:
		s.counts.errors.Add(1)
		s.log.Warn("ember: platform refused the instance; resending after registering again", "items", b.items,
			"instance", inst.id)
		s.p.drop(inst)
		return reregister, 0
	case c == http.StatusTooManyRequests || c >= 500:
		s.counts.errors.Add(1)
		after := retryAfter(resp.Header.Get("Retry-After"), s.p.now())
		s.log.Warn("ember: platform busy; retrying", "items", b.items, "status", c, "retry_after", after)
		return retryLater, after
	case c >= 400:
		// Malformed or refused: resending cannot succeed.
		s.counts.refused.Add(uint64(b.items))
		s.log.Error("ember: platform refused a capture batch; dropped", "items", b.items, "status", c)
	default:
		s.counts.errors.Add(1)
		s.log.Warn("ember: unexpected capture answer; retrying", "items", b.items, "status", c)
		return retryLater, 0
	}
	s.finish()
	return finished, 0
}

// retryAfter reads a Retry-After value, seconds or an HTTP date relative to
// the platform's clock now; 0 when there is none.
func retryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseUint(v, 10, 32); err == nil {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

// final sends the batch in flight and then every queued item once, bounded by
// ctx, and drops (counting) what could not be sent, also when the instance is
// not registered.
func (s *shipper) final(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	for ctx.Err() == nil && (s.batch != nil || s.cut()) {
		inst, _ := s.p.instance()
		if inst == nil {
			break
		}
		if o, _ := s.send(ctx, inst); o != finished {
			break
		}
	}
	s.mu.Lock()
	items := s.items
	s.items, s.waiting, s.records = nil, 0, 0
	s.mu.Unlock()
	n := len(items)
	for _, item := range items {
		clear(item.raw)
	}
	if s.batch != nil {
		n += s.batch.items
		s.finish()
	}
	if n == 0 {
		return nil
	}
	s.counts.unsent.Add(uint64(n))
	s.log.Warn("ember: platform unreachable or instance not registered on close; dropped", "items", n)
	return ctx.Err()
}
