package ember

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/cloudproud/ember.go/emberpb"
)

// httpSource is the activity source (ADR 0002) of the events Middleware captures.
const httpSource = "http"

// Middleware captures every request passing through next as an Event, records
// it and queues it for the platform. It never blocks, alters or fails the
// request, apart from propagating the request id: X-Request-Id is taken from
// the request (or generated) and set on both the request seen by next and the
// response.
//
// The route is taken from r.Pattern after next returns, so next should be (or
// directly reach) an http.ServeMux. The request maps onto the event as
// docs/contract.md, "HTTP mapping", specifies, with the values of Authorization
// and Cookie headers replaced by their length. Wrap Middleware in the server
// span (otelhttp or your own tracing middleware): the event carries that span's
// trace and span ids, which join it to the span TraceClient exports, and the
// span gets the matched route as http.route, which the server span's creator
// cannot know and the platform needs to analyze the trace. Handlers
// call SetPrincipal with the principal they authenticated, SetActor with
// the actor when Config.Actor cannot read it from the request, SetPerson
// with the signed-in person's record, and SetFingerprint with what else they know
// of the client's software. The order of the request's headers is not sent:
// net/http does not tell it.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		headers := headerPairs(r)
		query := parseQuery(r.URL.RawQuery)
		traceID, spanID, parentSpanID, sampled := traceContext(r)
		client, proxied := clientAddress(r, c.cfg.TrustedProxies)
		actor := c.cfg.Actor.received(r, client)

		state := &requestState{}
		if c.ignored != nil {
			state.access = &access{ignored: c.ignored}
		}
		if digest := c.receivedJA4(r, proxied); digest != "" {
			state.setFingerprint("tls.ja4", digest)
		}
		r2 := r.WithContext(context.WithValue(r.Context(), requestStateKey{}, state))
		id := r.Header.Get("X-Request-Id")
		if id == "" {
			id = newRequestID()
			r2.Header = r.Header.Clone()
			r2.Header.Set("X-Request-Id", id)
		}
		w.Header().Set("X-Request-Id", id)

		var body *bodyCapture
		if r.Body != nil && r.Body != http.NoBody {
			body = captureBody(r.Body, c.cfg.MaxBodyBytes, r.ContentLength)
			r2.Body = body
		}

		rec := &responseRecorder{ResponseWriter: w}
		var rw http.ResponseWriter = rec
		if _, ok := w.(http.Flusher); ok {
			rw = flushRecorder{rec}
		}
		returned := false
		// Deferred, so a panicking handler's request is captured too; the panic continues.
		defer func() {
			duration := time.Since(start)
			status := rec.status
			if status == 0 {
				status = http.StatusOK
				if !returned {
					status = http.StatusInternalServerError
				}
			}
			route := routeFromPattern(r2.Pattern)
			template := strings.TrimSuffix(route, "{$}")
			if route == "" {
				// An absolute or authority-form target can have no path, which means "/".
				template = cmp.Or(validUTF8(r.URL.Path), "/")
			} else {
				trace.SpanFromContext(r.Context()).SetAttributes(attribute.String("http.route", template))
			}
			// Not inside parts: Go 1.25.0 and 1.26.0 build it there in memory that all
			// requests share, so that one could get the status of another.
			response := []*emberpb.KeyValue{
				{Key: "status", Value: strconv.Itoa(status)},
				{Key: "size", Value: strconv.FormatInt(rec.size, 10)},
			}
			parts := [...]emberpb.Part{
				{Name: "path", Encoding: emberpb.Encoding_ENCODING_PAIRS, Pairs: pathParams(route, r2)},
				{Name: "query", Encoding: emberpb.Encoding_ENCODING_PAIRS, Pairs: query},
				{Name: "header", SourceWide: true, Encoding: emberpb.Encoding_ENCODING_PAIRS, Pairs: headers},
				{Name: "body", Encoding: bodyEncoding(r.Header.Get("Content-Type"))},
				{Name: "response", Origin: emberpb.Origin_ORIGIN_SERVICE, Encoding: emberpb.Encoding_ENCODING_PAIRS, Pairs: response},
			}
			if body != nil {
				limit := c.cfg.MaxBodyBytes
				size := max(body.size(), r.ContentLength)
				parts[3].Size = uint64(size)
				parts[3].Truncated = size > int64(limit)
				parts[3].Data = body.prefix[:min(len(body.prefix), limit)]
			}
			var principal string
			if p := state.principal.Load(); p != nil {
				principal = validUTF8(*p)
			}
			var did *emberpb.Access
			if a := state.access; a != nil {
				if principal == "" {
					principal = a.signedIn()
				}
				did = a.take(route != "")
			}
			if a := state.actor.Load(); a != nil {
				actor = *a
			} else if c.cfg.Actor.fn != nil {
				actor = c.cfg.Actor.fn(r2)
			}
			c.capture(&emberpb.Event{
				Id:           validUTF8(id),
				Ts:           start.UnixMilli(),
				TraceId:      traceID,
				SpanId:       spanID,
				ParentSpanId: parentSpanID,
				TraceSampled: sampled,
				Source:       httpSource,
				Operation: []*emberpb.KeyValue{
					{Key: "method", Value: strings.ToUpper(validUTF8(r.Method))},
					{Key: "route", Value: template},
				},
				// The service had no handler: the method is not allowed, or no route matched.
				Unmatched:     status == http.StatusMethodNotAllowed || (status == http.StatusNotFound && route == ""),
				Parts:         []*emberpb.Part{&parts[0], &parts[1], &parts[2], &parts[3], &parts[4]},
				ClientAddress: client,
				Principal:     principal,
				Actor:         capActor(actor),
				Fingerprint:   state.takeFingerprint(),
				DurationUs:    uint64(duration.Microseconds()),
				Access:        did,
			})
		}()
		next.ServeHTTP(rw, r2)
		returned = true
	})
}

// pathParams returns the values of the wildcards of route ("/files/{dir}/{rest...}")
// as bound to r, in route order. "{$}" binds nothing.
func pathParams(route string, r *http.Request) []*emberpb.KeyValue {
	var out []*emberpb.KeyValue
	for seg := range strings.SplitSeq(route, "/") {
		name, ok := strings.CutPrefix(seg, "{")
		if !ok || !strings.HasSuffix(name, "}") {
			continue
		}
		name = strings.TrimSuffix(strings.TrimSuffix(name, "}"), "...")
		if name == "$" {
			continue
		}
		out = append(out, &emberpb.KeyValue{Key: name, Value: validUTF8(r.PathValue(name))})
	}
	return out
}

// bodyEncoding chooses how detect decodes a body with this Content-Type.
func bodyEncoding(contentType string) emberpb.Encoding {
	media, _, _ := strings.Cut(contentType, ";")
	media = strings.ToLower(strings.TrimSpace(media))
	switch {
	case strings.Contains(media, "json"):
		return emberpb.Encoding_ENCODING_JSON
	case media == "application/x-www-form-urlencoded":
		return emberpb.Encoding_ENCODING_FORM
	case strings.HasPrefix(media, "multipart/"):
		return emberpb.Encoding_ENCODING_MULTIPART
	}
	return emberpb.Encoding_ENCODING_UNSPECIFIED
}

// traceContext returns the request's trace: the active OpenTelemetry span when
// tracing instrumentation wraps Middleware (that span is this request's), else
// the trace of a valid W3C traceparent header, whose span is the caller's.
func traceContext(r *http.Request) (traceID, spanID, parentSpanID string, sampled bool) {
	if sc := trace.SpanContextFromContext(r.Context()); sc.IsValid() && !sc.IsRemote() {
		return sc.TraceID().String(), sc.SpanID().String(), "", sc.IsSampled()
	}
	traceID, parentSpanID, sampled = traceParent(r.Header.Get("Traceparent"))
	return traceID, "", parentSpanID, sampled
}

// traceParent returns the trace id, the parent id and the sampled flag of a W3C
// traceparent header ("00-<32 hex trace id>-<16 hex parent id>-<2 hex flags>"),
// or "" when the header is absent or invalid.
func traceParent(traceparent string) (traceID, parentID string, sampled bool) {
	f := strings.Split(strings.TrimSpace(traceparent), "-")
	if len(f) < 4 || len(f[0]) != 2 || f[0] == "ff" || len(f[1]) != 32 || len(f[2]) != 16 || len(f[3]) != 2 {
		return "", "", false
	}
	if f[0] == "00" && len(f) != 4 {
		return "", "", false
	}
	for _, x := range f[:4] {
		if strings.Trim(x, "0123456789abcdef") != "" {
			return "", "", false
		}
	}
	if strings.Trim(f[1], "0") == "" || strings.Trim(f[2], "0") == "" {
		return "", "", false
	}
	flags, _ := strconv.ParseUint(f[3], 16, 8)
	return f[1], f[2], flags&1 != 0
}

// validUTF8 replaces each byte of s that is not part of a valid UTF-8 sequence
// with U+FFFD (as encoding/json does): protobuf strings must be valid UTF-8,
// while paths, query pairs and headers may carry arbitrary bytes.
func validUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		b.WriteRune(r) // invalid bytes decode as utf8.RuneError, one per byte
	}
	return b.String()
}

// bodyCapture replays a prefix read before the handler runs, then streams the
// rest of the original body while counting it.
type bodyCapture struct {
	prefix    []byte // up to max+1 bytes, read eagerly
	replay    bytes.Reader
	orig      io.ReadCloser
	remainder int64 // bytes the handler read past prefix
	eof       bool  // prefix already hit EOF (or an error): nothing left to stream
}

func captureBody(orig io.ReadCloser, maxBytes int, contentLength int64) *bodyCapture {
	limit := maxBytes + 1
	capHint := limit
	if contentLength >= 0 && contentLength < int64(limit) {
		capHint = int(contentLength) + 1 // +1 so the EOF read needs no growth
	}
	buf := make([]byte, 0, capHint)
	var err error
	for len(buf) < limit && err == nil {
		if len(buf) == cap(buf) {
			buf = slices.Grow(buf, min(limit-len(buf), max(len(buf), 512)))
		}
		var n int
		n, err = orig.Read(buf[len(buf):min(cap(buf), limit)])
		buf = buf[:len(buf)+n]
	}
	b := &bodyCapture{prefix: buf, orig: orig, eof: err != nil}
	b.replay.Reset(buf)
	return b
}

func (b *bodyCapture) Read(p []byte) (int, error) {
	if b.replay.Len() > 0 {
		return b.replay.Read(p)
	}
	if b.eof {
		// The original body already returned EOF or an error; a fresh read
		// reports the same condition (net/http bodies are sticky).
		return b.orig.Read(p)
	}
	n, err := b.orig.Read(p)
	b.remainder += int64(n)
	return n, err
}

func (b *bodyCapture) Close() error { return b.orig.Close() }

func (b *bodyCapture) size() int64 { return int64(len(b.prefix)) + b.remainder }

// responseRecorder records the status and the number of body bytes written.
type responseRecorder struct {
	http.ResponseWriter
	status int
	size   int64
}

func (w *responseRecorder) WriteHeader(code int) {
	// Informational responses (except 101) are not final.
	if w.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseRecorder) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.size += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (w *responseRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// flushRecorder is used only when the underlying writer is an http.Flusher.
type flushRecorder struct{ *responseRecorder }

func (w flushRecorder) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	w.ResponseWriter.(http.Flusher).Flush()
}

// routeFromPattern turns a ServeMux pattern "[METHOD ][HOST]/PATH" into its
// path part. An empty pattern (no match) yields "".
func routeFromPattern(p string) string {
	if i := strings.IndexAny(p, " \t"); i >= 0 {
		p = strings.TrimLeft(p[i:], " \t")
	}
	i := strings.IndexByte(p, '/')
	if i < 0 {
		return ""
	}
	return p[i:]
}

// parseQuery decodes a raw query in order, with url.ParseQuery's per-pair
// semantics (split on '&', key/value on the first '=', '+' is a space), except
// that pairs url.ParseQuery would reject are kept rather than dropped: a ';' is
// literal and a pair with invalid %-escapes keeps its raw text.
func parseQuery(raw string) []*emberpb.KeyValue {
	if raw == "" {
		return nil
	}
	n := strings.Count(raw, "&") + 1
	slab := make([]emberpb.KeyValue, n)
	out := make([]*emberpb.KeyValue, 0, n)
	for raw != "" {
		var pair string
		pair, raw, _ = strings.Cut(raw, "&")
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		kv := &slab[len(out)]
		kv.Key, kv.Value = validUTF8(queryUnescape(k)), validUTF8(queryUnescape(v))
		out = append(out, kv)
	}
	return out
}

func queryUnescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	if u, err := url.QueryUnescape(s); err == nil {
		return u
	}
	return s
}

// headerPairs returns the request headers as lowercased (name, value) pairs,
// one per value, sorted by name with values in received order. The Host
// header, which net/http moves to r.Host, is included as "host". The value of
// every authorization and cookie pair is its byte length as received, in
// decimal (docs/contract.md, "HTTP mapping"): credentials are never captured.
func headerPairs(r *http.Request) []*emberpb.KeyValue {
	n := 1
	for _, vs := range r.Header {
		n += len(vs)
	}
	slab := make([]emberpb.KeyValue, n)
	out := make([]*emberpb.KeyValue, 0, n)
	add := func(k, v string) {
		kv := &slab[len(out)]
		kv.Key, kv.Value = validUTF8(k), validUTF8(v)
		out = append(out, kv)
	}
	if r.Host != "" {
		add("host", r.Host)
	}
	for k, vs := range r.Header {
		lk := strings.ToLower(k)
		masked := lk == "authorization" || lk == "cookie"
		for _, v := range vs {
			if masked {
				v = strconv.Itoa(len(v))
			}
			add(lk, v)
		}
	}
	slices.SortStableFunc(out, func(a, b *emberpb.KeyValue) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// newRequestID returns a random UUIDv4 in canonical hex form.
func newRequestID() string {
	var u [16]byte
	rand.Read(u[:])
	u[6] = u[6]&0x0f | 0x40
	u[8] = u[8]&0x3f | 0x80
	var s [36]byte
	hex.Encode(s[0:8], u[0:4])
	s[8] = '-'
	hex.Encode(s[9:13], u[4:6])
	s[13] = '-'
	hex.Encode(s[14:18], u[6:8])
	s[18] = '-'
	hex.Encode(s[19:23], u[8:10])
	s[23] = '-'
	hex.Encode(s[24:], u[10:])
	return string(s[:])
}
