package ember

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"

	"github.com/cloudproud/ember.go/emberpb"
)

// Middleware owns a new state for each invocation, even on a reused context.
type requestState struct {
	principal atomic.Pointer[string]
	actor     atomic.Pointer[string]
	access    *access // nil when none is collected

	mu          sync.Mutex
	fingerprint []*emberpb.KeyValue // sorted by key
}

type requestStateKey struct{}

// SetPrincipal records the principal (user id, service account) the
// service authenticated for the request whose context is ctx. The request's
// event carries it, and reports carry its keyed hash (ADR 0020), so findings of
// one principal can be correlated. Call it from
// authentication middleware or handlers that Middleware wraps; the last call
// wins. Without it, the id SetPerson got is the principal. Outside such a request
// it does nothing.
func SetPrincipal(ctx context.Context, principal string) {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		s.principal.Store(&principal)
	}
}

// SetActor records the value of the service's actor key for the request
// whose context is ctx, such as a token claim the service read while
// authenticating. It replaces what Config.Actor reads for the request. The
// request's event carries the raw value; the platform keeps only its keyed
// hash. Call it from authentication middleware or handlers that Middleware
// wraps; the last call wins. Outside such a request it does nothing.
func SetActor(ctx context.Context, actor string) {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		s.actor.Store(&actor)
	}
}

// Bounds of Event.fingerprint (docs/contract.md, "Client fingerprint").
const (
	maxFingerprint      = 32
	maxFingerprintKey   = 64
	maxFingerprintValue = 1024
)

// SetFingerprint records something the client's software shows of itself, such
// as the version of your app, for the request whose context is ctx. The
// platform groups requests by each pair separately, to find one client behind
// many addresses. It receives the key as it is and the value as a keyed hash
// and in the sealed evidence. A key is 1-64 of [a-z0-9._-] and not "caller", a
// value 1-1024 bytes; other pairs are dropped. The last value of a key wins,
// also over the tls.ja4 the SDK sets; of more than 32 pairs those with the
// lowest keys are kept. Never pass what identifies a person. Call it from
// handlers or middleware that Middleware wraps; outside such a request it does
// nothing.
func SetFingerprint(ctx context.Context, key, value string) {
	if s, ok := ctx.Value(requestStateKey{}).(*requestState); ok {
		s.setFingerprint(key, value)
	}
}

func (s *requestState) setFingerprint(key, value string) {
	if !validFingerprintKey(key) || value == "" || len(value) > maxFingerprintValue {
		return
	}
	if value = validUTF8(value); len(value) > maxFingerprintValue {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, found := slices.BinarySearchFunc(s.fingerprint, key, func(kv *emberpb.KeyValue, key string) int {
		return strings.Compare(kv.Key, key)
	})
	if found {
		s.fingerprint[i].Value = value
		return
	}
	if i == maxFingerprint {
		return
	}
	if len(s.fingerprint) == maxFingerprint {
		s.fingerprint = s.fingerprint[:maxFingerprint-1]
	}
	s.fingerprint = slices.Insert(s.fingerprint, i, &emberpb.KeyValue{Key: key, Value: value})
}

// takeFingerprint returns the pairs; a later call of SetFingerprint cannot
// change them.
func (s *requestState) takeFingerprint() []*emberpb.KeyValue {
	s.mu.Lock()
	defer s.mu.Unlock()
	pairs := s.fingerprint
	s.fingerprint = nil
	return pairs
}

func validFingerprintKey(key string) bool {
	if key == "" || len(key) > maxFingerprintKey || key == "caller" {
		return false
	}
	for _, c := range []byte(key) {
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// maxActorBytes caps Event.actor; a longer value is cut at a UTF-8 boundary.
const maxActorBytes = 256

// Actor names the actor key of a service (Config.Actor): what each
// request's event carries as its actor, so that the platform can tie together
// the requests of one actor by its keyed hash. The zero Actor reads none.
type Actor struct {
	kind actorKind
	name string                     // the header or cookie
	fn   func(*http.Request) string // actorFunc
}

type actorKind uint8

const (
	actorNone actorKind = iota
	actorClientAddress
	actorHeader
	actorCookie
	actorFunc
)

// ActorClientAddress makes the request's client address (see
// Config.TrustedProxies) the actor.
func ActorClientAddress() Actor { return Actor{kind: actorClientAddress} }

// ActorHeader makes the first value of the request header name the actor.
// Authorization and Cookie headers are read raw: their length masking applies
// to the header part only.
func ActorHeader(name string) Actor {
	return Actor{kind: actorHeader, name: http.CanonicalHeaderKey(name)}
}

// ActorCookie makes the value of the request cookie name the actor.
func ActorCookie(name string) Actor { return Actor{kind: actorCookie, name: name} }

// ActorFunc makes what fn returns the actor ("" for none). Middleware calls it
// in the request goroutine after the handler returns, unless the handler
// called SetActor, with the request the handler got (r.PathValue works for
// routes of an http.ServeMux); fn must not read the body and should not block.
func ActorFunc(fn func(r *http.Request) string) Actor { return Actor{kind: actorFunc, fn: fn} }

// valid reports whether a names what it reads.
func (a Actor) valid() bool {
	switch a.kind {
	case actorHeader, actorCookie:
		return a.name != ""
	case actorFunc:
		return a.fn != nil
	}
	return true
}

// received returns the actor a reads from r as received, whose client address
// is client; "" for ActorFunc, which reads after the handler.
func (a Actor) received(r *http.Request, client string) string {
	switch a.kind {
	case actorClientAddress:
		return client
	case actorHeader:
		if vs := r.Header[a.name]; len(vs) > 0 {
			return vs[0]
		}
	case actorCookie:
		if c, err := r.Cookie(a.name); err == nil {
			return c.Value
		}
	}
	return ""
}

// capActor returns s as valid UTF-8 of at most maxActorBytes, cut at a rune
// boundary.
func capActor(s string) string {
	s = validUTF8(s)
	if len(s) <= maxActorBytes {
		return s
	}
	n := maxActorBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// clientAddress returns the address of the client that sent r, in canonical
// form, or "" when r's peer address cannot be parsed, and whether the peer is a
// trusted proxy. Forwarding headers are set by whoever sends them, so they count
// only when the peer is a trusted proxy: then the hops of RFC 7239 Forwarded
// (else X-Forwarded-For) are walked from the nearest one back, and the first
// address outside the trusted networks is the client. A hop that is not an
// address (`unknown`, an obfuscated identifier) ends the walk at the last
// address read.
func clientAddress(r *http.Request, trusted []netip.Prefix) (address string, proxied bool) {
	client, ok := parseAddr(r.RemoteAddr)
	if !ok {
		return "", false
	}
	if proxied = isTrusted(client, trusted); proxied {
		hops := forwardedFor(r.Header)
		for i := len(hops) - 1; i >= 0; i-- {
			a, ok := parseAddr(hops[i])
			if !ok {
				break
			}
			client = a
			if !isTrusted(a, trusted) {
				break
			}
		}
	}
	return client.String(), proxied
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedFor returns the client-side hops of the forwarding headers, oldest
// first: the `for` parameters of RFC 7239 Forwarded when present, else the
// entries of X-Forwarded-For. A Forwarded element without `for` yields "".
func forwardedFor(h http.Header) []string {
	var hops []string
	if fwd := h.Values("Forwarded"); len(fwd) > 0 {
		for _, line := range fwd {
			for elem := range strings.SplitSeq(line, ",") {
				hop := ""
				for pair := range strings.SplitSeq(elem, ";") {
					name, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
					if strings.EqualFold(name, "for") {
						hop = value
					}
				}
				hops = append(hops, hop)
			}
		}
		return hops
	}
	for _, line := range h.Values("X-Forwarded-For") {
		for hop := range strings.SplitSeq(line, ",") {
			hops = append(hops, hop)
		}
	}
	return hops
}

// parseAddr reads an IP address with an optional port, as peers and
// forwarding headers write it: `192.0.2.1`, `192.0.2.1:80`, `2001:db8::1`,
// `[2001:db8::1]:80`, optionally quoted. IPv4-mapped IPv6 addresses become
// IPv4, and zones are dropped.
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, perr := netip.ParseAddrPort(s)
		if perr != nil {
			host, ok := strings.CutPrefix(s, "[")
			if host, ok = strings.CutSuffix(host, "]"); !ok {
				return netip.Addr{}, false
			}
			if a, err = netip.ParseAddr(host); err != nil {
				return netip.Addr{}, false
			}
		} else {
			a = ap.Addr()
		}
	}
	return a.Unmap().WithZone(""), true
}
