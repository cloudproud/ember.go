// Package ember captures HTTP requests and OpenTelemetry spans. A background
// shipper uses edge-core to remove secret fields and the values Config.Redact
// names, extract observations, redact spans and encrypt the remaining records
// before sending them to Ember (ADR 0020). No agent is required. The client
// never blocks, alters or fails requests: captured items wait in one bounded
// queue per client. A full queue drops new items and counts them. With the
// platform (Config.Key)
// the client enrolls as an instance with the key's enrollment credential and
// signs every request with an instance key it generates in memory (ADR 0010).
//
// With the database driver wrapped (WrapConnector, WrapDriver) and the signed-in
// person named (SetPerson), a request's event also says which records it read
// and changed, as names, forms and keyed hashes (Config.Access).
package ember

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

const (
	defaultMaxBodyBytes = 64 << 10
	defaultQueueBytes   = 8 << 20
)

// Event is one captured unit of activity (see proto/ember/v1/event.proto).
type Event = emberpb.Event

// Config configures a Client. Zero values select defaults.
type Config struct {
	// Runtime selects the local sealing implementation. The default uses
	// embedded WebAssembly via wazero and needs no native libraries.
	Runtime Runtime
	// Service is the name of the service node the instance registers for
	// (ADR 0021). Required with Key.
	Service string
	// Key is the connection key (ADR 0010; docs/contract.md, "Connection
	// key"; see ParseKey and ReadKeyFile) of the platform's edge API. In the
	// background the client registers as an instance (ADR 0009) with the key's
	// enrollment credential, InstanceName and InstanceParams, and sends
	// sealed batches to it (POST /v1/capture). HTTPS is required except for
	// loopback IPs or isolated tests with EMBER_ALLOW_INSECURE_HTTP=1. Items
	// wait in the queue until the instance is registered. Every request after
	// the registration is signed with an instance key the client generates in
	// memory for each registration and never stores; its clock follows the
	// Date of the platform's answers. An instance the platform refuses
	// registers again with a new instance key and becomes a new instance.
	// Platform failures are logged and counted, never returned. The enrollment
	// key, tokens, instance keys and tenant hash key stay in memory and are never
	// logged. Without Key the client forwards nothing; it only records (see
	// Recorder).
	Key Key
	// APIURL, if set, replaces the Key's platform URL for the registration
	// and every edge request, such as https://edge.example.com; the
	// credential and the rest of the Key stay the same. It follows the rules
	// of the Key's URL: http or https with a host, no user information, query
	// or fragment, and HTTPS outside loopback unless
	// EMBER_ALLOW_INSECURE_HTTP=1. When it is empty after trimming, New reads
	// the environment variable EMBER_API_URL; when that is empty too, the
	// Key's URL applies. Ignored without Key.
	APIURL string
	// Redact names the values removed before anything is hashed, sealed or
	// sent (docs/contract.md, "Redaction"), separated by commas or whitespace,
	// such as "query.*, !query.limit, header.referer, body.**.email"; the last
	// matching rule wins and ! keeps what it matches. Fields with a secret
	// name, such as passwords and tokens, and secrets named inside URLs, JSON
	// strings and SQL are removed without a rule. When it is empty after
	// trimming, New reads the environment variable EMBER_REDACT. The
	// background worker checks the rules once the instance registers: invalid
	// ones are logged and the client sends nothing. Ignored without Key.
	Redact string
	// IdentityKey, if set, is the operator's secret of 32-1024 bytes, without
	// surrounding whitespace, that replaces principals, client addresses and
	// actors by their HMAC-SHA256 before anything is hashed, sealed or sent.
	// Ember never receives it. A new key makes every identity new. When it is
	// empty after trimming, New reads the environment variable
	// EMBER_IDENTITY_KEY or the file EMBER_IDENTITY_KEY_FILE names; setting
	// both is an error. The bytes are copied. Ignored without Key.
	IdentityKey IdentityKey
	// InstanceName is what operators call this instance on the platform
	// (ADR 0009): 1-256 bytes of UTF-8 without control characters. It is a
	// label, not an identity, and need not be unique; the platform assigns
	// the instance id (see Client.InstanceID). Defaults to the hostname
	// ("unknown" when it is unavailable).
	InstanceName string
	// InstanceParams describe this instance to the platform as claims
	// (ADR 0009; docs/contract.md, "Edge API"): keys 1-64 of [a-z0-9_.-],
	// values 1-256 bytes of UTF-8 without control characters, at most 32
	// together with the well-known keys the SDK fills. The SDK fills host,
	// ip (the local address of the route to the platform, at registration),
	// pid, started_at, sdk and sdk_version unless set here, and commit (40 or
	// 64 lowercase hex digits, the Git object name of the build) from the
	// main module's vcs.revision when the build information has one;
	// deployment (the build, such as a version tag) only when set here. Set or
	// override any of them, such as ip with a pod address, and add your own
	// (region, cluster, pod, node). Well-known keys must have the format the
	// contract gives. Parameters are stored raw on the platform: they must
	// carry neither secrets nor client data. The map is copied.
	InstanceParams map[string]string
	// TrustedProxies lists the networks of the reverse proxies and load
	// balancers in front of the service. When a request comes from one of
	// them, its client address is taken from the forwarding headers (RFC 7239
	// Forwarded, else X-Forwarded-For): the hops are walked from the nearest
	// back to the first address outside these networks. Requests from other
	// peers keep the peer's address, because clients write forwarding headers
	// themselves.
	TrustedProxies []netip.Prefix
	// JA4Header, if set, names the request header in which the proxy in front
	// of the service gives the JA4 digest of the client's TLS handshake, such as
	// "Client-JA4". The event carries it as tls.ja4 when the peer is one of
	// TrustedProxies. The proxy must overwrite what a client sends under that
	// name. When clients reach the service itself over TLS, use FingerprintTLS.
	JA4Header string
	// Actor names the service's actor key: ActorClientAddress,
	// ActorHeader, ActorCookie or ActorFunc. Each request's event carries its
	// raw value (at most 256 bytes) as Event.actor, and the platform keeps only
	// its keyed hash, which ties the requests of one actor together. SetActor
	// replaces it for a request. The zero Actor reads none.
	Actor Actor
	// Access turns off observing who may do what: which records the database
	// gave and changed for a request (WrapConnector, WrapDriver,
	// RecordStatement), for whom (SetPerson) and what the service said of it
	// (Claim). It is on by default and needs SetPerson. The client's background
	// worker turns it into names, forms and keyed hashes; no value of a record or
	// a parameter leaves the host. Redact hides columns as access.TABLE.COLUMN
	// and access.who.COLUMN. AccessOff and EMBER_ACCESS=0 each turn it off.
	Access Access
	// FrameworkTables names tables a framework keeps for itself, such as those
	// of sessions, caches and queues: statements about them are not observed.
	// Names are compared without case, with or without the schema. When it is
	// nil, New reads the environment variable EMBER_FRAMEWORK_TABLES, separated
	// by commas or whitespace; when that is empty too, session and sessions
	// apply. An empty list observes every table.
	FrameworkTables []string
	// MaxBodyBytes is the capture limit of request bodies; defaults to 64 KiB.
	MaxBodyBytes int
	// QueueBytes bounds the encoded items waiting to be forwarded, including
	// the batch being sent or retried; defaults to 8 MiB. Enqueueing never
	// blocks: an item that does not fit is dropped and counted.
	QueueBytes int
	// Recorder, if set, receives every captured Event, length-delimited
	// (protodelim), in the request goroutine, platform or not. Events carry
	// request bodies and the database's rows (Config.Access) and are not
	// redacted; keep the file private.
	Recorder io.Writer
	// Logger receives the client's logs: registration refusals, an
	// unreachable platform and other edge failures, which never fail the
	// service (ADR 0003). Nothing on the request path logs at Info or above.
	// Defaults to slog.Default().
	Logger *slog.Logger
}

// Client captures events and forwards them and span exports to the platform.
type Client struct {
	cfg      Config
	log      *slog.Logger
	platform *platform // nil without Key
	shipper  *shipper  // nil without Key
	sql      sqlParser
	ignored  map[string]bool // Config.FrameworkTables; nil when access is not observed
	stop     context.CancelFunc
	counts   counters
	recMu    sync.Mutex

	closeOnce sync.Once
	closeErr  error
}

// counters are the cumulative counts Stats reports.
type counters struct {
	events, traces, sent, full, oversize, refused, unsent, errors atomic.Uint64
}

// Stats are cumulative client counters. Every queued item ends up in exactly one
// of Sent, Refused and Unsent; Full and Oversize items were never queued.
type Stats struct {
	Events   uint64 // HTTP events captured
	Traces   uint64 // span exports handed to the TraceClient
	Sent     uint64 // items the platform accepted
	Full     uint64 // items dropped because the queue was full
	Oversize uint64 // items dropped because they exceed 1 MiB encoded or 4096 spans
	Refused  uint64 // items of batches the platform refused (a 4xx other than 401 and 429)
	Unsent   uint64 // items that failed sealing, were still queued at Close, or were captured after it
	Errors   uint64 // failed platform requests and registrations, encoding and recording errors
}

// LogValue logs the counters as a group.
func (s Stats) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("events", s.Events),
		slog.Uint64("traces", s.Traces),
		slog.Uint64("sent", s.Sent),
		slog.Uint64("full", s.Full),
		slog.Uint64("oversize", s.Oversize),
		slog.Uint64("refused", s.Refused),
		slog.Uint64("unsent", s.Unsent),
		slog.Uint64("errors", s.Errors),
	)
}

// New validates cfg and returns a client. It sends nothing itself: with a Key,
// the registration and the shipper run in the background until Close. Only
// invalid configuration is an error; an unreachable or refusing platform is
// logged and counted (ADR 0003).
func New(_ context.Context, cfg Config) (*Client, error) {
	factory, err := cfg.Runtime.factory()
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.MaxBodyBytes < 0:
		return nil, errors.New("ember: negative MaxBodyBytes")
	case cfg.MaxBodyBytes == 0:
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	switch {
	case cfg.QueueBytes < 0:
		return nil, errors.New("ember: negative QueueBytes")
	case cfg.QueueBytes == 0:
		cfg.QueueBytes = defaultQueueBytes
	}
	platformURL := cfg.Key.platformURL
	if platformURL != nil {
		apiURL := strings.TrimSpace(cfg.APIURL)
		if apiURL == "" {
			apiURL = strings.TrimSpace(os.Getenv("EMBER_API_URL"))
		}
		if apiURL != "" {
			u, err := parsePlatformURL(apiURL)
			if err != nil {
				return nil, fmt.Errorf("ember: API URL %q: %w", apiURL, err)
			}
			platformURL = u
		}
		if platformURL.Scheme != "https" && os.Getenv("EMBER_ALLOW_INSECURE_HTTP") != "1" {
			addr, err := netip.ParseAddr(platformURL.Hostname())
			if err != nil || !addr.IsLoopback() {
				return nil, errors.New("ember: platform URL requires HTTPS outside loopback")
			}
		}
		switch {
		case cfg.Service == "":
			return nil, errors.New("ember: Key needs Service")
		case cfg.Key.enrollment.key == nil && cfg.Key.enrollment.token == nil:
			return nil, errors.New("ember: Key is a federated identity's without a token file; supply its tokens " +
				"with Key.WithToken")
		}
	}
	trustedProxies := make([]netip.Prefix, len(cfg.TrustedProxies))
	for i, p := range cfg.TrustedProxies {
		if !p.IsValid() {
			return nil, fmt.Errorf("ember: trusted proxy %d is not a valid network", i+1)
		}
		trustedProxies[i] = p.Masked()
	}
	cfg.TrustedProxies = trustedProxies
	cfg.JA4Header = http.CanonicalHeaderKey(cfg.JA4Header)
	if !cfg.Actor.valid() {
		return nil, errors.New("ember: Actor names no header, cookie or function")
	}
	observe, err := observesAccess(cfg.Access)
	if err != nil {
		return nil, err
	}
	name, params, err := describeInstance(cfg.InstanceName, cfg.InstanceParams, time.Now())
	if err != nil {
		return nil, err
	}
	cfg.InstanceName, cfg.InstanceParams = name, params
	var settings []byte
	if platformURL != nil {
		cfg.Redact = strings.TrimSpace(cfg.Redact)
		if cfg.Redact == "" {
			cfg.Redact = strings.TrimSpace(os.Getenv("EMBER_REDACT"))
		}
		if settings, err = redaction(cfg.Redact, cfg.IdentityKey); err != nil {
			return nil, err
		}
	}
	cfg.IdentityKey = nil // the platform holds the only copy
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	c := &Client{cfg: cfg, log: log}
	if observe && (platformURL != nil || cfg.Recorder != nil) {
		c.ignored = ignoredTables(cfg.FrameworkTables)
	}
	if platformURL != nil {
		c.sql.configure(cfg.Runtime, cfg.Redact)
		c.platform = newPlatform(platformURL, cfg.Key.enrollment, cfg.Service, cfg.InstanceName, cfg.InstanceParams, log,
			&c.counts.errors, factory, settings)
		c.shipper = newShipper(c.platform, cfg.QueueBytes, &c.counts)
		ctx, cancel := context.WithCancel(context.Background())
		c.stop = cancel
		go c.platform.register(ctx)
		go c.shipper.run()
		log.Info("ember: platform", "key", cfg.Key, "service", cfg.Service, "instance_name", cfg.InstanceName)
	}
	return c, nil
}

// InstanceID returns the id the platform assigned to this client's instance
// (ADR 0009), or "" without Key and while the instance is not registered. It
// changes when the instance registers again.
func (c *Client) InstanceID() string {
	if c.platform == nil {
		return ""
	}
	if inst, _ := c.platform.instance(); inst != nil {
		return inst.id
	}
	return ""
}

// Stats returns a snapshot of the client counters.
func (c *Client) Stats() Stats {
	s := &c.counts
	return Stats{
		Events:   s.events.Load(),
		Traces:   s.traces.Load(),
		Sent:     s.sent.Load(),
		Full:     s.full.Load(),
		Oversize: s.oversize.Load(),
		Refused:  s.refused.Load(),
		Unsent:   s.unsent.Load(),
		Errors:   s.errors.Load(),
	}
}

// Close cuts the items still queued into batches and gives each one attempt,
// bounded by ctx, then stops the registration. Items it cannot send (the
// platform is unreachable, refuses the instance or the instance is not
// registered) are dropped and counted as Unsent; if ctx expires first, Close
// returns its error. Items captured after Close are recorded but not forwarded.
func (c *Client) Close(ctx context.Context) error {
	c.closeOnce.Do(func() {
		if c.shipper == nil {
			return
		}
		c.closeErr = c.shipper.close(ctx)
		c.sql.close()
		c.stop()
		<-c.platform.done
		if inst, _ := c.platform.instance(); inst != nil {
			inst.close()
		}
		c.platform.enrollment = enrollment{}
		clear(c.platform.redaction)
		c.platform.redaction = nil
		c.cfg.Key = Key{}
		c.platform.client.CloseIdleConnections()
	})
	return c.closeErr
}

// capture encodes ev, records it and queues it, never waiting on the
// platform. The caller may reuse ev on return.
func (c *Client) capture(ev *Event) {
	c.counts.events.Add(1)
	item, event, err := captureItem(captureEvent, ev, 0)
	if err != nil {
		c.counts.errors.Add(1)
		c.log.Error("ember: encode event", "err", err)
		return
	}
	if c.cfg.Recorder != nil {
		c.record(event)
	}
	if c.shipper != nil {
		c.shipper.enqueue(item, 1)
	}
}

// record writes one length-delimited event to the Recorder.
func (c *Client) record(event []byte) {
	var prefix [binary.MaxVarintLen64]byte
	p := binary.AppendUvarint(prefix[:0], uint64(len(event)))
	c.recMu.Lock()
	_, err := c.cfg.Recorder.Write(p)
	if err == nil {
		_, err = c.cfg.Recorder.Write(event)
	}
	c.recMu.Unlock()
	if err != nil {
		c.counts.errors.Add(1)
		c.log.Error("ember: record event failed")
	}
}

// Field numbers of Capture.event, Capture.traces and TraceExport.otlp
// (proto/ember/v1/capture.proto).
const (
	captureEvent  protowire.Number = 1
	captureTraces protowire.Number = 2
	exportOTLP    protowire.Number = 1
)

// captureItem returns the encoded Capture item whose field holds m, or, when
// inner is not 0, holds a message whose field inner holds m; and m's own
// encoding, which is the item's suffix. m is encoded once, in place.
func captureItem(field protowire.Number, m proto.Message, inner protowire.Number) (item, msg []byte, err error) {
	n := proto.Size(m)
	value := n // the length of field's value
	if inner != 0 {
		value = protowire.SizeTag(inner) + protowire.SizeBytes(n)
	}
	item = make([]byte, 0, protowire.SizeTag(field)+protowire.SizeBytes(value))
	item = protowire.AppendTag(item, field, protowire.BytesType)
	item = protowire.AppendVarint(item, uint64(value))
	if inner != 0 {
		item = protowire.AppendTag(item, inner, protowire.BytesType)
		item = protowire.AppendVarint(item, uint64(n))
	}
	h := len(item)
	item, err = proto.MarshalOptions{UseCachedSize: true}.MarshalAppend(item, m)
	return item, item[h:], err
}
