package ember

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/cloudproud/ember.go/emberpb"
)

// mediaProtobuf is the media type of edge API bodies (docs/contract.md, "Edge API").
const mediaProtobuf = "application/x-protobuf"

const (
	// maxRegisteredBytes bounds the answer to a registration.
	maxRegisteredBytes = 64 << 10
	// platformTimeout bounds every platform request. It exceeds the platform's
	// 10 s receipt wait, so a slow intake answers 503 rather than timing out.
	platformTimeout = 15 * time.Second
	// clockSlack is how far the platform's Date may lie from the corrected
	// clock before the client adopts it.
	clockSlack = 2 * time.Second
)

// Instance description limits (docs/contract.md, "Edge API").
const (
	maxInstanceName   = 256
	maxInstanceParams = 32
	maxParamKey       = 64
	maxParamValue     = 256
)

// sdkModule is the path of the module holding this package.
const sdkModule = "github.com/cloudproud/ember.go"

// describeInstance validates the configured instance name and params and
// returns what the instance registers with (ADR 0009): the name, defaulting to
// the hostname, and a copy of params holding the well-known params the SDK
// fills (all but ip, found at registration) where params sets none. A default
// that is not in its well-known format is omitted.
func describeInstance(name string, params map[string]string, started time.Time) (string, map[string]string, error) {
	host, err := os.Hostname()
	if err != nil {
		host = ""
	}
	if name == "" {
		if name = host; !validText(name, maxInstanceName) {
			name = "unknown"
		}
	} else if !validText(name, maxInstanceName) {
		return "", nil, fmt.Errorf("ember: InstanceName is not 1-%d bytes of UTF-8 without control characters",
			maxInstanceName)
	}
	out := make(map[string]string, len(params)+7)
	for k, v := range params {
		if err := checkParam(k, v); err != nil {
			return "", nil, fmt.Errorf("ember: InstanceParams: %w", err)
		}
		out[k] = v
	}
	defaults := [...][2]string{
		{"host", host},
		{"pid", strconv.Itoa(os.Getpid())},
		{"started_at", started.UTC().Format(time.RFC3339)},
		{"sdk", "go"},
		{"sdk_version", sdkVersion()},
		{"commit", vcsRevision()},
	}
	for _, d := range defaults {
		if _, ok := out[d[0]]; !ok && checkParam(d[0], d[1]) == nil {
			out[d[0]] = d[1]
		}
	}
	n := len(out)
	if _, ok := out["ip"]; !ok {
		n++ // filled at registration
	}
	if n > maxInstanceParams {
		return "", nil, fmt.Errorf("ember: InstanceParams: %d params with the SDK's well-known ones, more than %d", n,
			maxInstanceParams)
	}
	return name, out, nil
}

// sdkVersion returns the version of the SDK module from the build
// information, "(devel)" when it is unknown.
func sdkVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "(devel)"
	}
	m := &info.Main
	for _, d := range info.Deps {
		if d.Path == sdkModule {
			m = d
		}
	}
	if m.Path != sdkModule {
		return "(devel)"
	}
	if m.Replace != nil {
		m = m.Replace
	}
	if m.Version == "" {
		return "(devel)"
	}
	return m.Version
}

// vcsRevision returns the commit the main module was built from, the
// vcs.revision setting of the build information, "" when it is unknown.
func vcsRevision() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				return s.Value
			}
		}
	}
	return ""
}

// lowerHex reports whether s is lowercase hex digits only.
func lowerHex(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool {
		return !('0' <= r && r <= '9' || 'a' <= r && r <= 'f')
	})
}

// validText reports whether s is 1 to max bytes of UTF-8 without control
// characters.
func validText(s string, max int) bool {
	return s != "" && len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// validParamKey reports whether s is 1-64 of [a-z0-9_.-], the form of param
// keys and of the sdk param.
func validParamKey(s string) bool {
	if s == "" || len(s) > maxParamKey {
		return false
	}
	for _, c := range []byte(s) {
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

// checkParam checks an instance param, and the format of a well-known one,
// against docs/contract.md, "Edge API". Errors name the key, never the value.
func checkParam(k, v string) error {
	if !validParamKey(k) {
		return fmt.Errorf("key %q is not 1-%d of [a-z0-9_.-]", k, maxParamKey)
	}
	if !validText(v, maxParamValue) {
		return fmt.Errorf("%s is not 1-%d bytes of UTF-8 without control characters", k, maxParamValue)
	}
	ok := true
	switch k {
	case "host", "sdk_version":
		ok = !strings.ContainsFunc(v, unicode.IsSpace)
	case "ip":
		a, err := netip.ParseAddr(v)
		ok = err == nil && a.Zone() == "" && !a.Is4In6() && a.String() == v
	case "pid":
		n, err := strconv.ParseUint(v, 10, 32)
		ok = err == nil && n > 0 && v[0] != '0'
	case "started_at":
		_, err := time.Parse(time.RFC3339, v)
		ok = err == nil
	case "sdk":
		ok = validParamKey(v)
	case "machine_id":
		ok = len(v) == 32 && lowerHex(v)
	case "commit":
		ok = (len(v) == 40 || len(v) == 64) && lowerHex(v)
	}
	if !ok {
		return fmt.Errorf("%s is not in its well-known format (docs/contract.md, \"Edge API\")", k)
	}
	return nil
}

// platform is a client of the edge API (docs/contract.md, "Edge API"). It
// registers the client as an instance (ADR 0009) with the enrollment
// credential (ADR 0010) and holds the instance key every other request is
// signed with.
type platform struct {
	instancesURL string
	captureURL   string
	routeAddr    string // host:port of the platform, to find the local address of the route to it
	enrollment   enrollment
	service      string // the service node's name
	name         string
	params       map[string]string // ip is added at registration unless set
	client       *http.Client
	log          *slog.Logger
	errors       *atomic.Uint64 // Stats.Errors
	newProducer  producerFactory
	redaction    []byte // encoded Redaction of every producer, with the identity key; empty: none
	// offset is what the platform's clock is ahead of the local one, in
	// nanoseconds, from the Date of its answers; it dates signatures.
	offset atomic.Int64

	mu    sync.Mutex
	inst  *instanceKey  // nil while the instance is not registered
	ready chan struct{} // closed once inst is set; a new one while inst is nil
	wake  chan struct{} // buffered: a registration is due
	done  chan struct{} // closed when register returns
}

// instanceKey binds signing and sealing to one registration. The shipper
// releases both on refusal; Close releases them after both workers stop.
type instanceKey struct {
	id       string
	key      ed25519.PrivateKey
	producer producer
}

func (inst *instanceKey) close() {
	clear(inst.key)
	inst.key = nil
	inst.producer.close()
}

func newPlatform(base *url.URL, enrollment enrollment, service, name string, params map[string]string, log *slog.Logger,
	errs *atomic.Uint64, factory producerFactory, redaction []byte) *platform {
	port := base.Port()
	switch {
	case port != "":
	case base.Scheme == "https":
		port = "443"
	default:
		port = "80"
	}
	p := &platform{
		newProducer:  factory,
		redaction:    redaction,
		instancesURL: base.JoinPath("v1", "instances").String(),
		captureURL:   base.JoinPath("v1", "capture").String(),
		routeAddr:    net.JoinHostPort(base.Hostname(), port),
		enrollment:   enrollment,
		service:      service,
		name:         name,
		params:       params,
		// Signatures and data are for this endpoint only. Never replay a
		// registration or a batch across a redirect, even on the same host.
		client: &http.Client{Timeout: platformTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		log:    log,
		errors: errs,
		ready:  make(chan struct{}),
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	p.wake <- struct{}{}
	return p
}

// instance returns the registered instance, or nil and a channel closed once
// the instance is registered.
func (p *platform) instance() (*instanceKey, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.inst, p.ready
}

// drop forgets inst after a refusal (401) or runtime trap and makes the client
// register again with a new instance key, unless inst is no longer current:
// concurrent refusals of one instance cause one registration.
func (p *platform) drop(inst *instanceKey) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inst != inst {
		return
	}
	inst.close()
	p.inst, p.ready = nil, make(chan struct{})
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// now returns the time by the platform's clock, as far as its answers tell.
func (p *platform) now() time.Time { return time.Now().Add(time.Duration(p.offset.Load())) }

// send sends req and corrects the clock by the Date of the answer: when it
// lies more than clockSlack from the corrected clock, the client adopts it.
func (p *platform) send(req *http.Request) (*http.Response, error) {
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		local := time.Now()
		if d := date.Sub(local.Add(time.Duration(p.offset.Load()))); d > clockSlack || d < -clockSlack {
			offset := date.Sub(local)
			p.offset.Store(int64(offset))
			p.log.Warn("ember: local clock differs from the platform's; signing by the platform's", "offset",
				offset.Round(time.Second))
		}
	}
	return resp, nil
}

// do sends req, whose body is body, signed with the instance key of inst.
// Set every header the signature covers first.
func (p *platform) do(req *http.Request, body []byte, inst *instanceKey) (*http.Response, error) {
	signRequest(req, body, inst.id, inst.key, p.now().Unix())
	return p.send(req)
}

// register registers the instance now and again, with a new instance key,
// whenever it is dropped, until ctx is done. Failures are logged, counted and
// retried with backoff; registrations are at least backoffMin apart. Refused
// redaction settings end it: they cannot change, and nothing may be sealed
// without them.
func (p *platform) register(ctx context.Context) {
	defer close(p.done)
	var (
		backoff time.Duration
		next    time.Time // earliest next attempt
	)
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		}
		for {
			if !sleep(ctx, time.Until(next)) {
				return
			}
			inst, err := p.registerOnce(ctx)
			if err == nil {
				p.mu.Lock()
				p.inst = inst
				close(p.ready)
				p.mu.Unlock()
				p.log.Info("ember: instance registered", "instance", inst.id, "name", p.name,
					"credential", p.enrollment.credential)
				backoff, next = 0, time.Now().Add(backoffMin)
				break
			}
			if ctx.Err() != nil {
				return
			}
			if err == errRedaction {
				p.errors.Add(1)
				p.log.Error("ember: redaction settings refused; nothing is sent until the service restarts with valid " +
					"rules in Redact or EMBER_REDACT")
				return
			}
			backoff = min(max(2*backoff, backoffMin), backoffMax)
			next = time.Now().Add(backoff)
			p.errors.Add(1)
			p.log.Error("ember: instance registration failed; retrying", "err", err, "retry_in", backoff)
		}
	}
}

// sleep waits for d and reports whether ctx is still not done.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// registerOnce registers the instance (POST /v1/instances) with a new
// instance key, authenticated with the enrollment credential.
func (p *platform) registerOnce(ctx context.Context) (inst *instanceKey, err error) {
	params := p.params
	if _, ok := params["ip"]; !ok {
		if ip := p.localIP(ctx); ip != "" {
			params = maps.Clone(params)
			params["ip"] = ip
		}
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("instance key: %w", err)
	}
	defer func() {
		if inst == nil {
			clear(key)
		}
	}()
	body, err := proto.Marshal(&emberpb.InstanceRegistration{Node: p.service, Kind: "service", Name: p.name,
		Params: params, Credential: p.enrollment.credential, PublicKey: public})
	if err != nil {
		return nil, fmt.Errorf("encode registration: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.instancesURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mediaProtobuf)
	if p.enrollment.key != nil {
		signRequest(req, body, p.enrollment.credential, p.enrollment.key, p.now().Unix())
	} else {
		token, err := p.enrollmentToken(ctx)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := p.send(req)
	if err != nil {
		return nil, errors.New("registration request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	// The response contains a tenant secret. Read into a single bounded
	// allocation, erase both copies, and never log response or decoder text.
	b := bytes.NewBuffer(make([]byte, 0, maxRegisteredBytes+1+bytes.MinRead))
	_, err = b.ReadFrom(io.LimitReader(resp.Body, maxRegisteredBytes+1))
	defer clear(b.Bytes())
	if err != nil || b.Len() > maxRegisteredBytes {
		return nil, errors.New("unreadable or oversized registration response")
	}
	var r emberpb.InstanceRegistered
	err = proto.Unmarshal(b.Bytes(), &r)
	defer clear(r.HashKey)
	if err != nil || !validUUID(r.Id) || !validUUID(r.NodeId) {
		return nil, errors.New("invalid registration response")
	}
	producer := p.newProducer(b.Bytes())
	if producer == nil {
		return nil, errors.New("invalid registration sealing parameters")
	}
	if len(p.redaction) != 0 && !producer.redact(p.redaction) {
		producer.close()
		return nil, errRedaction
	}
	return &instanceKey{id: r.Id, key: key, producer: producer}, nil
}

// enrollmentToken returns a token of the federated identity for one
// registration. Errors never show the token.
func (p *platform) enrollmentToken(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, platformTimeout)
	defer cancel()
	token, err := p.enrollment.token(ctx)
	if err != nil {
		return "", errors.New("could not obtain enrollment token")
	}
	if token == "" || len(token) > maxEnrollmentToken || strings.ContainsFunc(token, func(r rune) bool {
		return r <= ' ' || r >= 0x7f
	}) {
		return "", fmt.Errorf("enrollment token is not 1-%d bytes of visible ASCII", maxEnrollmentToken)
	}
	return token, nil
}

// localIP returns the local address of the route to the platform in canonical
// form (an IPv4-mapped address as IPv4, no zone), or "" when there is none.
// Connecting a UDP socket sends nothing; it only selects the route.
func (p *platform) localIP(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, platformTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", p.routeAddr)
	if err != nil {
		p.log.Debug("ember: no route to the platform for the ip param", "err", err)
		return ""
	}
	defer c.Close()
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return ""
	}
	ip := a.AddrPort().Addr().Unmap().WithZone("")
	if !ip.IsValid() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}
