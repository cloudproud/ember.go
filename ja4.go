package ember

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"slices"
)

// tlsClient is what the TLS handshake of one connection shows of the client.
// The handshake writes it before the connection's first request.
type tlsClient struct{ ja4 string }

type tlsClientKey struct{}

// FingerprintTLS makes srv compute the JA4 digest of every TLS handshake, which
// the events of the connection's requests carry as tls.ja4. Use it when clients
// connect to the service itself, and Config.JA4Header when a proxy ends their
// TLS: the handshake of one of Config.TrustedProxies says nothing of the client
// and does not count. Call it once, after setting srv.TLSConfig and
// srv.ConnContext and before srv.ListenAndServeTLS or srv.ServeTLS; it keeps what
// both do. With Encrypted Client Hello the digest is that of the inner hello.
func FingerprintTLS(srv *http.Server) {
	cfg := srv.TLSConfig.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	configFor := cfg.GetConfigForClient
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if c, ok := hello.Context().Value(tlsClientKey{}).(*tlsClient); ok {
			c.ja4 = ja4(hello)
		}
		if configFor == nil {
			return nil, nil
		}
		return configFor(hello)
	}
	srv.TLSConfig = cfg
	connContext := srv.ConnContext
	srv.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		if connContext != nil {
			ctx = connContext(ctx, conn)
		}
		return context.WithValue(ctx, tlsClientKey{}, &tlsClient{})
	}
}

// receivedJA4 returns the digest of the client's TLS handshake, or "": from
// Config.JA4Header when the peer is a trusted proxy (proxied), else of the
// connection itself.
func (c *Client) receivedJA4(r *http.Request, proxied bool) string {
	if !proxied {
		if t, ok := r.Context().Value(tlsClientKey{}).(*tlsClient); ok {
			return t.ja4
		}
		return ""
	}
	if c.cfg.JA4Header == "" {
		return ""
	}
	if vs := r.Header[c.cfg.JA4Header]; len(vs) == 1 && isJA4(vs[0]) {
		return vs[0]
	}
	return ""
}

// isJA4 reports whether s is [a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}.
func isJA4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range []byte(s) {
		switch {
		case i == 10 || i == 23:
			if c != '_' {
				return false
			}
		case '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || i < 10 && 'a' <= c && c <= 'z':
		default:
			return false
		}
	}
	return true
}

// TLS extensions JA4 treats apart.
const (
	extServerName uint16 = 0x0000
	extALPN       uint16 = 0x0010
)

// ja4 returns the JA4 digest of a ClientHello over TCP
// (https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md).
// crypto/tls hands over every list JA4 reads complete and in the order sent.
func ja4(hello *tls.ClientHelloInfo) string {
	ciphers, extensions := withoutGREASE(hello.CipherSuites), withoutGREASE(hello.Extensions)
	slices.Sort(ciphers)
	slices.Sort(extensions)

	version := "00"
	if versions := withoutGREASE(hello.SupportedVersions); len(versions) > 0 {
		switch slices.Max(versions) {
		case tls.VersionTLS13:
			version = "13"
		case tls.VersionTLS12:
			version = "12"
		case tls.VersionTLS11:
			version = "11"
		case tls.VersionTLS10:
			version = "10"
		}
	}
	destination := 'i'
	if slices.Contains(extensions, extServerName) {
		destination = 'd'
	}
	alpn := "00"
	if len(hello.SupportedProtos) > 0 && hello.SupportedProtos[0] != "" {
		alpn = hello.SupportedProtos[0]
		if !alphanumeric(alpn[0]) || !alphanumeric(alpn[len(alpn)-1]) {
			alpn = hex.EncodeToString([]byte(alpn))
		}
	}
	head := fmt.Sprintf("t%s%c%02d%02d%c%c", version, destination, min(len(ciphers), 99), min(len(extensions), 99),
		alpn[0], alpn[len(alpn)-1])

	extensions = slices.DeleteFunc(extensions, func(e uint16) bool { return e == extServerName || e == extALPN })
	list := appendHex(nil, extensions)
	if schemes := withoutGREASE(hello.SignatureSchemes); len(schemes) > 0 {
		list = appendHex(append(list, '_'), schemes)
	}
	return head + "_" + ja4Hash(appendHex(nil, ciphers)) + "_" + ja4Hash(list)
}

func alphanumeric(c byte) bool {
	return '0' <= c && c <= '9' || 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z'
}

// withoutGREASE returns a copy of list without the values RFC 8701 reserves.
func withoutGREASE[T ~uint16](list []T) []T {
	out := make([]T, 0, len(list))
	for _, v := range list {
		if v&0x0f0f != 0x0a0a || v>>8 != v&0xff {
			out = append(out, v)
		}
	}
	return out
}

// appendHex appends list as 4 hex digits each, separated by commas.
func appendHex[T ~uint16](b []byte, list []T) []byte {
	b = slices.Grow(b, 5*len(list))
	for i, v := range list {
		if i > 0 {
			b = append(b, ',')
		}
		b = hex.AppendEncode(b, []byte{byte(v >> 8), byte(v)})
	}
	return b
}

func ja4Hash(list []byte) string {
	if len(list) == 0 {
		return "000000000000"
	}
	sum := sha256.Sum256(list)
	return hex.EncodeToString(sum[:6])
}
