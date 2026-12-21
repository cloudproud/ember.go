package ember

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
)

// signRequest signs req, whose body is body, with key under keyid at the Unix
// time created, in the profile of RFC 9421 the edge API accepts
// (docs/contract.md, "Edge API", "Signatures"). The client sends only POSTs:
// each gets Content-Digest and covers @method, @path, content-digest and, when
// set, Idempotency-Key. Set Idempotency-Key before signing.
func signRequest(req *http.Request, body []byte, keyid string, key ed25519.PrivateKey, created int64) {
	var base strings.Builder
	params := make([]byte, 0, 160)
	params = append(params, '(')
	component := func(name, value string) {
		if len(params) > 1 {
			params = append(params, ' ')
		}
		params = strconv.AppendQuote(params, name)
		base.WriteString(strconv.Quote(name))
		base.WriteString(": ")
		base.WriteString(value)
		base.WriteByte('\n')
	}
	component("@method", strings.ToUpper(req.Method))
	component("@path", req.URL.EscapedPath())
	digest := sha256.Sum256(body)
	v := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	req.Header.Set("Content-Digest", v)
	component("content-digest", v)
	if v := req.Header.Get("Idempotency-Key"); v != "" {
		component("idempotency-key", strings.TrimSpace(v))
	}
	params = append(params, ");created="...)
	params = strconv.AppendInt(params, created, 10)
	params = append(params, `;keyid="`...)
	params = append(params, keyid...)
	params = append(params, `";alg="ed25519"`...)
	base.WriteString(`"@signature-params": `)
	base.Write(params)
	sig := ed25519.Sign(key, []byte(base.String()))
	req.Header.Set("Signature-Input", "edge="+string(params))
	req.Header.Set("Signature", "edge=:"+base64.StdEncoding.EncodeToString(sig)+":")
}
