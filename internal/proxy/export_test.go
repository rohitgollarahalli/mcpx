package proxy

import (
	"net/http"
	"net/http/httptest"
	"time"
)

// SetReplyFlushInterval sets the FlushInterval that gateways built from now
// on give their reverse proxies (0: no flush timer) and returns a func that
// puts the old value back. For tests that are not run in parallel.
func SetReplyFlushInterval(d time.Duration) (restore func()) {
	old := replyFlushInterval
	replyFlushInterval = d
	return func() { replyFlushInterval = old }
}

// ScopeFor is the response cache scope of a request to /mcp/<server> (no
// sub-path, no query) that carries the given headers.
func ScopeFor(hdr http.Header) string {
	r := httptest.NewRequest(http.MethodPost, "/mcp/h", nil)
	r.Header = hdr
	return requestScope(r)
}

// WrapBackendTransport puts wrap around the transport the gateway uses for
// the named http or sse server, so a test can watch the reply on its way in.
func WrapBackendTransport(g *Gateway, name string, wrap func(http.RoundTripper) http.RoundTripper) {
	p := g.servers[name].Proxy
	rt := p.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	p.Transport = wrap(rt)
}
