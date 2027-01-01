package policy

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/rohitgollarahalli/mcpx/internal/egress"
)

// urlVerdict is the result of reading a URL-like argument value.
type urlVerdict int

const (
	urlOK          urlVerdict = iota // a host that is not internal
	urlInternal                      // the host is, or may be, an internal address
	urlUnparseable                   // no host could be read: fail closed
)

// specialSchemes are the schemes the WHATWG URL Standard parses with a
// mandatory authority, so "http:127.0.0.1" and "http:\\127.0.0.1" both mean
// http://127.0.0.1/. https://url.spec.whatwg.org/#special-scheme
var specialSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "file": true}

// checkURL reads s the way the HTTP clients a tool is likely to use would and
// reports whether the host it names is an internal address.
//
// It is deliberately stricter than net/url. Clients disagree about odd input
// (backslashes, tabs, "0x7f.1", userinfo), so checkURL looks at every reading
// it knows of and returns the worst one. A value it cannot read at all is
// urlUnparseable, never urlOK. No DNS lookup is made: a public name that
// resolves to an internal address (DNS rebinding) is not detected.
func checkURL(s string) urlVerdict {
	// Browsers and WHATWG-style parsers drop leading and trailing C0 control
	// characters and spaces, and remove tab, CR and LF anywhere.
	// https://url.spec.whatwg.org/#concept-basic-url-parser
	s = strings.TrimFunc(s, func(r rune) bool { return r <= 0x20 })
	s = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(s)
	if s == "" {
		return urlUnparseable
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return urlUnparseable
		}
	}

	rest, special := s, false
	scheme, after, hasScheme := cutScheme(s)
	if hasScheme {
		scheme = strings.ToLower(scheme)
		special = specialSchemes[scheme]
		switch {
		case isSlash(after, 0) && isSlash(after, 1):
			rest = after[2:]
			if special && scheme != "file" {
				rest = strings.TrimLeft(rest, `/\`) // "http:///host" is http://host/
			}
		case special && scheme != "file":
			rest = strings.TrimLeft(after, `/\`) // "http:host", "http:/host"
		case looksLikePort(after):
			rest = s // "localhost:8080/x": host and port, no scheme
		default:
			return urlUnparseable // mailto:, data:, javascript:, file:/x ...: no host to check
		}
	} else if strings.HasPrefix(s, "//") || strings.HasPrefix(s, `\\`) {
		rest = s[2:]
	} else if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
		return urlUnparseable // an absolute path has no host
	}

	// The authority ends at the first / ? or #. WHATWG also ends it at a
	// backslash for special schemes, RFC 3986 parsers do not; check both.
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	full := rest[:end]
	// Fail closed on non-ASCII anywhere before the path: in the scheme, in the
	// authority, or in anything ahead of the scheme. IDNA (UTS 46) maps soft
	// hyphens, zero-width spaces, circled, styled and full-width characters to
	// ASCII, and some clients strip Unicode whitespace and the BOM, so a client
	// may connect to an internal host this guard read as something else. Users
	// with internationalised hosts must write the punycode (xn--) form.
	// Non-ASCII in the path, query and fragment is not a host and stays allowed.
	if hasNonASCII(s[:len(s)-len(rest)+end]) {
		return urlUnparseable
	}
	worst := hostVerdict(full)
	if i := strings.IndexByte(full, '\\'); i >= 0 {
		worst = worse(worst, hostVerdict(full[:i]))
	}
	return worst
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// worse returns the more restrictive verdict: internal, then unparseable,
// then ok.
func worse(a, b urlVerdict) urlVerdict {
	if a == urlInternal || b == urlInternal {
		return urlInternal
	}
	return max(a, b)
}

// cutScheme splits "scheme:rest" when s starts with an RFC 3986 scheme.
func cutScheme(s string) (scheme, rest string, ok bool) {
	i := strings.IndexByte(s, ':')
	if i <= 0 {
		return "", "", false
	}
	for j := 0; j < i; j++ {
		c := s[j]
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		tail := c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'
		if !alpha && (j == 0 || !tail) {
			return "", "", false
		}
	}
	return s[:i], s[i+1:], true
}

func isSlash(s string, i int) bool { return i < len(s) && (s[i] == '/' || s[i] == '\\') }

// looksLikePort reports whether after (the text following the first colon)
// is a port followed by the end of the authority, as in "localhost:8080/x".
func looksLikePort(after string) bool {
	n := 0
	for n < len(after) && after[n] >= '0' && after[n] <= '9' {
		n++
	}
	return n > 0 && (n == len(after) || strings.IndexByte("/\\?#", after[n]) >= 0)
}

// hostVerdict reads one authority string: [userinfo@]host[:port].
func hostVerdict(authority string) urlVerdict {
	// The host follows the LAST '@': "good.com@127.0.0.1" is host 127.0.0.1.
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	host := authority
	switch {
	case strings.HasPrefix(authority, "["):
		j := strings.IndexByte(authority, ']')
		if j < 0 {
			return urlUnparseable
		}
		host = authority[:j+1]
		if tail := authority[j+1:]; tail != "" && !validPort(tail) {
			return urlUnparseable
		}
	case strings.Count(authority, ":") == 1:
		var port string
		host, port, _ = strings.Cut(authority, ":")
		if !validPort(":" + port) {
			return urlUnparseable
		}
	}
	return classifyHost(host)
}

// validPort accepts "" and ":" followed by 0-5 digits up to 65535.
func validPort(p string) bool {
	if p == ":" {
		return true
	}
	if !strings.HasPrefix(p, ":") {
		return false
	}
	n, err := strconv.ParseUint(p[1:], 10, 32)
	if err != nil || n > 65535 {
		return false
	}
	return true
}

// classifyHost decides whether a bare host (no userinfo, no port) is internal.
func classifyHost(host string) urlVerdict {
	if host == "" {
		return urlUnparseable
	}
	if strings.HasPrefix(host, "[") {
		return classifyIPv6(host[1 : len(host)-1])
	}
	if i := strings.IndexByte(host, '%'); i > 0 {
		// Node's legacy url.parse ends the host at a '%', so
		// "127.0.0.1%2e-" is host 127.0.0.1 there while a decoding client
		// reads "127.0.0.1.-". Judge the text before the first '%' as well.
		return worse(classifyDecoded(host), classifyHost(host[:i]))
	}
	return classifyDecoded(host)
}

// classifyDecoded percent-decodes a bare host and classifies the result.
func classifyDecoded(host string) urlVerdict {
	h, ok := percentDecode(host)
	if !ok {
		return urlUnparseable
	}
	if hasNonASCII(h) {
		return urlUnparseable // a percent-escape that decodes to non-ASCII: see checkURL
	}
	h = strings.ToLower(h)
	h = strings.TrimRight(h, ".") // "localhost." and "127.0.0.1." name the same host
	if h == "" {
		return urlUnparseable
	}
	if strings.Contains(h, ":") {
		return classifyIPv6(h) // a bare IPv6 literal, which a lenient client may accept
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return urlUnparseable
		}
	}
	if localName(h) {
		return urlInternal
	}
	return classifyDotted(h)
}

// localName reports hostnames that name the local machine or the cloud
// metadata service without being IP literals. RFC 6761 section 6.3 reserves
// "localhost" and every name under it for loopback. metadata.google.internal
// and metadata.goog are GCP's documented metadata hostnames
// (https://cloud.google.com/compute/docs/metadata/overview) and
// instance-data is AWS's alias for 169.254.169.254
// (https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html).
// The list is short on purpose: other names need a DNS lookup, which the
// gateway does not do.
func localName(h string) bool {
	switch h {
	case "localhost", "localhost.localdomain", "metadata.google.internal", "metadata.goog", "instance-data":
		return true
	}
	return strings.HasSuffix(h, ".localhost")
}

// classifyIPv6 handles the text inside brackets, optionally with a zone id.
func classifyIPv6(s string) urlVerdict {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i] // zone id, written "%25eth0" in a URL or "%eth0" by lenient clients
	}
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is6() {
		return urlUnparseable
	}
	if egress.Internal(a) {
		return urlInternal
	}
	return urlOK
}

// classifyDotted decides on a lower-case ASCII host that has no colon. When
// its last label looks like a number the host is an IPv4 address in the
// inet_aton forms: 1 to 4 parts, each decimal, 0x hex or 0-prefixed octal,
// the last one filling the remaining bytes (so 127.1, 0x7f000001 and
// 2130706433 all mean 127.0.0.1). glibc inet_aton, curl and the WHATWG URL
// Standard accept them: https://url.spec.whatwg.org/#concept-ipv4-parser
// A host whose last label is numeric but does not parse (08, 256.1.1.1,
// 1.2.3.4.5) is refused rather than treated as a name, because some client
// may still read it as an address. Anything else is a domain name; it is not
// resolved.
func classifyDotted(h string) urlVerdict {
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" {
			return urlUnparseable
		}
	}
	if !numericLabel(labels[len(labels)-1]) {
		return urlOK
	}
	if len(labels) > 4 {
		return urlUnparseable
	}
	var addr uint64
	for i, l := range labels {
		n, ok := parseIPv4Part(l)
		if !ok {
			return urlUnparseable
		}
		if i < len(labels)-1 {
			if n > 255 {
				return urlUnparseable
			}
			addr |= n << (8 * (3 - uint(i)))
			continue
		}
		if n >= 1<<(8*(5-uint(len(labels)))) {
			return urlUnparseable
		}
		addr |= n
	}
	ip := netip.AddrFrom4([4]byte{byte(addr >> 24), byte(addr >> 16), byte(addr >> 8), byte(addr)})
	if egress.Internal(ip) {
		return urlInternal
	}
	return urlOK
}

// numericLabel reports whether l is all decimal digits or 0x followed by hex
// digits (possibly none).
func numericLabel(l string) bool {
	if strings.HasPrefix(l, "0x") {
		return strings.Trim(l[2:], "0123456789abcdef") == ""
	}
	return strings.Trim(l, "0123456789") == ""
}

// parseIPv4Part parses one inet_aton number: 0x hex, leading-0 octal or decimal.
func parseIPv4Part(l string) (uint64, bool) {
	base, digits := 10, l
	switch {
	case strings.HasPrefix(l, "0x"):
		base, digits = 16, l[2:]
	case len(l) > 1 && l[0] == '0':
		base, digits = 8, l[1:]
	}
	if digits == "" {
		return 0, base == 16 // "0x" is 0
	}
	n, err := strconv.ParseUint(digits, base, 33)
	return n, err == nil
}

// percentDecode decodes %XX escapes; a malformed escape is refused. Clients
// decode the host before use, so "%31%32%37.0.0.1" is 127.0.0.1.
func percentDecode(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", false
		}
		n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return "", false
		}
		b.WriteByte(byte(n))
		i += 2
	}
	return b.String(), true
}
