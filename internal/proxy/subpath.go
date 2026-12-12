package proxy

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// maxAuditPath bounds the sub-path written to an audit entry.
const maxAuditPath = 512

// Only these HTTP methods are part of the MCP transport. Anything else (CONNECT,
// TRACE, PUT, a made-up verb) is answered with 405 by the gateway and never
// reaches a backend.
const allowedMethods = "GET, POST, DELETE"

func methodAllowed(m string) bool {
	return m == "GET" || m == "POST" || m == "DELETE"
}

// subPathProblem inspects the escaped request path below "/mcp/" (the server
// name and the sub-path) and returns why it is not a plain path under the
// configured URL, or "". The gateway joins the decoded sub-path onto the
// server's URL, so anything that a backend or a front proxy may resolve to a
// different place is refused rather than normalised:
//
//   - segments that are, or decode to, "." or ".." (also with a ";" path
//     parameter after them, and as dots only);
//   - empty segments, except one trailing slash;
//   - an encoded or literal slash or backslash inside a segment, at any
//     level of percent-encoding (a decoded %252f is %2f, which a later hop may
//     decode again);
//   - NUL and other control characters, invalid UTF-8, and the Unicode
//     look-alikes of "." "/" and "\" that some servers normalise.
//
// Percent-decoding is repeated, up to maxDecodeRounds, until the segment stops
// changing; a segment that still changes after that is refused.
func subPathProblem(escaped string) string {
	segs := strings.Split(escaped, "/")
	for i, seg := range segs {
		if seg == "" {
			if i == len(segs)-1 {
				continue // one trailing slash
			}
			return "empty path segment"
		}
		if reason := segmentProblem(seg); reason != "" {
			return reason
		}
	}
	return ""
}

const maxDecodeRounds = 4

func segmentProblem(seg string) string {
	s := seg
	for round := 0; ; round++ {
		if reason := decodedSegmentProblem(s); reason != "" {
			return reason
		}
		d := lenientUnescape(s)
		if d == s {
			return ""
		}
		if round >= maxDecodeRounds {
			return "path is encoded too many times"
		}
		s = d
	}
}

// lenientUnescape decodes every valid %XX and leaves a "%" that is not
// followed by two hex digits as it is. A later hop that decodes the path again
// may be this lenient, so a stray "%" must not stop the check: a literal
// percent sign ("100%25") is fine, while "%252e%252e" is still seen as "..".
func lenientUnescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

func decodedSegmentProblem(s string) string {
	if !utf8.ValidString(s) {
		return "path is not valid UTF-8"
	}
	for _, r := range s {
		switch {
		case r == '/' || r == '\\':
			return "slash or backslash inside a path segment"
		case r < 0x20 || r == 0x7f:
			return "control character in path"
		case r >= 0x80 && strings.ContainsAny(norm.NFKC.String(string(r)), "./\\"):
			// A backend or front proxy that normalises the path would see a
			// dot or separator here.
			return "look-alike of a dot or slash in path"
		}
	}
	base := s
	if i := strings.IndexByte(base, ';'); i >= 0 {
		base = base[:i]
	}
	// Dots and spaces only, with at least one dot: "..", "...", ".. " and
	// " .." are all ".." to a backend that trims trailing dots and spaces.
	if strings.Contains(base, ".") && strings.Trim(base, ". ") == "" {
		return "dot segment in path"
	}
	return ""
}

// maxAuditMethod bounds the HTTP method written to an audit entry: the client
// chooses the token, and nothing real is longer.
const maxAuditMethod = 32

func auditMethod(m string) string {
	if len(m) <= maxAuditMethod {
		return m
	}
	return strings.ToValidUTF8(m[:maxAuditMethod], "") + "..."
}

// auditPath is the sub-path to log for a forwarded request, "" for the
// configured URL itself. The query is never included.
func auditPath(decoded string) string {
	if decoded == "" || decoded == "/" {
		return ""
	}
	if len(decoded) > maxAuditPath {
		decoded = strings.ToValidUTF8(decoded[:maxAuditPath], "") + "..."
	}
	return decoded
}
