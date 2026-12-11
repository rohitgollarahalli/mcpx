package proxy

import (
	"net/url"
	"strings"
	"unicode/utf8"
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
		d, err := url.PathUnescape(s)
		if err != nil {
			return "invalid percent-encoding in path"
		}
		if d == s {
			return ""
		}
		if round >= maxDecodeRounds {
			return "path is encoded too many times"
		}
		s = d
	}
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
		case strings.ContainsRune("․﹒．⁄∕∖／＼", r):
			return "look-alike of a dot or slash in path"
		}
	}
	base := s
	if i := strings.IndexByte(base, ';'); i >= 0 {
		base = base[:i]
	}
	if base != "" && strings.Trim(base, ".") == "" {
		return "dot segment in path"
	}
	return ""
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
