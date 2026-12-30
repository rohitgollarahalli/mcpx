// Package redact removes secrets from values the gateway prints about its own
// configuration, such as a backend URL on /servers or in a health error.
package redact

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

// URL returns s without the userinfo, query and fragment of a URL, so that
// scheme, host, port and path remain and nothing a person put into the URL as
// a credential does. Text that has no "://" is returned as it is (a stdio
// "stdio:cmd" label, an empty string).
//
// It works on the string, not on a parsed URL: a URL that does not parse still
// loses what is after the first "?" or "#", and the userinfo is everything up
// to the last "@" of the authority.
//
// A secret in the path ("/mcp/<token>/sse") is not recognised and stays.
func URL(s string) string {
	sep := strings.Index(s, "://")
	if sep < 0 {
		return s
	}
	head, rest := s[:sep+3], s[sep+3:]
	// The authority runs to the first "/". A "?" or "#" before an "@" in it
	// is part of the password, not the start of the query, so userinfo is
	// cut first and only then the query and fragment.
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	if i := strings.IndexAny(authority, "?#"); i >= 0 {
		authority, path = authority[:i], ""
	}
	// A second authority inside the path ("http://http://u:pw@h/x", or a URL
	// swallowed by an unterminated quote) still carries userinfo: cut it up to
	// its last "@" before the query cut, since the password may hold "?", "#",
	// "/" or "@". See pathUserinfo for the rule.
	//
	// Both rules run on authority+path: in "http://http://tok@h/x" the
	// authority is "http:" and the nested "//" starts the path.
	tail := pathUserinfo.ReplaceAllString(authority+path, "//")
	tail = slashUserinfo.ReplaceAllString(tail, "//")
	tail = schemeUserinfo.ReplaceAllString(tail, "${1}//")
	if i := strings.IndexAny(tail, "?#"); i >= 0 {
		tail = tail[:i]
	}
	return head + tail
}

// pathUserinfo matches the userinfo of a second authority inside a path. Rule:
//
//   - the marker is two or more separators in a row, each one of "/", "\\"
//     (browsers and some clients read it as "/"), "%2F" or "%5C" (any case);
//   - then a user name of zero or more characters without a separator, ":",
//     "@" or white space, then ":";
//   - then anything on the line (the password may hold "/", "?", "#", "@" or
//     spaces) up to the LAST "@".
//
// The ":" is what tells userinfo from path text here, so an ordinary path
// such as "/a//x:y/z@w" or "/a//10:30/meeting@home" is cut too (documented
// over-cut: it only removes text from an error message, and a leaked
// credential cannot be taken back).
var pathUserinfo = regexp.MustCompile(`(?:/|\\|%2[fF]|%5[cC]){2,}[^/\\:@ \t\r\n%]*:[^\n]*@`)

// slashUserinfo is the rule origin/main had, kept so nothing main cut can leak
// ("\f" and "\v", which InText keeps in a URL, no longer stop it): "//", then
// anything without "/", space, tab, CR or LF, up to "@". It cuts
// a token with no password ("https://h/a//tok@h2/p") and an empty user
// ("//:pw@h2"). The side effect is also main's: an ordinary path "a//b@c" loses
// "b@" ("https://h/a//b@c" becomes "https://h/a//c").
var slashUserinfo = regexp.MustCompile(`//[^/ \t\r\n]*@`)

// schemeUserinfo matches a nested authority that follows a scheme: a scheme
// name, ":" (or "%3A"), two or more separators as in pathUserinfo, then
// everything up to the last "@" before the next separator or white space. This
// cuts a token-only userinfo written with a backslash or "%2F" ("https:\\tok@h",
// "https%3A%2F%2Ftok@h"). The scheme stays (group 1). White space here means
// exactly what ends a URL in InText (space, tab, CR, LF), so a "\f" or "\v"
// InText keeps cannot split a match.
var schemeUserinfo = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*(?::|%3[aA]))(?:/|\\|%2[fF]|%5[cC]){2,}[^/\\ \t\r\n]*@`)

// textUserinfo matches the start of a top-level authority whose password holds
// white space, a quote or "<" (what InText would otherwise end the URL at).
// Rule, after "scheme://":
//
//   - "user:", where user is not empty, holds no separator, quote, white space
//     or "<>", and does not start with "[" (a bracketed IPv6 host is never
//     userinfo: "http://[::1]:8080 a@b.com");
//   - then a password run that holds no "/", "\", ",", ";" or line break, at
//     most one break (space, tab, quote, "<" or ">") in the middle, and
//     optionally one opening quote or "<" and one closing quote or ">", up to
//     "@". So "u:pa ss@h", "u:pa\"ss@h", "u:\"pa ss\"@h" and "u:<pw>@h" are
//     cut; two breaks in the middle ("u:a b c@h"), or a "," or ";" before the
//     "@" ("host:x, mail a@b.com"), are prose and end the URL as before.
//
// portLike is checked first: after "user:" a port-looking value is a host and
// port, never a password. That is one to five digits followed by the end,
// white space, a quote, "<", ">" or one of ":).\/"; or no digits and the
// end, white space or one of ":).\/" ("example.com: a@b"). A quote right
// after "user:" with no digits is a password ("u:\"pw\"@h"). "," and ";" need
// no entry: the password run excludes them, so "localhost:8080, a@b.com" is
// never extended.
// So "localhost:8080, mail a@b.com", "example.com:443: a@b.com failed" and
// "localhost:8080 mail a@b.com" stay as they are, and a password that starts
// with white space ("u: pw@h") or with one to five digits and then one of
// those characters ("u:12345 pw@h") is not cut in running text. Six digits are
// no port: "u:123456 pw@h" is cut.
var textUserinfo = regexp.MustCompile(`^[^/\\:@ \t\r\n"'<>\[]+:["'<]?[^/\\\r\n,; \t"'<>]*(?:[ \t"'<>][^/\\\r\n,; \t"'<>]*)?["'>]?@`)
var portLike = regexp.MustCompile(`^[^/\\:@ \t\r\n"'<>]+:(?:[0-9]{1,5}(?:$|[:).\/ \t\r\n"'<>])|(?:$|[:).\/ \t\r\n]))`)

// HasSecret reports whether s is a URL that carries userinfo or a query:
// the two places a key is usually put, which URL removes.
func HasSecret(s string) bool {
	sep := strings.Index(s, "://")
	if sep < 0 {
		return false
	}
	rest := s[sep+3:]
	authority := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority = rest[:i]
	}
	if strings.IndexByte(authority, '@') >= 0 {
		return true
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	return strings.IndexByte(rest, '?') >= 0
}

var urlStart = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://`)

// InText cleans every URL in a line of text, such as the error of a failed
// request, with URL. A URL right after a double quote (how Go prints the URL
// of a failed request) runs to the closing quote, so a space or an escaped
// quote in its query does not end it early; any other URL ends at white space
// or a quote.
func InText(s string) string {
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		loc := urlStart.FindStringIndex(s[pos:])
		if loc == nil {
			break
		}
		start := pos + loc[0]
		end := pos + loc[1]
		if start > 0 && s[start-1] == '"' {
			for end < len(s) && s[end] != '"' {
				if s[end] == '\\' && end+1 < len(s) {
					end++
				}
				end++
			}
		} else {
			// A password may hold a space, quote or "<": when the text after
			// "scheme://" is "user:...@" (see textUserinfo), the URL goes on
			// past it.
			if m := textUserinfo.FindString(s[end:]); m != "" && !portLike.MatchString(s[end:]) {
				end += len(m)
			}
			for end < len(s) && !strings.ContainsRune(" \t\r\n\"'<>", rune(s[end])) {
				end++
			}
		}
		b.WriteString(s[pos:start])
		b.WriteString(URL(s[start:end]))
		pos = end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// Err is the text of err with any URL it quotes cleaned. The URL of a
// *url.Error (what an HTTP client returns) is parsed and printed without
// userinfo, query and fragment, so a redirect target such as "/x?apikey=..."
// is cleaned too, which InText cannot recognise as a URL. An unparsable URL is
// left out. Other text goes through InText.
func Err(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		cleaned := &url.Error{Op: ue.Op, URL: safeURL(ue.URL), Err: errors.New(dropURLQuotes(InText(ue.Err.Error()), ue))}
		return cleaned.Error()
	}
	return InText(err.Error())
}

// dropURLQuotes removes the quoted segments of a request error's reason that
// could repeat a secret of the URL (an invalid port, a bad scheme). When the
// URL parses, that is a segment holding the userinfo, the password, the query,
// the fragment or the whole URL (a piece of fewer than 4 characters counts
// only when the segment is exactly that piece), or any segment with "://".
// When it does not parse, any segment of 4 or more characters that occurs in
// the URL goes, and for a parse error every segment does. Other quotes, such
// as the names in a certificate error or a header name, are real diagnostics
// and stay.
func dropURLQuotes(reason string, ue *url.Error) string {
	var pieces []string
	u, perr := url.Parse(ue.URL)
	parsed := perr == nil && u.Opaque == "" && (u.Scheme == "" || u.Host != "")
	if parsed {
		pieces = append(pieces, ue.URL, u.RawQuery, u.Fragment)
		if u.User != nil {
			pieces = append(pieces, u.User.String(), u.User.Username())
			if pw, ok := u.User.Password(); ok {
				pieces = append(pieces, pw)
			}
		}
	}
	out := quotedText.ReplaceAllStringFunc(reason, func(q string) string {
		inner := strings.TrimSpace(q)
		inner = inner[1 : len(inner)-1]
		inner = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(inner)
		if ue.Op == "parse" {
			return ""
		}
		if inner == "" {
			return q
		}
		if !parsed {
			// A quoted port (Go prints `invalid port ":ab"`) is dropped at any
			// length; other text taken from the URL only from 4 characters up.
			if (len(inner) >= 4 || strings.HasPrefix(inner, ":")) && strings.Contains(ue.URL, inner) {
				return ""
			}
			return q
		}
		if strings.Contains(inner, "://") {
			return ""
		}
		for _, p := range pieces {
			if p != "" && (inner == p || (len(p) >= 4 && strings.Contains(inner, p))) {
				return ""
			}
		}
		return q
	})
	return strings.TrimSpace(out)
}

// safeURL is the URL of a failed request: a relative redirect target such as
// "/x?k=v" is allowed, anything that does not parse or is opaque is not.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || (u.Scheme != "" && u.Host == "") {
		return "<invalid URL>"
	}
	if u.Scheme == "" && u.Host == "" && !strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "?") {
		// Not a relative redirect target: "SECRET@host/x", "tok_SECRET".
		return "<invalid URL>"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	// A path can hold a whole URL ("/https://u:pw@h/x"): clean that too.
	return InText(u.String())
}

var quotedText = regexp.MustCompile(`\s*"(?:[^"\\]|\\.)*"`)

// ParseError is why url.Parse failed, without any URL text. A *url.Error holds
// the whole URL, and its reason can quote a piece of it (an invalid escape, a
// bad port), so the URL is dropped and quoted text is removed from the reason.
// Nothing is printed of a URL that does not parse: no redaction can tell where
// its userinfo ends.
func ParseError(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return strings.TrimSpace(quotedText.ReplaceAllString(err.Error(), ""))
}

// ConfigURL is a configured or fetched URL as it may be printed in an error or
// a log: parsed, without userinfo, query and fragment. A URL that does not parse
// is not printed at all, because no cut of the raw text is reliable for it
// (no "://", an unescaped "/" or quote in the password). Empty stays empty.
func ConfigURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid URL>"
	}
	if u.Opaque != "" || u.Scheme == "" || u.Host == "" {
		// "user:pw@host" parses with scheme "user", "SECRET@host" as a bare path.
		return "<invalid URL>"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}
