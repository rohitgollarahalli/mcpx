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
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return head + authority + path
}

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
		end := start + loc[1]
		if start > 0 && s[start-1] == '"' {
			for end < len(s) && s[end] != '"' {
				if s[end] == '\\' && end+1 < len(s) {
					end++
				}
				end++
			}
		} else {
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
		cleaned := &url.Error{Op: ue.Op, URL: safeURL(ue.URL), Err: errors.New(InText(ue.Err.Error()))}
		return cleaned.Error()
	}
	return InText(err.Error())
}

func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid URL>"
	}
	u.User, u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = nil, "", false, "", ""
	return u.String()
}
