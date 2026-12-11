// Package redact removes secrets from values the gateway prints about its own
// configuration, such as a backend URL on /servers or in a health error.
package redact

import (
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
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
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
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if strings.IndexByte(rest, '?') >= 0 {
		return true
	}
	authority := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority = rest[:i]
	}
	return strings.IndexByte(authority, '@') >= 0
}

var urlInText = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+`)

// InText cleans every URL in a line of text, such as the error of a failed
// request, with URL.
func InText(s string) string {
	return urlInText.ReplaceAllStringFunc(s, URL)
}
