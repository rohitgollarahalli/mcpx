package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/rohitgollarahalli/mcpx/internal/redact"
)

// validateOAuthResource rejects resource identifiers that cannot be advertised
// safely or served at their exact metadata path. It must not normalize the
// identifier: the configured value is also the token audience.
func validateOAuthResource(resource string) error {
	u, err := url.Parse(resource)
	if err != nil {
		// url.Error includes the full URL, whose query may contain credentials.
		return fmt.Errorf("invalid URL: %s", redact.ParseError(err))
	}
	if !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("must be an absolute URL with a host")
	}
	// The discovery URL is advertised to unauthenticated clients. Never
	// allow credentials from the configured resource to appear in it.
	if u.User != nil {
		return fmt.Errorf("must not contain userinfo")
	}
	// RFC 8707 forbids fragments. Checking the delimiter also catches an
	// empty fragment, which url.Parse does not retain in URL.Fragment.
	if strings.Contains(resource, "#") {
		return fmt.Errorf("must not contain a fragment")
	}
	// The discovery URL is embedded in a quoted WWW-Authenticate parameter.
	// Percent-encoded quotes and backslashes remain safe in that header.
	if strings.ContainsAny(u.RawQuery, "\"\\") {
		return fmt.Errorf("query must not contain literal double quotes or backslashes; use percent-encoding")
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return fmt.Errorf("query contains invalid percent-encoding: %w", err)
	}

	path := u.EscapedPath()
	if strings.Contains(path, "//") {
		return fmt.Errorf("path must not contain consecutive slashes")
	}
	// Inspect each segment separately so an escaped slash stays part of its
	// segment, while encoded dot segments cannot evade the check.
	for _, escapedSegment := range strings.Split(path, "/") {
		segment, err := url.PathUnescape(escapedSegment)
		if err != nil {
			return fmt.Errorf("path contains invalid percent-encoding: %w", err)
		}
		if segment == "." || segment == ".." {
			return fmt.Errorf("path must not contain dot segments")
		}
	}
	return nil
}
