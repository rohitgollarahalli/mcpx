package proxy

import (
	"net/http"
	"net/url"
	"strings"
)

// minSecretLen is the shortest value of a backend URL that is looked for in a
// Location as text. Shorter query values ("json", "1") are only matched as a
// whole name=value pair, or they would hide ordinary redirects.
const minSecretLen = 8

// urlSecrets is what the gateway knows about a backend URL that a backend's
// redirect may repeat to the client: the query pairs, and the longer query
// values and the password as text.
type urlSecrets struct {
	pairs map[[2]string]bool
	texts []string
}

func newURLSecrets(raw string) *urlSecrets {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	s := &urlSecrets{pairs: map[[2]string]bool{}}
	for _, p := range splitQuery(u.RawQuery) {
		s.pairs[[2]string{p.name, p.value}] = true
		if len(p.value) >= minSecretLen {
			s.texts = append(s.texts, p.value)
		}
	}
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && len(pw) >= minSecretLen {
			s.texts = append(s.texts, pw)
		}
	}
	if len(s.pairs) == 0 && len(s.texts) == 0 {
		return nil
	}
	return s
}

type queryPair struct{ raw, name, value string }

func splitQuery(q string) []queryPair {
	if q == "" {
		return nil
	}
	var out []queryPair
	for _, raw := range strings.Split(q, "&") {
		name, value, _ := strings.Cut(raw, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		if v, err := url.QueryUnescape(value); err == nil {
			value = v
		}
		out = append(out, queryPair{raw, name, value})
	}
	return out
}

// cleanLocation stops a redirect from handing the backend URL's secrets to the
// client. A query pair of the configured URL is dropped from every Location
// header; a Location that still contains a long query value or the password,
// in any part of it, is removed. The rest of the value is left as the backend
// sent it. It does nothing for a URL with no query and no password.
func (s *urlSecrets) cleanLocation(h http.Header) {
	if s == nil {
		return
	}
	vals := h.Values("Location")
	if len(vals) == 0 {
		return
	}
	var kept []string
	for _, loc := range vals {
		if loc = s.clean(loc); loc != "" {
			kept = append(kept, loc)
		}
	}
	h.Del("Location")
	for _, loc := range kept {
		h.Add("Location", loc)
	}
}

func (s *urlSecrets) clean(loc string) string {
	if i := strings.IndexByte(loc, '?'); i >= 0 {
		query, frag := loc[i+1:], ""
		if j := strings.IndexByte(query, '#'); j >= 0 {
			query, frag = query[:j], query[j:]
		}
		var keep []string
		for _, p := range splitQuery(query) {
			if !s.pairs[[2]string{p.name, p.value}] {
				keep = append(keep, p.raw)
			}
		}
		loc = loc[:i]
		if len(keep) > 0 {
			loc += "?" + strings.Join(keep, "&")
		}
		loc += frag
	}
	forms := []string{loc}
	if d, err := url.PathUnescape(loc); err == nil {
		forms = append(forms, d)
	}
	for _, text := range s.texts {
		for _, f := range forms {
			if strings.Contains(f, text) {
				return ""
			}
		}
	}
	return loc
}
