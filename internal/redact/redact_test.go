package redact_test

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/redact"
)

func TestURL(t *testing.T) {
	cases := []struct{ name, in, want string }{
		// Secrets removed.
		{"userinfo with password", "http://user:pw-SECRET@127.0.0.1:18481/base", "http://127.0.0.1:18481/base"},
		{"user only", "https://token-SECRET@example.com/mcp", "https://example.com/mcp"},
		{"query", "https://example.com/mcp?api_key=SECRET", "https://example.com/mcp"},
		{"several pairs", "https://example.com/mcp?a=1&api_key=SECRET&b=2", "https://example.com/mcp"},
		{"repeated key", "https://example.com/mcp?k=1&k=SECRET", "https://example.com/mcp"},
		{"semicolon pairs", "https://example.com/mcp?a=1;key=SECRET", "https://example.com/mcp"},
		{"empty query", "https://example.com/mcp?", "https://example.com/mcp"},
		{"value only query", "https://example.com/mcp?SECRET", "https://example.com/mcp"},
		{"fragment", "https://example.com/mcp#access_token=SECRET", "https://example.com/mcp"},
		{"all three", "http://u:p@h:1/a/b?k=SECRET#f", "http://h:1/a/b"},
		{"at sign in password", "http://u:p@ss@h/x", "http://h/x"},
		{"at sign in query", "http://h/x?email=a@b.c", "http://h/x"},
		{"json looking query", `http://h/x?cfg={"key":"SECRET"}`, "http://h/x"},
		{"no path", "http://u:p@h?k=v", "http://h"},
		{"ipv6", "http://u:p@[::1]:8080/x?k=v", "http://[::1]:8080/x"},
		{"non-ASCII", "http://u:p@h/café?k=ü", "http://h/café"},
		{"encoded at in userinfo", "http://us%40er:p@h/x", "http://h/x"},
		{"upper-case scheme", "HTTP://u:p@h/x", "HTTP://h/x"},
		{"question mark in password", "http://u:pa?ss@h/x", "http://h/x"},
		{"hash in password", "http://u:pa#ss@h/x", "http://h/x"},
		{"question mark in user only", "http://tok?en@h:1/x?k=v", "http://h:1/x"},
		// Left alone.
		{"plain", "http://localhost:3001", "http://localhost:3001"},
		{"path with at sign", "http://h/users/@me", "http://h/users/@me"},
		{"path with colon", "http://h/a:b", "http://h/a:b"},
		{"https with port and path", "https://example.com:8443/v1/mcp", "https://example.com:8443/v1/mcp"},
		{"stdio form", "stdio:npx -y server", "stdio:npx -y server"},
		{"empty", "", ""},
		{"schemeless", "example.com/x", "example.com/x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := redact.URL(c.in); got != c.want {
				t.Errorf("URL(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestHasSecret(t *testing.T) {
	for in, want := range map[string]bool{
		"http://u:p@h/x":        true,
		"http://u@h/x":          true,
		"http://h/x?k=v":        true,
		"http://h/x?":           true,
		"http://h/x#frag":       false,
		"http://u:pa#ss@h/x":    true,
		"http://u:pa?ss@h/x":    true,
		"http://h/x#a?b":        false,
		"http://h/a@b":          false,
		"http://h:80/x":         false,
		"http://localhost:3001": false,
		"":                      false,
	} {
		if got := redact.HasSecret(in); got != want {
			t.Errorf("HasSecret(%q) = %v, want %v", in, got, want)
		}
	}
}

// Text with a URL in it, such as the error of a failed request: every
// URL-looking token is cleaned and the rest is left as is.
func TestInText(t *testing.T) {
	in := `unreachable: Get "http://u:***@127.0.0.1:1/base?apikey=SECRET": dial tcp 127.0.0.1:1: connect: connection refused`
	want := `unreachable: Get "http://127.0.0.1:1/base": dial tcp 127.0.0.1:1: connect: connection refused`
	if got := redact.InText(in); got != want {
		t.Errorf("InText = %q, want %q", got, want)
	}
	if got := redact.InText("no url here: dial tcp 1.2.3.4:5"); got != "no url here: dial tcp 1.2.3.4:5" {
		t.Errorf("InText changed plain text: %q", got)
	}
}

func TestInTextQuotedURLWithSpaceOrQuote(t *testing.T) {
	for in, want := range map[string]string{
		`Get "http://h/x?k=SECRET one two": dial tcp: refused`:  `Get "http://h/x": dial tcp: refused`,
		`Get "http://h/x?k=SEC\"RET tail": dial tcp: refused`:   `Get "http://h/x": dial tcp: refused`,
		`bad url http://u:pw@h/x?k=SECRET and more text`:        `bad url http://h/x and more text`,
		`two "http://a/x?k=S1 s" and "http://b:p@c/y?z=S2" end`: `two "http://a/x" and "http://c/y" end`,
		`unterminated "http://h/x?k=SECRET tail`:                `unterminated "http://h/x`,
	} {
		if got := redact.InText(in); got != want {
			t.Errorf("InText(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestErr(t *testing.T) {
	ue := func(raw string) error {
		return &url.Error{Op: "Get", URL: raw, Err: errors.New("stopped after 10 redirects")}
	}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"relative":       {ue("/x?apikey=SECRET"), `Get "/x": stopped after 10 redirects`},
		"empty query":    {ue("/x?"), `Get "/x": stopped after 10 redirects`},
		"query only":     {ue("?apikey=SECRET"), `Get "": stopped after 10 redirects`},
		"absolute":       {ue("http://u:p@h:1/x?k=SECRET#f"), `Get "http://h:1/x": stopped after 10 redirects`},
		"wrapped":        {fmt.Errorf("probe: %w", ue("/x?k=SECRET")), `Get "/x": stopped after 10 redirects`},
		"unparsable":     {ue("http://h/a b%zz?k=SECRET"), `Get "<invalid URL>": stopped after 10 redirects`},
		"url in cause":   {&url.Error{Op: "Get", URL: "http://h/", Err: errors.New("see http://u:p@o/x?k=SECRET now")}, `Get "http://h/": see http://o/x now`},
		"bare userinfo":  {ue("SECRET@host/x"), `Get "<invalid URL>": stopped after 10 redirects`},
		"bare token":     {ue("tok_SECRET"), `Get "<invalid URL>": stopped after 10 redirects`},
		"relative frag":  {ue("/x?k=v#f"), `Get "/x": stopped after 10 redirects`},
		"embedded url":   {ue("/https://u:SECRET@h/x?q=SECRET#SECRET"), `Get "/https://h/x": stopped after 10 redirects`},
		"network path":   {ue("//h/x?k=v"), `Get "//h/x": stopped after 10 redirects`},
		"plain text":     {errors.New("dial tcp 127.0.0.1:1: refused"), "dial tcp 127.0.0.1:1: refused"},
		"plain with url": {errors.New("fetch http://u:p@h/x?k=SECRET failed"), "fetch http://h/x failed"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := redact.Err(c.err); got != c.want {
				t.Errorf("Err = %q, want %q", got, c.want)
			}
		})
	}
}

func TestParseError(t *testing.T) {
	for _, raw := range []string{
		"//user:pw12345@h:abc",
		"http://u:pa/ss@host:1",
		"http://u:p%zzw@host/x?token=abc",
		"http://u:pw@[::1/x",
		"http://u:pw@h\x7f/x",
	} {
		_, err := url.Parse(raw)
		if err == nil {
			t.Fatalf("%q parsed", raw)
		}
		got := redact.ParseError(err)
		if got == "" {
			t.Errorf("%q: empty reason", raw)
		}
		for _, bad := range []string{"pw12345", "pa/ss", "%zz", "token", "abc", "@", "http:", "x?"} {
			if strings.Contains(got, bad) {
				t.Errorf("%q: reason %q contains %q", raw, got, bad)
			}
		}
	}
	if got := redact.ParseError(errors.New("plain failure")); got != "plain failure" {
		t.Errorf("got %q", got)
	}
}

func TestConfigURL(t *testing.T) {
	for _, raw := range []string{
		"//user:pw@h/x",
		"user:pw@host",
		"http://u:pa/ss@h",
		`http://u:p"w@h`,
		"http://u:pw@[::1]:8080/x",
		"http://h/x?token=x",
		"http://u:p%40w@h/x#frag",
		"http://user:pw@h:abc/x?token=x",
		"http:///user:pw@h",
		"SECRET@host",
		"tok_SECRET",
		"SECRET@host/x",
	} {
		got := redact.ConfigURL(raw)
		for _, bad := range []string{"SECRET", "pw", "pa", "ss", "token", "frag", "user", "p%40w", `p"w`, "u:"} {
			if strings.Contains(got, bad) {
				t.Errorf("ConfigURL(%q) = %q contains %q", raw, got, bad)
			}
		}
	}
	if got := redact.ConfigURL(""); got != "" {
		t.Errorf("empty = %q", got)
	}
	if got := redact.ConfigURL("http://u:pw@[::1]:8080/x"); got != "http://[::1]:8080/x" {
		t.Errorf("ipv6 = %q", got)
	}
	if got := redact.ConfigURL("https://h.example/mcp?k=v"); got != "https://h.example/mcp" {
		t.Errorf("plain = %q", got)
	}
}

func TestParseErrorQuotesAndNil(t *testing.T) {
	if got := redact.ParseError(nil); got != "" {
		t.Errorf("nil = %q", got)
	}
	for _, raw := range []string{
		"http://h/%\"SECRET",
		"http://user:p\"wsecret/rest@h:x",
		"http://u:p\"w@h:SECRETPORT/x",
		"http://u:%\"SECRETPW@h",
	} {
		_, err := url.Parse(raw) //nolint:staticcheck // invalid on purpose
		if err == nil {
			t.Fatalf("%q parsed", raw)
		}
		got := redact.ParseError(err)
		for _, bad := range []string{"SECRET", "secret", "S\"", "\"", "wsecret"} {
			if strings.Contains(got, bad) {
				t.Errorf("%q: reason %q contains %q", raw, got, bad)
			}
		}
	}
	// An escaped quote inside the quoted text.
	if got := redact.ParseError(errors.New(`bad "p\"wsecret" here`)); strings.Contains(got, "wsecret") {
		t.Errorf("leaks: %q", got)
	}
}

// The reason of a failed request does not quote a piece of the URL.
func TestErrParseFailureQuotes(t *testing.T) {
	for _, raw := range []string{"http://h:SECRET", "http://[SECRET]/", "SECRETU:SECRETPW@h/x"} {
		_, perr := url.Parse(raw) //nolint:staticcheck // invalid on purpose
		if perr == nil {
			// A URL that parses but has an unusable scheme, as the client sees it.
			perr = &url.Error{Op: "Get", URL: raw, Err: errors.New(`unsupported protocol scheme "SECRETU"`)}
		}
		got := redact.Err(perr)
		if strings.Contains(got, "SECRET") {
			t.Errorf("%q: Err = %q", raw, got)
		}
	}
}

// Quotes that are not a piece of the URL are real diagnostics and stay.
func TestErrKeepsDiagnosticQuotes(t *testing.T) {
	for _, reason := range []string{
		`tls: failed to verify certificate: x509: certificate signed by unknown authority (possibly because of "crypto/rsa: verification error" while trying to verify candidate authority certificate "Root CA")`,
		`net/http: invalid header field value for "Authorization"`,
	} {
		err := &url.Error{Op: "Get", URL: "https://h.example/x?k=SECRET", Err: errors.New(reason)}
		if got, want := redact.Err(err), `Get "https://h.example/x": `+reason; got != want {
			t.Errorf("Err = %q, want %q", got, want)
		}
	}
}

// Short quotes that merely occur inside the URL are diagnostics, not leaks.
func TestErrKeepsShortQuotes(t *testing.T) {
	for _, c := range []struct{ url, reason string }{
		{"https://h.example/x", `unsupported protocol scheme "h"`},
		{"https://h.example/x", `invalid header field name "/"`},
		{"ftp://u:p@h/x", `unsupported protocol scheme "ftp"`},
	} {
		got := redact.Err(&url.Error{Op: "Get", URL: c.url, Err: errors.New(c.reason)})
		if want := `Get "` + redact.ConfigURL(c.url) + `": ` + c.reason; got != want {
			t.Errorf("Err = %q, want %q", got, want)
		}
	}
	got := redact.Err(&url.Error{Op: "Get", URL: "ftp://u:p@h/x", Err: errors.New(`bad userinfo "p"`)})
	if strings.Contains(got, `"p"`) {
		t.Errorf("password quote kept: %q", got)
	}
}

func TestInTextURLAfterPrefixDoesNotPanic(t *testing.T) {
	for _, in := range []string{"x http://", "failed: http://", "bad endpoint: http://", "a b c https://u:SECRET@h/x?k=SECRET tail"} {
		got := redact.InText(in)
		if strings.Contains(got, "SECRET") {
			t.Errorf("redact.InText(%q) = %q, leaks SECRET", in, got)
		}
	}
	if got := redact.InText("see https://u:SECRET@h/x?k=1 now"); got != "see https://h/x now" {
		t.Errorf("InText kept the wrong text: %q", got)
	}
	_ = redact.Err(&url.Error{Op: "Get", URL: "/a/http://", Err: errors.New("x")})
	_ = redact.Err(&url.Error{Op: "Get", URL: "http://h/", Err: errors.New("unknown scheme foo://")})
}

func TestErrDropsShortPortQuote(t *testing.T) {
	for _, raw := range []string{"http://h:ab/x", "http://u:p1@h:ab/x"} {
		got := redact.Err(&url.Error{Op: "Get", URL: raw, Err: errors.New(`invalid port ":ab" after host`)})
		if strings.Contains(got, "ab") {
			t.Errorf("Err for %q = %q, keeps the port text", raw, got)
		}
	}
}

func TestURLNestedSchemeAndOpenQuote(t *testing.T) {
	for _, in := range []string{
		"http://http://u:SECRET@h/x",
		`Get "http://http://u:SECRET@h/x": boom`,
		"x://y://u:SECRET@h/?q=1",
		`x "A:// http://SECRETUSER:SECRET@h/p?k=SECRETQ#SECRETF`,
	} {
		if got := redact.InText(in); strings.Contains(got, "SECRET") {
			t.Errorf("InText(%q) = %q, leaks", in, got)
		}
	}
}

func TestURLNestedUserinfoWithQueryOrAt(t *testing.T) {
	for _, in := range []string{
		"https://h//SECRETU:SECRETP?x@h2/",
		"https://h//SECRETU:SECRETP#x@h2/",
		"https://h//SECRETU:SECRETP@SECRETP@h2/",
	} {
		if got := redact.InText(in); strings.Contains(got, "SECRET") {
			t.Errorf("InText(%q) = %q, leaks", in, got)
		}
	}
}

// Rarer credential-bearing shapes (#394). Every planted marker must go.
var rareShapes = []string{
	`https://h/a/\/USERX:PASSX@h2/p?q=QUERYX#FRAGX`,
	`https://h/a/%2F%2FUSERX:PASSX@h2/p?q=QUERYX#FRAGX`,
	`https://h/a/%2f%2fUSERX:PASSX@h2/p?q=QUERYX#FRAGX`,
	`https://h/a/\\USERX:PASSX@h2/p?q=QUERYX#FRAGX`,
	`https://h/a/%2F/USERX:PASSX@h2/p?q=QUERYX#FRAGX`,
	`https://h/a//USERX:PASSX/more@h2/p?q=QUERYX#FRAGX`,
	`https://h/a//USERX:PA/SS@h2`,
	`https://USERX:PASSX PASSX@h/p?q=QUERYX#FRAGX`,
	`https://USERX:PASSX"PASSX@h/p?q=QUERYX#FRAGX`,
	`https://USERX:PASSX'PASSX@h/p?q=QUERYX#FRAGX`,
	`https://USERX:PASSX<PASSX@h/p?q=QUERYX#FRAGX`,
	`https://USERX:PASSX	PASSX@h/p?q=QUERYX#FRAGX`,
	`Get "https://USERX:PASSX PASSX@h/p?q=QUERYX#FRAGX": boom`,
	`failed https://USERX:PASSX PASSX@h/p?q=QUERYX#FRAGX now`,
}

func TestRareShapesLeakNothing(t *testing.T) {
	for _, in := range rareShapes {
		for _, m := range []string{"USERX", "PASSX", "QUERYX", "FRAGX"} {
			if got := redact.InText(in); strings.Contains(got, m) {
				t.Errorf("InText(%q) = %q, leaks %s", in, got, m)
			}
			if got := redact.Err(errors.New(in)); strings.Contains(got, m) {
				t.Errorf("Err(%q) = %q, leaks %s", in, got, m)
			}
		}
	}
}

func TestRareShapesExactOutput(t *testing.T) {
	cases := map[string]string{
		`https://h/a/\/USERX:PASSX@h2/p`:   "https://h/a//h2/p",
		`https://USERX:PA SS@h/p?q=QUERYX`: "https://h/p",
		`see https://USERX:PA SS@h/p now`:  "see https://h/p now",
		`https://h/a//USERX:PA/SS@h2`:      "https://h/a//h2",
	}
	for in, want := range cases {
		if got := redact.InText(in); got != want {
			t.Errorf("InText(%q) = %q, want %q", in, got, want)
		}
	}
}

// Ordinary credential-free text stays as it is. Rule: a nested authority loses
// its userinfo only when it looks like "user:password@"; a bare "x//b@c" in a
// path is not a credential.
func TestOrdinaryTextUnchanged(t *testing.T) {
	for _, in := range []string{
		"https://h/a/b@c/d",
		"https://h/users/@me",
		"https://h/a/%2F%2Fb@c",
		`https://h/a/\b@c`,
		"mail me at bob@example.com about http://h/x",
		"see https://h/x and email bob@example.com",
		"clone git@github.com:x/y.git and https://github.com/x/y",
		"http://localhost:8080 mail a@b.com",
		"http://localhost: see a@b.com",
		"https://example.com/a b c@d",
		"https://example.com: a@b.com",
		`"https://h/x" then a:b@c`,
		"https://h/a/b:c",
		// Prose after a host:port or an IPv6 host is not a password (#394 review).
		"dial http://localhost:8080, contact admin@x.com",
		"get https://example.com:443: a@b.com failed",
		"dial http://localhost:8080: connection refused; mail ops@example.com",
		"http://[::1]:8080 a@b.com",
		"http://[::1]:8080, a@b.com",
		"http://[2001:db8::1]:8080 a@b.com",
		"dial http://[fe80::1]:9 a@b.com",
		"http://localhost:8080. Contact a@b.com",
		"http://localhost:8080; a@b.com",
		"(http://localhost:8080) a@b.com",
		"http://localhost:8080' a@b.com",
		"http://localhost:8080<a@b.com",
		"http://localhost:8080\ta@b.com",
		"http://localhost: a@b.com",
		"http://example.com:abc, contact a@b.com",
		"http://example.com:abc and then a b c@d",
	} {
		if got := redact.InText(in); got != in {
			t.Errorf("InText(%q) = %q, want unchanged", in, got)
		}
	}
}

func FuzzInTextNoCredentialLeak(f *testing.F) {
	for _, pw := range []string{"", " x", "/y", "\\z", "%2F", `"q`, "'q", "<q", "a@b", "?#", "\tt"} {
		f.Add(pw, "?q=", "#f")
	}
	const marks = "USERX PASSX QUERYX FRAGX"
	f.Fuzz(func(t *testing.T, pw, query, frag string) {
		// Shapes the package promises to clean: the password may hold any
		// character except "/", "\\", "%" (kept out so the fuzzer cannot end
		// the authority or forge a separator) and line breaks. It always starts
		// with PASSX, so it is never a bare port.
		if strings.ContainsAny(pw+query+frag, "/\\%\r\n") {
			return
		}
		// White space or a quote in an unquoted query or fragment ends the URL
		// in InText; that is documented behaviour, not the subject here.
		if strings.ContainsAny(query+frag, " \t\"'<>") {
			return
		}
		// A top-level password run holds at most one break and no "," or ";"
		// when it holds one (textUserinfo); more is prose and ends the URL.
		if n := strings.Count(pw, " ") + strings.Count(pw, "\t") + strings.Count(pw, "\"") + strings.Count(pw, "'") + strings.Count(pw, "<") + strings.Count(pw, ">"); n > 1 || (n == 1 && strings.ContainsAny(pw, ",;")) {
			return
		}
		pass := "PASSX" + pw
		q, fr := "?QUERYX"+query, "#FRAGX"+frag
		shapes := []string{"https://USERX:" + pass + "@h/p" + q + fr}
		if !strings.ContainsAny(pw, ",;") { // the opening quote is a break
			shapes = append(shapes, `https://USERX:"`+pass+"@h/p"+q+fr)
		}
		if !strings.ContainsAny(pass, " \t\"'<>") {
			shapes = append(shapes,
				"http://http://USERX"+pass+"@h/x"+q+fr,
				"https://h/https://USERX"+pass+"@h2/p"+q+fr,
				`https://h/a/\/USERX:`+pass+"@h2/p"+q+fr,
				"https://h/a/%2F%2FUSERX:"+pass+"@h2/p"+q+fr,
				"https://h/a//USERX:"+pass+"@h2/p"+q+fr,
				"https://h/a//USERX"+pass+"@h2/p"+q+fr,
				"https://h/a//:"+pass+"@h2/p"+q+fr)
		}
		for _, in := range shapes {
			for _, got := range []string{redact.InText(in), redact.Err(errors.New(in))} {
				for _, m := range strings.Fields(marks) {
					if strings.Contains(got, m) {
						t.Fatalf("%q -> %q leaks %s", in, got, m)
					}
				}
			}
		}
	})
}

// A nested token with no password after a scheme was cut before #394 and must
// stay cut, through InText and through the URL of a *url.Error.
func TestNestedTokenAfterScheme(t *testing.T) {
	cases := map[string]string{
		"http://http://TOKX@h/x":                  "http://http://h/x",
		"https://h/https://TOKX@h2/p":             "https://h/https://h2/p",
		`https://h/https:\\TOKX@h2/p`:             "https://h/https://h2/p",
		"https://h/https%3A%2F%2FTOKX@h2/p":       "https://h/https%3A//h2/p",
		"see http://http://TOKX@h/x?q=QUERYX now": "see http://http://h/x now",
	}
	for in, want := range cases {
		if got := redact.InText(in); got != want {
			t.Errorf("InText(%q) = %q, want %q", in, got, want)
		}
		if got := redact.Err(errors.New(in)); strings.Contains(got, "TOKX") {
			t.Errorf("Err(%q) = %q, leaks TOKX", in, got)
		}
	}
	for _, raw := range []string{"http://http://TOKX@h/x", "https://h/https://TOKX@h2/p"} {
		got := redact.Err(&url.Error{Op: "Get", URL: raw, Err: errors.New("boom")})
		if strings.Contains(got, "TOKX") {
			t.Errorf("Err(url.Error %q) = %q, leaks TOKX", raw, got)
		}
	}
	if got := redact.Err(&url.Error{Op: "Get", URL: "http://http://TOKX@h/x", Err: errors.New("boom")}); got != `Get "http://http://h/x": boom` {
		t.Errorf("Err(url.Error) = %q", got)
	}
}

// A top-level password that starts with a quote or "<" is cut. One that
// starts with white space, or with 1-5 digits then white space or a quote,
// reads as host:port followed by prose and is documented as not cut.
func TestTopLevelPasswordLeadingQuote(t *testing.T) {
	for in, want := range map[string]string{
		`https://USERX:"PASSX"@h/p`:     "https://h/p",
		`https://USERX:'PASSX'@h/p`:     "https://h/p",
		`https://USERX:<PASSX>@h/p`:     "https://h/p",
		`see https://USERX:"PA SS"@h/p`: "see https://h/p",
	} {
		if got := redact.InText(in); got != want {
			t.Errorf("InText(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{
		"https://USERX: PASSX@h/p",
		"https://USERX:12345 PASSX@h/p",
	} {
		if got := redact.InText(in); got != in {
			t.Errorf("InText(%q) = %q, documented as unchanged; update the doc comment on textUserinfo and the CHANGELOG if this changed", in, got)
		}
	}
}

// Everything origin/main cut must still be cut (security floor). Each input
// plants USERX/PASSX/TOKX; none may survive InText or Err.
func TestNothingMainRedactedLeaks(t *testing.T) {
	for _, in := range []string{
		"https://h/a//:PASSX@h2/p",
		"https://h/x//:PASSX@h2",
		"https://h/a//TOKX@h2/p",
		"https://h/a//TOKX@h2",
		"https://h/a//TOKX\fz@h2/p",
		`https://h/a//TOKX\z@h2`,
		"https://h/a//USERX:PASSX@h2/p",
		"https://h/a///TOKX@h2/p",
		"http://http://TOKX@h/x",
		"http://http://USERX:PASSX@h/x",
		"https://h//USERX:PASSX?x@h2/",
		"https://h/a//TOKX@h2/p?q=PASSX#PASSX",
		"x https://h/a//TOKX@h2/p y",
		`Get "https://h/a//TOKX@h2/p": boom`,
	} {
		for _, m := range []string{"USERX", "PASSX", "TOKX"} {
			if got := redact.InText(in); strings.Contains(got, m) {
				t.Errorf("InText(%q) = %q, leaks %s", in, got, m)
			}
			if got := redact.Err(errors.New(in)); strings.Contains(got, m) {
				t.Errorf("Err(%q) = %q, leaks %s", in, got, m)
			}
		}
	}
}

// Honest side effect, same as origin/main: after a bare "//" in a path, text
// before an "@" is cut as a token.
func TestBareSlashesTokenCutLikeMain(t *testing.T) {
	for in, want := range map[string]string{
		"https://h/a//b@c":       "https://h/a//c",
		"https://h/a//TOKX@h2/p": "https://h/a//h2/p",
		"https://h/a//b@c/d@e":   "https://h/a//c/d@e",
	} {
		if got := redact.InText(in); got != want {
			t.Errorf("InText(%q) = %q, want %q", in, got, want)
		}
	}
}

// Documented over-cut: a path with "//", a ":" and a later "@" reads as
// userinfo with a password that holds "/".
func TestPathColonOverCutIsDocumented(t *testing.T) {
	for in, want := range map[string]string{
		"https://example.com/docs//x:y/z@w": "https://example.com/docs//w",
		"https://h/a//10:30/meeting@home":   "https://h/a//home",
	} {
		if got := redact.InText(in); got != want {
			t.Errorf("InText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPercent5CSeparators(t *testing.T) {
	for _, in := range []string{
		"https://h/a/%5C%5CUSERX:PASSX@h2/p",
		"https://h/a/%5c%5cUSERX:PASSX@h2/p",
		"https://h/a/%5C/USERX:PASSX@h2/p",
		`https://h/a/\/:PASSX@h2/p`,
		"https://h/a/%2F%5C:PASSX@h2/p",
		"https://h/https%3A%5C%5CTOKX@h2/p",
	} {
		for _, m := range []string{"USERX", "PASSX", "TOKX"} {
			if got := redact.InText(in); strings.Contains(got, m) {
				t.Errorf("InText(%q) = %q, leaks %s", in, got, m)
			}
		}
	}
}

// Port rule of textUserinfo: 1-5 digits ending at a non-password character is
// a port; six digits are a password; a quote ends a port.
func TestPortRuleBoundaries(t *testing.T) {
	cut := map[string]string{
		"https://USERX:123456 PASSX@h/p":   "https://h/p",
		"https://USERX:1234567 PASSX@h/p":  "https://h/p",
		"https://USERX:123456\"PASSX@h/p":  "https://h/p",
		"https://USERX:12345678 PASSX@h/p": "https://h/p",
		"https://USERX:PASSX1 PASSX@h/p":   "https://h/p",
	}
	for in, want := range cut {
		if got := redact.InText(in); got != want {
			t.Errorf("InText(%q) = %q, want %q", in, got, want)
		}
	}
	kept := []string{
		"https://USERX:12345 PASSX@h/p",
		"https://USERX:1 PASSX@h/p",
		"https://USERX:80'PASSX@h/p",
		"https://USERX:80\"PASSX@h/p",
		"https://USERX:80<PASSX@h/p",
		"https://USERX:80>PASSX@h/p",
		"https://USERX:80, PASSX@h/p",
		"https://USERX:80; PASSX@h/p",
		"https://USERX:80) PASSX@h/p",
		"https://USERX:80. PASSX@h/p",
	}
	for _, in := range kept {
		if got := redact.InText(in); got != in {
			t.Errorf("InText(%q) = %q, documented as unchanged (port rule)", in, got)
		}
	}
}

// The password run may hold one break, not more, and no "," or ";": these are
// prose and end the URL at the first white space (documented, as in main).
func TestPasswordRunLimits(t *testing.T) {
	for _, in := range []string{
		"see http://u:a b c@h/p",
		"see http://u:a, b@h/p",
		"see http://u:a; b@h/p",
		"see http://u:a b,c@h/p",
	} {
		if got := redact.InText(in); got != in {
			t.Errorf("InText(%q) = %q, want unchanged (run limit)", in, got)
		}
	}
	// One break and an "@" read as userinfo.
	if got, want := redact.InText("http://example.com:x y@z.com"), "http://z.com"; got != want {
		t.Errorf("InText = %q, want %q", got, want)
	}
}
