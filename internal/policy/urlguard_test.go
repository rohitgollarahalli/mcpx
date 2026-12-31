package policy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

const (
	vOK         = 0
	vInternal   = 1
	vUnparsable = 2
)

func TestCheckURL(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		// Public destinations pass. No DNS is done, so names are never resolved.
		{"https://example.com/path?q=1", vOK},
		{"http://93.184.216.34/", vOK},
		{"http://8.8.8.8:8080/x", vOK},
		{"example.com/path", vOK},
		{"example.com:8080/x", vOK},
		{"//example.com/x", vOK},
		{"HTTPS://EXAMPLE.COM", vOK},
		{"http://[2606:4700:4700::1111]/", vOK},
		{"http://localhost.example.com/", vOK},
		{"http://notlocalhost/", vOK},
		{"http://good.com/@127.0.0.1", vOK}, // @ in the path is not userinfo
		{"http://good.com/?u=http://127.0.0.1", vOK},
		{"http://xn--bcher-kva.example/", vOK},  // punycode form of an IDN host
		{"http://bücher.example/", vUnparsable}, // non-ASCII host: fail closed, write punycode
		{"http://1.2.3.4.example/", vOK},

		// Plain internal addresses.
		{"http://127.0.0.1/", vInternal},
		{"http://127.0.0.1:8080/x", vInternal},
		{"http://10.0.0.5/", vInternal},
		{"http://172.16.0.1/", vInternal},
		{"http://192.168.1.1/", vInternal},
		{"http://169.254.169.254/latest/meta-data/", vInternal},
		{"http://0.0.0.0/", vInternal},
		{"http://100.100.100.200/", vInternal}, // Alibaba metadata, CGNAT range
		{"http://[::1]/", vInternal},
		{"http://[::]/", vInternal},
		{"http://[fd00:ec2::254]/latest/meta-data/", vInternal}, // AWS IMDS over IPv6
		{"http://[fe80::1]/", vInternal},
		{"http://[::ffff:127.0.0.1]/", vInternal},
		{"http://[::ffff:7f00:1]/", vInternal},
		{"http://[0:0:0:0:0:ffff:169.254.169.254]/", vInternal},
		{"http://[64:ff9b::7f00:1]/", vInternal},
		{"http://[2002:7f00:1::]/", vInternal}, // 6to4 wrapping 127.0.0.1
		{"http://224.0.0.1/", vInternal},       // multicast v4
		{"http://[ff02::1]/", vInternal},       // multicast v6

		// IPv4 spelled the way inet_aton / WHATWG URL parse it.
		{"http://2130706433/", vInternal},
		{"http://0x7f000001/", vInternal},
		{"http://0X7F000001/", vInternal},
		{"http://0177.0.0.1/", vInternal},
		{"http://017700000001/", vInternal},
		{"http://127.1/", vInternal},
		{"http://127.0.1/", vInternal},
		{"http://0x7f.1/", vInternal},
		{"http://0x7f.0x0.0x0.0x1/", vInternal},
		{"http://0/", vInternal},
		{"http://2852039166/", vInternal}, // 169.254.169.254 as one integer
		{"http://0xa9fea9fe/", vInternal}, // same, hex
		{"http://0251.0376.0251.0376/", vInternal},
		{"http://3232235777/", vInternal}, // 192.168.1.1
		{"http://1.1.1.1/", vOK},
		{"http://16843009/", vOK}, // 1.1.1.1

		// Names that mean loopback.
		{"http://localhost/", vInternal},
		{"http://LOCALHOST:3000/", vInternal},
		{"http://localhost./", vInternal},
		{"http://localhost../", vInternal},
		{"http://foo.localhost/", vInternal},
		{"http://a.b.localhost./", vInternal},
		{"http://localhost.localdomain/", vInternal},
		{"http://metadata.google.internal/computeMetadata/v1/", vInternal},
		{"http://metadata.goog/", vInternal},
		{"http://instance-data/latest/meta-data/", vInternal},
		{"http://instance-data./", vInternal},

		// Trailing dots on an IP.
		{"http://127.0.0.1./", vInternal},
		{"http://127.0.0.1.../", vInternal},
		{"http://[::1]./", vUnparsable},

		// Zone ids.
		{"http://[fe80::1%25eth0]/", vInternal},
		{"http://[fe80::1%eth0]/", vInternal},
		{"http://[::1%25lo]/", vInternal},
		{"http://[2606:4700::1111%25eth0]/", vOK},

		// Userinfo tricks: the host is what follows the last @.
		{"http://good.com@127.0.0.1/", vInternal},
		{"http://good.com:pw@127.0.0.1:80/", vInternal},
		{"http://127.0.0.1@good.com/", vOK},
		{"http://a@b@127.0.0.1/", vInternal},
		{"http://good.com%40127.0.0.1/", vUnparsable}, // %40 decodes to @ inside the host: not a valid host
		{"http://good.com\\@127.0.0.1/", vInternal},   // browsers read \ as /; hosts differ by client, so deny

		// The two backslash readings give different hosts; the stricter wins.
		// Reading A (RFC 3986): host is what follows the last @. Reading B
		// (WHATWG): the authority ends at the backslash.
		{"http://127.0.0.1\\@good.com/", vInternal}, // A ok, B internal
		{"http://127.0.0.1\\@[::1/", vInternal},     // A unparseable, B internal: internal dominates
		{"http://%zz\\@good.com/", vUnparsable},     // A ok, B unparseable: unparseable beats ok
		{"http://good.com\\@example.org/", vOK},     // both readings public

		// Schemes.
		{"HTTP://127.0.0.1/", vInternal},
		{"HtTp://LocalHost/", vInternal},
		{"HTTP:127.0.0.1", vInternal}, // upper-case scheme without //
		{"HTTP:/127.0.0.1", vInternal},
		{"ftp://10.0.0.1/", vInternal},
		{"gopher://127.0.0.1:6379/_INFO", vInternal},
		{"ws://localhost:9000", vInternal},
		{"http:127.0.0.1", vInternal},
		{"http:/127.0.0.1", vInternal},
		{"http:\\\\127.0.0.1", vInternal},
		{"https:///127.0.0.1/", vInternal},
		{"file:///etc/passwd", vUnparsable}, // no host: local file
		{"file://localhost/etc/passwd", vInternal},

		// Scheme-less values.
		{"127.0.0.1:8080/x", vInternal},
		{"127.0.0.1", vInternal},
		{"//127.0.0.1", vInternal},
		{"//127.0.0.1/x", vInternal},
		{"localhost:8080", vInternal},
		{"localhost", vInternal},
		{"[::1]:80/x", vInternal},
		{"[::1]", vInternal},
		{"10.0.0.1/x", vInternal},
		{"169.254.169.254", vInternal},

		// Percent-encoded and Unicode hosts.
		{"http://%31%32%37.0.0.1/", vInternal},
		{"http://127.0.0.%31/", vInternal},
		{"http://%6c%6f%63%61%6c%68%6f%73%74/", vInternal},
		{"http://localhost%2e/", vInternal},
		{"http://127%2e0%2e0%2e1/", vInternal},
		{"http://１２７.０.０.１/", vUnparsable}, // fullwidth digits: non-ASCII host
		{"http://127。0。0。1/", vUnparsable}, // ideographic full stop
		{"http://127．0．0．1/", vUnparsable}, // fullwidth full stop
		{"http://%zz.example/", vUnparsable},
		{"http://%/", vUnparsable},

		// Whitespace and control characters that clients strip.
		{" http://127.0.0.1/", vInternal},
		{"http://127.0.0.1/ ", vInternal},
		{"\thttp://127.0.0.1", vInternal},
		{"http://127.0.\n0.1/", vInternal},
		{"http://127.0.\r0.1/", vInternal},
		{"http://127.0.0.1\r/", vInternal},
		{"ht\ttp://127.0.0.1/", vInternal},
		{"http://127.0.0.1\x00/", vUnparsable},
		{"http://exa mple.com/", vUnparsable},

		// Not readable as an absolute URL with a host: fail closed.
		{"", vUnparsable},
		{"   ", vUnparsable},
		{"http://", vUnparsable},
		{"http:///", vUnparsable},
		{"http://:80/", vUnparsable},
		{"http://@/", vUnparsable},
		{"/etc/passwd", vUnparsable},
		{"/", vUnparsable},
		{"?x=1", vUnparsable},
		{"#frag", vUnparsable},
		{"http://[::1/", vUnparsable},
		{"http://[::1]x/", vUnparsable},
		{"http://[1.2.3.4]/", vUnparsable}, // brackets are for IPv6 only
		{"http://[zz::1]/", vUnparsable},
		{"http://::1/", vInternal}, // bare IPv6, ambiguous, but it parses
		{"http://1.2.3.4.5/", vUnparsable},
		{"http://1.2.3.4.0/", vUnparsable}, // more than 4 labels is never read as 1.2.3.4
		{"http://127.0.0.1.0/", vUnparsable},
		{"http://0x/", vInternal},         // WHATWG: "0x" is 0
		{"http://08.0.0.1/", vUnparsable}, // invalid octal digit
		{"http://256.256.256.256/", vUnparsable},
		{"http://4294967296/", vUnparsable},
		{"http://1..2/", vUnparsable},
		{"http://example.com:abc/", vUnparsable},
		{"http://example.com:99999/", vUnparsable},
		{"http://example.com:/", vOK},
		{"mailto:a@example.com", vUnparsable},
		{"data:text/plain,hi", vUnparsable},
		{"javascript:alert(1)", vUnparsable},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			if got := policy.CheckURLForTest(tt.in); got != tt.want {
				t.Errorf("checkURL(%q) = %d, want %d", tt.in, got, tt.want)
			}
		})
	}
}

// FuzzCheckURL feeds arbitrary strings to the URL guard. It must never panic,
// must be deterministic, must not depend on scheme case, and a path, query or fragment
// after the authority must not change the verdict.
func FuzzCheckURL(f *testing.F) {
	for _, s := range []string{
		"http://127.0.0.1/", "http://0x7f000001", "2130706433", "127.1", "localhost.",
		"[::ffff:127.0.0.1]", "http://[fe80::1%25eth0]/", "http://good.com@127.0.0.1",
		"//127.0.0.1", "127.0.0.1:8080/x", "http://%31%32%37.0.0.1/", "http://１２７.０.０.１/",
		"", "http://", "file:///x", "http://[::1", "http://a@b@c/", "\x00", "http://0177.0.0.1.",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v := policy.CheckURLForTest(s)
		if v < vOK || v > vUnparsable {
			t.Fatalf("verdict %d out of range for %q", v, s)
		}
		if v2 := policy.CheckURLForTest(s); v2 != v {
			t.Fatalf("not deterministic for %q: %d then %d", s, v, v2)
		}
		// A path, query or fragment after the authority never changes the host.
		// Skipped when s holds characters the guard strips or refuses, or ends
		// in ':' ("http:" has no host, "http:/p" is http://p/).
		if !strings.ContainsAny(s, "/?#\\") && !strings.HasSuffix(s, ":") && !strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f }) {
			if got := policy.CheckURLForTest(s + "/p?q#f"); got != v {
				t.Fatalf("path suffix changed verdict for %q: %d vs %d", s, v, got)
			}
		}
		if strings.HasPrefix(s, "http://") {
			up := "HTTP://" + s[len("http://"):]
			if got := policy.CheckURLForTest(up); got != v {
				t.Fatalf("scheme case changed verdict for %q: %d vs %d", s, v, got)
			}
		}
	})
}

func urlRuleEngine(names ...string) *policy.Engine {
	return argEngine(map[string]config.ToolRule{
		"fetch": {DenyInternalURLs: names},
	})
}

func TestEvaluate_DenyInternalURLs(t *testing.T) {
	e := urlRuleEngine("url", "endpoint")
	tests := []struct {
		name      string
		tool      string
		args      map[string]any
		wantAllow bool
		wantCode  policy.Code
	}{
		{"public url", "fetch", map[string]any{"url": "https://example.com"}, true, ""},
		{"metadata address", "fetch", map[string]any{"url": "http://169.254.169.254/latest/"}, false, policy.CodeArgInternalURL},
		{"second listed arg", "fetch", map[string]any{"url": "https://example.com", "endpoint": "http://localhost:9"}, false, policy.CodeArgInternalURL},
		{"unlisted arg ignored", "fetch", map[string]any{"url": "https://example.com", "other": "http://127.0.0.1"}, true, ""},
		{"absent arg passes", "fetch", map[string]any{}, true, ""},
		{"no arguments passes", "fetch", nil, true, ""},
		{"other tool unaffected", "other", map[string]any{"url": "http://127.0.0.1"}, true, ""},
		{"unparseable fails closed", "fetch", map[string]any{"url": "/etc/passwd"}, false, policy.CodeArgURLUnparseable},
		{"empty string fails closed", "fetch", map[string]any{"url": ""}, false, policy.CodeArgURLUnparseable},
		{"number fails closed", "fetch", map[string]any{"url": float64(2130706433)}, false, policy.CodeArgURLUnparseable},
		{"bool fails closed", "fetch", map[string]any{"url": true}, false, policy.CodeArgURLUnparseable},
		{"out-of-range number is unsupported, not unparseable", "fetch", map[string]any{"url": json.Number("1e999")}, false, policy.CodeArgNumberUnsupported},
		{"array fails closed", "fetch", map[string]any{"url": []any{"http://127.0.0.1"}}, false, policy.CodeArgNonScalar},
		{"object fails closed", "fetch", map[string]any{"url": map[string]any{"href": "http://127.0.0.1"}}, false, policy.CodeArgNonScalar},
		{"null fails closed", "fetch", map[string]any{"url": nil}, false, policy.CodeArgNonScalar},
		{"case-variant name is ambiguous", "fetch", map[string]any{"URL": "http://127.0.0.1"}, false, policy.CodeArgKeyAmbiguous},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := e.Evaluate("srv", "", makeCallWithArgs(tt.tool, tt.args))
			if res.Allowed != tt.wantAllow {
				t.Fatalf("Allowed = %v (reason %q), want %v", res.Allowed, res.Reason, tt.wantAllow)
			}
			if res.Code != tt.wantCode {
				t.Errorf("Code = %q, want %q", res.Code, tt.wantCode)
			}
			if !tt.wantAllow && strings.Contains(res.Reason, "127.0.0.1") {
				t.Errorf("reason echoes the value: %q", res.Reason)
			}
		})
	}
}

func TestEvaluate_DenyInternalURLsCombinesWithArgRule(t *testing.T) {
	e := argEngine(map[string]config.ToolRule{
		"fetch": {
			Args:             map[string]config.ArgRule{"url": {Prefix: "https://"}},
			DenyInternalURLs: config.ArgNames{"url"},
		},
	})
	for _, tt := range []struct {
		url  string
		code policy.Code
	}{
		{"https://example.com", ""},
		{"http://example.com", policy.CodeArgRuleViolated},
		{"https://127.0.0.1", policy.CodeArgInternalURL},
	} {
		res := e.Evaluate("srv", "", makeCallWithArgs("fetch", map[string]any{"url": tt.url}))
		if res.Code != tt.code {
			t.Errorf("%q: code %q, want %q (%s)", tt.url, res.Code, tt.code, res.Reason)
		}
	}
}

// docs/policy.md: an absent argument passes, and `required: true` forces it.
func TestEvaluate_DenyInternalURLsRequiredForcesPresence(t *testing.T) {
	e := argEngine(map[string]config.ToolRule{
		"fetch": {
			Args:             map[string]config.ArgRule{"url": {Required: true}},
			DenyInternalURLs: config.ArgNames{"url"},
		},
	})
	if res := e.Evaluate("srv", "", makeCallWithArgs("fetch", map[string]any{})); res.Allowed || res.Code != policy.CodeArgRequired {
		t.Errorf("missing required url: %+v", res)
	}
	if res := e.Evaluate("srv", "", makeCallWithArgs("fetch", map[string]any{"url": "https://example.com"})); !res.Allowed {
		t.Errorf("public url: %+v", res)
	}
}

func TestEvaluate_DenyInternalURLsMakesPolicyEffective(t *testing.T) {
	e := urlRuleEngine("url")
	if !e.Configured("srv", "") {
		t.Error("a policy with only deny_internal_urls must count as configured")
	}
}

// The reason for a listed argument that is not a string is fixed text: it
// names the tool and argument but never echoes the value.
func TestEvaluate_DenyInternalURLsNonStringReasonDoesNotEchoValue(t *testing.T) {
	e := urlRuleEngine("url")
	for name, v := range map[string]any{
		"float":  float64(2130706433),
		"number": json.Number("2130706433"),
		"bool":   true,
	} {
		res := e.Evaluate("srv", "", makeCallWithArgs("fetch", map[string]any{"url": v}))
		const want = `tool "fetch" argument "url" must be a string holding a URL (deny_internal_urls)`
		if res.Allowed || res.Code != policy.CodeArgURLUnparseable || res.Reason != want {
			t.Errorf("%s: got allowed=%v code=%q reason=%q, want reason %q", name, res.Allowed, res.Code, res.Reason, want)
		}
	}
}
