package policy_test

import (
	"testing"

	"github.com/rohitgollarahalli/mcpx/internal/policy"
)

// TestCheckURL_NonASCIIAuthorityFailsClosed pins the rule that any non-ASCII
// character in the scheme or authority (including anything before the scheme)
// is refused as unparseable. Real clients (Go net/http, curl, node, python
// requests) map or strip many such characters (IDNA/UTS 46 maps soft hyphen,
// zero-width space, circled and styled letters to ASCII; requests and node
// strip Unicode whitespace and the BOM) and then connect to the ASCII host, so
// the guard cannot vouch for them.
func TestCheckURL_NonASCIIAuthorityFailsClosed(t *testing.T) {
	refused := []string{
		// IDNA-mapped hosts that clients resolve to 127.0.0.1 / localhost.
		"http://localhost\u00ad/",
		"http://local\u200bhost/",
		"http://127.0.0.1\u00ad/",
		"http://127.0.0.1\u200b/",
		"http://metadata.google.internal\u00ad/",
		"http://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/", // circled letters
		"http://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3",
		"http://127.0.0.\u2460/",           // circled digit
		"http://\u2460\u2461\u2466.0.0.1/", // circled digits
		"http://\u2460\u2461\u2466.\u24ea.\u24ea.\u2460/",
		"http://localho\u017ft/",                          // long s
		"http://\u2113ocalhost/",                          // script small l
		"http://\U0001d425ocalhost/",                      // math bold l
		"http://\U0001d7cf\U0001d7d0\U0001d7d5.0.0.1/",    // math bold digits
		"http://\uff11\uff12\uff17.\uff10.\uff10.\uff11/", // full-width digits
		"http://127\u30020\u30020\u30021/",                // ideographic full stop
		"http://127\uff0e0\uff0e0\uff0e1/",
		"http://127.0.0.1\ufeff/", // BOM after host
		"http://127.0.0.1\ufeff",
		"http://127.0.0.1\u2063/",
		// Percent-encoded non-ASCII in the host.
		"http://%C2%ADlocalhost/",
		"http://localhost%C2%AD/",
		"http://%EF%BC%91%EF%BC%92%EF%BC%97.0.0.1/",
		"http://%e2%91%a0%e2%91%a1%e2%91%a6.0.0.1/",
		// Unicode whitespace and BOM before the scheme or after the host.
		"\u00a0http://127.0.0.1/",
		"\u3000http://127.0.0.1/",
		"\u2028http://127.0.0.1/",
		"\u0085http://127.0.0.1/",
		"\u1680http://127.0.0.1/",
		"\u2003http://127.0.0.1/",
		"\ufeffhttp://127.0.0.1/",
		"\u200bhttp://127.0.0.1/",
		"http://127.0.0.1\u00a0",
		"http://127.0.0.1\u3000",
		"http://127.0.0.1\u00a0/",
		"http://\u00a0127.0.0.1/",
		"\u00a0127.0.0.1",
		"\u3000localhost:8080/x",
		// Userinfo and port do not hide it either.
		"http://good.com@127.0.0.1\u00ad/",
		"http://good.com\u00ad@example.com/",
		"http://example.com:80\u00a0/",
		// Even a harmless-looking non-ASCII name is refused.
		"http://b\u00fccher.example/",
		"http://\u4f8b\u3048.jp/",
		"http://[::1]\u00ad/",
		// Node legacy url.parse ends the host at a percent sign.
		"http://127.0.0.1%2e-/", "http://127%2e0%2e0%2e1_/", "http://127.0.0.1%2e_/",
	}
	for _, in := range refused {
		t.Run(in, func(t *testing.T) {
			if got := policy.CheckURLForTest(in); got != vUnparsable && got != vInternal {
				t.Errorf("checkURL(%q) = %d, want refused", in, got)
			}
		})
	}
	// The wanted code for non-ASCII that is not an internal reading is the
	// unparseable one.
	for _, in := range []string{"http://localhost\u00ad/", "\u00a0http://127.0.0.1/", "http://b\u00fccher.example/", "http://%C2%ADlocalhost/"} {
		if got := policy.CheckURLForTest(in); got != vUnparsable {
			t.Errorf("checkURL(%q) = %d, want unparseable (%d)", in, got, vUnparsable)
		}
	}

	// Non-ASCII after the authority is the tool's business, not a host.
	allowed := []string{
		"http://example.com/caf\u00e9",
		"http://example.com/?q=\u00fc",
		"http://example.com#\u00ad",
		"http://example.com:8080/\u4f8b",
		"example.com/\u00a0",
	}
	for _, in := range allowed {
		t.Run(in, func(t *testing.T) {
			if got := policy.CheckURLForTest(in); got != vOK {
				t.Errorf("checkURL(%q) = %d, want ok", in, got)
			}
		})
	}
}

// TestCheckURL_MulticastAndMetadataNames pins documented refusals that had no
// test: multicast addresses and the metadata.goog name.
func TestCheckURL_MulticastAndMetadataNames(t *testing.T) {
	for _, in := range []string{
		"http://224.0.0.1/", "http://239.255.255.250:1900/", "http://[ff02::1]/", "http://[ff05::2]/x",
		"http://metadata.goog/", "http://metadata.goog./computeMetadata/v1/", "http://METADATA.GOOG/",
	} {
		if got := policy.CheckURLForTest(in); got != vInternal {
			t.Errorf("checkURL(%q) = %d, want internal (%d)", in, got, vInternal)
		}
	}
}

// Raw bytes 0xf0-0xff are never valid UTF-8 and must count as non-ASCII like
// every other byte >= 0x80. They sit in the userinfo here so that no host
// check can refuse them: only the non-ASCII scan stands between this input
// and a pass.
func TestCheckURL_InvalidUTF8HighBytesFailClosed(t *testing.T) {
	for _, in := range []string{
		"http://user\xff@example.com/",
		"http://user\xf0@example.com/",
		"http://\xf8:pw@example.com/",
		"\xff" + "http://example.com/",
	} {
		if got := policy.CheckURLForTest(in); got != vUnparsable {
			t.Errorf("checkURL(%q) = %d, want %d", in, got, vUnparsable)
		}
	}
}

// A percent-escape that decodes to non-ASCII is refused after decoding. A
// bare IPv6 literal with a zone id is the one shape where nothing else looks
// at the decoded text: classifyIPv6 drops everything after the "%", and the
// text before it is a public address (2606:4700::1111; 2001:db8 would not do,
// because the guard treats documentation space as internal). Only the
// non-ASCII scan refuses these.
func TestCheckURL_PercentDecodedNonASCIIZoneFailsClosed(t *testing.T) {
	for _, in := range []string{
		"http://2606:4700::1111%25%C3%A9/",
		"http://2606:4700::1111%25%EF%BC%91/",
		"http://2606:4700::1111%25%F0%9D%9F%8F/",
	} {
		if got := policy.CheckURLForTest(in); got != vUnparsable {
			t.Errorf("checkURL(%q) = %d, want %d", in, got, vUnparsable)
		}
	}
}

// Only the text before the FIRST percent sign is judged on its own. A host
// that starts with an escape and decodes to a public name is not refused
// because an intermediate prefix happens to decode to localhost.
func TestCheckURL_PercentCutsAtFirstPercent(t *testing.T) {
	for _, in := range []string{
		"http://%6cocalhost%2ex/",
		"http://%6cocalhost%2e%78/",
	} {
		if got := policy.CheckURLForTest(in); got != vOK {
			t.Errorf("checkURL(%q) = %d, want %d (decodes to localhost.x)", in, got, vOK)
		}
	}
}
