package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A reply that will not be cached must not be held in memory: from the moment
// the capture writer gives up, everything it has and everything that follows
// goes straight to the client. And it must say that it gave up before the
// first byte goes out, because that write can block on a slow client and the
// single-flight followers are let go by that signal (#224).
func TestCaptureWriterGivesUpBeforeWritingToTheClient(t *testing.T) {
	chunk := strings.Repeat("x", 100)
	for _, tc := range []struct {
		name string
		do   func(c *captureWriter)
		want string // what the client has been sent when do returns
	}{
		{"body over max", func(c *captureWriter) {
			for i := 0; i < 3; i++ {
				c.Write([]byte(chunk))
			}
		}, chunk + chunk + chunk},
		{"flush", func(c *captureWriter) {
			c.Write([]byte(chunk))
			c.Flush()
			c.Write([]byte(chunk))
		}, chunk + chunk},
		{"status other than 200", func(c *captureWriter) {
			c.WriteHeader(http.StatusBadGateway)
			c.Write([]byte(chunk))
		}, chunk},
		{"event stream", func(c *captureWriter) {
			c.Header().Set("Content-Type", "text/event-stream")
			c.WriteHeader(http.StatusOK)
			c.Write([]byte(chunk))
		}, chunk},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			gaveUp, sentBefore := 0, -1
			c := newCaptureWriter(rec, 250, func() {
				gaveUp++
				sentBefore = rec.Body.Len()
			})
			tc.do(c)
			if gaveUp != 1 || sentBefore != 0 {
				t.Errorf("gave up %d times with %d bytes already sent; want once, before the first byte", gaveUp, sentBefore)
			}
			if got := rec.Body.String(); got != tc.want {
				t.Errorf("client was sent %d bytes, want %d: the rest is still held", len(got), len(tc.want))
			}
			if c.buf.Len() != 0 || c.body() != nil {
				t.Errorf("%d bytes are still buffered after giving up", c.buf.Len())
			}
			c.finish()
			if got := rec.Body.String(); got != tc.want {
				t.Errorf("finish wrote again: client has %d bytes, want %d", len(got), len(tc.want))
			}
		})
	}

	t.Run("a reply that fits is held until finish", func(t *testing.T) {
		rec := httptest.NewRecorder()
		gaveUp := 0
		c := newCaptureWriter(rec, 250, func() { gaveUp++ })
		c.Write([]byte(chunk))
		c.Write([]byte(chunk))
		if rec.Body.Len() != 0 || gaveUp != 0 || string(c.body()) != chunk+chunk {
			t.Fatalf("before finish: client has %d bytes, gave up %d times, %d bytes held", rec.Body.Len(), gaveUp, len(c.body()))
		}
		c.finish()
		if rec.Body.String() != chunk+chunk || gaveUp != 0 {
			t.Fatalf("after finish: client has %d bytes, gave up %d times", rec.Body.Len(), gaveUp)
		}
	})
}
