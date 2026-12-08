//go:build unix

package proxy_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// stalledClient sends a POST on a raw TCP connection with a tiny receive
// buffer and never reads the reply: a client that has stopped reading.
func stalledClient(t *testing.T, url, body string) {
	t.Helper()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2048)
		})
	}}
	host := strings.TrimPrefix(url, "http://")
	conn, err := d.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /mcp/h HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: %d\r\n\r\n%s", host, len(body), body)
	t.Cleanup(func() { conn.Close() })
}

// The request that probes a half-open circuit must be judged by the backend,
// not by its client. Here the backend is healthy again and answers the probe
// at once with a reply too large for the socket buffers, and the probe's
// client does not read it. The gateway is then stuck writing to that client
// and has not read the backend's body to its end. The circuit must close all
// the same: while it stays half-open every other request is refused with 503,
// so one client that stops reading could keep a healthy server unreachable.
func TestHalfOpenProbeWithStalledClientClosesCircuit(t *testing.T) {
	var healthy atomic.Bool
	big := `{"jsonrpc":"2.0","id":7,"result":{"pad":"` + strings.Repeat("x", 8<<20) + `"}}`
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !healthy.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if bytes.Contains(body, []byte(`"big"`)) {
			io.WriteString(w, big)
			return
		}
		io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"ok":true}}`)
	}))
	t.Cleanup(be.Close)
	front := cooldownGateway(t, httpServerConfig(be.URL, 5*time.Second), 200*time.Millisecond)

	for i := 0; i < 2; i++ {
		send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall)
	}
	if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status != http.StatusServiceUnavailable {
		t.Fatalf("circuit not open after two 500s: %d", a.status)
	}
	healthy.Store(true)
	time.Sleep(300 * time.Millisecond) // the cooldown is over: the next request is the probe

	stalledClient(t, front, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"big","arguments":{}}}`)

	// The probe's reply has to arrive at the gateway first, so allow a
	// little time; a circuit that stays half-open refuses for much longer.
	deadline := time.Now().Add(4 * time.Second)
	refused := 0
	for time.Now().Before(deadline) {
		if a := send(t, http.MethodPost, front+"/mcp/h", "application/json", breakerCall); a.status == http.StatusOK {
			return
		}
		refused++
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the backend is healthy and answered the probe, but %d requests over 4s were all refused: the circuit stays half-open while the probe's client does not read", refused)
}
