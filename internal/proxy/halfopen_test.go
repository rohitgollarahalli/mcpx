package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/breaker"
)

func TestHalfOpenStuckAfterClientCancel(t *testing.T) {
	var mode atomic.Int32 // 0 = 500, 1 = hang, 2 = ok
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.WriteHeader(500)
		case 1:
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}
	}))
	t.Cleanup(backend.Close)
	gw, _ := breakerGateway(t, backend.URL, breaker.Config{FailureThreshold: 1, Cooldown: 100 * time.Millisecond})
	callOnce(gw)
	if rec := callOnce(gw); rec.Code != 503 {
		t.Fatalf("not open: %d", rec.Code)
	}
	time.Sleep(150 * time.Millisecond)
	mode.Store(1)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	req := httptest.NewRequest("POST", "/mcp/up/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)).WithContext(ctx)
	gw.ServeHTTP(httptest.NewRecorder(), req)
	mode.Store(2)
	for i := 0; i < 5; i++ {
		time.Sleep(300 * time.Millisecond)
		if callOnce(gw).Code == 200 {
			return
		}
	}
	t.Fatalf("breaker stuck half-open after a probe whose client left")
}

// A request that was admitted while the breaker was closed and is cancelled
// later must not free the slot of the half-open probe that is running by then.
func TestCancelledOldRequestKeepsProbeSlot(t *testing.T) {
	started := make(chan string, 8)
	release := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Mode") {
		case "fail":
			w.WriteHeader(500)
		case "hang":
			started <- r.Header.Get("X-Name")
			select {
			case <-release:
			case <-r.Context().Done():
			}
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}
	}))
	t.Cleanup(backend.Close)
	t.Cleanup(func() { close(release) })
	gw, _ := breakerGateway(t, backend.URL, breaker.Config{FailureThreshold: 1, Cooldown: 100 * time.Millisecond})
	send := func(ctx context.Context, name, mode string) <-chan int {
		done := make(chan int, 1)
		req := httptest.NewRequest("POST", "/mcp/up/", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)).WithContext(ctx)
		req.Header.Set("X-Mode", mode)
		req.Header.Set("X-Name", name)
		go func() {
			rec := httptest.NewRecorder()
			gw.ServeHTTP(rec, req)
			done <- rec.Code
		}()
		return done
	}
	wait := func(want string) {
		t.Helper()
		select {
		case got := <-started:
			if got != want {
				t.Fatalf("started %q, want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s never reached the backend", want)
		}
	}
	ctxA, cancelA := context.WithCancel(context.Background())
	doneA := send(ctxA, "A", "hang")
	wait("A")
	if code := <-send(context.Background(), "B", "fail"); code != 500 {
		t.Fatalf("B: %d", code)
	}
	time.Sleep(150 * time.Millisecond) // cooldown
	ctxP, cancelP := context.WithCancel(context.Background())
	doneP := send(ctxP, "P", "hang")
	wait("P") // the probe is in flight
	cancelA()
	select {
	case <-doneA:
	case <-time.After(10 * time.Second):
		t.Fatal("A did not end")
	}
	if code := <-send(context.Background(), "Q", "ok"); code != http.StatusServiceUnavailable {
		t.Fatalf("Q: status %d, want 503 while the probe is running", code)
	}
	cancelP()
	<-doneP
}
