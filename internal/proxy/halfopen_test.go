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
