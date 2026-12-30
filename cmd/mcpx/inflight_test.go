package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
)

// Each request has separate completion signals. Client completion alone does
// not prove that the gateway handler has returned and released its slot.
type inFlightRequest struct {
	entered, finish, nextEvent           chan struct{}
	backendDone, gatewayDone, clientDone chan struct{}
	cancel                               context.CancelFunc
	result                               inFlightResult // read after clientDone
	reachedBackend                       atomic.Bool
	// Set before dispatch; controlFor models a backend waiting for a client reply.
	mode       inFlightMode
	event      string
	controlFor *inFlightRequest
	body       []byte // read after backendDone
	sessionID  string // read after backendDone
}

type inFlightMode uint8

const (
	inFlightJSON inFlightMode = iota
	inFlightWaitHeaders
	inFlightWaitBody
	inFlightStream
)

type inFlightResult struct {
	status int
	body   string
	err    error
}

type inFlightGateway struct {
	ctx              context.Context
	front            *httptest.Server
	handler, metrics http.Handler
	workers          sync.WaitGroup
	requests         sync.Map
	nextID           int
	reloader         *reloader
	path, base       string
}

func newInFlightGateway(t *testing.T) *inFlightGateway {
	t.Helper()
	return newInFlightGatewayWithConfig(t, func(*config.Config) {})
}

func newInFlightGatewayWithConfig(t *testing.T, configure func(*config.Config)) *inFlightGateway {
	t.Helper()
	var metrics http.Handler
	rig := newInFlightGatewayWithHandler(t, func(cfg *config.Config) http.Handler {
		configure(cfg)
		h, mc := testHandler(t, cfg)
		metrics = mc.Handler()
		return h
	})
	rig.metrics = metrics
	return rig
}

func newInFlightGatewayWithHandler(t *testing.T, build func(*config.Config) http.Handler) *inFlightGateway {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	rig := &inFlightGateway{ctx: ctx}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value, ok := rig.requests.Load(r.URL.Query().Get("test_id"))
		if !ok {
			http.Error(w, "unknown test request", http.StatusBadRequest)
			return
		}
		state := value.(*inFlightRequest)
		state.reachedBackend.Store(true)
		defer close(state.backendDone)
		var err error
		state.body, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "reading test request", http.StatusBadRequest)
			return
		}
		state.sessionID = r.Header.Get("Mcp-Session-Id")
		if state.controlFor != nil {
			close(state.controlFor.finish)
		}
		if state.mode != inFlightStream {
			w.Header().Set("Content-Type", "application/json")
			if state.mode == inFlightWaitBody {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
			}
			close(state.entered)
			if state.mode != inFlightJSON {
				select {
				case <-state.finish:
				case <-r.Context().Done():
					return
				case <-ctx.Done():
					return
				}
			}
			io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		event := state.event
		if event == "" {
			event = `{"jsonrpc":"2.0","id":7,"result":{}}`
		}
		fmt.Fprintf(w, "data: %s\n\n", event)
		w.(http.Flusher).Flush()
		close(state.entered)
		for {
			select {
			case <-state.nextEvent:
				io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n")
				w.(http.Flusher).Flush()
			case <-state.finish:
				if state.event != "" {
					io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n")
				}
				return
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		}
	}))
	h := build(&config.Config{
		Listen:    "127.0.0.1:8080",
		Servers:   []config.ServerConfig{{Name: "sse", Transport: "http", URL: backend.URL, RequestTimeout: config.Duration(5 * time.Second)}},
		RateLimit: &config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, MaxInFlight: 1},
	})
	rig.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		value, ok := rig.requests.Load(r.URL.Query().Get("test_id"))
		if !ok {
			http.Error(w, "unknown test request", http.StatusBadRequest)
			return
		}
		defer close(value.(*inFlightRequest).gatewayDone)
		h.ServeHTTP(w, r)
	})
	rig.front = httptest.NewServer(rig.handler)
	t.Cleanup(func() {
		cancel()
		rig.front.CloseClientConnections()
		rig.front.Close()
		backend.CloseClientConnections()
		backend.Close()
		rig.workers.Wait()
	})
	return rig
}

const inFlightCallBody = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"slow","arguments":{}}}`

func newInFlightRequest() *inFlightRequest {
	return &inFlightRequest{entered: make(chan struct{}), finish: make(chan struct{}), nextEvent: make(chan struct{}, 1), backendDone: make(chan struct{}), gatewayDone: make(chan struct{}), clientDone: make(chan struct{})}
}

func (rig *inFlightGateway) newRequest(t *testing.T, ctx context.Context, server, method string, body io.Reader, state *inFlightRequest) *http.Request {
	t.Helper()
	rig.nextID++
	id := strconv.Itoa(rig.nextID)
	rig.requests.Store(id, state)
	req, err := http.NewRequestWithContext(ctx, method, rig.front.URL+"/mcp/"+server+"?test_id="+id, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", "test-session")
	return req
}

func (rig *inFlightGateway) request(t *testing.T, ctx context.Context, method string, stream bool) (*http.Response, *inFlightRequest) {
	t.Helper()
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(inFlightCallBody)
	}
	return rig.requestBody(t, ctx, method, stream, body, newInFlightRequest())
}

func (rig *inFlightGateway) requestBody(t *testing.T, ctx context.Context, method string, stream bool, body io.Reader, state *inFlightRequest) (*http.Response, *inFlightRequest) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	t.Cleanup(cancel) // failure bound; request sequencing uses channels
	if stream {
		state.mode = inFlightStream
	}
	req := rig.newRequest(t, ctx, "sse", method, body, state)
	resp, err := rig.front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp, state
}

// Start a blocked JSON response, returning only after its backend phase is reached.
func (rig *inFlightGateway) startPlain(t *testing.T, server string, mode inFlightMode) *inFlightRequest {
	t.Helper()
	state := newInFlightRequest()
	state.mode = mode
	ctx, cancel := context.WithTimeout(rig.ctx, 10*time.Second)
	state.cancel = cancel
	t.Cleanup(cancel)
	req := rig.newRequest(t, ctx, server, http.MethodPost, strings.NewReader(inFlightCallBody), state)
	req.Header.Set("Accept", "application/json")
	rig.workers.Add(1)
	go func() {
		defer rig.workers.Done()
		defer close(state.clientDone)
		resp, err := rig.front.Client().Do(req)
		if err != nil {
			state.result.err = err
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		state.result = inFlightResult{status: resp.StatusCode, body: string(body), err: err}
	}()
	select {
	case <-state.entered:
	case <-state.clientDone:
		// A timeout may finish while the test goroutine is descheduled after
		// backend entry. Preserve that event instead of relying on select order.
		select {
		case <-state.entered:
		default:
			t.Fatalf("held call ended before backend entry: %+v", state.result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held call did not reach backend")
	}
	return state
}

func (state *inFlightRequest) response(t *testing.T) inFlightResult {
	t.Helper()
	awaitInFlight(t, state.clientDone)
	awaitInFlight(t, state.gatewayDone)
	return state.result
}

func finishInFlightPlain(t *testing.T, state *inFlightRequest) {
	t.Helper()
	close(state.finish)
	result := state.response(t)
	if result.err != nil || result.status != http.StatusOK || !strings.Contains(result.body, `"result":{}`) {
		t.Fatalf("want successful JSON response, got %+v", result)
	}
	awaitInFlight(t, state.backendDone)
}

func awaitInFlight(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("request lifecycle did not make progress")
	}
}

func readInFlightSSE(t *testing.T, resp *http.Response) {
	t.Helper()
	readInFlightSSEEvent(t, resp, `{"jsonrpc":"2.0","id":7,"result":{}}`)
}

func readInFlightSSEEvent(t *testing.T, resp *http.Response, want string) {
	t.Helper()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("want SSE response, got status %d and content type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	reader := bufio.NewReader(resp.Body)
	event, err := reader.ReadString('\n')
	if err != nil || event != "data: "+want+"\n" {
		t.Fatalf("first event = %q, error = %v", event, err)
	}
	separator, err := reader.ReadString('\n')
	if err != nil || separator != "\n" {
		t.Fatalf("event separator = %q, error = %v", separator, err)
	}
}

func (rig *inFlightGateway) assertFull(t *testing.T) {
	t.Helper()
	resp, state := rig.request(t, rig.ctx, http.MethodPost, false)
	assertInFlightResponse(t, resp, state, http.StatusTooManyRequests, false)
}

func finishInFlightSSE(t *testing.T, resp *http.Response, state *inFlightRequest) {
	t.Helper()
	close(state.finish)
	completeInFlightSSE(t, resp, state)
}

func completeInFlightSSE(t *testing.T, resp *http.Response, state *inFlightRequest) {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading stream to its end: %v", err)
	}
	if state.event != "" && !strings.Contains(string(body), `"id":7,"result":{}`) {
		t.Fatalf("unblocked call did not return its result: %s", body)
	}
	resp.Body.Close()
	awaitInFlight(t, state.gatewayDone)
	awaitInFlight(t, state.backendDone)
}

func TestMaxInFlightSSEPostLifetime(t *testing.T) {
	for _, ending := range []string{"completion", "disconnect", "cancellation"} {
		t.Run(ending, func(t *testing.T) {
			rig := newInFlightGateway(t)
			ctx, cancel := context.WithCancel(rig.ctx)
			defer cancel()
			resp, state := rig.request(t, ctx, http.MethodPost, true)
			readInFlightSSE(t, resp)
			rig.assertFull(t) // flushing the first event must not release the slot

			switch ending {
			case "completion":
				finishInFlightSSE(t, resp, state)
			case "disconnect":
				resp.Body.Close() // leave the request context uncancelled
			case "cancellation":
				cancel()
			}
			awaitInFlight(t, state.gatewayDone)
			awaitInFlight(t, state.backendDone)
			if ending == "disconnect" && resp.Request.Context().Err() != nil {
				t.Fatal("stream ended because its context expired instead of the response body being closed")
			}

			// Check both that capacity is reusable and that it is still enforced;
			// releasing a slot twice must not allow an extra POST through.
			next, nextState := rig.request(t, rig.ctx, http.MethodPost, true)
			defer next.Body.Close()
			readInFlightSSE(t, next)
			rig.assertFull(t)
			finishInFlightSSE(t, next, nextState)
		})
	}
}

func TestMaxInFlightSSEGetExempt(t *testing.T) {
	for _, firstMethod := range []string{http.MethodGet, http.MethodPost} {
		t.Run(firstMethod+" first", func(t *testing.T) {
			rig := newInFlightGateway(t)
			secondMethod := http.MethodPost
			if firstMethod == http.MethodPost {
				secondMethod = http.MethodGet
			}
			first, firstState := rig.request(t, rig.ctx, firstMethod, true)
			defer first.Body.Close()
			readInFlightSSE(t, first)
			second, secondState := rig.request(t, rig.ctx, secondMethod, true)
			defer second.Body.Close()
			readInFlightSSE(t, second)
			rig.assertFull(t)

			get, getState, post, postState := first, firstState, second, secondState
			if firstMethod == http.MethodPost {
				get, getState, post, postState = second, secondState, first, firstState
			}
			finishInFlightSSE(t, get, getState)
			rig.assertFull(t) // ending a GET must not release the POST's slot
			finishInFlightSSE(t, post, postState)

			resp, state := rig.request(t, rig.ctx, http.MethodPost, false)
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			awaitInFlight(t, state.gatewayDone)
			if resp.StatusCode != http.StatusOK || !state.reachedBackend.Load() {
				t.Fatalf("POST after stream completion: status %d, body %s", resp.StatusCode, body)
			}
		})
	}
}

func TestMaxInFlightSSEAcrossReload(t *testing.T) {
	rig := newInFlightReloadGateway(t, concurrencyConfig(true, 2))
	first, firstState := rig.request(t, rig.ctx, http.MethodPost, true)
	defer first.Body.Close()
	readInFlightSSE(t, first)
	second, secondState := rig.request(t, rig.ctx, http.MethodPost, true)
	defer second.Body.Close()
	readInFlightSSE(t, second)
	rig.assertFull(t)

	rig.apply(t, concurrencyConfig(true, 1))
	// Read another event from each original connection after the swap. This
	// proves reload keeps both old streams alive, rather than only their count.
	firstState.nextEvent <- struct{}{}
	readInFlightSSE(t, first)
	secondState.nextEvent <- struct{}{}
	readInFlightSSE(t, second)
	rig.assertFull(t)

	finishInFlightSSE(t, first, firstState)
	rig.assertFull(t) // one old stream still occupies the new cap of one
	finishInFlightSSE(t, second, secondState)
	replacement, replacementState := rig.request(t, rig.ctx, http.MethodPost, true)
	defer replacement.Body.Close()
	readInFlightSSE(t, replacement)
	rig.assertFull(t) // both old slots were released exactly once
	finishInFlightSSE(t, replacement, replacementState)
}

// readInFlightResponse checks transport status and request identity. Different
// limiters retain their own error formats, checked by their callers. The
// caller owns closing resp.Body, including when an assertion fails.
func readInFlightResponse(t *testing.T, resp *http.Response, state *inFlightRequest, status int, backend bool) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	awaitInFlight(t, state.gatewayDone)
	if err != nil || resp.StatusCode != status {
		t.Fatalf("status %d, body %s, error %v; want %d", resp.StatusCode, body, err, status)
	}
	if state.reachedBackend.Load() != backend {
		t.Fatalf("backend reached %t, want %t", state.reachedBackend.Load(), backend)
	}
	if backend {
		awaitInFlight(t, state.backendDone)
	}
	if status == http.StatusTooManyRequests && resp.Header.Get("Retry-After") != "1" {
		t.Fatalf("unexpected Retry-After: %q", resp.Header.Get("Retry-After"))
	}
	return string(body)
}

func assertInFlightResponse(t *testing.T, resp *http.Response, state *inFlightRequest, status int, backend bool) string {
	t.Helper()
	defer resp.Body.Close()
	body := readInFlightResponse(t, resp, state, status, backend)
	if status == http.StatusTooManyRequests && (!strings.Contains(body, `"code":"rate_limited"`) || !strings.Contains(body, `"message":"rate limit exceeded"`)) {
		t.Fatalf("unexpected rate-limit response: %s", body)
	}
	return body
}

func TestMaxInFlightGatewayControlUnblocksCall(t *testing.T) {
	for _, tc := range []struct {
		name, serverMethod, method string
		errorResponse              bool
		capacity                   int
	}{
		{"elicitation", "elicitation/create", http.MethodPost, false, 1},
		{"sampling", "sampling/createMessage", http.MethodPost, false, 1},
		{"roots", "roots/list", http.MethodPost, false, 1},
		{"error response", "elicitation/create", http.MethodPost, true, 1},
		{"cancellation", "", http.MethodPost, false, 1},
		{"session DELETE", "", http.MethodDelete, false, 1},
		{"two waiting calls", "elicitation/create", http.MethodPost, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInFlightGatewayWithConfig(t, func(cfg *config.Config) {
				cfg.RateLimit.MaxInFlight = tc.capacity
			})
			responses := make([]*http.Response, tc.capacity)
			states := make([]*inFlightRequest, tc.capacity)
			for i := range tc.capacity {
				state := newInFlightRequest()
				state.event = `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p","progress":0}}`
				if tc.serverMethod != "" {
					state.event = fmt.Sprintf(`{"jsonrpc":"2.0","id":"server-%d","method":%q,"params":{}}`, i, tc.serverMethod)
				}
				resp, _ := rig.requestBody(t, rig.ctx, http.MethodPost, true, strings.NewReader(inFlightCallBody), state)
				defer resp.Body.Close()
				readInFlightSSEEvent(t, resp, state.event)
				responses[i], states[i] = resp, state
			}
			rig.assertFull(t)
			for i, state := range states {
				body := ""
				if tc.method == http.MethodPost {
					body = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`
					if tc.serverMethod != "" {
						payload := `"result":{}`
						if tc.errorResponse {
							payload = `"error":{"code":-1,"message":"declined"}`
						}
						body = fmt.Sprintf(`{"jsonrpc":"2.0","id":"server-%d",%s}`, i, payload)
					}
				}
				control := newInFlightRequest()
				control.controlFor = state
				resp, _ := rig.requestBody(t, rig.ctx, tc.method, false, strings.NewReader(body), control)
				assertInFlightResponse(t, resp, control, http.StatusOK, true)
				if string(control.body) != body || control.sessionID != "test-session" {
					t.Fatalf("control changed in transit: body %s, session %q", control.body, control.sessionID)
				}
				// Only arrival of the control message closes this call's finish channel.
				completeInFlightSSE(t, responses[i], state)
			}
			// Refill the cap after completion, then verify enforcement still works.
			for i := range tc.capacity {
				resp, state := rig.request(t, rig.ctx, http.MethodPost, true)
				defer resp.Body.Close()
				readInFlightSSE(t, resp)
				responses[i], states[i] = resp, state
			}
			rig.assertFull(t)
			for i, state := range states {
				finishInFlightSSE(t, responses[i], state)
			}
		})
	}
}

func TestMaxInFlightGatewayExemptionCannotHideCall(t *testing.T) {
	notification := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`
	response := `{"jsonrpc":"2.0","id":"server-0","result":{}}`
	for _, tc := range []struct {
		name, body string
		fullStatus int
	}{
		{"tool call", inFlightCallBody, http.StatusTooManyRequests},
		{"idless tool call", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"slow"}}`, http.StatusTooManyRequests},
		{"idless ping", `{"jsonrpc":"2.0","method":"ping"}`, http.StatusTooManyRequests},
		{"request batch", "[" + notification + "," + inFlightCallBody + "]", http.StatusTooManyRequests},
		{"control batch", "[" + notification + "," + response + "]", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInFlightGateway(t)
			held, heldState := rig.request(t, rig.ctx, http.MethodPost, true)
			defer held.Body.Close()
			readInFlightSSE(t, held)
			resp, state := rig.requestBody(t, rig.ctx, http.MethodPost, false, strings.NewReader(tc.body), newInFlightRequest())
			body := assertInFlightResponse(t, resp, state, tc.fullStatus, false)
			if tc.fullStatus == http.StatusBadRequest && !strings.Contains(body, "batch requests are not supported") {
				t.Fatalf("wrong batch rejection: %s", body)
			}
			finishInFlightSSE(t, held, heldState)
			if strings.HasPrefix(tc.body, "[") {
				resp, state = rig.requestBody(t, rig.ctx, http.MethodPost, false, strings.NewReader(tc.body), newInFlightRequest())
				body = assertInFlightResponse(t, resp, state, http.StatusBadRequest, false)
				if !strings.Contains(body, "batch requests are not supported") {
					t.Fatalf("wrong batch rejection: %s", body)
				}
			}
			resp, state = rig.request(t, rig.ctx, http.MethodPost, false)
			assertInFlightResponse(t, resp, state, http.StatusOK, true)
		})
	}
}

// serveBody bypasses socket upload timing, but runs the same assembled handler.
// Its recorder is read only after this request's gatewayDone signal.
func (rig *inFlightGateway) serveBody(t *testing.T, method string, body io.Reader, length int64) (*httptest.ResponseRecorder, *inFlightRequest) {
	t.Helper()
	state := newInFlightRequest()
	r := rig.newRequest(t, rig.ctx, "sse", method, body, state)
	r.ContentLength = length
	w := httptest.NewRecorder()
	rig.workers.Add(1)
	go func() { defer rig.workers.Done(); rig.handler.ServeHTTP(w, r) }()
	return w, state
}

type inFlightCountingReader struct {
	reader io.Reader
	reads  atomic.Int64
}

func (r *inFlightCountingReader) Read(p []byte) (int, error) {
	r.reads.Add(1)
	return r.reader.Read(p)
}

func TestMaxInFlightGatewayBodyLimitBeforeAdmission(t *testing.T) {
	const limit = 1024
	for _, declared := range []bool{true, false} {
		t.Run(fmt.Sprintf("declared_length_%t", declared), func(t *testing.T) {
			rig := newInFlightGatewayWithConfig(t, func(cfg *config.Config) {
				cfg.Limits = &config.LimitsConfig{MaxRequestBytes: limit}
			})
			held, heldState := rig.request(t, rig.ctx, http.MethodPost, true)
			defer held.Body.Close()
			readInFlightSSE(t, held)
			length, body := int64(-1), strings.Repeat("x", limit+1)
			if declared {
				length, body = limit+1, inFlightCallBody
			}
			reader := &inFlightCountingReader{reader: strings.NewReader(body)}
			w, state := rig.serveBody(t, http.MethodPost, reader, length)
			awaitInFlight(t, state.gatewayDone)
			if w.Code != http.StatusRequestEntityTooLarge || state.reachedBackend.Load() || !strings.Contains(w.Body.String(), "max_request_bytes") {
				t.Fatalf("status %d, backend reached %t, body %s", w.Code, state.reachedBackend.Load(), w.Body.String())
			}
			if declared && reader.reads.Load() != 0 {
				t.Fatal("declared oversized body was read")
			}
			if !declared && reader.reads.Load() == 0 {
				t.Fatal("unknown length was not checked by reading")
			}
			rig.assertFull(t)
			finishInFlightSSE(t, held, heldState)
			resp, next := rig.request(t, rig.ctx, http.MethodPost, false)
			assertInFlightResponse(t, resp, next, http.StatusOK, true)
		})
	}
}

// Pause after the payload but before EOF: admission must wait for the full read.
type inFlightPausedUpload struct {
	reader io.Reader
	atEOF  chan struct{}
	resume chan struct{}
	once   sync.Once
}

func (r *inFlightPausedUpload) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if errors.Is(err, io.EOF) {
		r.once.Do(func() { close(r.atEOF) })
		<-r.resume
	}
	return n, err
}

func TestMaxInFlightGatewayUploadBeforeAdmission(t *testing.T) {
	for _, fullAtEOF := range []bool{true, false} {
		t.Run(fmt.Sprintf("full_at_EOF_%t", fullAtEOF), func(t *testing.T) {
			rig := newInFlightGateway(t)
			upload := &inFlightPausedUpload{reader: strings.NewReader(inFlightCallBody), atEOF: make(chan struct{}), resume: make(chan struct{})}
			var once sync.Once
			resume := func() { once.Do(func() { close(upload.resume) }) }
			t.Cleanup(resume)
			w, state := rig.serveBody(t, http.MethodPost, upload, -1)
			awaitInFlight(t, upload.atEOF)
			held, heldState := rig.request(t, rig.ctx, http.MethodPost, true)
			defer held.Body.Close()
			readInFlightSSE(t, held) // a complete call is admitted while the upload waits
			rig.assertFull(t)
			if !fullAtEOF {
				finishInFlightSSE(t, held, heldState)
			}
			resume()
			awaitInFlight(t, state.gatewayDone)
			want := http.StatusOK
			if fullAtEOF {
				want = http.StatusTooManyRequests
			}
			if w.Code != want || state.reachedBackend.Load() != !fullAtEOF {
				t.Fatalf("upload status %d, backend reached %t; want %d", w.Code, state.reachedBackend.Load(), want)
			}
			if fullAtEOF {
				rig.assertFull(t)
				finishInFlightSSE(t, held, heldState)
			} else {
				awaitInFlight(t, state.backendDone)
				if string(state.body) != inFlightCallBody {
					t.Fatalf("uploaded body changed: %s", state.body)
				}
			}
			resp, next := rig.request(t, rig.ctx, http.MethodPost, false)
			assertInFlightResponse(t, resp, next, http.StatusOK, true)
		})
	}
}

func TestMaxInFlightGatewayGETBodyRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *config.RateLimitConfig
		full bool
	}{
		{"cap available", &config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, MaxInFlight: 1}, false},
		{"cap full", &config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000, MaxInFlight: 1}, true},
		{"zero cap", &config.RateLimitConfig{Enabled: true, RPS: 1000, Burst: 1000}, false},
		{"rate limiting disabled", &config.RateLimitConfig{MaxInFlight: 1}, false},
		{"rate limit absent", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInFlightGatewayWithConfig(t, func(cfg *config.Config) { cfg.RateLimit = tc.cfg })
			var held *http.Response
			var heldState *inFlightRequest
			if tc.full {
				held, heldState = rig.request(t, rig.ctx, http.MethodPost, true)
				defer held.Body.Close()
				readInFlightSSE(t, held)
			}
			resp, state := rig.requestBody(t, rig.ctx, http.MethodGet, false, strings.NewReader(inFlightCallBody), newInFlightRequest())
			body := assertInFlightResponse(t, resp, state, http.StatusBadRequest, false)
			if !strings.Contains(body, "GET requests must not have a body") {
				t.Fatalf("wrong GET rejection: %s", body)
			}
			if tc.full {
				rig.assertFull(t)
				finishInFlightSSE(t, held, heldState)
			}
			resp, state = rig.request(t, rig.ctx, http.MethodPost, false)
			assertInFlightResponse(t, resp, state, http.StatusOK, true)
		})
	}
}

func TestMaxInFlightGatewayAdmissionBeforePerTool(t *testing.T) {
	rig := newInFlightGatewayWithConfig(t, func(cfg *config.Config) {
		cfg.RateLimit.PerTool = true
		cfg.RateLimit.ToolRPS = 0.001
		cfg.RateLimit.ToolBurst = 1
	})
	held, heldState := rig.request(t, rig.ctx, http.MethodPost, true)
	defer held.Body.Close()
	readInFlightSSE(t, held)
	other := strings.Replace(inFlightCallBody, `"name":"slow"`, `"name":"other"`, 1)
	resp, state := rig.requestBody(t, rig.ctx, http.MethodPost, false, strings.NewReader(other), newInFlightRequest())
	assertInFlightResponse(t, resp, state, http.StatusTooManyRequests, false)
	finishInFlightSSE(t, held, heldState)

	// A cap rejection must not consume this tool's only token. With PerTool
	// outside InFlight, the previous request spends it before being rejected.
	rig.check(t, other, http.StatusOK)
	body := rig.check(t, other, http.StatusTooManyRequests)
	if !strings.Contains(body, `"message":"rate limit exceeded for tool: other"`) {
		t.Fatalf("want per-tool rejection after the admitted call spent its token: %s", body)
	}
}

func (rig *inFlightGateway) assertHits(t *testing.T, want int) {
	t.Helper()
	w := httptest.NewRecorder()
	rig.metrics.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, line := range strings.Split(w.Body.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "mcpx_rate_limit_hits_total" {
			if fields[1] != strconv.Itoa(want) {
				t.Fatalf("rate-limit hits = %s, want %d", fields[1], want)
			}
			return
		}
	}
	t.Fatal("rate-limit metric missing")
}

func TestMaxInFlightPlainCapacityAndMetrics(t *testing.T) {
	rig := newInFlightGatewayWithConfig(t, func(cfg *config.Config) {
		cfg.RateLimit.MaxInFlight = 2
		other := cfg.Servers[0]
		other.Name = "other"
		cfg.Servers = append(cfg.Servers, other)
	})
	first := rig.startPlain(t, "sse", inFlightWaitHeaders)
	second := rig.startPlain(t, "other", inFlightWaitHeaders)
	rig.assertHits(t, 0)
	rig.assertFull(t)
	rig.assertHits(t, 1)
	finishInFlightPlain(t, first)
	replacement := rig.startPlain(t, "sse", inFlightWaitHeaders)
	rig.assertFull(t)
	rig.assertHits(t, 2)
	finishInFlightPlain(t, second)
	finishInFlightPlain(t, replacement)
	rig.assertHits(t, 2) // completions do not count as rejections
}

func TestMaxInFlightPlainCancellation(t *testing.T) {
	rig := newInFlightGateway(t)
	first := rig.startPlain(t, "sse", inFlightWaitHeaders)
	rig.assertFull(t)
	first.cancel()
	if result := first.response(t); !errors.Is(result.err, context.Canceled) {
		t.Fatalf("want client cancellation, got %+v", result)
	}
	awaitInFlight(t, first.backendDone)
	replacement := rig.startPlain(t, "sse", inFlightWaitHeaders)
	rig.assertFull(t)
	finishInFlightPlain(t, replacement)
}

func TestMaxInFlightPlainTimeout(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode inFlightMode
	}{{"headers", inFlightWaitHeaders}, {"body", inFlightWaitBody}} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInFlightGatewayWithConfig(t, func(cfg *config.Config) {
				short := cfg.Servers[0]
				short.Name = "short"
				short.RequestTimeout = config.Duration(500 * time.Millisecond)
				cfg.Servers = append(cfg.Servers, short)
			})
			first := rig.startPlain(t, "short", tc.mode)
			result := first.response(t) // await this handler's deferred release
			if result.err != nil || result.status != http.StatusBadGateway || !strings.Contains(result.body, "request_timeout") {
				t.Fatalf("want existing gateway timeout response, got %+v", result)
			}
			awaitInFlight(t, first.backendDone)
			resp, state := rig.request(t, rig.ctx, http.MethodPost, false)
			assertInFlightResponse(t, resp, state, http.StatusOK, true)
			// The healthy route starts SSE before the probe: it has no 500ms
			// request_timeout window in which these assertions must finish.
			replacement, replacementState := rig.request(t, rig.ctx, http.MethodPost, true)
			defer replacement.Body.Close()
			readInFlightSSE(t, replacement)
			rig.assertFull(t)
			finishInFlightSSE(t, replacement, replacementState)
			resp, state = rig.request(t, rig.ctx, http.MethodPost, false)
			assertInFlightResponse(t, resp, state, http.StatusOK, true)
		})
	}
}

func concurrencyConfig(enabled bool, limit int) string {
	// These scenarios issue far fewer than 1000 requests; token exhaustion
	// must not be mistaken for concurrency enforcement.
	return fmt.Sprintf("rate_limit:\n  enabled: %t\n  rps: 1000\n  burst: 1000\n  max_in_flight: %d\n", enabled, limit)
}

func newInFlightReloadGateway(t *testing.T, rateLimit string) *inFlightGateway {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mcpx.yaml")
	var r *reloader
	var base string
	rig := newInFlightGatewayWithHandler(t, func(cfg *config.Config) http.Handler {
		base = fmt.Sprintf("listen: %s\nauth:\n  enabled: false\nservers:\n  - name: sse\n    url: %s\n    request_timeout: 5s\n", cfg.Listen, cfg.Servers[0].URL)
		writeConfig(t, path, base+rateLimit)
		initial, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		r = newTestReloader(t, initial)
		return r.handler
	})
	rig.reloader, rig.path, rig.base = r, path, base
	return rig
}

func (rig *inFlightGateway) tryReload(t *testing.T, rateLimit string) error {
	t.Helper()
	writeConfig(t, rig.path, rig.base+rateLimit)
	return rig.reloader.loadAndApply(rig.path)
}

func (rig *inFlightGateway) apply(t *testing.T, rateLimit string) {
	t.Helper()
	if err := rig.tryReload(t, rateLimit); err != nil {
		t.Fatal(err)
	}
}

func (rig *inFlightGateway) check(t *testing.T, body string, want int) string {
	t.Helper()
	resp, state := rig.requestBody(t, rig.ctx, http.MethodPost, false, strings.NewReader(body), newInFlightRequest())
	defer resp.Body.Close()
	return readInFlightResponse(t, resp, state, want, want == http.StatusOK)
}

func TestReloadConcurrencyLimits(t *testing.T) {
	for _, tc := range []struct {
		name, initial string
		limit         int
		extra         string
	}{
		{name: "unchanged", initial: concurrencyConfig(true, 2), limit: 2},
		{name: "lowered", initial: concurrencyConfig(true, 2), limit: 1},
		{name: "increased", initial: concurrencyConfig(true, 2), limit: 3},
		{name: "cap off", initial: concurrencyConfig(true, 2), limit: 0},
		{name: "cap enabled", initial: concurrencyConfig(true, 0), limit: 2},
		{name: "block absent", limit: 2},
		{name: "limiter disabled", initial: concurrencyConfig(false, 1), limit: 2},
		{name: "unrelated change", initial: concurrencyConfig(true, 2), limit: 2, extra: "allowed_hosts: [\"127.0.0.1:8080\", \"a.example\"]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInFlightReloadGateway(t, tc.initial)
			first := rig.startPlain(t, "sse", inFlightWaitHeaders)
			second := rig.startPlain(t, "sse", inFlightWaitHeaders)
			rig.apply(t, concurrencyConfig(true, tc.limit)+tc.extra)
			check := func(active int) {
				t.Helper()
				want := http.StatusOK
				if tc.limit > 0 && active >= tc.limit {
					want = http.StatusTooManyRequests
				}
				rig.check(t, inFlightCallBody, want)
			}
			check(2)
			if tc.limit == 3 {
				third := rig.startPlain(t, "sse", inFlightWaitHeaders)
				check(3)
				finishInFlightPlain(t, third)
			}
			finishInFlightPlain(t, first)
			check(1)
			finishInFlightPlain(t, second)
			check(0)
		})
	}
}

func TestReloadConcurrencyTracksDisabledInterval(t *testing.T) {
	for _, tc := range []struct{ name, disabled string }{
		{"block absent", ""},
		{"limiter disabled", concurrencyConfig(false, 1)},
		{"cap off", concurrencyConfig(true, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInFlightReloadGateway(t, concurrencyConfig(true, 1))
			first := rig.startPlain(t, "sse", inFlightWaitHeaders)
			rig.apply(t, tc.disabled)
			second := rig.startPlain(t, "sse", inFlightWaitHeaders)
			rig.apply(t, concurrencyConfig(true, 1))
			for _, state := range []*inFlightRequest{first, second} {
				rig.check(t, inFlightCallBody, http.StatusTooManyRequests)
				finishInFlightPlain(t, state)
			}
			rig.check(t, inFlightCallBody, http.StatusOK)
		})
	}
}

func TestReloadConcurrencyRejectedConfigKeepsLimit(t *testing.T) {
	rig := newInFlightReloadGateway(t, concurrencyConfig(true, 1))
	first := rig.startPlain(t, "sse", inFlightWaitHeaders)
	if err := rig.tryReload(t, concurrencyConfig(true, -1)); err == nil || !strings.Contains(err.Error(), "max_in_flight") {
		t.Fatalf("want max_in_flight validation error, got %v", err)
	}
	rig.check(t, inFlightCallBody, http.StatusTooManyRequests)
	finishInFlightPlain(t, first)
	replacement := rig.startPlain(t, "sse", inFlightWaitHeaders)
	rig.check(t, inFlightCallBody, http.StatusTooManyRequests)
	finishInFlightPlain(t, replacement)
	rig.check(t, inFlightCallBody, http.StatusOK)
}

func TestReloadConcurrencyKeepsTokenBuckets(t *testing.T) {
	for _, tc := range []struct{ name, limits string }{
		{"global", "  rps: 0.001\n  burst: 1\n"},
		{"per tool", "  rps: 1000\n  burst: 1000\n  per_tool: true\n  tool_rps: 0.001\n  tool_burst: 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initial := "rate_limit:\n  enabled: true\n" + tc.limits + "  max_in_flight: 1\n"
			rig := newInFlightReloadGateway(t, initial)
			check := func(want int) {
				t.Helper()
				body := rig.check(t, inFlightCallBody, want)
				if want == http.StatusTooManyRequests {
					message := `"code":"rate_limited"`
					if tc.name == "per tool" {
						message = `"message":"rate limit exceeded for tool: slow"`
					}
					if !strings.Contains(body, message) {
						t.Fatalf("wrong %s rejection: %s", tc.name, body)
					}
				}
			}
			check(http.StatusOK)
			changed := strings.Replace(initial, "max_in_flight: 1", "max_in_flight: 2", 1)
			rig.apply(t, changed)
			check(http.StatusTooManyRequests)
			for _, disabled := range []string{"", concurrencyConfig(false, 99)} {
				rig.apply(t, disabled)
				check(http.StatusOK)
				rig.apply(t, changed)
				check(http.StatusTooManyRequests)
			}
		})
	}
}
