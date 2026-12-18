package tracing_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rohitgollarahalli/mcpx/internal/config"
	"github.com/rohitgollarahalli/mcpx/internal/tracing"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// recordProvider installs a global TracerProvider backed by an in-memory span
// recorder so tests can inspect the spans Middleware produces.
func recordProvider(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	return sr
}

func findAttr(attrs []attribute.KeyValue, key string) (attribute.Value, bool) {
	for _, a := range attrs {
		if string(a.Key) == key {
			return a.Value, true
		}
	}
	return attribute.Value{}, false
}

func TestMiddlewareCreatesRootSpan(t *testing.T) {
	sr := recordProvider(t)

	handler := tracing.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The wrapper must support Unwrap (so http.NewResponseController can
		// reach the real writer to lift the SSE write deadline) and Flush.
		if _, ok := w.(interface{ Unwrap() http.ResponseWriter }); !ok {
			t.Error("tracing writer must implement Unwrap for http.ResponseController")
		}
		if _, ok := w.(http.Flusher); !ok {
			t.Error("tracing writer must implement Flush for streaming")
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp/demo", nil)
	handler.ServeHTTP(httptest.NewRecorder(), req)

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	span := spans[0]
	if span.Name() != "mcpx.request" {
		t.Errorf("span name = %q, want mcpx.request", span.Name())
	}
	if m, ok := findAttr(span.Attributes(), "http.request.method"); !ok || m.AsString() != http.MethodPost {
		t.Errorf("http.request.method attribute = %v (present=%v), want POST", m.AsString(), ok)
	}
	if c, ok := findAttr(span.Attributes(), "http.response.status_code"); !ok || c.AsInt64() != http.StatusOK {
		t.Errorf("http.response.status_code = %v (present=%v), want 200", c.AsInt64(), ok)
	}
	if span.Status().Code == codes.Error {
		t.Errorf("2xx response should not mark span as error")
	}
}

func TestMiddlewareMarksServerErrors(t *testing.T) {
	sr := recordProvider(t)

	handler := tracing.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/mcp/demo", nil))

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if got := spans[0].Status().Code; got != codes.Error {
		t.Errorf("span status = %v, want Error for 500 response", got)
	}
}

func TestInitDisabledIsNoop(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.TracingConfig
	}{
		{"nil config", nil},
		{"disabled", &config.TracingConfig{Enabled: false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shutdown, err := tracing.Init(tc.cfg, "test")
			if err != nil {
				t.Fatalf("Init returned error: %v", err)
			}
			if shutdown == nil {
				t.Fatal("Init must return a non-nil shutdown func")
			}
			if err := shutdown(context.Background()); err != nil {
				t.Errorf("no-op shutdown returned error: %v", err)
			}
		})
	}
}

func TestInitStdoutExporter(t *testing.T) {
	// The stdout exporter needs no network endpoint, so Init should succeed and
	// hand back a working shutdown.
	shutdown, err := tracing.Init(&config.TracingConfig{Enabled: true, Exporter: "stdout"}, "test")
	if err != nil {
		t.Fatalf("Init with stdout exporter failed: %v", err)
	}
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("shutdown returned error: %v", err)
	}
}

func TestInitOtlpExporter(t *testing.T) {

	exporterRow := []string{"", "otlp"}
	// Cover nil (unset), true, and false for Insecure.
	insecureRow := []*bool{nil, boolPtr(true), boolPtr(false)}

	for _, exporter := range exporterRow {
		for _, insecure := range insecureRow {
			shutdown, err := tracing.Init(&config.TracingConfig{Enabled: true, Exporter: exporter, Endpoint: "localhost:4318", Insecure: insecure}, "test")
			if err != nil {
				t.Fatalf("Init with otlp exporter failed: %v", err)
			}
			// Ensure clean shutdown for each initialized tracer.
			if err := shutdown(context.Background()); err != nil {
				t.Errorf("shutdown returned error: %v", err)
			}
		}

	}

}

func TestInitUnknownExporter(t *testing.T) {
	// Reject unsupported exporter names and still allow clean shutdown.
	shutdown, err := tracing.Init(&config.TracingConfig{Enabled: true, Exporter: "unknown"}, "test")
	if err == nil {
		t.Fatalf("expected error for unknown exporter, got nil")
	}
	if err := shutdown(context.Background()); err != nil {
		t.Errorf("shutdown returned error: %v", err)
	}

}

// Helper function
func boolPtr(b bool) *bool {
	return &b
}

// fakeWriter and TestMiddleware verify that tracing.Middleware preserves optional
// response capabilities (SetWriteDeadline via ResponseController and Flush via
// http.Flusher) down to the underlying writer instead of dropping them in a wrapper.
type fakeWriter struct {
	*httptest.ResponseRecorder
	writeDeadline time.Time
}

func (f *fakeWriter) SetWriteDeadline(d time.Time) error {
	f.writeDeadline = d
	return nil
}

func TestMiddlewarePreservesResponseCapabilities(t *testing.T) {

	fake := &fakeWriter{
		ResponseRecorder: httptest.NewRecorder(),
	}
	req, _ := http.NewRequest("GET", "/test", nil)
	deadline := time.Now().Add(5 * time.Second)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).SetWriteDeadline(deadline); err != nil {
			t.Fatalf("SetWriteDeadline failed: %v", err)
		}

		w.(http.Flusher).Flush()
	})

	tracing.Middleware(handler).ServeHTTP(fake, req)

	if !fake.Flushed {
		t.Error("expected Flushed to be true")
	}
	if !fake.writeDeadline.Equal(deadline) {
		t.Errorf("expected write deadline %v, got %v", deadline, fake.writeDeadline)
	}

}

func TestAnnotateSetsAttributes(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	tracer := tp.Tracer("test")
	ctx, span := tracer.Start(context.Background(), "test-span")

	tracing.Annotate(ctx, "demo-server", "tools/call", "search", "demo-client")
	span.End()

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}

	got := spans[0].Attributes()
	want := []attribute.KeyValue{
		attribute.String("mcpx.server", "demo-server"),
		attribute.String("mcpx.method", "tools/call"),
		attribute.String("mcpx.tool", "search"),
		attribute.String("mcpx.client", "demo-client"),
	}

	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing attribute %v in %v", w, got)
		}
	}
}

// Verify that empty attributes are not attached to the span
func TestAnnotateSkipsEmptyAttributes(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	tracer := tp.Tracer("test")
	ctx, span := tracer.Start(context.Background(), "test-span-empty")

	tracing.Annotate(ctx, "demo-server", "tools/call", "", "demo-client")
	span.End()

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}

	for _, attr := range spans[0].Attributes() {
		if attr.Key == "mcpx.tool" {
			t.Errorf("did not expect mcpx.tool attribute when empty, got %v", attr)
		}
	}
}

func TestMarkStreamingRecordingSpan(t *testing.T) {
	// Record ended spans in memory to verify attributes and events.
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	ctx, span := tp.Tracer("test").Start(context.Background(), "stream")
	tracing.MarkStreaming(ctx)
	span.End()

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}

	if !slices.Contains(spans[0].Attributes(), attribute.Bool("mcpx.streaming", true)) {
		t.Errorf("missing mcpx.streaming=true attribute in %v", spans[0].Attributes())
	}

	hasEvent := false
	for _, ev := range spans[0].Events() {
		if ev.Name == "stream.start" {
			hasEvent = true
			break
		}
	}
	if !hasEvent {
		t.Errorf("missing stream.start event in %v", spans[0].Events())
	}
}

func TestMarkStreamingWithoutRecordingSpan(t *testing.T) {
	// Should safely no-op when ctx has no recording span.
	tracing.MarkStreaming(context.Background())
}

func TestMarkStreamingRecording(t *testing.T) {
	// Record ended spans in memory to inspect attributes and events.
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	ctx, span := tp.Tracer("test").Start(context.Background(), "stream")
	tracing.MarkStreaming(ctx)
	span.End()

	spans := sr.Ended()
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}

	if !slices.Contains(spans[0].Attributes(), attribute.Bool("mcpx.streaming", true)) {
		t.Errorf("missing mcpx.streaming=true in %v", spans[0].Attributes())
	}

	var hasStartEvent bool
	for _, ev := range spans[0].Events() {
		if ev.Name == "stream.start" {
			hasStartEvent = true
			break
		}
	}
	if !hasStartEvent {
		t.Errorf("missing stream.start event in %v", spans[0].Events())
	}
}

func TestMarkStreamingNoRecordingSpan(t *testing.T) {
	// Safely no-op when ctx carries no recording span.
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	defer func() { _ = tp.Shutdown(context.Background()) }()

	tracing.MarkStreaming(context.Background())

	if len(sr.Ended()) != 0 {
		t.Errorf("got %d ended spans, want 0", len(sr.Ended()))
	}
}

func TestInjectHeaders(t *testing.T) {
	// Enable W3C TraceContext propagation for the duration of the test.
	prev := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	defer otel.SetTextMapPropagator(prev)

	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()

	// Create a context carrying an active span.
	ctx, span := tp.Tracer("test").Start(context.Background(), "call-service")
	defer span.End()

	headers := make(http.Header)
	tracing.InjectHeaders(ctx, headers)

	got := headers.Get("traceparent")
	if got == "" {
		t.Fatal("expected traceparent header to be set")
	}

	// The traceparent header should include the active span's trace ID.
	traceID := span.SpanContext().TraceID().String()
	if !strings.Contains(got, traceID) {
		t.Errorf("got traceparent %q, expected it to contain trace ID %q", got, traceID)
	}
}
