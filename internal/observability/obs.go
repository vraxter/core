// Package observability provides minimal /healthz and /readyz probes (strictly
// leaking ZERO internal details) and low-cardinality Prometheus /metrics
// enforcing a hard prohibition against high-cardinality labels.
package observability

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// ForbiddenHighCardinalityLabels lists label names strictly prohibited on
// Prometheus metrics to prevent cardinality bombs and PII leakage.
var ForbiddenHighCardinalityLabels = map[string]struct{}{
	"objective_id": {},
	"session_id":   {},
	"principal_id": {},
	"approval_id":  {},
	"operation_id": {},
	"user_id":      {},
	"nonce":        {},
}

// ValidateLabels rejects any forbidden high-cardinality label name fail-closed.
func ValidateLabels(labels map[string]string) error {
	for k := range labels {
		low := strings.ToLower(strings.TrimSpace(k))
		if _, bad := ForbiddenHighCardinalityLabels[low]; bad {
			return fmt.Errorf("forbidden high-cardinality Prometheus label %q", k)
		}
	}
	return nil
}

// MetricsRegistry maintains bounded low-cardinality counters and gauges in
// Prometheus text exposition format with zero external dependencies.
type MetricsRegistry struct {
	mu       sync.RWMutex
	counters map[string]int64
	gauges   map[string]float64
}

// NewMetricsRegistry creates an empty low-cardinality MetricsRegistry.
func NewMetricsRegistry() *MetricsRegistry {
	return &MetricsRegistry{
		counters: make(map[string]int64),
		gauges:   make(map[string]float64),
	}
}

// IncCounter increments a low-cardinality counter, rejecting forbidden labels.
func (m *MetricsRegistry) IncCounter(name string, labels map[string]string, delta int64) error {
	if err := ValidateLabels(labels); err != nil {
		return err
	}
	key := formatMetricKey(name, labels)
	m.mu.Lock()
	m.counters[key] += delta
	m.mu.Unlock()
	return nil
}

// SetGauge sets a low-cardinality gauge, rejecting forbidden labels.
func (m *MetricsRegistry) SetGauge(name string, labels map[string]string, val float64) error {
	if err := ValidateLabels(labels); err != nil {
		return err
	}
	key := formatMetricKey(name, labels)
	m.mu.Lock()
	m.gauges[key] = val
	m.mu.Unlock()
	return nil
}

// RenderPrometheus renders all registered metrics in Prometheus text format.
func (m *MetricsRegistry) RenderPrometheus() string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var b strings.Builder
	cKeys := make([]string, 0, len(m.counters))
	for k := range m.counters {
		cKeys = append(cKeys, k)
	}
	sort.Strings(cKeys)
	for _, k := range cKeys {
		fmt.Fprintf(&b, "%s %d\n", k, m.counters[k])
	}

	gKeys := make([]string, 0, len(m.gauges))
	for k := range m.gauges {
		gKeys = append(gKeys, k)
	}
	sort.Strings(gKeys)
	for _, k := range gKeys {
		fmt.Fprintf(&b, "%s %g\n", k, m.gauges[k])
	}
	return b.String()
}

// ProbeFn reports minimal liveness/readiness boolean status.
type ProbeFn func() bool

// NewHTTPHandler mounts strictly minimal /healthz, /readyz (zero internal leak),
// and low-cardinality /metrics endpoints.
func NewHTTPHandler(liveFn, readyFn ProbeFn, reg *MetricsRegistry) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if liveFn != nil && !liveFn() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"unavailable"}` + "\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if readyFn != nil && !readyFn() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"not_ready"}` + "\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}` + "\n"))
	})
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		if reg == nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte(reg.RenderPrometheus()))
	})
	return mux
}

func formatMetricKey(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		val := strings.ReplaceAll(labels[k], `"`, `\"`)
		parts = append(parts, fmt.Sprintf(`%s="%s"`, k, val))
	}
	return fmt.Sprintf("%s{%s}", name, strings.Join(parts, ","))
}
