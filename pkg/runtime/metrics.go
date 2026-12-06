package runtime

import (
	"context"

	"github.com/vraxter/core/internal/observability"
	"github.com/vraxter/core/pkg/kernel"
)

// RuntimeMetricsSnapshot provides low-cardinality operational metrics for
// Prometheus /metrics scraping without exposing any high-cardinality IDs or PII.
type RuntimeMetricsSnapshot struct {
	Up                   int64
	AuditValid           int64
	AuditEntries         uint64
	AirgapMode           int64
	CognitiveCircuitOpen int64
	SkillsLoaded         int64
	PendingApprovals     int64
	EventsIngested       int64
	EventsRejected       int64
	EventsDeduplicated   int64
	SyncRejected         int64
	SlowDropped          int64
	FastQueueDepth       int64
	SlowQueueDepth       int64
}

// RuntimeMetrics collects a live low-cardinality snapshot from the Kernel.
func (k *Kernel) RuntimeMetrics(ctx context.Context) RuntimeMetricsSnapshot {
	h := k.Health(ctx)
	snap := RuntimeMetricsSnapshot{
		AuditEntries: h.AuditEntries,
	}
	if h.Running {
		snap.Up = 1
	}
	if h.AuditValid {
		snap.AuditValid = 1
	}
	if h.AirgapMode {
		snap.AirgapMode = 1
	}
	if h.CognitiveCircuit == "open" {
		snap.CognitiveCircuitOpen = 1
	}
	if k.engine != nil {
		st := k.engine.Stats()
		snap.EventsIngested = st.EventsIngested
		snap.EventsRejected = st.EventsRejected
		snap.EventsDeduplicated = st.EventsDeduplicated
		snap.SyncRejected = st.SyncRejected
		snap.SlowDropped = st.SlowDropped
		snap.FastQueueDepth = int64(st.FastQueueDepth)
		snap.SlowQueueDepth = int64(st.SlowQueueDepth)
	}
	cfg := k.Config()
	if skills, err := k.ListSkills(ctx, cfg.TenantID, cfg.VerticalID); err == nil {
		snap.SkillsLoaded = int64(len(skills))
	}
	sysP := kernel.Principal{
		ID:         "metrics-reader",
		TenantID:   cfg.TenantID,
		VerticalID: cfg.VerticalID,
		Role:       kernel.RoleViewer,
		AuthMethod: "internal_metrics",
	}
	if tks, err := k.ListPendingApprovals(ctx, sysP, cfg.TenantID, cfg.VerticalID); err == nil {
		snap.PendingApprovals = int64(len(tks))
	}
	return snap
}

// RenderPrometheusMetrics renders all live low-cardinality Kernel operational
// metrics in Prometheus text exposition format.
func (k *Kernel) RenderPrometheusMetrics(ctx context.Context) string {
	s := k.RuntimeMetrics(ctx)
	reg := observability.NewMetricsRegistry()
	_ = reg.SetGauge("vraxter_up", nil, float64(s.Up))
	_ = reg.SetGauge("vraxter_audit_valid", nil, float64(s.AuditValid))
	_ = reg.SetGauge("vraxter_audit_entries_total", nil, float64(s.AuditEntries))
	_ = reg.SetGauge("vraxter_airgap_mode", nil, float64(s.AirgapMode))
	_ = reg.SetGauge("vraxter_cognitive_circuit_open", nil, float64(s.CognitiveCircuitOpen))
	_ = reg.SetGauge("vraxter_skills_loaded", nil, float64(s.SkillsLoaded))
	_ = reg.SetGauge("vraxter_approvals_pending", nil, float64(s.PendingApprovals))
	_ = reg.SetGauge("vraxter_ooda_fast_queue_depth", nil, float64(s.FastQueueDepth))
	_ = reg.SetGauge("vraxter_ooda_slow_queue_depth", nil, float64(s.SlowQueueDepth))
	_ = reg.IncCounter("vraxter_events_ingested_total", nil, s.EventsIngested)
	_ = reg.IncCounter("vraxter_events_rejected_total", nil, s.EventsRejected)
	_ = reg.IncCounter("vraxter_events_deduplicated_total", nil, s.EventsDeduplicated)
	_ = reg.IncCounter("vraxter_events_sync_rejected_total", nil, s.SyncRejected)
	_ = reg.IncCounter("vraxter_ooda_slow_dropped_total", nil, s.SlowDropped)
	return reg.RenderPrometheus()
}
