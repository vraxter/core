package ooda

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

type callerPrincipalKey struct{}

// WithCallerPrincipal binds the authenticated caller Principal into ctx so
// DualPathRouter enforces per-session ACLs when Event.SessionID is set.
func WithCallerPrincipal(ctx context.Context, p kernel.Principal) context.Context {
	p.Normalize()
	return context.WithValue(ctx, callerPrincipalKey{}, p)
}

// CallerPrincipalFromContext retrieves a bound caller Principal if present.
func CallerPrincipalFromContext(ctx context.Context) (kernel.Principal, bool) {
	if ctx == nil {
		return kernel.Principal{}, false
	}
	p, ok := ctx.Value(callerPrincipalKey{}).(kernel.Principal)
	return p, ok
}

// CognitiveRoute configures the optional Slow-Path for a specific (TenantID, VerticalID).
type CognitiveRoute struct {
	Decider          kernel.StructuredDecider
	AvailableTargets []kernel.TargetSpec
	CatalogProvider  func(ctx context.Context, tenantID, verticalID string) []kernel.TargetSpec
	MaxTokens        int
}

type slowPathJob struct {
	event          kernel.Event
	snapshot       kernel.StateSnapshot
	principal      kernel.Principal
	summary        string
	route          CognitiveRoute
	sessionHistory []string
}

// FastPathOutcome summarizes synchronous Observe -> Orient -> Decide(Fast) -> Act(Fast) execution.
type FastPathOutcome struct {
	Snapshot          kernel.StateSnapshot
	MatchedRuleIDs    []string
	ActionResults     []kernel.ActionResult
	ActionErrors      []error
	EscalatedToSlow   bool
	EscalationReasons []string
}

// DualPathRouter coordinates the deterministic Fast-Path (<1ms) and optional
// parallel Cognitive Slow-Path without allowing Slow-Path failures to degrade Fast-Path.
type DualPathRouter struct {
	projector kernel.StateProjector
	rules     *RuleEngine
	pipeline  *ExecutionPipeline

	stateMu   sync.Mutex
	snapshots map[string]kernel.StateSnapshot

	routeMu    sync.RWMutex
	cognitive  map[string]CognitiveRoute
	principals map[string]kernel.Principal
	sessions   kernel.SessionStore
	playbooks  kernel.PlaybookStore
}

// SetSessionStore attaches the optional encrypted SessionStore for multi-turn
// collaborative cognitive continuity.
func (r *DualPathRouter) SetSessionStore(store kernel.SessionStore) {
	r.routeMu.Lock()
	r.sessions = store
	r.routeMu.Unlock()
}

// SetPlaybookStore attaches the optional FTS5 PlaybookStore for episodic runbook recall.
func (r *DualPathRouter) SetPlaybookStore(store kernel.PlaybookStore) {
	r.routeMu.Lock()
	r.playbooks = store
	r.routeMu.Unlock()
}

// NewDualPathRouter constructs a DualPathRouter over projector, rules, and pipeline.
func NewDualPathRouter(projector kernel.StateProjector, rules *RuleEngine, pipeline *ExecutionPipeline) (*DualPathRouter, error) {
	if projector == nil || rules == nil || pipeline == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewDualPathRouter", "projector, rule engine, and execution pipeline are required")
	}
	return &DualPathRouter{
		projector:  projector,
		rules:      rules,
		pipeline:   pipeline,
		snapshots:  make(map[string]kernel.StateSnapshot),
		cognitive:  make(map[string]CognitiveRoute),
		principals: make(map[string]kernel.Principal),
	}, nil
}

// SetVerticalPrincipal configures the execution principal for automated OODA actions in a vertical.
func (r *DualPathRouter) SetVerticalPrincipal(tenantID, verticalID string, p kernel.Principal) {
	p.Normalize()
	key := routerScopeKey(tenantID, verticalID)
	r.routeMu.Lock()
	r.principals[key] = p
	r.routeMu.Unlock()
}

// SetCognitiveRoute registers or updates the optional Slow-Path decider for a vertical.
func (r *DualPathRouter) SetCognitiveRoute(tenantID, verticalID string, route CognitiveRoute) {
	key := routerScopeKey(tenantID, verticalID)
	r.routeMu.Lock()
	if route.Decider == nil {
		delete(r.cognitive, key)
	} else {
		r.cognitive[key] = route
	}
	r.routeMu.Unlock()
}

// HandleFastPath executes Observe -> Orient -> Decide(Fast-Path CEL) -> Act(Fast-Path)
// and optionally returns a slowPathJob for non-blocking parallel cognitive escalation.
func (r *DualPathRouter) HandleFastPath(ctx context.Context, ev kernel.Event) (FastPathOutcome, *slowPathJob, error) {
	ev.Normalize()
	if err := ev.Validate(); err != nil {
		return FastPathOutcome{}, nil, err
	}

	r.pipeline.publishTelemetry(ctx, kernel.TelemetryEvent{
		TenantID:   ev.TenantID,
		VerticalID: ev.VerticalID,
		Kind:       kernel.TelemetryEventObserved,
		EventID:    ev.ID,
		Details:    mustMarshalJSON(map[string]any{"source": ev.Source, "kind": ev.Kind}),
	})

	// 1. ORIENT: update deterministic bounded snapshot (0 LLM tokens).
	key := routerScopeKey(ev.TenantID, ev.VerticalID)
	r.stateMu.Lock()
	current := r.snapshots[key]
	nextSnap, err := r.projector.Project(ctx, current, ev)
	if err == nil {
		r.snapshots[key] = nextSnap.Clone()
	}
	r.stateMu.Unlock()
	if err != nil {
		return FastPathOutcome{}, nil, err
	}

	// 2. DECIDE (Fast-Path < 1ms): evaluate precompiled CEL rules.
	fpRes, err := r.rules.Evaluate(ctx, ev, nextSnap)
	if err != nil {
		return FastPathOutcome{Snapshot: nextSnap}, nil, err
	}

	outcome := FastPathOutcome{
		Snapshot:          nextSnap,
		MatchedRuleIDs:    fpRes.MatchedRuleIDs,
		EscalationReasons: fpRes.EscalationReasons,
	}

	if len(fpRes.MatchedRuleIDs) > 0 {
		r.pipeline.publishTelemetry(ctx, kernel.TelemetryEvent{
			TenantID:   ev.TenantID,
			VerticalID: ev.VerticalID,
			Kind:       kernel.TelemetryFastPathMatched,
			EventID:    ev.ID,
			Details:    mustMarshalJSON(map[string]any{"rules": fpRes.MatchedRuleIDs, "proposals": len(fpRes.Proposals), "escalate": fpRes.EscalateCognitive}),
		})
	}

	principal := r.principalFor(ev.TenantID, ev.VerticalID)
	if caller, ok := CallerPrincipalFromContext(ctx); ok {
		principal = caller
	}

	var sessionHistory []string
	if ev.SessionID != "" {
		r.routeMu.RLock()
		store := r.sessions
		r.routeMu.RUnlock()
		if store == nil {
			return FastPathOutcome{}, nil, kernel.WrapError(kernel.ErrInvalidConfig, "DualPathRouter.HandleFastPath", "session_id specified but SessionStore is not configured")
		}
		sess, sessErr := store.GetSession(ctx, principal, ev.SessionID, 0)
		if sessErr != nil {
			return FastPathOutcome{}, nil, sessErr
		}
		sessionHistory = make([]string, 0, len(sess.Turns))
		for _, turn := range sess.Turns {
			sessionHistory = append(sessionHistory, kernel.FormatAttributedTurn(turn))
		}
	}

	// 3. ACT (Fast-Path proposals via bounded fan-out/fan-in pool, independent of Slow-Path).
	if len(fpRes.Proposals) > 0 {
		batchRes, batchErrs := r.pipeline.ExecuteBatch(ctx, principal, fpRes.Proposals, &ev, &nextSnap)
		outcome.ActionResults = append(outcome.ActionResults, batchRes...)
		for _, actErr := range batchErrs {
			if actErr != nil {
				outcome.ActionErrors = append(outcome.ActionErrors, actErr)
			}
		}
	}

	// 4. Optional parallel cognitive escalation.
	var job *slowPathJob
	if fpRes.EscalateCognitive {
		r.routeMu.RLock()
		route, hasCog := r.cognitive[key]
		r.routeMu.RUnlock()
		if hasCog && route.Decider != nil {
			outcome.EscalatedToSlow = true
			job = &slowPathJob{
				event:          ev.Clone(),
				snapshot:       nextSnap.Clone(),
				principal:      principal,
				summary:        "escalated by rules: " + strings.Join(fpRes.EscalationReasons, ","),
				route:          route,
				sessionHistory: sessionHistory,
			}
		}
	}

	return outcome, job, nil
}

// HandleSlowPath invokes the guarded StructuredDecider and routes every
// validated cognitive ActionProposal through the exact same ExecutionPipeline.
func (r *DualPathRouter) HandleSlowPath(ctx context.Context, job slowPathJob) ([]kernel.ActionResult, error) {
	if job.route.Decider == nil {
		return nil, nil
	}
	r.pipeline.publishTelemetry(ctx, kernel.TelemetryEvent{
		TenantID:   job.event.TenantID,
		VerticalID: job.event.VerticalID,
		Kind:       kernel.TelemetrySlowPathInvoked,
		EventID:    job.event.ID,
		Timestamp:  time.Now().UTC(),
		Details:    mustMarshalJSON(map[string]any{"summary": job.summary}),
	})

	var relevantPlaybooks []kernel.Playbook
	r.routeMu.RLock()
	pbStore := r.playbooks
	r.routeMu.RUnlock()
	if pbStore != nil {
		qText := job.event.Kind + " " + job.summary + " " + string(job.event.Payload)
		if found, pbErr := pbStore.SearchPlaybooks(ctx, job.event.TenantID, job.event.VerticalID, qText, 3); pbErr == nil {
			relevantPlaybooks = found
		}
	}

	targets := job.route.AvailableTargets
	if job.route.CatalogProvider != nil {
		targets = job.route.CatalogProvider(ctx, job.event.TenantID, job.event.VerticalID)
	}
	resp, err := job.route.Decider.Decide(ctx, kernel.CognitiveRequest{
		TenantID:          job.event.TenantID,
		VerticalID:        job.event.VerticalID,
		SessionID:         job.event.SessionID,
		SessionHistory:    job.sessionHistory,
		Event:             job.event,
		Snapshot:          job.snapshot,
		FastPathSummary:   job.summary,
		AvailableTargets:  targets,
		RelevantPlaybooks: relevantPlaybooks,
		MaxTokens:         job.route.MaxTokens,
	})
	if err != nil {
		r.pipeline.publishTelemetry(ctx, kernel.TelemetryEvent{
			TenantID:   job.event.TenantID,
			VerticalID: job.event.VerticalID,
			Kind:       kernel.TelemetryError,
			EventID:    job.event.ID,
			Details:    mustMarshalJSON(map[string]any{"stage": "cognitive", "error": err.Error()}),
		})
		return nil, err
	}

	// Persist structured LLM decision as an attributed assistant turn when session_id is set.
	if job.event.SessionID != "" {
		r.routeMu.RLock()
		store := r.sessions
		r.routeMu.RUnlock()
		if store != nil {
			summaryBytes, _ := json.Marshal(map[string]any{
				"provider":  resp.Provider,
				"model":     resp.Model,
				"proposals": resp.Proposals,
			})
			if _, appendErr := store.AppendTurn(ctx, job.principal, kernel.AppendTurnInput{
				SessionID:      job.event.SessionID,
				Kind:           kernel.TurnKindAssistant,
				Content:        string(summaryBytes),
				AuthorOverride: "assistant",
			}); appendErr != nil {
				return nil, appendErr
			}
		}
	}

	results, batchErrs := r.pipeline.ExecuteBatch(ctx, job.principal, resp.Proposals, &job.event, &job.snapshot)
	var firstErr error
	for _, actErr := range batchErrs {
		if actErr != nil {
			firstErr = actErr
			break
		}
	}
	return results, firstErr
}

// Snapshot returns a defensive copy of the latest deterministic StateSnapshot for a vertical.
func (r *DualPathRouter) Snapshot(tenantID, verticalID string) kernel.StateSnapshot {
	key := routerScopeKey(tenantID, verticalID)
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	return r.snapshots[key].Clone()
}

func (r *DualPathRouter) principalFor(tenantID, verticalID string) kernel.Principal {
	key := routerScopeKey(tenantID, verticalID)
	r.routeMu.RLock()
	p, ok := r.principals[key]
	r.routeMu.RUnlock()
	if ok {
		return p
	}
	return kernel.Principal{
		ID:         "ooda-engine",
		TenantID:   kernel.NormalizeTenantID(tenantID),
		VerticalID: strings.TrimSpace(verticalID),
		Role:       kernel.RoleOperator,
		AuthMethod: "internal_ooda",
	}
}

func routerScopeKey(tenantID, verticalID string) string {
	return kernel.NormalizeTenantID(tenantID) + "|" + strings.TrimSpace(verticalID)
}
