package ooda

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// ConcurrencySlotAcquirer reserves a policy-governed in-flight execution slot
// and returns an idempotent release function invoked once execution completes.
type ConcurrencySlotAcquirer func(decision kernel.PolicyDecision, proposal kernel.ActionProposal) (func(), error)

// BatchObserver receives real-time per-step lifecycle callbacks during
// ExecuteBatchObserved (used by ConverseStream for live step traceability).
type BatchObserver struct {
	OnStart func(stepIndex int, proposal kernel.ActionProposal)
	OnDone  func(stepIndex int, proposal kernel.ActionProposal, res kernel.ActionResult, err error, dur time.Duration)
}

// SetMaxParallelActions updates the bounded fan-out worker limit (1..32).
func (p *ExecutionPipeline) SetMaxParallelActions(n int) error {
	if n == 0 {
		n = config.DefaultMaxParallelActions
	}
	if n < 1 || n > config.MaxAllowedParallelActions {
		return kernel.WrapError(
			kernel.ErrInvalidConfig,
			"ExecutionPipeline.SetMaxParallelActions",
			fmt.Sprintf("max_parallel_actions must be between 1 and %d", config.MaxAllowedParallelActions),
		)
	}
	p.mu.Lock()
	p.maxParallel = n
	p.mu.Unlock()
	return nil
}

// MaxParallelActions returns the configured bounded fan-out concurrency cap.
func (p *ExecutionPipeline) MaxParallelActions() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.maxParallel <= 0 {
		return config.DefaultMaxParallelActions
	}
	return p.maxParallel
}

// ExecuteBatch dispatches independent ActionProposals from a single OODA cycle
// across a strictly bounded fan-out/fan-in worker pool (capped by MaxParallelActions,
// max 32, zero recursive spawning). Every branch independently traverses
// PolicyGate, Limiter concurrency enforcement, and fail-closed AuditLedger writes.
// Returned slices preserve exact index correspondence with proposals.
func (p *ExecutionPipeline) ExecuteBatch(
	ctx context.Context,
	principal kernel.Principal,
	proposals []kernel.ActionProposal,
	ev *kernel.Event,
	snap *kernel.StateSnapshot,
) ([]kernel.ActionResult, []error) {
	return p.ExecuteBatchObserved(ctx, principal, proposals, ev, snap, nil)
}

// ExecuteBatchObserved runs ExecuteBatch while invoking optional real-time
// per-step lifecycle callbacks on obs safely across concurrent worker branches.
func (p *ExecutionPipeline) ExecuteBatchObserved(
	ctx context.Context,
	principal kernel.Principal,
	proposals []kernel.ActionProposal,
	ev *kernel.Event,
	snap *kernel.StateSnapshot,
	obs *BatchObserver,
) ([]kernel.ActionResult, []error) {
	total := len(proposals)
	if total == 0 {
		return nil, nil
	}

	results := make([]kernel.ActionResult, total)
	errs := make([]error, total)

	runOne := func(idx int, rawProp kernel.ActionProposal) {
		prop := populateLineage(rawProp, ev)
		if obs != nil && obs.OnStart != nil {
			obs.OnStart(idx, prop)
		}
		start := time.Now()
		res, err := p.ExecuteProposal(ctx, principal, prop, ev, snap)
		results[idx] = res
		errs[idx] = err
		if obs != nil && obs.OnDone != nil {
			obs.OnDone(idx, prop, res, err, time.Since(start))
		}
	}

	// Fast single-item path avoids unnecessary goroutine scheduling overhead.
	if total == 1 {
		runOne(0, proposals[0])
		return results, errs
	}

	workers := p.MaxParallelActions()
	if workers > total {
		workers = total
	}
	if workers < 1 {
		workers = 1
	}

	type batchJob struct {
		index    int
		proposal kernel.ActionProposal
	}

	jobs := make(chan batchJob, total)
	for i, rawProp := range proposals {
		jobs <- batchJob{index: i, proposal: rawProp}
	}
	close(jobs)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for job := range jobs {
				runOne(job.index, job.proposal)
			}
		}()
	}
	wg.Wait()
	return results, errs
}

func populateLineage(prop kernel.ActionProposal, ev *kernel.Event) kernel.ActionProposal {
	out := prop.Clone()
	out.Normalize()
	if ev != nil {
		if out.EventID == "" {
			out.EventID = strings.TrimSpace(ev.ID)
		}
		if out.ParentEventID == "" {
			out.ParentEventID = strings.TrimSpace(ev.ID)
		}
		if out.CorrelationID == "" {
			if c := strings.TrimSpace(ev.Metadata["correlation_id"]); c != "" {
				out.CorrelationID = c
			} else {
				out.CorrelationID = strings.TrimSpace(ev.ID)
			}
		}
	} else {
		if out.ParentEventID == "" {
			out.ParentEventID = out.EventID
		}
		if out.CorrelationID == "" {
			out.CorrelationID = out.ParentEventID
		}
	}
	return out
}

func (p *ExecutionPipeline) dispatch(ctx context.Context, decision kernel.PolicyDecision, proposal kernel.ActionProposal) (kernel.ActionResult, error) {
	start := time.Now()
	switch proposal.ActionKind {
	case kernel.ActionKindWASMSkill:
		if p.wasmExecutor == nil {
			return kernel.ActionResult{}, kernel.WrapError(kernel.ErrInvalidConfig, "ExecutionPipeline.dispatch", "WASM ActionExecutor not configured")
		}
		return p.wasmExecutor.Execute(ctx, decision, proposal)
	case kernel.ActionKindNativeActuator:
		p.mu.RLock()
		act, ok := p.actuators[proposal.Target]
		p.mu.RUnlock()
		if !ok {
			return kernel.ActionResult{}, kernel.WrapError(kernel.ErrInvalidInput, "ExecutionPipeline.dispatch", "native actuator not registered: "+proposal.Target)
		}
		if err := validateNativeActuatorParams(ctx, act, proposal.Parameters); err != nil {
			return kernel.ActionResult{CompletedAt: time.Now().UTC()}, err
		}
		out, err := act.Execute(ctx, decision, proposal.Parameters)
		return kernel.ActionResult{
			Output:      out,
			Usage:       kernel.ResourceUsage{Duration: time.Since(start)},
			CompletedAt: time.Now().UTC(),
		}, err
	default:
		return kernel.ActionResult{}, kernel.WrapError(kernel.ErrInvalidInput, "ExecutionPipeline.dispatch", "unsupported action_kind: "+string(proposal.ActionKind))
	}
}

func (p *ExecutionPipeline) publishTelemetry(ctx context.Context, ev kernel.TelemetryEvent) {
	if ev.ID == "" {
		if id, err := uuid.NewV7(); err == nil {
			ev.ID = id.String()
		}
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	p.mu.RLock()
	sinks := append([]kernel.TelemetrySink(nil), p.sinks...)
	p.mu.RUnlock()
	for _, sink := range sinks {
		sink.Publish(ctx, ev)
	}
}

func (p *ExecutionPipeline) verifyApprovedDecision(decision kernel.PolicyDecision, proposal kernel.ActionProposal) error {
	if !decision.Allowed || strings.TrimSpace(decision.DecisionID) == "" ||
		decision.TenantID != proposal.TenantID || decision.VerticalID != proposal.VerticalID {
		return kernel.WrapError(kernel.ErrDenied, "ExecutionPipeline.ExecuteApproved", "invalid or mismatched PolicyDecision")
	}
	if strings.TrimSpace(decision.ActionHash) == "" {
		return kernel.WrapError(kernel.ErrApprovalTampered, "ExecutionPipeline.ExecuteApproved", "action_hash is required on approved PolicyDecision")
	}
	if p.hashAction != nil {
		recomputed, err := p.hashAction(proposal)
		if err != nil || subtle.ConstantTimeCompare([]byte(recomputed), []byte(decision.ActionHash)) != 1 {
			return kernel.WrapError(kernel.ErrApprovalTampered, "ExecutionPipeline.ExecuteApproved", "action_hash verification failed prior to execution")
		}
	}
	return nil
}

func mustMarshalJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

type offlineActuatorSchemaLoader struct{}

func (offlineActuatorSchemaLoader) Load(url string) (any, error) {
	return nil, kernel.WrapError(kernel.ErrAirgapViolation, "validateNativeActuatorParams", "external $ref forbidden: "+url)
}

func validateNativeActuatorParams(ctx context.Context, act kernel.Actuator, params json.RawMessage) error {
	trimmed := bytes.TrimSpace(params)
	if len(trimmed) == 0 {
		trimmed = []byte(`{}`)
	}
	if !json.Valid(trimmed) {
		return kernel.WrapError(kernel.ErrSchemaViolation, "validateNativeActuatorParams", "actuator parameters must be valid JSON")
	}
	if sp, ok := act.(kernel.ActuatorSchemaProvider); ok {
		if schemaRaw := bytes.TrimSpace(sp.ParametersSchema()); len(schemaRaw) > 0 {
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaRaw))
			if err != nil {
				return kernel.WrapError(kernel.ErrSchemaViolation, "validateNativeActuatorParams", "invalid actuator JSON schema")
			}
			c := jsonschema.NewCompiler()
			c.DefaultDraft(jsonschema.Draft7)
			c.UseLoader(offlineActuatorSchemaLoader{})
			if err := c.AddResource("vraxter://local/actuator.json", doc); err != nil {
				return kernel.WrapError(kernel.ErrSchemaViolation, "validateNativeActuatorParams", err.Error())
			}
			compiled, err := c.Compile("vraxter://local/actuator.json")
			if err != nil {
				return kernel.WrapError(kernel.ErrSchemaViolation, "validateNativeActuatorParams", err.Error())
			}
			inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(trimmed))
			if err != nil {
				return kernel.WrapError(kernel.ErrSchemaViolation, "validateNativeActuatorParams", err.Error())
			}
			if err := compiled.Validate(inst); err != nil {
				return kernel.WrapError(kernel.ErrSchemaViolation, "validateNativeActuatorParams", "actuator parameter schema violation: "+err.Error())
			}
		}
	}
	if sv, ok := act.(kernel.ActuatorSemanticValidator); ok {
		if err := sv.ValidateParameters(ctx, trimmed); err != nil {
			return kernel.WrapError(kernel.ErrInvalidInput, "validateNativeActuatorParams", "actuator semantic guard rejected parameters: "+err.Error())
		}
	}
	return nil
}
