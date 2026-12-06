package ooda

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// FastPathResult captures the deterministic output of RuleEngine.Evaluate:
// zero or more immediate ActionProposals plus an explicit boolean signal when
// any matched rule requests parallel deep analysis by the Cognitive Slow-Path.
type FastPathResult struct {
	Proposals         []kernel.ActionProposal
	MatchedRuleIDs    []string
	EscalateCognitive bool
	EscalationReasons []string
}

type compiledFastRule struct {
	cfg     config.FastPathRuleConfig
	program cel.Program
}

type verticalFastRules struct {
	byEventKind map[string][]compiledFastRule
}

// RuleEngine executes precompiled, non-Turing-complete CEL expressions in <1ms
// during the OODA Fast-Path with zero LLM calls and zero global mutable state.
type RuleEngine struct {
	mu        sync.RWMutex
	verticals map[string]*verticalFastRules
	topology  kernel.TopologyOracle
}

// NewRuleEngine initializes a standalone deterministic Fast-Path RuleEngine.
func NewRuleEngine() *RuleEngine {
	return &RuleEngine{
		verticals: make(map[string]*verticalFastRules),
	}
}

// SetTopologyOracle attaches a <1ms live topology oracle backing the
// precompiled CEL functions has_drifted(node_id) and is_public(node_id).
func (re *RuleEngine) SetTopologyOracle(oracle kernel.TopologyOracle) {
	re.mu.Lock()
	re.topology = oracle
	re.mu.Unlock()
}

// ValidateRules validates and compiles FastPathRuleConfig CEL expressions
// without mutating active rules (used by hot-reload before audit commitment).
func (re *RuleEngine) ValidateRules(tenantID, verticalID string, rules []config.FastPathRuleConfig) error {
	_, err := re.compileVerticalRules(tenantID, verticalID, rules)
	return err
}

// RegisterVertical compiles all FastPathRuleConfig CEL expressions once at
// vertical load time, verifying bool output types and indexing by EventKind.
func (re *RuleEngine) RegisterVertical(tenantID, verticalID string, rules []config.FastPathRuleConfig) error {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	compiled, err := re.compileVerticalRules(tenantID, verticalID, rules)
	if err != nil {
		return err
	}
	scope := tenantID + "|" + verticalID
	re.mu.Lock()
	re.verticals[scope] = compiled
	re.mu.Unlock()
	return nil
}

func (re *RuleEngine) compileVerticalRules(tenantID, verticalID string, rules []config.FastPathRuleConfig) (*verticalFastRules, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return nil, err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return nil, err
	}

	env, err := cel.NewEnv(
		cel.CrossTypeNumericComparisons(true),
		cel.Variable("event", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("state", cel.MapType(cel.StringType, cel.DynType)),
		cel.Function("has_drifted",
			cel.Overload("has_drifted_string", []*cel.Type{cel.StringType}, cel.BoolType,
				cel.UnaryBinding(func(arg ref.Val) ref.Val {
					nodeID, ok := arg.Value().(string)
					if !ok {
						return types.Bool(false)
					}
					re.mu.RLock()
					topo := re.topology
					re.mu.RUnlock()
					if topo == nil {
						return types.Bool(false)
					}
					return types.Bool(topo.HasDrifted(tenantID, verticalID, nodeID))
				}),
			),
		),
		cel.Function("is_public",
			cel.Overload("is_public_string", []*cel.Type{cel.StringType}, cel.BoolType,
				cel.UnaryBinding(func(arg ref.Val) ref.Val {
					nodeID, ok := arg.Value().(string)
					if !ok {
						return types.Bool(false)
					}
					re.mu.RLock()
					topo := re.topology
					re.mu.RUnlock()
					if topo == nil {
						return types.Bool(false)
					}
					return types.Bool(topo.IsPublic(tenantID, verticalID, nodeID))
				}),
			),
		),
	)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "RuleEngine.RegisterVertical", "failed to create CEL env: "+err.Error())
	}

	sorted := slices.Clone(rules)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Priority != sorted[j].Priority {
			return sorted[i].Priority > sorted[j].Priority
		}
		return sorted[i].ID < sorted[j].ID
	})

	byKind := make(map[string][]compiledFastRule)
	for _, r := range sorted {
		ast, iss := env.Compile(strings.TrimSpace(r.Expression))
		if iss != nil && iss.Err() != nil {
			return nil, kernel.WrapError(
				kernel.ErrInvalidConfig,
				"RuleEngine.RegisterVertical",
				fmt.Sprintf("fast-path rule %s CEL compile error: %v", r.ID, iss.Err()),
			)
		}
		if !ast.OutputType().IsExactType(cel.BoolType) {
			return nil, kernel.WrapError(
				kernel.ErrInvalidConfig,
				"RuleEngine.RegisterVertical",
				fmt.Sprintf("fast-path rule %s CEL expression must return bool", r.ID),
			)
		}
		prog, err := env.Program(ast,
			cel.EvalOptions(cel.OptOptimize),
			cel.CostLimit(10_000),
			cel.InterruptCheckFrequency(100),
		)
		if err != nil {
			return nil, kernel.WrapError(
				kernel.ErrInvalidConfig,
				"RuleEngine.RegisterVertical",
				fmt.Sprintf("fast-path rule %s program build failed: %v", r.ID, err),
			)
		}
		kind := strings.TrimSpace(r.EventKind)
		byKind[kind] = append(byKind[kind], compiledFastRule{cfg: r, program: prog})
	}
	return &verticalFastRules{byEventKind: byKind}, nil
}

// Evaluate runs all precompiled CEL rules matching (ev.TenantID, ev.VerticalID,
// ev.Kind) against (ev, snap) deterministically in sub-millisecond latency.
func (re *RuleEngine) Evaluate(ctx context.Context, ev kernel.Event, snap kernel.StateSnapshot) (FastPathResult, error) {
	if err := ctx.Err(); err != nil {
		return FastPathResult{}, err
	}
	ev.Normalize()
	if err := ev.Validate(); err != nil {
		return FastPathResult{}, err
	}

	scope := ev.TenantID + "|" + ev.VerticalID
	re.mu.RLock()
	vRules, ok := re.verticals[scope]
	re.mu.RUnlock()
	if !ok {
		return FastPathResult{}, nil
	}

	candidates := vRules.byEventKind[ev.Kind]
	if len(candidates) == 0 {
		return FastPathResult{}, nil
	}

	activation := buildFastPathActivation(ev, snap)
	var result FastPathResult

	for _, rule := range candidates {
		out, _, err := rule.program.ContextEval(ctx, activation)
		if err != nil {
			return FastPathResult{}, kernel.WrapError(
				kernel.ErrInvalidInput,
				"RuleEngine.Evaluate",
				fmt.Sprintf("rule %s evaluation error: %v", rule.cfg.ID, err),
			)
		}
		matched, isBool := out.Value().(bool)
		if !isBool {
			return FastPathResult{}, kernel.WrapError(
				kernel.ErrInvalidInput,
				"RuleEngine.Evaluate",
				fmt.Sprintf("rule %s returned non-boolean value", rule.cfg.ID),
			)
		}
		if !matched {
			continue
		}

		result.MatchedRuleIDs = append(result.MatchedRuleIDs, rule.cfg.ID)
		if rule.cfg.EscalateCognitive {
			result.EscalateCognitive = true
			result.EscalationReasons = append(result.EscalationReasons, rule.cfg.ID)
		}

		if rule.cfg.ActionKind != "" && strings.TrimSpace(rule.cfg.Target) != "" {
			propID, err := uuid.NewV7()
			if err != nil {
				return FastPathResult{}, kernel.WrapError(kernel.ErrCryptoFailure, "RuleEngine.Evaluate", "failed to generate proposal UUIDv7")
			}
			var params json.RawMessage
			if len(strings.TrimSpace(string(rule.cfg.ParametersTemplate))) > 0 {
				params = slices.Clone(rule.cfg.ParametersTemplate)
			} else if rule.cfg.ActionKind == kernel.ActionKindNativeActuator {
				return FastPathResult{}, kernel.WrapError(kernel.ErrInvalidConfig, "RuleEngine.Evaluate", "native_actuator fast-path rule requires explicit parameters_template: "+rule.cfg.ID)
			} else {
				params = slices.Clone(ev.Payload)
			}
			if len(params) == 0 {
				params = json.RawMessage(`{}`)
			}
			corrID := strings.TrimSpace(ev.Metadata["correlation_id"])
			if corrID == "" {
				corrID = ev.ID
			}
			result.Proposals = append(result.Proposals, kernel.ActionProposal{
				ProposalID:    propID.String(),
				TenantID:      ev.TenantID,
				VerticalID:    ev.VerticalID,
				EventID:       ev.ID,
				ParentEventID: ev.ID,
				CorrelationID: corrID,
				Origin:        kernel.OriginFastPath,
				ActionKind:    rule.cfg.ActionKind,
				Target:        strings.TrimSpace(rule.cfg.Target),
				Parameters:    params,
				SecretRefs:    slices.Clone(rule.cfg.SecretRefs),
				Rationale:     "fast_path:" + rule.cfg.ID + " source=" + ev.Source,
			})
		}
	}
	return result, nil
}

func buildFastPathActivation(ev kernel.Event, snap kernel.StateSnapshot) map[string]any {
	md := ev.Metadata
	if md == nil {
		md = map[string]string{}
	}
	entities := make(map[string]any, len(snap.Entities))
	for k, raw := range snap.Entities {
		entities[k] = decodeJSONMap(raw)
	}
	counters := snap.Counters
	if counters == nil {
		counters = map[string]int64{}
	}
	recent := snap.RecentEventIDs
	if recent == nil {
		recent = []string{}
	}

	return map[string]any{
		"event": map[string]any{
			"id":          ev.ID,
			"tenant_id":   ev.TenantID,
			"vertical_id": ev.VerticalID,
			"source":      ev.Source,
			"kind":        ev.Kind,
			"payload":     decodeJSONMap(ev.Payload),
			"metadata":    md,
		},
		"state": map[string]any{
			"tenant_id":        snap.TenantID,
			"vertical_id":      snap.VerticalID,
			"version":          int64(snap.Version),
			"entities":         entities,
			"recent_event_ids": recent,
			"counters":         counters,
		},
	}
}

func decodeJSONMap(raw json.RawMessage) any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil || v == nil {
		return map[string]any{}
	}
	return v
}
