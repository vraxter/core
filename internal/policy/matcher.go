// Package policy implements the single fail-closed PolicyGate with precompiled
// CEL predicates, RBAC and AirgapMode anti-downgrade enforcement, concurrency
// and rate limiting, ephemeral skill quarantine, and persisted HITL approvals.
package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"cel.dev/cel-go/cel"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type evalContextKey struct{}

// EvalContext optionally carries the triggering Event and StateSnapshot into
// PolicyGate.Evaluate so precompiled CEL policy predicates can inspect them.
type EvalContext struct {
	Event    *kernel.Event
	Snapshot *kernel.StateSnapshot
}

// WithEvalContext attaches Event and StateSnapshot context to ctx for CEL policy evaluation.
func WithEvalContext(ctx context.Context, ev *kernel.Event, snap *kernel.StateSnapshot) context.Context {
	return context.WithValue(ctx, evalContextKey{}, EvalContext{
		Event:    ev,
		Snapshot: snap,
	})
}

func extractEvalContext(ctx context.Context) EvalContext {
	if ctx == nil {
		return EvalContext{}
	}
	if v, ok := ctx.Value(evalContextKey{}).(EvalContext); ok {
		return v
	}
	return EvalContext{}
}

type compiledPolicyRule struct {
	cfg     config.PolicyRuleConfig
	program cel.Program
}

type policyRuleSet struct {
	rules      []compiledPolicyRule
	cfg        config.VerticalConfig
	policyHash string
	configHash string
}

func newPolicyCELEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.CrossTypeNumericComparisons(true),
		cel.Variable("principal", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("proposal", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("event", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("state", cel.MapType(cel.StringType, cel.DynType)),
	)
}

func compilePolicyRules(cfg config.PolicyConfig) (*policyRuleSet, error) {
	if cfg.DefaultEffect != kernel.EffectDeny {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "compilePolicyRules", "policy default_effect must be strictly deny")
	}
	env, err := newPolicyCELEnv()
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "compilePolicyRules", "failed to create CEL env: "+err.Error())
	}

	compiled := make([]compiledPolicyRule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		var prog cel.Program
		expr := strings.TrimSpace(r.CELExpression)
		if expr != "" {
			ast, iss := env.Compile(expr)
			if iss != nil && iss.Err() != nil {
				return nil, kernel.WrapError(
					kernel.ErrInvalidConfig,
					"compilePolicyRules",
					fmt.Sprintf("rule %s CEL compile error: %v", r.ID, iss.Err()),
				)
			}
			if !ast.OutputType().IsExactType(cel.BoolType) {
				return nil, kernel.WrapError(
					kernel.ErrInvalidConfig,
					"compilePolicyRules",
					fmt.Sprintf("rule %s CEL expression must return bool", r.ID),
				)
			}
			p, pErr := env.Program(ast,
				cel.EvalOptions(cel.OptOptimize),
				cel.CostLimit(10_000),
				cel.InterruptCheckFrequency(100),
			)
			if pErr != nil {
				return nil, kernel.WrapError(
					kernel.ErrInvalidConfig,
					"compilePolicyRules",
					fmt.Sprintf("rule %s CEL program build failed: %v", r.ID, pErr),
				)
			}
			prog = p
		}
		compiled = append(compiled, compiledPolicyRule{
			cfg:     r,
			program: prog,
		})
	}
	return &policyRuleSet{rules: compiled}, nil
}

func (rs *policyRuleSet) match(
	ctx context.Context,
	principal kernel.Principal,
	proposal kernel.ActionProposal,
) (*config.PolicyRuleConfig, error) {
	var activation map[string]any

	for i := range rs.rules {
		rule := &rs.rules[i]
		if !matchesStaticScope(rule.cfg, principal, proposal) {
			continue
		}
		if rule.program == nil {
			cp := rule.cfg
			return &cp, nil
		}
		if activation == nil {
			activation = buildPolicyActivation(ctx, principal, proposal)
		}
		out, _, err := rule.program.ContextEval(ctx, activation)
		if err != nil {
			return nil, kernel.WrapError(kernel.ErrDenied, "policyRuleSet.match", fmt.Sprintf("CEL eval failed on rule %s: %v", rule.cfg.ID, err))
		}
		matched, ok := out.Value().(bool)
		if !ok {
			return nil, kernel.WrapError(kernel.ErrDenied, "policyRuleSet.match", fmt.Sprintf("CEL rule %s returned non-bool", rule.cfg.ID))
		}
		if matched {
			cp := rule.cfg
			return &cp, nil
		}
	}
	return nil, nil
}

func matchesStaticScope(r config.PolicyRuleConfig, p kernel.Principal, prop kernel.ActionProposal) bool {
	if len(r.AllowedRoles) > 0 && !slices.Contains(r.AllowedRoles, p.Role) {
		return false
	}
	if len(r.Principals) > 0 && !slices.Contains(r.Principals, p.ID) {
		return false
	}
	if !slices.Contains(r.ActionKinds, prop.ActionKind) {
		return false
	}
	if !slices.Contains(r.Targets, prop.Target) {
		return false
	}
	return true
}

func buildPolicyActivation(ctx context.Context, principal kernel.Principal, proposal kernel.ActionProposal) map[string]any {
	evalCtx := extractEvalContext(ctx)

	eventMap := map[string]any{
		"id":          "",
		"tenant_id":   proposal.TenantID,
		"vertical_id": proposal.VerticalID,
		"source":      "",
		"kind":        "",
		"payload":     map[string]any{},
		"metadata":    map[string]string{},
	}
	if evalCtx.Event != nil {
		md := evalCtx.Event.Metadata
		if md == nil {
			md = map[string]string{}
		}
		eventMap = map[string]any{
			"id":          evalCtx.Event.ID,
			"tenant_id":   evalCtx.Event.TenantID,
			"vertical_id": evalCtx.Event.VerticalID,
			"source":      evalCtx.Event.Source,
			"kind":        evalCtx.Event.Kind,
			"payload":     decodeJSONForCEL(evalCtx.Event.Payload),
			"metadata":    md,
		}
	}

	stateMap := map[string]any{
		"tenant_id":        proposal.TenantID,
		"vertical_id":      proposal.VerticalID,
		"version":          int64(0),
		"entities":         map[string]any{},
		"recent_event_ids": []string{},
		"counters":         map[string]int64{},
	}
	if evalCtx.Snapshot != nil {
		stateMap = snapshotToCELMap(*evalCtx.Snapshot)
	}

	secretRefs := proposal.SecretRefs
	if secretRefs == nil {
		secretRefs = []string{}
	}

	return map[string]any{
		"principal": map[string]any{
			"id":          principal.ID,
			"tenant_id":   principal.TenantID,
			"vertical_id": principal.VerticalID,
			"role":        string(principal.Role),
			"auth_method": principal.AuthMethod,
		},
		"proposal": map[string]any{
			"proposal_id": proposal.ProposalID,
			"tenant_id":   proposal.TenantID,
			"vertical_id": proposal.VerticalID,
			"event_id":    proposal.EventID,
			"origin":      string(proposal.Origin),
			"action_kind": string(proposal.ActionKind),
			"target":      proposal.Target,
			"parameters":  decodeJSONForCEL(proposal.Parameters),
			"secret_refs": secretRefs,
		},
		"event": eventMap,
		"state": stateMap,
	}
}

func snapshotToCELMap(s kernel.StateSnapshot) map[string]any {
	entities := make(map[string]any, len(s.Entities))
	for k, raw := range s.Entities {
		entities[k] = decodeJSONForCEL(raw)
	}
	counters := s.Counters
	if counters == nil {
		counters = map[string]int64{}
	}
	recent := s.RecentEventIDs
	if recent == nil {
		recent = []string{}
	}
	return map[string]any{
		"tenant_id":        s.TenantID,
		"vertical_id":      s.VerticalID,
		"version":          int64(s.Version),
		"entities":         entities,
		"recent_event_ids": recent,
		"counters":         counters,
	}
}

func decodeJSONForCEL(raw json.RawMessage) any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return map[string]any{}
	}
	if v == nil {
		return map[string]any{}
	}
	return v
}
