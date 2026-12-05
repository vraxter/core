// Package planner implements interchangeable, side-effect-free Planners that
// propose immutable WorkflowDAGSpecs for an Objective. Planners NEVER execute
// actions, NEVER authorize operations, and relinquish flow control immediately
// once the Workflow Engine validates and persists the proposed DAG.
package planner

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/capability"
	"github.com/vraxter/core/internal/workflow"
	"github.com/vraxter/core/pkg/kernel"
)

// PlanRequest provides read-only context for proposing a WorkflowDAGSpec.
type PlanRequest struct {
	Objective        kernel.Objective
	PreviousPlanHash string
	PlanVersion      int
	ReplanFeedback   string
	PriorNodes       []kernel.WorkflowNodeRecord
}

// ProposedPlan is the validated, immutable DAG proposal returned by a Planner.
type ProposedPlan struct {
	PlannerID      string
	PlannerVersion string
	DAG            kernel.WorkflowDAGSpec
	PlanHash       string
}

// Planner proposes a WorkflowDAGSpec for an Objective without executing or
// authorizing any action.
type Planner interface {
	ID() string
	Version() string
	ProposePlan(ctx context.Context, req PlanRequest) (ProposedPlan, error)
}

// DeterministicPlanner builds validated DAGs purely from explicit workflow
// definitions or registered deterministic templates (zero LLM required).
type DeterministicPlanner struct {
	caps *capability.Registry

	mu        sync.RWMutex
	templates map[string]kernel.WorkflowDAGSpec
}

// NewDeterministicPlanner creates a DeterministicPlanner backed by caps.
func NewDeterministicPlanner(caps *capability.Registry) *DeterministicPlanner {
	return &DeterministicPlanner{
		caps:      caps,
		templates: make(map[string]kernel.WorkflowDAGSpec),
	}
}

func (p *DeterministicPlanner) ID() string      { return "deterministic" }
func (p *DeterministicPlanner) Version() string { return "1.0.0" }

// RegisterTemplate registers a named deterministic workflow template.
func (p *DeterministicPlanner) RegisterTemplate(name string, dag kernel.WorkflowDAGSpec) error {
	if _, err := workflow.ValidateDAG(dag); err != nil {
		return err
	}
	p.mu.Lock()
	p.templates[strings.ToLower(strings.TrimSpace(name))] = dag
	p.mu.Unlock()
	return nil
}

// ProposePlan resolves capabilities on the objective's InitialDAG or matching
// template, validates the DAG statically, and returns a canonical plan hash.
func (p *DeterministicPlanner) ProposePlan(ctx context.Context, req PlanRequest) (ProposedPlan, error) {
	var dag kernel.WorkflowDAGSpec
	switch {
	case req.Objective.InitialDAG != nil && len(req.Objective.InitialDAG.Nodes) > 0:
		dag = cloneDAG(*req.Objective.InitialDAG)
	default:
		key := strings.ToLower(strings.TrimSpace(req.Objective.Goal))
		p.mu.RLock()
		tpl, ok := p.templates[key]
		if !ok {
			tpl, ok = p.templates[strings.ToLower(strings.TrimSpace(req.Objective.Title))]
		}
		p.mu.RUnlock()
		if !ok {
			return ProposedPlan{}, kernel.WrapError(kernel.ErrWorkflowInvalid, "DeterministicPlanner.ProposePlan", "no initial_dag or registered deterministic template matched")
		}
		dag = cloneDAG(tpl)
	}

	if err := resolveDAGCapabilities(ctx, p.caps, req.Objective.TenantID, req.Objective.VerticalID, &dag); err != nil {
		return ProposedPlan{}, err
	}
	if _, err := workflow.ValidateDAG(dag); err != nil {
		return ProposedPlan{}, err
	}
	planHash, err := workflow.ComputePlanHash(dag)
	if err != nil {
		return ProposedPlan{}, err
	}
	return ProposedPlan{
		PlannerID:      p.ID(),
		PlannerVersion: p.Version(),
		DAG:            dag,
		PlanHash:       planHash,
	}, nil
}

// CognitivePlanner is an optional LLM-backed Planner that proposes a DAG from
// discovered capabilities and prior evaluation feedback, while never executing
// or authorizing any step.
type CognitivePlanner struct {
	caps      *capability.Registry
	cognitive kernel.StructuredDecider
}

// NewCognitivePlanner creates an optional LLM-backed CognitivePlanner.
func NewCognitivePlanner(caps *capability.Registry, cognitive kernel.StructuredDecider) *CognitivePlanner {
	return &CognitivePlanner{caps: caps, cognitive: cognitive}
}

func (p *CognitivePlanner) ID() string      { return "cognitive" }
func (p *CognitivePlanner) Version() string { return "1.0.0" }

// ProposePlan requests structured proposals from the StructuredDecider and
// converts them into a statically validated WorkflowDAGSpec.
func (p *CognitivePlanner) ProposePlan(ctx context.Context, req PlanRequest) (ProposedPlan, error) {
	if p == nil || p.cognitive == nil {
		return ProposedPlan{}, kernel.WrapError(kernel.ErrInvalidConfig, "CognitivePlanner.ProposePlan", "cognitive engine is disabled")
	}
	caps, err := p.caps.ListCapabilities(ctx, req.Objective.TenantID, req.Objective.VerticalID)
	if err != nil {
		return ProposedPlan{}, err
	}
	targets := make([]kernel.TargetSpec, 0, len(caps))
	for _, c := range caps {
		targets = append(targets, kernel.TargetSpec{
			ActionKind:       kernel.ActionKindWASMSkill,
			Target:           c.ProviderName,
			Description:      c.Description,
			ParametersSchema: c.InputSchema,
		})
	}
	payload, _ := json.Marshal(map[string]any{
		"objective_id":    req.Objective.ObjectiveID,
		"goal":            req.Objective.Goal,
		"plan_version":    req.PlanVersion,
		"replan_feedback": req.ReplanFeedback,
	})
	now := time.Now().UTC()
	dec, err := p.cognitive.Decide(ctx, kernel.CognitiveRequest{
		TenantID:   req.Objective.TenantID,
		VerticalID: req.Objective.VerticalID,
		Event: kernel.Event{
			ID:         uuid.NewString(),
			TenantID:   req.Objective.TenantID,
			VerticalID: req.Objective.VerticalID,
			Kind:       "objective.plan",
			Source:     "objective_planner",
			Payload:    payload,
			Timestamp:  now,
		},
		Snapshot: kernel.StateSnapshot{
			TenantID:   req.Objective.TenantID,
			VerticalID: req.Objective.VerticalID,
			UpdatedAt:  now,
		},
		FastPathSummary:  req.ReplanFeedback,
		AvailableTargets: targets,
	})
	if err != nil {
		return ProposedPlan{}, err
	}
	if len(dec.Proposals) == 0 {
		return ProposedPlan{}, kernel.WrapError(kernel.ErrWorkflowInvalid, "CognitivePlanner.ProposePlan", "cognitive planner returned zero proposals")
	}
	dag := kernel.WorkflowDAGSpec{Nodes: make([]kernel.WorkflowNodeSpec, 0, len(dec.Proposals))}
	for i, prop := range dec.Proposals {
		node := kernel.WorkflowNodeSpec{
			NodeID:      fmt.Sprintf("step_%d", i+1),
			Name:        prop.Target,
			Capability:  prop.Target,
			Target:      prop.Target,
			ActionKind:  prop.ActionKind,
			StaticInput: prop.Parameters,
			SecretRefs:  prop.SecretRefs,
		}
		if i > 0 {
			node.DependsOn = []string{fmt.Sprintf("step_%d", i)}
		}
		dag.Nodes = append(dag.Nodes, node)
	}
	if err := resolveDAGCapabilities(ctx, p.caps, req.Objective.TenantID, req.Objective.VerticalID, &dag); err != nil {
		return ProposedPlan{}, err
	}
	if _, err := workflow.ValidateDAG(dag); err != nil {
		return ProposedPlan{}, err
	}
	planHash, err := workflow.ComputePlanHash(dag)
	if err != nil {
		return ProposedPlan{}, err
	}
	return ProposedPlan{
		PlannerID:      p.ID(),
		PlannerVersion: p.Version(),
		DAG:            dag,
		PlanHash:       planHash,
	}, nil
}

func resolveDAGCapabilities(ctx context.Context, caps *capability.Registry, tenantID, verticalID string, dag *kernel.WorkflowDAGSpec) error {
	for i := range dag.Nodes {
		n := &dag.Nodes[i]
		if n.ActionKind == "" {
			n.ActionKind = kernel.ActionKindWASMSkill
		}
		if n.ActionKind != kernel.ActionKindWASMSkill || caps == nil {
			continue
		}
		lookup := strings.TrimSpace(n.Capability)
		if lookup == "" {
			lookup = strings.TrimSpace(n.Target)
		}
		meta, err := caps.Resolve(ctx, tenantID, verticalID, lookup)
		if err != nil {
			return err
		}
		n.Target = meta.ProviderName
		if n.Capability == "" {
			n.Capability = meta.CapabilityID
		}
	}
	return nil
}

func cloneDAG(dag kernel.WorkflowDAGSpec) kernel.WorkflowDAGSpec {
	raw, _ := json.Marshal(dag)
	var out kernel.WorkflowDAGSpec
	_ = json.Unmarshal(raw, &out)
	return out
}
