// Package workflow implements deterministic DAG validation, topological
// scheduling, explicit typed field mappings with offline Draft-07 schema
// validation, and pure cost-bounded CEL conditions for Vraxter Objectives.
package workflow

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// ValidateDAG statically verifies that dag is non-empty, has unique valid node
// identifiers, valid dependency references, valid mapping source ancestors, and
// strictly zero cycles. Returns the deterministic topological execution order.
func ValidateDAG(dag kernel.WorkflowDAGSpec) ([]string, error) {
	if len(dag.Nodes) == 0 {
		return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", "workflow DAG must contain at least one node")
	}
	byID := make(map[string]kernel.WorkflowNodeSpec, len(dag.Nodes))
	for _, n := range dag.Nodes {
		id := strings.TrimSpace(n.NodeID)
		if id == "" || strings.ContainsAny(id, "/| \t\r\n") {
			return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("invalid node_id %q", n.NodeID))
		}
		if _, dup := byID[id]; dup {
			return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("duplicate node_id %q", id))
		}
		if strings.TrimSpace(n.Target) == "" && strings.TrimSpace(n.Capability) == "" {
			return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("node %q must specify target or capability", id))
		}
		if strings.TrimSpace(n.WhenExpr) != "" {
			if err := ValidatePureCELExpr(n.WhenExpr); err != nil {
				return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("node %q invalid when expression: %v", id, err))
			}
		}
		byID[id] = n
	}

	inDegree := make(map[string]int, len(dag.Nodes))
	adj := make(map[string][]string, len(dag.Nodes))
	for _, n := range dag.Nodes {
		inDegree[n.NodeID] = 0
	}
	for _, n := range dag.Nodes {
		seenDep := map[string]struct{}{}
		for _, dep := range n.DependsOn {
			if dep == n.NodeID {
				return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("node %q cannot depend on itself", n.NodeID))
			}
			if _, ok := byID[dep]; !ok {
				return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("node %q references unknown dependency %q", n.NodeID, dep))
			}
			if _, dup := seenDep[dep]; dup {
				continue
			}
			seenDep[dep] = struct{}{}
			adj[dep] = append(adj[dep], n.NodeID)
			inDegree[n.NodeID]++
		}
	}

	// Deterministic Kahn's topological sort (lexicographical tie-break).
	var ready []string
	for id, deg := range inDegree {
		if deg == 0 {
			ready = append(ready, id)
		}
	}
	sort.Strings(ready)

	order := make([]string, 0, len(dag.Nodes))
	for len(ready) > 0 {
		cur := ready[0]
		ready = ready[1:]
		order = append(order, cur)

		children := adj[cur]
		sort.Strings(children)
		for _, nxt := range children {
			inDegree[nxt]--
			if inDegree[nxt] == 0 {
				ready = append(ready, nxt)
				sort.Strings(ready)
			}
		}
	}
	if len(order) != len(dag.Nodes) {
		return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", "workflow DAG contains a cycle")
	}

	// Verify every explicit FieldMapping references an ancestor node in the DAG.
	ancestors := computeAncestors(dag.Nodes, order)
	for _, n := range dag.Nodes {
		for _, m := range n.Mappings {
			if strings.TrimSpace(m.SourceNode) == "" || strings.TrimSpace(m.SourcePath) == "" || strings.TrimSpace(m.TargetField) == "" {
				return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("node %q has incomplete field mapping", n.NodeID))
			}
			if _, ok := byID[m.SourceNode]; !ok {
				return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("node %q mapping references unknown source_node %q", n.NodeID, m.SourceNode))
			}
			if !ancestors[n.NodeID][m.SourceNode] {
				return nil, kernel.WrapError(kernel.ErrWorkflowInvalid, "ValidateDAG", fmt.Sprintf("node %q mapping source_node %q must be declared in depends_on ancestry", n.NodeID, m.SourceNode))
			}
		}
	}
	return order, nil
}

func computeAncestors(nodes []kernel.WorkflowNodeSpec, order []string) map[string]map[string]bool {
	deps := make(map[string][]string, len(nodes))
	for _, n := range nodes {
		deps[n.NodeID] = n.DependsOn
	}
	anc := make(map[string]map[string]bool, len(nodes))
	for _, id := range order {
		set := make(map[string]bool)
		for _, d := range deps[id] {
			set[d] = true
			for k := range anc[d] {
				set[k] = true
			}
		}
		anc[id] = set
	}
	return anc
}

// ComputePlanHash returns the deterministic SHA-256 over RFC 8785 JCS bytes of dag.
func ComputePlanHash(dag kernel.WorkflowDAGSpec) (string, error) {
	canon, err := crypto.CanonicalMarshal(dag)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// ScheduleStep summarizes what the Workflow Engine should do next based purely
// on the persisted DAG spec and persisted WorkflowNodeRecord states.
type ScheduleStep struct {
	Ready         []kernel.WorkflowNodeSpec
	ToSkip        []string
	HasActiveWait bool
	AllTerminal   bool
	AnyFailed     bool
	AnyIndet      bool
}

// NextStep inspects the immutable DAG and persisted node states, returning the
// exact next ready nodes without ever re-scheduling already succeeded, skipped,
// awaiting_approval, running, or indeterminate nodes.
func NextStep(
	dag kernel.WorkflowDAGSpec,
	states map[string]kernel.WorkflowNodeRecord,
	termPolicy kernel.TerminationPolicy,
) ScheduleStep {
	if termPolicy == "" {
		termPolicy = kernel.TerminationFailFast
	}
	var step ScheduleStep
	step.AllTerminal = true

	// Check if any node has already failed (for fail_fast cancellation/skipping).
	for _, n := range dag.Nodes {
		st := states[n.NodeID].Status
		if st == kernel.NodeFailed {
			step.AnyFailed = true
		}
		if st == kernel.NodeIndeterminate {
			step.AnyIndet = true
		}
	}

	for _, n := range dag.Nodes {
		rec := states[n.NodeID]
		st := rec.Status
		if st == "" {
			st = kernel.NodePending
		}
		if !st.IsTerminal() {
			step.AllTerminal = false
		}
		if st == kernel.NodeAwaitingApproval || st == kernel.NodeIndeterminate || st == kernel.NodeRunning {
			step.HasActiveWait = true
			continue
		}
		if st != kernel.NodePending && st != kernel.NodeReady {
			continue
		}

		if termPolicy == kernel.TerminationFailFast && step.AnyFailed {
			step.ToSkip = append(step.ToSkip, n.NodeID)
			continue
		}

		depsReady := true
		depBlocked := false
		for _, depID := range n.DependsOn {
			dst := states[depID].Status
			if !dst.IsTerminal() {
				depsReady = false
				break
			}
			if dst == kernel.NodeFailed || dst == kernel.NodeCancelled || dst == kernel.NodeSkipped {
				depBlocked = true
			}
		}
		if !depsReady {
			continue
		}
		if depBlocked {
			step.ToSkip = append(step.ToSkip, n.NodeID)
			continue
		}
		step.Ready = append(step.Ready, n)
	}
	return step
}
