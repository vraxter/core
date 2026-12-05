package workflow

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

func TestValidateDAGRejectsCyclesAndInvalidMappings(t *testing.T) {
	// Valid 3-node diamond DAG
	dag := kernel.WorkflowDAGSpec{
		Nodes: []kernel.WorkflowNodeSpec{
			{NodeID: "scan", Target: "http-security-audit"},
			{NodeID: "secrets", Target: "secret-leak-scanner", DependsOn: []string{"scan"},
				Mappings: []kernel.FieldMapping{{SourceNode: "scan", SourcePath: "target_url", TargetField: "source", Required: true}}},
			{NodeID: "verify", Target: "sbom-compliance-audit", DependsOn: []string{"secrets"}, WhenExpr: `nodes["secrets"].status == "succeeded"`},
		},
	}
	order, err := ValidateDAG(dag)
	if err != nil {
		t.Fatalf("expected valid DAG: %v", err)
	}
	if len(order) != 3 || order[0] != "scan" || order[1] != "secrets" || order[2] != "verify" {
		t.Fatalf("unexpected topological order: %v", order)
	}

	// Cycle rejected
	cyclic := kernel.WorkflowDAGSpec{
		Nodes: []kernel.WorkflowNodeSpec{
			{NodeID: "a", Target: "s1", DependsOn: []string{"b"}},
			{NodeID: "b", Target: "s2", DependsOn: []string{"a"}},
		},
	}
	if _, err := ValidateDAG(cyclic); !errors.Is(err, kernel.ErrWorkflowInvalid) {
		t.Fatalf("expected ErrWorkflowInvalid on cycle, got %v", err)
	}

	// Mapping referencing non-ancestor rejected
	badMap := kernel.WorkflowDAGSpec{
		Nodes: []kernel.WorkflowNodeSpec{
			{NodeID: "a", Target: "s1"},
			{NodeID: "b", Target: "s2", Mappings: []kernel.FieldMapping{{SourceNode: "a", SourcePath: "x", TargetField: "y"}}},
		},
	}
	if _, err := ValidateDAG(badMap); !errors.Is(err, kernel.ErrWorkflowInvalid) {
		t.Fatalf("expected ErrWorkflowInvalid on non-ancestor mapping, got %v", err)
	}
}

func TestResolveNodeInputTypedMappingAndSchemaValidation(t *testing.T) {
	schema := json.RawMessage(`{
		"type": "object",
		"required": ["endpoint", "severity"],
		"properties": {
			"endpoint": {"type": "string"},
			"severity": {"type": "string", "enum": ["low", "high"]}
		}
	}`)
	states := map[string]kernel.WorkflowNodeRecord{
		"scan": {
			NodeID: "scan",
			Status: kernel.NodeSucceeded,
			Output: json.RawMessage(`{"report":{"url":"https://internal.local","risk":"high"}}`),
		},
	}
	spec := kernel.WorkflowNodeSpec{
		NodeID:      "notify",
		Target:      "webhook-incident-dispatch",
		DependsOn:   []string{"scan"},
		StaticInput: json.RawMessage(`{"channel":"secops"}`),
		Mappings: []kernel.FieldMapping{
			{SourceNode: "scan", SourcePath: "report.url", TargetField: "endpoint", Required: true},
			{SourceNode: "scan", SourcePath: "report.risk", TargetField: "severity", Required: true},
		},
	}

	raw, err := ResolveNodeInput(spec, states, schema)
	if err != nil {
		t.Fatalf("expected valid mapped input: %v", err)
	}
	var parsed map[string]any
	_ = json.Unmarshal(raw, &parsed)
	if parsed["endpoint"] != "https://internal.local" || parsed["severity"] != "high" || parsed["channel"] != "secops" {
		t.Fatalf("unexpected mapped input: %+v", parsed)
	}

	// Incompatible schema value MUST fail closed with ErrContractViolation
	states["scan"] = kernel.WorkflowNodeRecord{
		NodeID: "scan",
		Status: kernel.NodeSucceeded,
		Output: json.RawMessage(`{"report":{"url":"https://internal.local","risk":"INVALID_ENUM"}}`),
	}
	if _, err := ResolveNodeInput(spec, states, schema); !errors.Is(err, kernel.ErrContractViolation) {
		t.Fatalf("expected ErrContractViolation, got %v", err)
	}

	// Missing required path MUST fail closed with ErrMappingFailed
	states["scan"] = kernel.WorkflowNodeRecord{
		NodeID: "scan",
		Status: kernel.NodeSucceeded,
		Output: json.RawMessage(`{"report":{}}`),
	}
	if _, err := ResolveNodeInput(spec, states, schema); !errors.Is(err, kernel.ErrMappingFailed) {
		t.Fatalf("expected ErrMappingFailed, got %v", err)
	}
}

func TestPureCELWhenAndNextStepScheduling(t *testing.T) {
	obj := kernel.Objective{ObjectiveID: "obj-1", Status: kernel.ObjectiveRunning, ActivePlanVersion: 1}
	states := map[string]kernel.WorkflowNodeRecord{
		"n1": {NodeID: "n1", Status: kernel.NodeSucceeded, Output: json.RawMessage(`{"critical_count":2}`)},
	}
	vars := BuildCELContext(obj, states, "n1")
	ok, err := EvaluatePureCEL(`nodes["n1"].status == "succeeded" && nodes["n1"].output.critical_count > 0`, vars)
	if err != nil || !ok {
		t.Fatalf("expected pure CEL true, got ok=%v err=%v", ok, err)
	}
	ok, err = EvaluatePureCEL(`output.critical_count == 0`, vars)
	if err != nil || ok {
		t.Fatalf("expected pure CEL false, got ok=%v err=%v", ok, err)
	}

	dag := kernel.WorkflowDAGSpec{
		Nodes: []kernel.WorkflowNodeSpec{
			{NodeID: "n1", Target: "s1"},
			{NodeID: "n2", Target: "s2", DependsOn: []string{"n1"}},
		},
	}
	step := NextStep(dag, states, kernel.TerminationFailFast)
	if len(step.Ready) != 1 || step.Ready[0].NodeID != "n2" || step.AllTerminal {
		t.Fatalf("expected n2 ready, got %+v", step)
	}
}
