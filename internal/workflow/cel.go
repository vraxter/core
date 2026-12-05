package workflow

import (
	"encoding/json"
	"fmt"
	"strings"

	"cel.dev/cel-go/cel"

	"github.com/vraxter/core/pkg/kernel"
)

const pureCELCostLimit = 10_000

func newPureWorkflowCELEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.CrossTypeNumericComparisons(true),
		cel.Variable("nodes", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("output", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("objective", cel.MapType(cel.StringType, cel.DynType)),
	)
}

// ValidatePureCELExpr compiles expr against the pure, side-effect-free workflow
// CEL environment and asserts it returns bool.
func ValidatePureCELExpr(expr string) error {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	env, err := newPureWorkflowCELEnv()
	if err != nil {
		return err
	}
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return iss.Err()
	}
	if ast.OutputType() != cel.BoolType {
		return fmt.Errorf("expression must evaluate to bool, got %s", ast.OutputType())
	}
	_, err = env.Program(ast, cel.CostLimit(pureCELCostLimit))
	return err
}

// BuildCELContext builds the pure read-only CEL activation map from persisted
// Objective and WorkflowNodeRecord states.
func BuildCELContext(
	obj kernel.Objective,
	states map[string]kernel.WorkflowNodeRecord,
	focusNodeID string,
) map[string]any {
	nodesMap := make(map[string]any, len(states))
	for id, rec := range states {
		var outVal any = map[string]any{}
		if len(rec.Output) > 0 {
			_ = json.Unmarshal(rec.Output, &outVal)
		}
		nodesMap[id] = map[string]any{
			"status":          string(rec.Status),
			"output":          outVal,
			"error":           rec.Error,
			"attempts":        int64(rec.Attempts),
			"artifacts_count": int64(len(rec.Artifacts)),
			"operation_id":    rec.OperationID,
		}
	}

	focusOut := map[string]any{}
	if focusNodeID != "" {
		if rec, ok := states[focusNodeID]; ok && len(rec.Output) > 0 {
			_ = json.Unmarshal(rec.Output, &focusOut)
		}
	}

	return map[string]any{
		"nodes":  nodesMap,
		"output": focusOut,
		"objective": map[string]any{
			"objective_id":    obj.ObjectiveID,
			"status":          string(obj.Status),
			"active_plan":     int64(obj.ActivePlanVersion),
			"node_executions": int64(obj.NodeExecutions),
		},
	}
}

// EvaluatePureCEL evaluates a side-effect-free boolean CEL expression with a
// hard CPU cost limit (cel.CostLimit).
func EvaluatePureCEL(expr string, vars map[string]any) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil
	}
	env, err := newPureWorkflowCELEnv()
	if err != nil {
		return false, err
	}
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return false, fmt.Errorf("compile CEL %q: %w", expr, iss.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return false, fmt.Errorf("CEL %q must return bool, got %s", expr, ast.OutputType())
	}
	prg, err := env.Program(ast, cel.CostLimit(pureCELCostLimit))
	if err != nil {
		return false, err
	}
	out, _, err := prg.Eval(vars)
	if err != nil {
		return false, fmt.Errorf("eval CEL %q: %w", expr, err)
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("CEL %q returned non-bool value %T", expr, out.Value())
	}
	return b, nil
}
