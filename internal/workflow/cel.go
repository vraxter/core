package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	pureCELCostLimit          = 10_000
	pureCELInterruptFrequency = 100
)

var (
	pureCELEnvOnce sync.Once
	pureCELEnv     *cel.Env
	pureCELEnvErr  error
	celProgCache   sync.Map // map[string]cel.Program
)

func getPureWorkflowCELEnv() (*cel.Env, error) {
	pureCELEnvOnce.Do(func() {
		pureCELEnv, pureCELEnvErr = cel.NewEnv(
			cel.CrossTypeNumericComparisons(true),
			cel.Variable("nodes", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("output", cel.MapType(cel.StringType, cel.DynType)),
			cel.Variable("objective", cel.MapType(cel.StringType, cel.DynType)),
		)
	})
	return pureCELEnv, pureCELEnvErr
}

func compileOrLoadPureCEL(expr string) (cel.Program, error) {
	if cached, ok := celProgCache.Load(expr); ok {
		return cached.(cel.Program), nil
	}
	env, err := getPureWorkflowCELEnv()
	if err != nil {
		return nil, err
	}
	ast, iss := env.Compile(expr)
	if iss != nil && iss.Err() != nil {
		return nil, fmt.Errorf("compile CEL %q: %w", expr, iss.Err())
	}
	if ast.OutputType() != cel.BoolType {
		return nil, fmt.Errorf("CEL %q must return bool, got %s", expr, ast.OutputType())
	}
	prg, err := env.Program(
		ast,
		cel.EvalOptions(cel.OptOptimize),
		cel.CostLimit(pureCELCostLimit),
		cel.InterruptCheckFrequency(pureCELInterruptFrequency),
	)
	if err != nil {
		return nil, err
	}
	celProgCache.Store(expr, prg)
	return prg, nil
}

// ValidatePureCELExpr compiles expr against the pure, side-effect-free workflow
// CEL environment and asserts it returns bool.
func ValidatePureCELExpr(expr string) error {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil
	}
	_, err := compileOrLoadPureCEL(expr)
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
// hard CPU cost limit (cel.CostLimit) and interrupt checking.
func EvaluatePureCEL(expr string, vars map[string]any) (bool, error) {
	return EvaluatePureCELContext(context.Background(), expr, vars)
}

// EvaluatePureCELContext evaluates a cached, precompiled pure boolean CEL
// expression honoring ctx cancellation via ContextEval + InterruptCheckFrequency.
func EvaluatePureCELContext(ctx context.Context, expr string, vars map[string]any) (bool, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return true, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	prg, err := compileOrLoadPureCEL(expr)
	if err != nil {
		return false, err
	}
	out, _, err := prg.ContextEval(ctx, vars)
	if err != nil {
		return false, fmt.Errorf("eval CEL %q: %w", expr, err)
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("CEL %q returned non-bool value %T", expr, out.Value())
	}
	return b, nil
}
