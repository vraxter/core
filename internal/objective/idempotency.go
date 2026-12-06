package objective

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// IdempotencyStore enforces atomic per-scope ExecuteSkillDirect idempotency keys.
type IdempotencyStore interface {
	Reserve(ctx context.Context, tenantID, verticalID, key, requestHash, objectiveID string, now time.Time) (*storage.IdempotencyRecord, bool, error)
	MarkState(ctx context.Context, tenantID, verticalID, key, state string, now time.Time) error
}

// WorkflowNodeCASStore is an optional interface implemented by *storage.ObjectiveStore
// providing persistent SQLite CAS claiming and atomic OpStore+WorkflowNode commit.
type WorkflowNodeCASStore interface {
	ClaimWorkflowNodeForRun(ctx context.Context, rec kernel.WorkflowNodeRecord) (bool, error)
	CommitNodeAndOperationAtomic(ctx context.Context, opRec kernel.OperationRecord, nodeRec kernel.WorkflowNodeRecord) error
}

func computeDirectSkillRequestHash(tenantID, verticalID, skillName string, input json.RawMessage, secretRefs []string) (string, error) {
	return crypto.CanonicalHashValue(map[string]any{
		"tenant_id":   kernel.NormalizeTenantID(tenantID),
		"vertical_id": strings.TrimSpace(verticalID),
		"skill_name":  strings.TrimSpace(skillName),
		"input":       input,
		"secret_refs": secretRefs,
	})
}

func (e *Engine) executeSkillWithIdempotency(
	ctx context.Context,
	req kernel.ExecuteSkillRequest,
	skillName string,
	in json.RawMessage,
) (kernel.ObjectiveRunResult, error) {
	key := strings.TrimSpace(req.IdempotencyKey)
	reqHash, err := computeDirectSkillRequestHash(req.Principal.TenantID, req.Principal.VerticalID, skillName, in, req.SecretRefs)
	if err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	preObjID := uuid.NewString()
	now := e.deps.Clock().UTC()
	existing, reserved, err := e.deps.Idempotency.Reserve(ctx, req.Principal.TenantID, req.Principal.VerticalID, key, reqHash, preObjID, now)
	if err != nil {
		return kernel.ObjectiveRunResult{}, err
	}
	if !reserved && existing != nil {
		if existing.State == "indeterminate" {
			return kernel.ObjectiveRunResult{}, kernel.WrapError(
				kernel.ErrInvalidInput,
				"Engine.ExecuteSkillDirect",
				"idempotency_key "+key+" is indeterminate after crash (objective "+existing.ObjectiveID+"); explicit reconciliation required",
			)
		}
		if res, getErr := e.Get(ctx, req.Principal, existing.ObjectiveID); getErr == nil {
			return res, nil
		}
		return kernel.ObjectiveRunResult{
			Objective: kernel.Objective{
				ObjectiveID: existing.ObjectiveID,
				TenantID:    req.Principal.TenantID,
				VerticalID:  req.Principal.VerticalID,
				Status:      kernel.ObjectiveRunning,
			},
		}, nil
	}

	res, runErr := e.createAndRunWithID(ctx, directSkillObjectiveReq(req, skillName, in), preObjID)
	finalState := "completed"
	if runErr != nil {
		finalState = "failed"
	} else if res.Objective.Status == kernel.ObjectiveFailed || res.Objective.Status == kernel.ObjectiveAborted {
		finalState = "failed"
	} else if res.Objective.Status == kernel.ObjectivePausedHITL {
		for _, nr := range res.Nodes {
			if nr.Status == kernel.NodeIndeterminate {
				finalState = "indeterminate"
				break
			}
		}
	}
	_ = e.deps.Idempotency.MarkState(ctx, req.Principal.TenantID, req.Principal.VerticalID, key, finalState, e.deps.Clock().UTC())
	return res, runErr
}

func directSkillObjectiveReq(req kernel.ExecuteSkillRequest, skillName string, in json.RawMessage) kernel.CreateObjectiveRequest {
	return kernel.CreateObjectiveRequest{
		Principal: req.Principal,
		Title:     "Direct skill execution: " + skillName,
		Goal:      "Execute skill " + skillName,
		Budget:    kernel.ObjectiveBudget{MaxRounds: 1, MaxNodeExecutions: 2},
		InitialDAG: &kernel.WorkflowDAGSpec{
			Nodes: []kernel.WorkflowNodeSpec{{
				NodeID:      "step_1",
				Name:        skillName,
				Capability:  skillName,
				Target:      skillName,
				ActionKind:  kernel.ActionKindWASMSkill,
				StaticInput: in,
				SecretRefs:  req.SecretRefs,
			}},
		},
	}
}
