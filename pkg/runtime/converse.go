package runtime

import (
	"context"
	"sort"

	"github.com/vraxter/core/pkg/kernel"
)

// ConverseStream executes an interactive natural-language turn inside a
// persistent encrypted session, emitting live ConverseProgressEvents to sink.
func (k *Kernel) ConverseStream(
	ctx context.Context,
	req kernel.ConverseRequest,
	sink func(kernel.ConverseProgressEvent),
) (*kernel.ConverseResponse, error) {
	return k.converse.ConverseStream(ctx, req, sink)
}

// Converse executes a unary conversational turn by delegating directly to
// ConverseStream with a no-op progress sink (zero duplicated business logic).
func (k *Kernel) Converse(ctx context.Context, req kernel.ConverseRequest) (*kernel.ConverseResponse, error) {
	return k.ConverseStream(ctx, req, nil)
}

// ResolvePlan approves or rejects a pending ExecutionPlan after re-verifying
// session ACL and canonical PlanHash, streaming live progress during execution.
func (k *Kernel) ResolvePlan(
	ctx context.Context,
	req kernel.ResolvePlanRequest,
	sink func(kernel.ConverseProgressEvent),
) (*kernel.ConverseResponse, error) {
	return k.converse.ResolvePlan(ctx, req, sink)
}

// buildCognitiveCatalog dynamically merges loaded WASM SkillManifests (name,
// description, InputSchema, SecretRefs) with static AvailableTargets and
// registered SpecialistProfiles so the LLM maps natural language to live skills.
func (k *Kernel) buildCognitiveCatalog(ctx context.Context, tenantID, verticalID string) ([]kernel.TargetSpec, []kernel.SpecialistProfile) {
	seen := make(map[string]struct{})
	out := make([]kernel.TargetSpec, 0, len(k.availableTargets)+8)

	if skills, err := k.wasmRuntime.List(ctx, tenantID, verticalID); err == nil {
		sort.Slice(skills, func(i, j int) bool { return skills[i].Name < skills[j].Name })
		for _, sk := range skills {
			desc := sk.Description
			if desc == "" {
				desc = "Loaded WASM skill " + sk.Name + " (" + sk.Version + ")"
			}
			key := string(kernel.ActionKindWASMSkill) + "|" + sk.Name
			seen[key] = struct{}{}
			out = append(out, kernel.TargetSpec{
				ActionKind:       kernel.ActionKindWASMSkill,
				Target:           sk.Name,
				Description:      desc,
				ParametersSchema: append([]byte(nil), sk.InputSchema...),
				SecretRefs:       append([]string(nil), sk.SecretRefs...),
			})
		}
	}
	for _, spec := range k.availableTargets {
		key := string(spec.ActionKind) + "|" + spec.Target
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, spec)
	}
	specs := append([]kernel.SpecialistProfile(nil), k.specialists...)
	return out, specs
}
