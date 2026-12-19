// Package capability separates discoverable operational capabilities and I/O
// contracts from the low-level SkillRegistry that verifies and compiles WASM
// binaries. Planners and the Workflow Engine resolve capabilities through this
// registry with deterministic selection.
package capability

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/vraxter/core/pkg/kernel"
)

// Registry resolves logical operational capabilities to verified skill
// providers without coupling Planners to concrete binary filenames.
type Registry struct {
	skills kernel.SkillRegistry

	mu      sync.RWMutex
	aliases map[string]string // capability_id -> concrete skill name
}

// NewRegistry creates a CapabilityRegistry backed by a verified SkillRegistry.
func NewRegistry(skills kernel.SkillRegistry) *Registry {
	return &Registry{
		skills:  skills,
		aliases: make(map[string]string),
	}
}

// RegisterAlias maps a logical capability identifier (e.g. "audit.tls") to a
// concrete verified skill name (e.g. "tls-cert-audit").
func (r *Registry) RegisterAlias(capabilityID, skillName string) {
	capID := strings.TrimSpace(capabilityID)
	skill := strings.TrimSpace(skillName)
	if capID == "" || skill == "" {
		return
	}
	r.mu.Lock()
	r.aliases[capID] = skill
	r.mu.Unlock()
}

// ListCapabilities returns all discoverable capabilities in deterministic order
// (corporate trust tier preferred over ephemeral, then sorted by capability_id).
func (r *Registry) ListCapabilities(ctx context.Context, tenantID, verticalID string) ([]kernel.CapabilityMetadata, error) {
	if r == nil || r.skills == nil {
		return nil, nil
	}
	infos, err := r.skills.List(ctx, tenantID, verticalID)
	if err != nil {
		return nil, err
	}
	r.mu.RLock()
	reverseAliases := make(map[string][]string, len(r.aliases))
	for alias, sk := range r.aliases {
		reverseAliases[sk] = append(reverseAliases[sk], alias)
	}
	r.mu.RUnlock()

	caps := make([]kernel.CapabilityMetadata, 0, len(infos))
	for _, info := range infos {
		meta := skillInfoToCapability(info, info.Name)
		if aliases := reverseAliases[info.Name]; len(aliases) > 0 {
			sort.Strings(aliases)
			meta.Tags = append(meta.Tags, aliases...)
		}
		caps = append(caps, meta)
	}
	sort.Slice(caps, func(i, j int) bool {
		if caps[i].TrustTier != caps[j].TrustTier {
			return caps[i].TrustTier == kernel.TrustTierCorporate
		}
		if caps[i].CapabilityID != caps[j].CapabilityID {
			return caps[i].CapabilityID < caps[j].CapabilityID
		}
		return caps[i].ProviderVersion > caps[j].ProviderVersion
	})
	return caps, nil
}

// Resolve deterministically maps a logical capability ID or skill name to its
// verified CapabilityMetadata. Fails closed with ErrCapabilityNotFound.
func (r *Registry) Resolve(ctx context.Context, tenantID, verticalID, capabilityOrTarget string) (kernel.CapabilityMetadata, error) {
	key := strings.TrimSpace(capabilityOrTarget)
	if key == "" {
		return kernel.CapabilityMetadata{}, kernel.WrapError(kernel.ErrCapabilityNotFound, "CapabilityRegistry.Resolve", "empty capability/target")
	}
	if r == nil || r.skills == nil {
		return kernel.CapabilityMetadata{}, kernel.WrapError(kernel.ErrCapabilityNotFound, "CapabilityRegistry.Resolve", key)
	}
	lookupName := strings.TrimPrefix(key, "skill:")
	r.mu.RLock()
	if mapped, ok := r.aliases[key]; ok {
		lookupName = mapped
	} else if mapped, ok := r.aliases[lookupName]; ok {
		lookupName = mapped
	}
	r.mu.RUnlock()

	info, err := r.skills.Inspect(ctx, tenantID, verticalID, lookupName)
	if err != nil {
		return kernel.CapabilityMetadata{}, kernel.WrapError(kernel.ErrCapabilityNotFound, "CapabilityRegistry.Resolve", key)
	}
	return skillInfoToCapability(info, key), nil
}

func skillInfoToCapability(info kernel.SkillInfo, capID string) kernel.CapabilityMetadata {
	mutating := info.Idempotency.Mutating || len(info.SecretRefs) > 0
	readOnly := !mutating
	risk := "low"
	switch {
	case mutating && info.TrustTier == kernel.TrustTierEphemeral:
		risk = "critical"
	case mutating:
		risk = "high"
	case info.TrustTier == kernel.TrustTierEphemeral:
		risk = "medium"
	}
	return kernel.CapabilityMetadata{
		CapabilityID:    capID,
		Operation:       "execute",
		ProviderType:    "wasm_skill",
		ProviderName:    info.Name,
		ProviderVersion: info.Version,
		WASMSHA256:      info.WasmSHA256,
		TrustTier:       info.TrustTier,
		Description:     info.Description,
		InputSchema:     info.InputSchema,
		Limits:          info.Limits,
		SecretRefs:      slices.Clone(info.SecretRefs),
		Idempotency:     info.Idempotency,
		ReadOnly:        readOnly,
		RiskClass:       risk,
	}
}
