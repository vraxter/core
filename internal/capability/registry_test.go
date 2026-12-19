package capability

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

type stubSkillRegistry struct {
	skills []kernel.SkillInfo
}

func (s *stubSkillRegistry) Inspect(_ context.Context, _, _, name string) (kernel.SkillInfo, error) {
	for _, sk := range s.skills {
		if sk.Name == name {
			return sk, nil
		}
	}
	return kernel.SkillInfo{}, kernel.ErrCapabilityNotFound
}

func (s *stubSkillRegistry) Verify(context.Context, kernel.SkillBundle) error { return nil }
func (s *stubSkillRegistry) Load(context.Context, kernel.Principal, kernel.SkillBundle) (kernel.SkillInfo, error) {
	return kernel.SkillInfo{}, nil
}
func (s *stubSkillRegistry) List(context.Context, string, string) ([]kernel.SkillInfo, error) {
	return s.skills, nil
}

func TestSkillInfoToCapabilityClassifiesMutatingAndExposesSecretRefs(t *testing.T) {
	reg := NewRegistry(&stubSkillRegistry{
		skills: []kernel.SkillInfo{
			{
				Name:      "tls-cert-audit",
				Version:   "1.0.0",
				TrustTier: kernel.TrustTierCorporate,
			},
			{
				Name:        "k8s-patch-workload",
				Version:     "1.0.0",
				TrustTier:   kernel.TrustTierCorporate,
				Idempotency: kernel.IdempotencyContract{Mutating: true},
			},
			{
				Name:       "webhook-incident-dispatch",
				Version:    "1.0.0",
				TrustTier:  kernel.TrustTierCorporate,
				SecretRefs: []string{"WEBHOOK_AUTH_TOKEN"},
			},
		},
	})

	caps, err := reg.ListCapabilities(context.Background(), "t1", "v1")
	if err != nil {
		t.Fatalf("ListCapabilities: %v", err)
	}
	byID := make(map[string]kernel.CapabilityMetadata, len(caps))
	for _, c := range caps {
		byID[c.CapabilityID] = c
	}

	tlsCap := byID["tls-cert-audit"]
	if !tlsCap.ReadOnly || tlsCap.RiskClass != "low" || len(tlsCap.SecretRefs) != 0 {
		t.Fatalf("tls-cert-audit expected read_only=true risk=low no secrets, got %+v", tlsCap)
	}

	patchCap := byID["k8s-patch-workload"]
	if patchCap.ReadOnly || patchCap.RiskClass != "high" {
		t.Fatalf("k8s-patch-workload expected read_only=false risk=high, got %+v", patchCap)
	}

	whCap := byID["webhook-incident-dispatch"]
	if whCap.ReadOnly || whCap.RiskClass != "high" {
		t.Fatalf("webhook-incident-dispatch expected read_only=false risk=high, got %+v", whCap)
	}
	if len(whCap.SecretRefs) != 1 || whCap.SecretRefs[0] != "WEBHOOK_AUTH_TOKEN" {
		t.Fatalf("expected SecretRefs=[WEBHOOK_AUTH_TOKEN], got %v", whCap.SecretRefs)
	}

	// Ensure JSON marshaling surfaces secret_refs and read_only=false for Web/TUI clients.
	raw, err := json.Marshal(whCap)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if ro, ok := decoded["read_only"].(bool); !ok || ro {
		t.Fatalf("expected JSON read_only=false, got %v", decoded["read_only"])
	}
	refs, ok := decoded["secret_refs"].([]any)
	if !ok || len(refs) != 1 || refs[0] != "WEBHOOK_AUTH_TOKEN" {
		t.Fatalf("expected JSON secret_refs=[WEBHOOK_AUTH_TOKEN], got %v", decoded["secret_refs"])
	}
}
