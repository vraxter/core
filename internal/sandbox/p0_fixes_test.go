package sandbox

import (
	"testing"
	"time"

	"github.com/vraxter/core/pkg/kernel"
)

func TestP0_BuildHostBridgeInheritsVerticalAllowlistForReusableHubSkills(t *testing.T) {
	rt, err := NewRuntime(RuntimeConfig{
		WorkDir: t.TempDir(),
		VerticalNetwork: VerticalNetworkPolicy{
			Enforced:       true,
			DefaultMode:    kernel.NetworkModeAllowlist,
			AllowedDomains: []string{"github.com", "accounts.google.com"},
			AllowedCIDRs:   []string{"93.184.216.0/24"},
			AllowedPorts:   []uint16{443, 8443},
		},
	})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}

	// 1. Hub skill with empty AllowedDomains + RFC1918 AllowedCIDRs (like http-security-audit / oidc-jwks-audit)
	// MUST inherit vertical AllowedDomains while intersecting CIDRs.
	httpSkill := kernel.SkillManifest{
		Name:   "http-security-audit",
		Limits: kernel.ResourceLimits{Timeout: 10 * time.Second},
		Network: kernel.NetworkPolicy{
			Mode:         kernel.NetworkModeAllowlist,
			AllowedCIDRs: []string{"127.0.0.0/8", "10.0.0.0/8"},
			AllowedPorts: []uint16{80, 443, 8080, 8443},
		},
	}
	bridge, err := rt.buildHostBridge(httpSkill, nil)
	if err != nil {
		t.Fatalf("buildHostBridge(http-security-audit): %v", err)
	}
	if _, err := bridge.dialer.Policy().AuthorizeHostPort("github.com", 443); err != nil {
		t.Fatalf("expected inherited vertical domain github.com:443 to be allowed, got %v", err)
	}
	if _, err := bridge.dialer.Policy().AuthorizeHostPort("example.com", 443); err == nil {
		t.Fatalf("expected non-allowlisted domain example.com:443 to be denied")
	}
	if _, err := bridge.dialer.Policy().AuthorizeHostPort("github.com", 80); err == nil {
		t.Fatalf("expected port 80 (not in vertical allowed_ports) to be denied")
	}

	// 2. Hub skill with BOTH empty AllowedDomains AND empty AllowedCIDRs (like tls-cert-audit)
	// MUST inherit vertical AllowedDomains and AllowedCIDRs.
	tlsSkill := kernel.SkillManifest{
		Name:   "tls-cert-audit",
		Limits: kernel.ResourceLimits{Timeout: 10 * time.Second},
		Network: kernel.NetworkPolicy{
			Mode:          kernel.NetworkModeAllowlist,
			AllowedPorts:  []uint16{443, 8443},
			AllowTCPProbe: true,
		},
	}
	tlsBridge, err := rt.buildHostBridge(tlsSkill, nil)
	if err != nil {
		t.Fatalf("buildHostBridge(tls-cert-audit): %v", err)
	}
	if _, err := tlsBridge.dialer.Policy().AuthorizeHostPort("accounts.google.com", 443); err != nil {
		t.Fatalf("expected tls-cert-audit to inherit accounts.google.com:443, got %v", err)
	}
	if _, err := tlsBridge.dialer.Policy().AuthorizeHostPort("93.184.216.34", 443); err != nil {
		t.Fatalf("expected tls-cert-audit to inherit vertical public CIDR 93.184.216.0/24, got %v", err)
	}
	if _, err := tlsBridge.dialer.Policy().AuthorizeHostPort("10.20.1.5", 443); err == nil {
		t.Fatalf("expected private RFC1918 IP 10.20.1.5 to remain SSRF-blocked")
	}

	// 3. Skill with EXPLICIT AllowedDomains MUST still strictly intersect with vertical AllowedDomains.
	narrowSkill := kernel.SkillManifest{
		Name:   "narrow-skill",
		Limits: kernel.ResourceLimits{Timeout: 10 * time.Second},
		Network: kernel.NetworkPolicy{
			Mode:           kernel.NetworkModeAllowlist,
			AllowedDomains: []string{"github.com", "evil.example"},
			AllowedPorts:   []uint16{443},
		},
	}
	narrowBridge, err := rt.buildHostBridge(narrowSkill, nil)
	if err != nil {
		t.Fatalf("buildHostBridge(narrow-skill): %v", err)
	}
	if _, err := narrowBridge.dialer.Policy().AuthorizeHostPort("github.com", 443); err != nil {
		t.Fatalf("expected intersected github.com:443 to be allowed, got %v", err)
	}
	if _, err := narrowBridge.dialer.Policy().AuthorizeHostPort("accounts.google.com", 443); err == nil {
		t.Fatalf("expected accounts.google.com to be denied for narrowSkill (not in skill's explicit AllowedDomains)")
	}
	if _, err := narrowBridge.dialer.Policy().AuthorizeHostPort("evil.example", 443); err == nil {
		t.Fatalf("expected evil.example to be denied (not in vertical AllowedDomains)")
	}

	// 4. Vertical DefaultMode=none MUST STILL block everything fail-closed even for reusable skills.
	rt.UpdateVerticalNetwork(VerticalNetworkPolicy{
		Enforced:       true,
		DefaultMode:    kernel.NetworkModeNone,
		AllowedDomains: []string{"github.com"},
	})
	deniedBridge, err := rt.buildHostBridge(httpSkill, nil)
	if err != nil {
		t.Fatalf("buildHostBridge(none): %v", err)
	}
	if _, err := deniedBridge.dialer.Policy().AuthorizeHostPort("github.com", 443); err == nil {
		t.Fatalf("expected DefaultMode=none to deny github.com:443 fail-closed")
	}
}
