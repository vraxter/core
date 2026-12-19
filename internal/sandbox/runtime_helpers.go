package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/tetratelabs/wazero/api"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/kernel"
)

func (r *Runtime) buildHostBridge(m kernel.SkillManifest, secrets *InvocationSecrets) (*HostBridge, error) {
	skillCIDRs, err := parsePrefixes(m.Network.AllowedCIDRs, "invalid skill CIDR: ")
	if err != nil {
		return nil, err
	}
	airgapMode, vertPol, explicitEndpoints, allowPrivate := r.networkSnapshot()

	effMode := m.Network.Mode
	effDomains := append([]string(nil), m.Network.AllowedDomains...)
	effCIDRs := skillCIDRs
	effPorts := append([]uint16(nil), m.Network.AllowedPorts...)
	effExplicit := explicitEndpoints
	effAllowPriv := allowPrivate

	if effMode != kernel.NetworkModeAllowlist || (vertPol.Enforced && vertPol.DefaultMode != kernel.NetworkModeAllowlist) {
		effMode = kernel.NetworkModeNone
		effDomains = nil
		effCIDRs = nil
		effPorts = nil
		effExplicit = nil
		effAllowPriv = false
	} else {
		if vertPol.Enforced {
			vertCIDRs, vErr := parsePrefixes(vertPol.AllowedCIDRs, "invalid vertical CIDR: ")
			if vErr != nil {
				return nil, vErr
			}
			// Reusable hub skills (e.g. http-security-audit, oidc-jwks-audit, tls-cert-audit)
			// declare mode="allowlist" with empty allowed_domains/allowed_cidrs so the operator's
			// signed vertical NetworkAllowlistConfig governs exact target destinations.
			// When a skill explicitly narrows allowed_domains or allowed_cidrs, strictly intersect.
			if len(effDomains) == 0 {
				effDomains = append([]string(nil), vertPol.AllowedDomains...)
			} else {
				effDomains = intersectDomains(effDomains, vertPol.AllowedDomains)
			}
			if len(effCIDRs) == 0 {
				effCIDRs = vertCIDRs
			} else {
				effCIDRs = intersectPrefixes(effCIDRs, vertCIDRs)
			}
			var portDisjoint bool
			effPorts, portDisjoint = intersectPorts(effPorts, vertPol.AllowedPorts)
			if portDisjoint {
				effMode = kernel.NetworkModeNone
				effDomains = nil
				effCIDRs = nil
				effPorts = nil
				effExplicit = nil
				effAllowPriv = false
			}
		}
		if len(effExplicit) > 0 {
			effExplicit = filterExplicitEndpoints(effExplicit, effCIDRs, effPorts)
			if len(effExplicit) == 0 {
				effAllowPriv = false
			}
		}
	}

	netPol := netshield.Policy{
		AirgapMode:           airgapMode,
		Mode:                 effMode,
		AllowedDomains:       effDomains,
		AllowedCIDRs:         effCIDRs,
		AllowedPorts:         effPorts,
		ExplicitEndpoints:    effExplicit,
		AllowPrivateExplicit: effAllowPriv,
		RejectRedirects:      true,
		MaxRequestBytes:      m.Network.MaxRequestBytes,
		MaxResponseBytes:     m.Network.MaxResponseBytes,
		AllowTCPProbe:        m.Network.AllowTCPProbe && effMode == kernel.NetworkModeAllowlist,
	}
	var dialOpts []netshield.DialerOption
	if r.cfg.NetworkResolver != nil {
		dialOpts = append(dialOpts, netshield.WithResolver(r.cfg.NetworkResolver))
	}
	dialer, err := netshield.NewDialer(netPol, dialOpts...)
	if err != nil {
		return nil, err
	}
	httpClient, err := netshield.NewHTTPClient(dialer, m.Limits.Timeout, nil)
	if err != nil {
		return nil, err
	}
	return NewHostBridge(dialer, httpClient, secrets), nil
}

func parsePrefixes(rawList []string, errPrefix string) ([]netip.Prefix, error) {
	if len(rawList) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(rawList))
	for _, raw := range rawList {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, kernel.WrapError(kernel.ErrInvalidConfig, "buildHostBridge", errPrefix+raw)
		}
		out = append(out, pfx)
	}
	return out, nil
}

func intersectDomains(skillDomains, vertDomains []string) []string {
	if len(skillDomains) == 0 || len(vertDomains) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(vertDomains))
	for _, d := range vertDomains {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if clean != "" {
			allowed[clean] = struct{}{}
		}
	}
	var out []string
	for _, d := range skillDomains {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if _, ok := allowed[clean]; ok {
			out = append(out, clean)
		}
	}
	return out
}

func intersectPrefixes(skillCIDRs, vertCIDRs []netip.Prefix) []netip.Prefix {
	if len(skillCIDRs) == 0 || len(vertCIDRs) == 0 {
		return nil
	}
	var out []netip.Prefix
	for _, s := range skillCIDRs {
		for _, v := range vertCIDRs {
			if v.Contains(s.Addr()) && s.Bits() >= v.Bits() {
				out = append(out, s)
			} else if s.Contains(v.Addr()) && v.Bits() >= s.Bits() {
				out = append(out, v)
			}
		}
	}
	return out
}

func intersectPorts(skillPorts, vertPorts []uint16) (ports []uint16, disjoint bool) {
	if len(vertPorts) == 0 {
		return append([]uint16(nil), skillPorts...), false
	}
	if len(skillPorts) == 0 {
		return append([]uint16(nil), vertPorts...), false
	}
	allowed := make(map[uint16]struct{}, len(vertPorts))
	for _, p := range vertPorts {
		allowed[p] = struct{}{}
	}
	var out []uint16
	for _, p := range skillPorts {
		if _, ok := allowed[p]; ok {
			out = append(out, p)
		}
	}
	return out, len(out) == 0
}

func filterExplicitEndpoints(eps []netshield.Endpoint, cidrs []netip.Prefix, ports []uint16) []netshield.Endpoint {
	if len(eps) == 0 || len(cidrs) == 0 {
		return nil
	}
	var out []netshield.Endpoint
	for _, ep := range eps {
		addr, err := netip.ParseAddr(strings.TrimSpace(ep.Host))
		if err != nil || addr.Zone() != "" {
			continue
		}
		unmapped := addr.Unmap().WithZone("")
		cidrMatch := false
		for _, pfx := range cidrs {
			if pfx.Contains(unmapped) {
				cidrMatch = true
				break
			}
		}
		if !cidrMatch {
			continue
		}
		if len(ports) > 0 {
			portMatch := false
			for _, p := range ports {
				if p == ep.Port {
					portMatch = true
					break
				}
			}
			if !portMatch {
				continue
			}
		}
		out = append(out, ep)
	}
	return out
}

func classifyWASMError(ctx context.Context, err error, mod api.Module, qfs *QuotaFS, maxFuel uint64) error {
	_ = maxFuel
	if mod != nil {
		if g := mod.ExportedGlobal(fuelExhaustedExportName); g != nil && g.Get() == 1 {
			return kernel.WrapError(kernel.ErrFuelExhausted, "sandbox.Runtime.Invoke", "deterministic CPU fuel budget exhausted")
		}
	}
	if qfs != nil && qfs.QuotaBreached() {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "sandbox.Runtime.Invoke", "QuotaFS disk/file quota exceeded")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return kernel.WrapError(kernel.ErrExecutionTimeout, "sandbox.Runtime.Invoke", "execution timeout exceeded")
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "memory") && (strings.Contains(msg, "limit") || strings.Contains(msg, "out of bounds") || strings.Contains(msg, "pages")) {
		return kernel.WrapError(kernel.ErrMemoryLimitExceeded, "sandbox.Runtime.Invoke", err.Error())
	}
	return err
}

func collectUsage(mod api.Module, qfs *QuotaFS, maxFuel uint64, dur time.Duration) kernel.ResourceUsage {
	usage := kernel.ResourceUsage{
		DiskBytesWritten: uint64(qfs.UsedBytes()),
		Duration:         dur,
	}
	if mod != nil {
		if g := mod.ExportedGlobal(fuelGlobalExportName); g != nil {
			rem := g.Get()
			if rem <= maxFuel {
				usage.FuelConsumed = maxFuel - rem
			}
		}
		if len(mod.ExportedMemoryDefinitions()) > 0 {
			if mem := mod.Memory(); mem != nil {
				usage.PeakMemoryBytes = uint64(mem.Size())
			}
		}
	}
	return usage
}

func skillKey(tenantID, verticalID, name string) string {
	return tenantID + "/" + verticalID + "/" + name
}

func toSkillInfo(sk *loadedSkill) kernel.SkillInfo {
	refs := make([]string, 0, len(sk.manifest.SecretRefs))
	for _, b := range sk.manifest.SecretRefs {
		if strings.TrimSpace(b.Ref) != "" {
			refs = append(refs, strings.TrimSpace(b.Ref))
		}
	}
	return kernel.SkillInfo{
		Name:        sk.manifest.Name,
		Version:     sk.manifest.Version,
		Description: sk.manifest.Description,
		TenantID:    sk.manifest.TenantID,
		VerticalID:  sk.manifest.VerticalID,
		TrustTier:   sk.manifest.TrustTier,
		WasmSHA256:  sk.manifest.WasmSHA256,
		InputSchema: append([]byte(nil), sk.manifest.InputSchema...),
		SecretRefs:  refs,
		NetworkMode: sk.manifest.Network.Mode,
		Limits:      sk.manifest.Limits,
		Idempotency: sk.manifest.Idempotency,
		LoadedAt:    sk.loadedAt,
	}
}

type cappedBuffer struct {
	buf        bytes.Buffer
	max        int64
	overflowed bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - int64(c.buf.Len())
	if rem <= 0 {
		c.overflowed = true
		return len(p), nil
	}
	if int64(len(p)) > rem {
		c.overflowed = true
		_, _ = c.buf.Write(p[:rem])
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *cappedBuffer) Bytes() []byte {
	return c.buf.Bytes()
}

const reusableHubVerticalID = "vraxter-sentinel"

// canLoadBundleForScope allows loading a cryptographically verified skill bundle
// when either its manifest scope matches the principal's (TenantID, VerticalID)
// exactly, or the bundle was published in the canonical reusable Vraxter Hub
// scope ("default" / "vraxter-sentinel"). Private tenant- or vertical-scoped
// bundles always enforce an exact match fail-closed.
func canLoadBundleForScope(manifestTenant, manifestVertical, principalTenant, principalVertical string) bool {
	if manifestTenant == principalTenant && manifestVertical == principalVertical {
		return true
	}
	return manifestTenant == kernel.DefaultTenantID && manifestVertical == reusableHubVerticalID
}

// attachScrubbedStderr appends a bounded, SecretBroker-scrubbed stderr snippet
// to WASM execution errors so operators see actionable skill diagnostics
// (e.g. invalid input reasons) without ever leaking secrets.
func attachScrubbedStderr(err error, rawStderr []byte, secrets *InvocationSecrets) error {
	if err == nil || len(rawStderr) == 0 {
		return err
	}
	cleaned := rawStderr
	if secrets != nil {
		cleaned = secrets.ScrubBytes(cleaned)
	}
	msg := strings.Join(strings.Fields(string(cleaned)), " ")
	if msg == "" {
		return err
	}
	if len(msg) > 240 {
		msg = msg[:240] + "..."
	}
	return fmt.Errorf("%w: %s", err, msg)
}
