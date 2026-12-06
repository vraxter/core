package runtime

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/federation"
	"github.com/vraxter/core/internal/iam"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/pkg/kernel"
)

// Re-export P4.2 coordination & P4.3 Enterprise IAM types cleanly without
// leaking internal/ imports to external callers.
type (
	LeaseCoordinator       = federation.LeaseCoordinator
	MemoryLeaseCoordinator = federation.MemoryLeaseCoordinator
	FencingGuard           = federation.FencingGuard
	RevocationSyncPolicy   = federation.RevocationSyncPolicy
	ExternalIdentity       = iam.ExternalIdentity
	IdentityProvider       = iam.IdentityProvider
	ClaimRoleRule          = iam.ClaimRoleRule
	OIDCProvider           = iam.OIDCProvider
	BreakGlassChallenge    = iam.BreakGlassChallenge
	IAMAuthenticator       = iam.Authenticator
)

// IssueDelegation signs a new attenuated DelegationToken (enforcing strict
// monotonic subsetting and max_delegation_depth when parent != nil).
func IssueDelegation(issuerPriv ed25519.PrivateKey, parent *kernel.DelegationToken, tok kernel.DelegationToken) (kernel.DelegationToken, error) {
	return federation.IssueDelegation(issuerPriv, parent, tok)
}

// VerifyDelegationChain verifies a cross-node delegation chain offline.
func VerifyDelegationChain(chain []kernel.DelegationToken, trustedNodeKeys map[string]ed25519.PublicKey, recipientNodeID string, now time.Time) (kernel.DelegationToken, error) {
	return federation.VerifyDelegationChain(chain, trustedNodeKeys, recipientNodeID, now)
}

// VerifyDelegationReceipt verifies a recipient-signed DelegationReceipt offline.
func VerifyDelegationReceipt(r kernel.DelegationReceipt, recipientPub ed25519.PublicKey) error {
	return federation.VerifyReceipt(r, recipientPub)
}

// NewMemoryLeaseCoordinator creates a reference distributed lease coordinator.
func NewMemoryLeaseCoordinator(clock func() time.Time) *MemoryLeaseCoordinator {
	return federation.NewMemoryLeaseCoordinator(clock)
}

// NewFencingGuard creates a target-side monotonic fencing token validator.
func NewFencingGuard() *FencingGuard { return federation.NewFencingGuard() }

// NewOIDCProvider creates a signed EdDSA OIDC IdentityProvider.
func NewOIDCProvider(issuer, audience string, pub ed25519.PublicKey) *OIDCProvider {
	return iam.NewOIDCProvider(issuer, audience, pub)
}

// IssueTestOIDCToken signs an EdDSA OIDC token for tests & integration harnesses.
func IssueTestOIDCToken(priv ed25519.PrivateKey, issuer, audience string, id ExternalIdentity) (string, error) {
	return iam.IssueTestToken(priv, issuer, audience, id)
}

// SignBreakGlassChallenge signs a short-lived emergency break-glass challenge.
func SignBreakGlassChallenge(priv ed25519.PrivateKey, ch BreakGlassChallenge) (BreakGlassChallenge, error) {
	return iam.SignBreakGlass(priv, ch)
}

// NewIAMAuthenticator creates an Enterprise IAM Authenticator decoupled from
// local Trust Kernel authorization.
func NewIAMAuthenticator(rules []ClaimRoleRule, breakGlassKeys map[string]ed25519.PublicKey, maxBreakGlass time.Duration) *IAMAuthenticator {
	return iam.NewAuthenticator(rules, breakGlassKeys, maxBreakGlass)
}

// DelegatedSkillRequest executes a delegated skill on this receiving node.
type DelegatedSkillRequest struct {
	LocalNodeID     string
	Chain           []kernel.DelegationToken
	TrustedNodeKeys map[string]ed25519.PublicKey
	SkillName       string
	Input           json.RawMessage
	CorrelationID   string
	TraceID         string // W3C trace ID strictly for observability
	LocalRole       kernel.Role
	FencingGuard    *FencingGuard
	SharedResource  string
	FencingToken    uint64
}

// ExecuteDelegatedSkill verifies the incoming attenuated delegation chain,
// checks local revocations and optional shared-resource fencing tokens,
// re-evaluates THIS node's local PolicyGate + HITL via ExecuteSkill, and emits
// a cryptographically signed DelegationReceipt.
func (k *Kernel) ExecuteDelegatedSkill(ctx context.Context, req DelegatedSkillRequest) (kernel.ObjectiveRunResult, kernel.DelegationReceipt, error) {
	now := k.clock().UTC()
	leaf, err := federation.VerifyDelegationChain(req.Chain, req.TrustedNodeKeys, req.LocalNodeID, now)
	if err != nil {
		return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, err
	}
	// Verify revocations across EVERY hop 0..k fail-closed (both issuer key and origin principal).
	for i, hop := range req.Chain {
		revKey, revErr := k.IsRevoked(ctx, hop.TenantID, hop.VerticalID, kernel.RevocationPublicKey, strings.ToLower(hop.IssuerPubKey))
		if revErr != nil {
			return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, kernel.WrapError(kernel.ErrRevoked, "ExecuteDelegatedSkill", fmt.Sprintf("hop %d issuer key revocation check failed (fail-closed): %v", i, revErr))
		}
		if revKey {
			return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, kernel.WrapError(kernel.ErrRevoked, "ExecuteDelegatedSkill", fmt.Sprintf("hop %d delegation issuer key revoked locally", i))
		}
		revPrin, revErr := k.IsRevoked(ctx, hop.TenantID, hop.VerticalID, kernel.RevocationPrincipal, hop.OriginPrincipal)
		if revErr != nil {
			return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, kernel.WrapError(kernel.ErrRevoked, "ExecuteDelegatedSkill", fmt.Sprintf("hop %d principal revocation check failed (fail-closed): %v", i, revErr))
		}
		if revPrin {
			return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, kernel.WrapError(kernel.ErrRevoked, "ExecuteDelegatedSkill", fmt.Sprintf("hop %d origin principal revoked locally", i))
		}
	}
	capMeta, err := k.capabilities.Resolve(ctx, leaf.TenantID, leaf.VerticalID, req.SkillName)
	if err != nil {
		return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, err
	}
	skillInfo, _ := k.InspectSkill(ctx, leaf.TenantID, leaf.VerticalID, req.SkillName)
	if err := federation.CheckSkillExecutionAllowed(
		leaf.Attenuation, req.SkillName, capMeta.ReadOnly,
		kernel.ActionKindWASMSkill, skillInfo.NetworkMode, skillInfo.SecretRefs, skillInfo.Limits.MaxFuel,
	); err != nil {
		_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID: leaf.TenantID, VerticalID: leaf.VerticalID, PrincipalID: leaf.OriginPrincipal,
			Kind: kernel.AuditDelegationDenied, CorrelationID: req.CorrelationID,
			Summary: fmt.Sprintf("delegation %s denied by attenuation: %v", leaf.DelegationID, err),
		})
		return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, err
	}
	if leaf.Attenuation.MaxNodeExecutions > 0 {
		if err := k.reserveDelegationExec(leaf.DelegationID, leaf.Attenuation.MaxNodeExecutions); err != nil {
			_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
				TenantID: leaf.TenantID, VerticalID: leaf.VerticalID, PrincipalID: leaf.OriginPrincipal,
				Kind: kernel.AuditDelegationDenied, CorrelationID: req.CorrelationID,
				Summary: fmt.Sprintf("delegation %s exceeded max_node_executions: %v", leaf.DelegationID, err),
			})
			return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, err
		}
	}
	// Shared-resource fencing guard (P4.2): reject stale fencing tokens fail-closed!
	if req.FencingGuard != nil && strings.TrimSpace(req.SharedResource) != "" {
		if fErr := req.FencingGuard.ValidateAndAdvance(req.SharedResource, req.FencingToken); fErr != nil {
			_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
				TenantID: leaf.TenantID, VerticalID: leaf.VerticalID, PrincipalID: leaf.OriginPrincipal,
				Kind: kernel.AuditLeaseFenced, CorrelationID: req.CorrelationID,
				Summary: fmt.Sprintf("delegation %s fenced on %s (token=%d): %v", leaf.DelegationID, req.SharedResource, req.FencingToken, fErr),
			})
			return kernel.ObjectiveRunResult{}, kernel.DelegationReceipt{}, fErr
		}
	}

	role := req.LocalRole
	if !role.Valid() {
		role = kernel.RoleOperator
	}
	effPrincipal := kernel.Principal{
		ID:         leaf.OriginPrincipal,
		TenantID:   leaf.TenantID,
		VerticalID: leaf.VerticalID,
		Role:       role,
		AuthMethod: "delegated:" + leaf.IssuerNodeID,
	}

	execCtx := ctx
	if leaf.Attenuation.MaxTimeout > 0 {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, leaf.Attenuation.MaxTimeout)
		defer cancel()
	}
	if leaf.Attenuation.RequireLocalHITL {
		execCtx = policy.WithForceHITL(execCtx)
	}

	// Local Trust Kernel re-evaluates PolicyGate + HITL + Audit-Before-Act + WASM Sandbox!
	runRes, err := k.ExecuteSkill(execCtx, kernel.ExecuteSkillRequest{
		Principal: effPrincipal,
		SkillName: req.SkillName,
		Input:     req.Input,
	})
	if err != nil {
		return runRes, kernel.DelegationReceipt{}, err
	}

	corrID := strings.TrimSpace(req.CorrelationID)
	if corrID == "" {
		corrID = uuid.NewString()
	}
	var planHash, policyHash, outSHA, evID string
	if len(runRes.Plans) > 0 {
		planHash = runRes.Plans[len(runRes.Plans)-1].PlanHash
		policyHash = runRes.Plans[len(runRes.Plans)-1].PolicyHash
	}
	if len(runRes.Nodes) > 0 && len(runRes.Nodes[0].Output) > 0 {
		sum := sha256.Sum256(runRes.Nodes[0].Output)
		outSHA = hex.EncodeToString(sum[:])
	}
	if runRes.Evidence != nil {
		evID = runRes.Evidence.BundleID
	}
	_, headSeq, _ := k.ledger.HeadStatus()

	receipt := kernel.DelegationReceipt{
		ExecutionID:        uuid.NewString(),
		CorrelationID:      corrID,
		TraceID:            strings.TrimSpace(req.TraceID),
		DelegationID:       leaf.DelegationID,
		IssuerNodeID:       leaf.IssuerNodeID,
		RecipientNodeID:    req.LocalNodeID,
		EffectivePrincipal: effPrincipal.ID,
		ObjectiveID:        runRes.Objective.ObjectiveID,
		PlanHash:           planHash,
		PolicyHash:         policyHash,
		Status:             runRes.Objective.Status,
		OutputSHA256:       outSHA,
		EvidenceBundleID:   evID,
		AuditSeq:           headSeq,
		CompletedAt:        k.clock().UTC(),
	}
	signedReceipt, err := federation.SignReceipt(k.auditSignKey, receipt)
	if err != nil {
		return runRes, kernel.DelegationReceipt{}, err
	}
	recJSON, _ := json.Marshal(signedReceipt)
	_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID: leaf.TenantID, VerticalID: leaf.VerticalID, PrincipalID: effPrincipal.ID, PrincipalRole: effPrincipal.Role,
		Kind: kernel.AuditDelegationExecuted, CorrelationID: corrID, ObjectiveID: runRes.Objective.ObjectiveID,
		PlanHash: planHash, PolicyHash: policyHash, KernelVersion: k.kernelVersion,
		Summary: fmt.Sprintf("delegation %s from %s executed (%s)", leaf.DelegationID, leaf.IssuerNodeID, runRes.Objective.Status),
		Payload: recJSON,
	})
	return runRes, signedReceipt, nil
}

// AuthenticateBreakGlass verifies an offline-signed emergency BreakGlassChallenge
// during IdP outages and durably audits AUDIT_IAM_BREAK_GLASS before granting access.
func (k *Kernel) AuthenticateBreakGlass(ctx context.Context, auth *IAMAuthenticator, ch BreakGlassChallenge) (kernel.Principal, error) {
	if auth == nil {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.AuthenticateBreakGlass", "IAM authenticator not configured")
	}
	pr, err := auth.VerifyBreakGlass(ch, k.clock().UTC())
	if err != nil {
		return kernel.Principal{}, err
	}
	revoked, revErr := k.IsRevoked(ctx, pr.TenantID, pr.VerticalID, kernel.RevocationPrincipal, pr.ID)
	if revErr != nil {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrRevoked, "Kernel.AuthenticateBreakGlass", "revocation check failed (fail-closed): "+revErr.Error())
	}
	if revoked {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrRevoked, "Kernel.AuthenticateBreakGlass", "break-glass principal has been revoked")
	}
	if _, err := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID: pr.TenantID, VerticalID: pr.VerticalID, PrincipalID: pr.ID, PrincipalRole: pr.Role,
		Kind: kernel.AuditIAMBreakGlass, KernelVersion: k.kernelVersion,
		Summary: fmt.Sprintf("EMERGENCY break-glass authenticated for %s: %s", pr.ID, ch.Reason),
	}); err != nil {
		return kernel.Principal{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.AuthenticateBreakGlass", err.Error())
	}
	return pr, nil
}

func (k *Kernel) reserveDelegationExec(delegationID string, limit int) error {
	k.delegExecMu.Lock()
	defer k.delegExecMu.Unlock()
	if k.delegExecCounts == nil {
		k.delegExecCounts = make(map[string]int)
	}
	if k.delegExecCounts[delegationID] >= limit {
		return kernel.WrapError(kernel.ErrDelegationEscalation, "ExecuteDelegatedSkill", fmt.Sprintf("delegation %s reached max_node_executions=%d", delegationID, limit))
	}
	k.delegExecCounts[delegationID]++
	return nil
}
