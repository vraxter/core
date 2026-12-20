package runtime

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/capability"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/internal/objective"
	"github.com/vraxter/core/internal/observability"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/planner"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// HealthStatus reports structured kernel readiness and security invariants.
type HealthStatus struct {
	Running          bool   `json:"running"`
	TenantID         string `json:"tenant_id"`
	VerticalID       string `json:"vertical_id"`
	AirgapMode       bool   `json:"airgap_mode"`
	AuditValid       bool   `json:"audit_valid"`
	AuditEntries     uint64 `json:"audit_entries"`
	CognitiveCircuit string `json:"cognitive_circuit,omitempty"`
}

// Kernel is the single runtime facade exposed to external verticals and
// transport services. All subsystems are injected explicitly by Builder.
type Kernel struct {
	cfgMu                sync.RWMutex
	cfg                  config.VerticalConfig
	db                   *storage.DB
	keyRing              *crypto.KeyRing
	secretStore          *storage.SecretStore
	operationStore       *storage.OperationStore
	objectiveStore       *storage.ObjectiveStore
	revocationStore      *storage.RevocationStore
	configHistoryStore   *storage.ConfigHistoryStore
	metrics              *observability.MetricsRegistry
	revokeHooksMu        sync.RWMutex
	revokeHooks          []func(kind kernel.RevocationKind, subject string)
	delegExecMu          sync.Mutex
	delegExecCounts      map[string]int
	anchoredSeq          uint64
	anchoredHeadSeq      uint64
	lastAnchorHash       string
	sessionStore         *storage.SessionStore
	planStore            *storage.PlanStore
	topologyStore        *storage.TopologyStore
	playbookStore        *storage.PlaybookStore
	capabilities         *capability.Registry
	detPlanner           *planner.DeterministicPlanner
	objectiveEngine      *objective.Engine
	auditSignKey         ed25519.PrivateKey
	rbacLookup           *dynamicRBACLookup
	artifactWriter       *ooda.ArtifactWriter
	ledger               *audit.Ledger
	wasmRuntime          *sandbox.Runtime
	gate                 *policy.Gate
	decider              *llm.GuardedDecider
	customDecider        kernel.StructuredDecider
	clock                func() time.Time
	profileFloor         config.OperationalProfile
	kernelVersion        string
	recoveryReport       kernel.RecoveryReport
	corporateSkillKeys   []ed25519.PublicKey
	ephemeralSkillKeys   []ed25519.PublicKey
	allowEphemeralSkills bool
	ruleEngine           *ooda.RuleEngine
	pipeline             *ooda.ExecutionPipeline
	router               *ooda.DualPathRouter
	engine               *ooda.Engine
	converse             *ooda.ConverseEngine
	availableTargets     []kernel.TargetSpec
	specialists          []kernel.SpecialistProfile

	closeOnce sync.Once
}

// Start begins observing EventSources and running the OODA dual-path workers.
func (k *Kernel) Start(ctx context.Context) error {
	return k.engine.Start(ctx)
}

// Stop gracefully drains the OODA engine and closes the forensic ledger,
// cryptographic keyring, and SQLite WAL instance lock cleanly.
func (k *Kernel) Stop(ctx context.Context) error {
	var stopErr error
	k.closeOnce.Do(func() {
		errEngine := k.engine.Stop(ctx)
		errLedger := k.ledger.Close()
		crypto.Zeroize(k.auditSignKey)
		k.keyRing.Close()
		errDB := k.db.Close()
		stopErr = errors.Join(errEngine, errLedger, errDB)
	})
	return stopErr
}

// Health inspects runtime state, AirgapMode posture, O(1) incrementally verified
// AuditLedger head status, and cognitive CircuitBreaker status.
// For full O(N) dual-sink cryptographic chain verification, call VerifyAudit.
func (k *Kernel) Health(ctx context.Context) HealthStatus {
	k.cfgMu.RLock()
	cfg := k.cfg
	decider := k.decider
	k.cfgMu.RUnlock()

	auditOK, lastSeq, _ := k.ledger.HeadStatus()

	circuit := "disabled"
	if decider != nil && decider.Breaker() != nil {
		circuit = string(decider.Breaker().State(cfg.TenantID, cfg.VerticalID, string(cfg.Cognitive.Provider)))
	}
	return HealthStatus{
		Running:          k.engine.Running(),
		TenantID:         cfg.TenantID,
		VerticalID:       cfg.VerticalID,
		AirgapMode:       cfg.Security.AirgapMode,
		AuditValid:       auditOK,
		AuditEntries:     lastSeq,
		CognitiveCircuit: circuit,
	}
}

// Config returns a read-only snapshot of the active VerticalConfig.
func (k *Kernel) Config() config.VerticalConfig {
	k.cfgMu.RLock()
	defer k.cfgMu.RUnlock()
	return k.cfg
}

// SubmitEvent enqueues a typed Event into the bounded OODA engine queue.
func (k *Kernel) SubmitEvent(ctx context.Context, ev kernel.Event) error {
	return k.engine.SubmitEvent(ctx, ev)
}

// ProcessEventSync executes the OODA Fast-Path synchronously (and optionally
// waits for cognitive escalation), returning structured ActionResults.
func (k *Kernel) ProcessEventSync(ctx context.Context, ev kernel.Event, waitCognitive bool) (ooda.FastPathOutcome, []kernel.ActionResult, error) {
	return k.engine.ProcessEventSync(ctx, ev, waitCognitive)
}

// ListPendingApprovals returns pending HITL tickets scoped strictly to principal.
func (k *Kernel) ListPendingApprovals(ctx context.Context, principal kernel.Principal, tenantID, verticalID string) ([]kernel.ApprovalTicket, error) {
	return k.gate.ListPendingApprovals(ctx, principal, tenantID, verticalID)
}

// GetApproval returns a single HITL ticket scoped strictly to principal.
func (k *Kernel) GetApproval(ctx context.Context, principal kernel.Principal, approvalID string) (kernel.ApprovalTicket, error) {
	return k.gate.GetApproval(ctx, principal, approvalID)
}

// ResolveApproval cryptographically verifies and consumes a HITL ticket,
// writes AUDIT_APPROVAL_RESOLVED fail-closed, and if approved executes the
// exact verified proposal through ExecutionPipeline.
func (k *Kernel) ResolveApproval(ctx context.Context, req kernel.ApprovalResolution) (kernel.ApprovalResolutionResult, *kernel.ActionResult, error) {
	res, err := k.gate.ResolveApproval(ctx, req)
	if err != nil {
		return res, nil, err
	}

	auditMap := map[string]any{
		"approval_id":  res.Ticket.ApprovalID,
		"decision":     req.Decision,
		"state":        res.Ticket.State,
		"requested_by": res.Ticket.RequestedBy,
		"approved_by":  req.Approver.ID,
		"reason":       req.Reason,
	}
	if res.Ticket.ApproverPubKey != "" {
		auditMap["approver_pub_key"] = res.Ticket.ApproverPubKey
		auditMap["approver_signature"] = res.Ticket.ApproverSignature
		auditMap["signed_approval_json"] = res.Ticket.SignedApprovalJSON
	}
	payloadBytes, _ := json.Marshal(auditMap)
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      res.Ticket.TenantID,
		VerticalID:    res.Ticket.VerticalID,
		PrincipalID:   req.Approver.ID,
		PrincipalRole: req.Approver.Role,
		Kind:          kernel.AuditApprovalResolved,
		DecisionID:    res.Ticket.DecisionID,
		ApprovalID:    res.Ticket.ApprovalID,
		ActionHash:    res.Ticket.ActionHash,
		ParentEventID: res.Ticket.Proposal.ParentEventID,
		CorrelationID: res.Ticket.Proposal.CorrelationID,
		RequestedBy:   res.Ticket.RequestedBy,
		ApprovedBy:    req.Approver.ID,
		Summary:       fmt.Sprintf("HITL ticket %s resolved as %s by %s", res.Ticket.ApprovalID, res.Ticket.State, req.Approver.ID),
		Payload:       payloadBytes,
	}); auditErr != nil {
		return res, nil, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.ResolveApproval", auditErr.Error())
	}

	// Approvals originating from an Objective workflow node are executed once by
	// ResumeObjective so DAG state, OperationStore, and verifiers never double-run.
	if strings.HasPrefix(res.Ticket.Proposal.EventID, "obj-") {
		if objID := strings.TrimSpace(res.Ticket.Proposal.CorrelationID); objID != "" {
			_, _ = k.ResumeObjective(ctx, req.Approver, objID)
		}
		return res, nil, nil
	}
	if res.PolicyDecision == nil || !res.PolicyDecision.Allowed {
		return res, nil, nil
	}

	execCtx := sandbox.WithExecutionPrincipal(ctx, req.Approver.ID, res.Ticket.RequestedBy)
	actRes, execErr := k.pipeline.ExecuteApproved(execCtx, req.Approver, *res.PolicyDecision, res.Ticket.Proposal)
	return res, &actRes, execErr
}

// VerifyAudit verifies the dual-sink forensic ledger cryptographically.
func (k *Kernel) VerifyAudit(ctx context.Context) (kernel.VerificationReport, error) {
	return k.ledger.Verify(ctx)
}

// QueryAudit retrieves filtered forensic entries from SQLite WAL.
func (k *Kernel) QueryAudit(ctx context.Context, filter kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	return k.ledger.Query(ctx, filter)
}

// AuditPublicKey returns the Ed25519 public key for standalone offline verification.
func (k *Kernel) AuditPublicKey() ed25519.PublicKey {
	return k.ledger.PublicKey()
}

// PutSecret stores an encrypted secret scoped strictly to (tenantID, verticalID, name).
func (k *Kernel) PutSecret(ctx context.Context, tenantID, verticalID, name string, value []byte) error {
	return k.secretStore.Put(ctx, tenantID, verticalID, name, value)
}

// InspectSkill returns read-only metadata for a loaded WASM skill.
func (k *Kernel) InspectSkill(ctx context.Context, tenantID, verticalID, name string) (kernel.SkillInfo, error) {
	return k.wasmRuntime.Inspect(ctx, tenantID, verticalID, name)
}

// VerifySkill validates a WASM bundle without registering it.
func (k *Kernel) VerifySkill(ctx context.Context, bundle kernel.SkillBundle) error {
	return k.wasmRuntime.Verify(ctx, bundle)
}

// LoadSkill verifies and loads a signed WASM bundle requiring security_admin RBAC
// scoped to the manifest's exact (tenant_id, vertical_id), recording
// AUDIT_SKILL_LOADED fail-closed BEFORE registering the skill.
func (k *Kernel) LoadSkill(ctx context.Context, principal kernel.Principal, bundle kernel.SkillBundle) (kernel.SkillInfo, error) {
	k.cfgMu.RLock()
	defer k.cfgMu.RUnlock()

	principal.Normalize()
	cfgSnap := k.cfg
	manifest, rawErr := sandbox.ResolveBundleManifest(bundle)

	targetTenant := kernel.NormalizeTenantID(manifest.TenantID)
	targetVertical := manifest.VerticalID
	if rawErr != nil {
		targetTenant = cfgSnap.TenantID
		targetVertical = cfgSnap.VerticalID
	} else if targetVertical == "" {
		targetVertical = cfgSnap.VerticalID
	}

	if err := principal.Validate(); err != nil {
		return k.auditSkillLoadDenied(ctx, targetTenant, targetVertical, principal, manifest.Name, err)
	}
	if !principal.Role.CanLoadSkills() {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.LoadSkill", "loading skill bundles requires security_admin role")
		return k.auditSkillLoadDenied(ctx, targetTenant, targetVertical, principal, manifest.Name, err)
	}
	reusableHub := targetTenant == kernel.DefaultTenantID && targetVertical == "vraxter-sentinel"
	if !reusableHub && (principal.TenantID != targetTenant || principal.VerticalID != targetVertical) {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.LoadSkill", "cross-tenant or cross-vertical skill bundle load denied")
		return k.auditSkillLoadDenied(ctx, targetTenant, targetVertical, principal, manifest.Name, err)
	}
	if reusableHub {
		targetTenant, targetVertical = principal.TenantID, principal.VerticalID
	}

	// Pre-verify cryptographically and statically without mutating registry.
	if err := k.wasmRuntime.Verify(ctx, bundle); err != nil {
		if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID:      targetTenant,
			VerticalID:    targetVertical,
			PrincipalID:   principal.ID,
			PrincipalRole: principal.Role,
			Kind:          kernel.AuditSkillRejected,
			Summary:       fmt.Sprintf("skill load rejected (%s): %s", manifest.Name, err.Error()),
		}); auditErr != nil {
			return kernel.SkillInfo{}, errors.Join(err, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.LoadSkill", auditErr.Error()))
		}
		return kernel.SkillInfo{}, err
	}

	// Audit-Before-Act: commit AUDIT_SKILL_LOADED before registering bundle in memory.
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      targetTenant,
		VerticalID:    targetVertical,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditSkillLoaded,
		Summary:       fmt.Sprintf("loaded signed WASM skill %s@%s (%s)", manifest.Name, manifest.Version, manifest.TrustTier),
	}); auditErr != nil {
		return kernel.SkillInfo{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.LoadSkill", auditErr.Error())
	}

	return k.wasmRuntime.Load(ctx, principal, bundle)
}

func (k *Kernel) auditSkillLoadDenied(
	ctx context.Context,
	tenantID, verticalID string,
	principal kernel.Principal,
	skillName string,
	cause error,
) (kernel.SkillInfo, error) {
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      tenantID,
		VerticalID:    verticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditAccessDenied,
		Summary:       fmt.Sprintf("skill load denied (%s): %s", skillName, cause.Error()),
	}); auditErr != nil {
		return kernel.SkillInfo{}, errors.Join(cause, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.LoadSkill", auditErr.Error()))
	}
	return kernel.SkillInfo{}, cause
}

// ListSkills lists loaded WASM skills scoped to (tenantID, verticalID).
func (k *Kernel) ListSkills(ctx context.Context, tenantID, verticalID string) ([]kernel.SkillInfo, error) {
	return k.wasmRuntime.List(ctx, tenantID, verticalID)
}

// RegisterTelemetrySink subscribes an additional structured telemetry consumer.
func (k *Kernel) RegisterTelemetrySink(sink kernel.TelemetrySink) {
	k.pipeline.AddTelemetrySink(sink)
}
