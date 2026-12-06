package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// DefaultKernelVersion is stamped onto AuditLedger entries when no explicit
// build version is supplied via WithKernelVersion.
const DefaultKernelVersion = "vraxter-core/v1.3.0-p0"

func runStartupRecovery(
	ctx context.Context,
	cfg config.VerticalConfig,
	opStore *storage.OperationStore,
	ledger *audit.Ledger,
	kernelVer string,
	now time.Time,
) (kernel.RecoveryReport, error) {
	var rep kernel.RecoveryReport
	interrupted, err := opStore.MarkInterruptedOnBoot(ctx, cfg.TenantID, cfg.VerticalID, now)
	if err != nil {
		return rep, err
	}
	rep.OperationsMarkedUnknown = len(interrupted)
	for _, op := range interrupted {
		rep.AffectedOperationIDs = append(rep.AffectedOperationIDs, op.OperationID)
	}
	cleaned := cleanOrphanSandboxDirs(cfg.Security.Crypto.SandboxWorkDir)
	rep.OrphanSandboxDirsCleaned = cleaned

	if rep.OperationsMarkedUnknown > 0 || rep.OrphanSandboxDirsCleaned > 0 {
		hashes, _ := config.ComputeHashes(cfg, nil)
		payload, _ := json.Marshal(rep)
		if _, auditErr := ledger.Append(ctx, kernel.AuditEntryInput{
			TenantID:             cfg.TenantID,
			VerticalID:           cfg.VerticalID,
			PrincipalID:          "system:recovery",
			PrincipalRole:        kernel.RoleSecurityAdmin,
			Kind:                 kernel.AuditRecoveryDetected,
			ConfigHash:           hashes.ConfigHash,
			PolicyHash:           hashes.PolicyHash,
			ExecutionContextHash: hashes.ExecutionContextHash,
			KernelVersion:        kernelVer,
			Summary: fmt.Sprintf(
				"startup recovery marked %d interrupted operation(s) unknown/pending-reconciliation and cleaned %d orphan sandbox dir(s)",
				rep.OperationsMarkedUnknown, rep.OrphanSandboxDirsCleaned,
			),
			Payload: payload,
		}); auditErr != nil {
			return rep, kernel.WrapError(kernel.ErrAuditFailure, "runStartupRecovery", auditErr.Error())
		}
	}
	return rep, nil
}

func emitDaemonStartedAudit(
	ctx context.Context,
	cfg config.VerticalConfig,
	ledger *audit.Ledger,
	kernelVer string,
	profileFloor config.OperationalProfile,
	aotTampered bool,
) error {
	hashes, _ := config.ComputeHashes(cfg, nil)
	payload, _ := json.Marshal(map[string]any{
		"profile":            cfg.Governance.Profile.Effective(),
		"service_floor":      profileFloor,
		"airgap_mode":        cfg.Security.AirgapMode,
		"four_eyes_enabled":  cfg.Governance.Approval.FourEyes.Enabled,
		"aot_cache_tampered": aotTampered,
	})
	_, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:             cfg.TenantID,
		VerticalID:           cfg.VerticalID,
		PrincipalID:          "system:daemon",
		PrincipalRole:        kernel.RoleSecurityAdmin,
		Kind:                 kernel.AuditDaemonStarted,
		ConfigHash:           hashes.ConfigHash,
		PolicyHash:           hashes.PolicyHash,
		ExecutionContextHash: hashes.ExecutionContextHash,
		KernelVersion:        kernelVer,
		Summary:              fmt.Sprintf("daemon started (%s, profile=%s)", kernelVer, cfg.Governance.Profile.Effective()),
		Payload:              payload,
	})
	return err
}

func cleanOrphanSandboxDirs(workDir string) int {
	workDir = strings.TrimSpace(workDir)
	if workDir == "" {
		return 0
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		return 0
	}
	cleaned := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "vraxter-") || strings.HasPrefix(name, "quotafs-") || strings.HasPrefix(name, "run-") {
			if os.RemoveAll(filepath.Join(workDir, name)) == nil {
				cleaned++
			}
		}
	}
	return cleaned
}

func makeSkillDigestLookup(wasmRuntime *sandbox.Runtime) policy.SkillDigestLookup {
	return func(tenantID, verticalID, skillName string) (config.SkillBindingDigest, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		info, err := wasmRuntime.Inspect(ctx, tenantID, verticalID, skillName)
		if err != nil {
			return config.SkillBindingDigest{}, false
		}
		return config.SkillBindingDigest{
			Target:       info.Name,
			SkillVersion: info.Version,
			WASMSHA256:   info.WasmSHA256,
		}, true
	}
}

func makeProvenanceProvider(
	gate *policy.Gate,
	wasmRuntime *sandbox.Runtime,
	kernelVer string,
) ooda.ProvenanceProvider {
	return func(tenantID, verticalID, ruleID string, kind kernel.ActionKind, target string) ooda.ProvenanceContext {
		hashes := gate.ComputeContextHashes(tenantID, verticalID, []string{target})
		prov := ooda.ProvenanceContext{
			ConfigHash:           hashes.ConfigHash,
			PolicyHash:           hashes.PolicyHash,
			ExecutionContextHash: hashes.ExecutionContextHash,
			KernelVersion:        kernelVer,
		}
		if kind == kernel.ActionKindWASMSkill && wasmRuntime != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if info, err := wasmRuntime.Inspect(ctx, tenantID, verticalID, target); err == nil {
				prov.SkillVersion = info.Version
				prov.WASMSHA256 = info.WasmSHA256
				prov.Contract = gate.EffectiveIdempotencyContract(tenantID, verticalID, ruleID, info.TrustTier, info.Idempotency)
			}
		}
		return prov
	}
}

// RecoveryReport returns the startup crash-recovery report captured during Build.
func (k *Kernel) RecoveryReport() kernel.RecoveryReport {
	return k.recoveryReport
}

// AOTCacheTampered reports whether the authenticated disk AOT cache detected
// tampering on startup and performed a fail-closed wipe and clean recompile.
func (k *Kernel) AOTCacheTampered() bool {
	return k.wasmRuntime.AOTCacheTampered()
}

// ListOrphanOperations returns operations requiring explicit administrative
// reconciliation (external_effect_state=unknown or reconciliation_state=pending).
func (k *Kernel) ListOrphanOperations(ctx context.Context, principal kernel.Principal) ([]kernel.OperationRecord, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	return k.operationStore.List(ctx, kernel.OperationFilter{
		TenantID:    principal.TenantID,
		VerticalID:  principal.VerticalID,
		OnlyOrphans: true,
	})
}

// ReconcileOperation records an explicit, fail-closed audited reconciliation
// decision for an indeterminate operation (mark_reconciled, abort, or retry_explicit).
func (k *Kernel) ReconcileOperation(
	ctx context.Context,
	principal kernel.Principal,
	operationID string,
	action kernel.ReconciliationAction,
	note string,
) (kernel.OperationRecord, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.OperationRecord{}, err
	}
	if !principal.Role.CanResolveApprovals() {
		return kernel.OperationRecord{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ReconcileOperation", "operator or security_admin role required")
	}
	if !action.Valid() {
		return kernel.OperationRecord{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.ReconcileOperation", "invalid reconciliation action")
	}
	rec, err := k.operationStore.Get(ctx, principal.TenantID, principal.VerticalID, operationID)
	if err != nil {
		return kernel.OperationRecord{}, err
	}
	if rec.ReconciliationState != kernel.ReconcilePending && rec.ExternalEffectState != kernel.ExternalEffectUnknown &&
		!(rec.ExecutionState == kernel.ExecStateCompleted && rec.ObjectiveID != "") {
		return kernel.OperationRecord{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.ReconcileOperation", "operation does not require reconciliation")
	}

	now := k.clock().UTC()
	switch action {
	case kernel.ReconcileActionMarkReconciled:
		rec.ReconciliationState = kernel.ReconcileReconciled
		rec.ExternalEffectState = kernel.ExternalEffectConfirmed
		rec.CompletedAt = &now
	case kernel.ReconcileActionAbort:
		rec.ReconciliationState = kernel.ReconcileAborted
		rec.ExternalEffectState = kernel.ExternalEffectFailed
		rec.CompletedAt = &now
	case kernel.ReconcileActionRetryExplicit:
		rec.ReconciliationState = kernel.ReconcileReconciled
		rec.ExternalEffectState = kernel.ExternalEffectFailed
	}
	rec.ReconciledBy = principal.ID
	rec.ReconciliationNote = strings.TrimSpace(note)
	rec.UpdatedAt = now

	hashes := k.gate.ComputeContextHashes(rec.TenantID, rec.VerticalID, []string{rec.Target})
	payload, _ := json.Marshal(map[string]any{
		"operation_id":          rec.OperationID,
		"action":                action,
		"reconciliation_state":  rec.ReconciliationState,
		"external_effect_state": rec.ExternalEffectState,
		"note":                  rec.ReconciliationNote,
	})
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:             rec.TenantID,
		VerticalID:           rec.VerticalID,
		PrincipalID:          principal.ID,
		PrincipalRole:        principal.Role,
		Kind:                 kernel.AuditOperationReconciled,
		DecisionID:           rec.DecisionID,
		ActionHash:           rec.ActionHash,
		CorrelationID:        rec.CorrelationID,
		ConfigHash:           hashes.ConfigHash,
		PolicyHash:           hashes.PolicyHash,
		ExecutionContextHash: hashes.ExecutionContextHash,
		KernelVersion:        k.kernelVersion,
		SkillVersion:         rec.SkillVersion,
		WASMSHA256:           rec.WASMSHA256,
		Summary:              fmt.Sprintf("operation %s reconciled (%s) by %s", rec.OperationID, action, principal.ID),
		Payload:              payload,
	}); auditErr != nil {
		return kernel.OperationRecord{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.ReconcileOperation", auditErr.Error())
	}
	if err := k.operationStore.Update(ctx, rec); err != nil {
		return kernel.OperationRecord{}, err
	}
	return rec, nil
}
