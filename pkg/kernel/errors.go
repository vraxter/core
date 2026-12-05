// Package kernel defines the pure, dependency-free domain types, sentinel
// errors, and orthogonal interfaces shared across the Vraxter core and all
// external verticals.
package kernel

import "fmt"

// sentinelError is an immutable compile-time error value. Using a constant
// string type prevents accidental mutation of package-level error values.
type sentinelError string

func (e sentinelError) Error() string { return string(e) }

const (
	// Domain and configuration validation errors.
	ErrInvalidInput    sentinelError = "vraxter: invalid input"
	ErrInvalidConfig   sentinelError = "vraxter: invalid configuration"
	ErrInvalidTenant   sentinelError = "vraxter: invalid tenant identifier"
	ErrInvalidVertical sentinelError = "vraxter: invalid vertical identifier"

	// Policy, RBAC, Airgap, and config integrity errors.
	ErrPolicyDenied           sentinelError = "vraxter: policy denied"
	ErrDenied                               = ErrPolicyDenied
	ErrPermissionDenied       sentinelError = "vraxter: permission denied"
	ErrRateLimited            sentinelError = "vraxter: rate limit exceeded"
	ErrConcurrencyLimit       sentinelError = "vraxter: concurrency limit exceeded"
	ErrAirgapViolation        sentinelError = "vraxter: airgap mode violation"
	ErrConfigSignatureInvalid sentinelError = "vraxter: configuration signature invalid"

	// Human-in-the-Loop (HITL) approval errors.
	ErrApprovalRequired        sentinelError = "vraxter: human approval required"
	ErrApprovalNotFound        sentinelError = "vraxter: approval ticket not found"
	ErrApprovalExpired         sentinelError = "vraxter: approval ticket expired"
	ErrApprovalInvalidNonce    sentinelError = "vraxter: approval nonce invalid"
	ErrApprovalAlreadyConsumed sentinelError = "vraxter: approval ticket already consumed"
	ErrApprovalTampered        sentinelError = "vraxter: approval payload hash mismatch"

	// Forensic AuditLedger errors (fail-closed).
	ErrAuditFailure     sentinelError = "vraxter: audit ledger write failed"
	ErrAuditTampered    sentinelError = "vraxter: audit ledger tampering detected"
	ErrAuditChainBroken sentinelError = "vraxter: audit hash chain broken"

	// Storage, cryptography, and secret management errors.
	ErrStorageLocked      sentinelError = "vraxter: storage locked by another instance"
	ErrCryptoFailure      sentinelError = "vraxter: cryptographic operation failed"
	ErrSecretNotFound     sentinelError = "vraxter: secret reference not found"
	ErrSecretAccessDenied sentinelError = "vraxter: secret access denied"

	// WASM sandbox and skill verification errors.
	ErrSkillSignatureInvalid sentinelError = "vraxter: skill Ed25519 signature invalid"
	ErrSkillHashMismatch     sentinelError = "vraxter: skill SHA-256 hash mismatch"
	ErrForbiddenImport       sentinelError = "vraxter: forbidden WASM import detected"
	ErrFuelExhausted         sentinelError = "vraxter: WASM CPU fuel exhausted"
	ErrMemoryLimitExceeded   sentinelError = "vraxter: WASM memory limit exceeded"
	ErrQuotaExceeded         sentinelError = "vraxter: QuotaFS storage quota exceeded"
	ErrSchemaViolation       sentinelError = "vraxter: JSON schema validation failed"
	ErrExecutionTimeout      sentinelError = "vraxter: execution deadline exceeded"

	// NetworkShield anti-SSRF and DNS pinning errors.
	ErrNetworkDenied        sentinelError = "vraxter: network access denied"
	ErrSSRFBlocked          sentinelError = "vraxter: SSRF destination blocked"
	ErrDNSRebindingDetected sentinelError = "vraxter: DNS rebinding detected"
	ErrRedirectBlocked      sentinelError = "vraxter: HTTP redirect blocked"

	// Cognitive / LLM plane errors.
	ErrCircuitOpen            sentinelError = "vraxter: cognitive circuit breaker open"
	ErrTokenBudgetExceeded    sentinelError = "vraxter: cognitive token budget exceeded"
	ErrCognitiveInvalidOutput sentinelError = "vraxter: cognitive output violated strict schema"

	// Collaborative session and plan-gate errors.
	ErrSessionNotFound     sentinelError = "vraxter: session not found"
	ErrSessionClosed       sentinelError = "vraxter: session is closed"
	ErrSessionExpired      sentinelError = "vraxter: session has expired"
	ErrSessionConflict     sentinelError = "vraxter: session optimistic sequence conflict"
	ErrPlanNotFound        sentinelError = "vraxter: execution plan not found"
	ErrPlanTampered        sentinelError = "vraxter: execution plan hash mismatch"
	ErrPlanAlreadyResolved sentinelError = "vraxter: execution plan already resolved"

	// Kernel lifecycle errors.
	ErrAlreadyRunning sentinelError = "vraxter: kernel already running"
	ErrNotRunning     sentinelError = "vraxter: kernel not running"
	ErrShuttingDown   sentinelError = "vraxter: kernel shutting down"

	// P0 reliability, governance, backup, and AOT cache errors.
	ErrOperationNotFound      sentinelError = "vraxter: operation not found"
	ErrOperationIndeterminate sentinelError = "vraxter: operation has indeterminate external effect; explicit reconciliation required"
	ErrFourEyesViolation      sentinelError = "vraxter: four-eyes violation: requester cannot approve own action"
	ErrGovernanceDowngrade    sentinelError = "vraxter: governance downgrade rejected by operational profile"
	ErrApprovalContextChanged sentinelError = "vraxter: policy_hash or execution_context_hash changed since approval was requested"
	ErrBackupInconsistent     sentinelError = "vraxter: backup snapshot failed dual-sink consistency verification"
	ErrRestoreInvalidated     sentinelError = "vraxter: approval invalidated by backup restore"
	ErrAOTCacheTampered       sentinelError = "vraxter: WASM AOT cache MAC verification failed"

	// P1 objective, workflow DAG, capability, evaluation, and evidence errors.
	ErrObjectiveNotFound  sentinelError = "vraxter: objective not found"
	ErrWorkflowInvalid    sentinelError = "vraxter: invalid workflow DAG"
	ErrMappingFailed      sentinelError = "vraxter: workflow field mapping failed"
	ErrContractViolation  sentinelError = "vraxter: workflow node input contract violation"
	ErrCapabilityNotFound sentinelError = "vraxter: capability not found"
	ErrBudgetExceeded     sentinelError = "vraxter: objective budget or deadline exceeded"
	ErrEvaluationFailed   sentinelError = "vraxter: objective acceptance criteria not satisfied"
	ErrEvidenceInvalid    sentinelError = "vraxter: evidence bundle signature or integrity invalid"

	// P2 administration, revocation, signed approval, vertical, license, and anchoring errors.
	ErrRevoked                  sentinelError = "vraxter: principal, certificate, or key has been revoked"
	ErrApprovalSignatureInvalid sentinelError = "vraxter: personal Ed25519 approval signature invalid"
	ErrLicenseInvalid           sentinelError = "vraxter: offline license signature or format invalid"
	ErrVerticalIncompatible     sentinelError = "vraxter: vertical package incompatible or contains forbidden secrets"
	ErrAnchorForkDetected       sentinelError = "vraxter: external ledger anchor detected chain fork or truncation"

	// P4 federation, delegation, distributed coordination, enterprise IAM, and OT sidecar errors.
	ErrDelegationInvalid       sentinelError = "vraxter: delegation token signature or structure invalid"
	ErrDelegationEscalation    sentinelError = "vraxter: delegation attempted to escalate permissions beyond parent bounds"
	ErrDelegationDepthExceeded sentinelError = "vraxter: delegation chain exceeded max_delegation_depth"
	ErrLeaseFenced             sentinelError = "vraxter: shared-resource mutation rejected due to stale fencing token"
	ErrIdPUnavailable          sentinelError = "vraxter: external identity provider unavailable (fail-closed)"
	ErrSidecarFailSafe         sentinelError = "vraxter: isolated OT sidecar entered fail-safe state"
)

// KernelError attaches structured operation context to a sentinel error while
// preserving errors.Is matching against the underlying sentinel.
// Callers must never place secret material in Detail.
type KernelError struct {
	Sentinel error
	Op       string
	Detail   string
}

func (e *KernelError) Error() string {
	if e == nil {
		return "<nil>"
	}
	switch {
	case e.Op != "" && e.Detail != "":
		return fmt.Sprintf("%s: %s: %s", e.Op, e.Sentinel.Error(), e.Detail)
	case e.Op != "":
		return fmt.Sprintf("%s: %s", e.Op, e.Sentinel.Error())
	case e.Detail != "":
		return fmt.Sprintf("%s: %s", e.Sentinel.Error(), e.Detail)
	default:
		return e.Sentinel.Error()
	}
}

func (e *KernelError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Sentinel
}

// WrapError wraps a sentinel error with an operation name and sanitized detail.
func WrapError(sentinel error, op, detail string) error {
	if sentinel == nil {
		return nil
	}
	return &KernelError{
		Sentinel: sentinel,
		Op:       op,
		Detail:   detail,
	}
}
