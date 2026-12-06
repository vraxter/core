package runtime

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/vraxter/core/internal/anchor"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/license"
	"github.com/vraxter/core/internal/observability"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/verticalpkg"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// AnchorSink re-exports the external WORM/append-only anchor sink interface.
type AnchorSink = anchor.Sink

// LocalWORMSink re-exports the append-only WORM anchor verifier.
type LocalWORMSink = anchor.LocalWORMSink

// NewLocalWORMSink creates an Ed25519-signed append-only WORM anchor sink.
func NewLocalWORMSink(anchorPriv ed25519.PrivateKey) (*LocalWORMSink, error) {
	return anchor.NewLocalWORMSink(anchorPriv)
}

// VerifyAnchorReceipt verifies a signed WORM AnchorReceipt offline.
func VerifyAnchorReceipt(r kernel.AnchorReceipt, trustedPubKeys []ed25519.PublicKey) error {
	return anchor.VerifyAnchorReceipt(r, trustedPubKeys)
}

// AnchorLedgerHead sends the current AuditLedger head (node_id, node_generation,
// seq, entry_hash, prev_anchor_hash) to sink, persists the confirmation receipt,
// detects forks/truncations fail-closed, and upgrades EvidenceBundle assurance.
func (k *Kernel) AnchorLedgerHead(ctx context.Context, principal kernel.Principal, sink AnchorSink) (kernel.AnchorReceipt, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.AnchorReceipt{}, err
	}
	if !principal.Role.CanManageCrypto() {
		return kernel.AnchorReceipt{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.AnchorLedgerHead", "crypto_admin or security_admin role required")
	}
	if sink == nil {
		return kernel.AnchorReceipt{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.AnchorLedgerHead", "anchor sink is required")
	}
	_, seq, headHash := k.ledger.HeadStatus()
	homeDir := filepath.Dir(k.Config().Security.Crypto.SQLitePath)
	ng, _ := LoadNodeGeneration(homeDir)
	if ng.Generation == 0 {
		ng.Generation = 1
	}
	if ng.InstanceID == "" {
		ng.InstanceID = k.Config().TenantID + "/" + k.Config().VerticalID
	}

	k.cfgMu.RLock()
	prevAnchor := k.lastAnchorHash
	k.cfgMu.RUnlock()

	payload := kernel.AnchorPayload{
		NodeID:         ng.InstanceID,
		NodeGeneration: ng.Generation,
		Seq:            seq,
		EntryHash:      headHash,
		PrevAnchorHash: prevAnchor,
		Timestamp:      k.clock().UTC(),
	}
	receipt, err := sink.Anchor(payload)
	if err != nil {
		if k.metrics != nil {
			_ = k.metrics.IncCounter("vraxter_anchors_total", map[string]string{"result": "fork_or_error"}, 1)
		}
		if errors.Is(err, kernel.ErrAnchorForkDetected) {
			recJSON, _ := json.Marshal(receipt)
			_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
				TenantID:      principal.TenantID,
				VerticalID:    principal.VerticalID,
				PrincipalID:   principal.ID,
				PrincipalRole: principal.Role,
				Kind:          kernel.AuditAnchorForkDetected,
				KernelVersion: k.kernelVersion,
				Summary:       "external WORM anchor detected ledger fork/truncation: " + receipt.ForkDetail,
				Payload:       recJSON,
			})
		}
		return receipt, err
	}

	receiptJSON, _ := json.Marshal(receipt)
	_ = k.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `
INSERT OR REPLACE INTO ledger_anchors (seq, entry_hash, prev_anchor_hash, receipt_json, anchored_at)
VALUES (?, ?, ?, ?, ?)`,
			seq, headHash, prevAnchor, string(receiptJSON), receipt.AnchoredAt.UTC().Format(time.RFC3339Nano),
		)
		return e
	})

	if k.metrics != nil {
		_ = k.metrics.IncCounter("vraxter_anchors_total", map[string]string{"result": "ok"}, 1)
	}
	entry, _ := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      principal.TenantID,
		VerticalID:    principal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditLedgerAnchored,
		KernelVersion: k.kernelVersion,
		Summary:       fmt.Sprintf("ledger seq %d anchored externally (anchor=%s)", seq, receipt.AnchorID),
		Payload:       receiptJSON,
	})
	headAfter := seq
	if entry.Seq > headAfter {
		headAfter = entry.Seq
	}
	k.cfgMu.Lock()
	k.anchoredSeq = seq
	k.anchoredHeadSeq = headAfter
	k.lastAnchorHash = anchor.ReceiptHash(receipt)
	k.cfgMu.Unlock()
	return receipt, nil
}

// ExportAnchoredEvidenceBundle exports a signed EvidenceBundle whose
// assurance_level accurately reflects whether its ledger sequence has been
// confirmed by an external WORM anchor receipt, canonically re-signing the
// upgraded bundle with the node's Ed25519 audit signing key.
func (k *Kernel) ExportAnchoredEvidenceBundle(ctx context.Context, principal kernel.Principal, objectiveID string) (kernel.EvidenceBundle, error) {
	ev, err := k.ExportEvidenceBundle(ctx, principal, objectiveID)
	if err != nil {
		return kernel.EvidenceBundle{}, err
	}
	k.cfgMu.RLock()
	anchSeq := k.anchoredSeq
	anchHead := k.anchoredHeadSeq
	k.cfgMu.RUnlock()
	if anchHead < anchSeq {
		anchHead = anchSeq
	}
	if anchSeq > 0 && ev.AuditSeqFrom <= anchSeq && ev.AuditSeqTo <= anchHead {
		ev.AssuranceLevel = kernel.AssuranceExternallyAnchored
		ev.AssuranceNote = fmt.Sprintf("AuditLedger head seq %d confirmed by external WORM anchor (seq %d); local truncation or fork is externally detectable.", ev.AuditSeqTo, anchSeq)
		if len(k.auditSignKey) == ed25519.PrivateKeySize {
			unsigned := ev
			unsigned.Signature = ""
			if canon, mErr := crypto.CanonicalMarshal(unsigned); mErr == nil {
				if sigHex, sErr := crypto.SignEd25519Hex(k.auditSignKey, canon); sErr == nil {
					ev.Signature = sigHex
				}
			}
		}
	}
	return ev, nil
}

// PackVerticalPackage validates secret-freedom and signs a `.vxvert` manifest.
func PackVerticalPackage(manifest kernel.VerticalPackageManifest, priv ed25519.PrivateKey) ([]byte, error) {
	return verticalpkg.PackAndSign(manifest, priv)
}

// VerifyVerticalPackage verifies signature, secret-freedom, core semver range,
// and semantic capability compatibility of a `.vxvert` package.
func VerifyVerticalPackage(raw []byte, trustedPubKeys []ed25519.PublicKey, coreVersion string, availableCaps []kernel.CapabilityMetadata) (kernel.VerticalPackageManifest, error) {
	return verticalpkg.VerifyAndCheckCompatibility(raw, trustedPubKeys, coreVersion, availableCaps)
}

// InstallVerticalPackage verifies a signed `.vxvert` against the kernel's
// current capabilities, registers its deterministic workflows, and audits it.
func (k *Kernel) InstallVerticalPackage(ctx context.Context, principal kernel.Principal, raw []byte, trustedPubKeys []ed25519.PublicKey) (kernel.VerticalPackageManifest, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	if !principal.Role.CanManagePolicy() && !principal.Role.CanManageCrypto() {
		return kernel.VerticalPackageManifest{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.InstallVerticalPackage", "policy_admin, crypto_admin, or security_admin role required")
	}
	caps, err := k.ListCapabilities(ctx, principal.TenantID, principal.VerticalID)
	if err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	manifest, err := verticalpkg.VerifyAndCheckCompatibility(raw, trustedPubKeys, k.kernelVersion, caps)
	if err != nil {
		return kernel.VerticalPackageManifest{}, err
	}
	for i, wf := range manifest.Workflows {
		name := fmt.Sprintf("%s:workflow_%d", manifest.Name, i+1)
		if err := k.RegisterWorkflowTemplate(name, wf); err != nil {
			return kernel.VerticalPackageManifest{}, err
		}
	}
	_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      principal.TenantID,
		VerticalID:    principal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditVerticalInstalled,
		KernelVersion: k.kernelVersion,
		Summary:       fmt.Sprintf("installed vertical package %s@%s (%d workflows)", manifest.Name, manifest.Version, len(manifest.Workflows)),
	})
	return manifest, nil
}

// SignOfflineLicense signs a commercial offline license with Ed25519.
func SignOfflineLicense(payload kernel.LicensePayload, priv ed25519.PrivateKey) (kernel.LicenseFile, error) {
	return license.SignLicense(payload, priv)
}

// VerifyOfflineLicense verifies a signed offline license without network access.
func VerifyOfflineLicense(lf kernel.LicenseFile, trustedPubKeys []ed25519.PublicKey, observedNow, highWaterMark time.Time) (kernel.LicenseStatus, time.Time, error) {
	return license.VerifyOffline(lf, trustedPubKeys, observedNow, highWaterMark)
}

// CheckOfflineLicense evaluates a signed offline license against this node's
// persisted temporal high-water mark (non-destructive, auditing clock anomalies).
func (k *Kernel) CheckOfflineLicense(ctx context.Context, principal kernel.Principal, lf kernel.LicenseFile, trustedPubKeys []ed25519.PublicKey) (kernel.LicenseStatus, error) {
	principal.Normalize()
	scopeKey := principal.TenantID + "/" + principal.VerticalID
	var hwmUnix int64
	_ = k.db.SQL().QueryRowContext(ctx, `SELECT high_water_unix FROM clock_watermarks WHERE scope_key = ?`, scopeKey).Scan(&hwmUnix)
	var hwm time.Time
	if hwmUnix > 0 {
		hwm = time.Unix(hwmUnix, 0).UTC()
	}

	st, nextHWM, err := license.VerifyOffline(lf, trustedPubKeys, k.clock().UTC(), hwm)
	if err != nil {
		return kernel.LicenseStatus{}, err
	}
	if !nextHWM.IsZero() && nextHWM.Unix() > hwmUnix {
		_ = k.db.WriteTx(ctx, func(tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx, `
INSERT INTO clock_watermarks (scope_key, high_water_unix, updated_at) VALUES (?, ?, ?)
ON CONFLICT(scope_key) DO UPDATE SET high_water_unix = excluded.high_water_unix, updated_at = excluded.updated_at`,
				scopeKey, nextHWM.Unix(), k.clock().UTC().Format(time.RFC3339Nano),
			)
			return e
		})
	}
	kind := kernel.AuditLicenseChecked
	if st.ClockLevel == kernel.ClockAnomalyGrace || st.ClockLevel == kernel.ClockMinorAdjustment {
		kind = kernel.AuditClockAnomaly
	}
	stJSON, _ := json.Marshal(st)
	_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      principal.TenantID,
		VerticalID:    principal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kind,
		KernelVersion: k.kernelVersion,
		Summary:       st.Summary,
		Payload:       stJSON,
	})
	return st, nil
}

// NewObservabilityHandler exposes strictly minimal /healthz and /readyz (zero
// internal detail leak) plus low-cardinality Prometheus /metrics.
func (k *Kernel) NewObservabilityHandler() http.Handler {
	return observability.NewHTTPHandler(
		func() bool { return true },
		func() bool {
			h := k.Health(context.Background())
			if k.metrics != nil {
				_ = k.metrics.SetGauge("vraxter_audit_entries_total", nil, float64(h.AuditEntries))
			}
			return h.Running && h.AuditValid
		},
		k.metrics,
	)
}

// SignApprovalObject signs a P2.2 canonical approval transaction with an
// approver's personal Ed25519 key (domain_separator = "vraxter.approval.v1").
func SignApprovalObject(priv ed25519.PrivateKey, obj kernel.SignedApprovalObject) (kernel.SignedApprovalObject, error) {
	return policy.SignApprovalObject(priv, obj)
}

// VerifySignedApproval verifies a P2.2 personal Ed25519 SignedApprovalObject.
func VerifySignedApproval(obj kernel.SignedApprovalObject, ticket kernel.ApprovalTicket, approver kernel.Principal, pub ed25519.PublicKey, now time.Time) error {
	return policy.VerifySignedApproval(obj, ticket, approver, pub, now)
}

func (k *Kernel) verifyProposalTrustAndRevocation(ctx context.Context, principal kernel.Principal, prop kernel.ConfigProposal, curCfg config.VerticalConfig) error {
	if len(curCfg.Security.TrustedConfigPubKeys) > 0 {
		pinned := false
		for _, hexKey := range curCfg.Security.TrustedConfigPubKeys {
			if strings.EqualFold(strings.TrimSpace(hexKey), strings.TrimSpace(prop.OfflineSignerPubKey)) {
				pinned = true
				break
			}
		}
		if !pinned {
			return kernel.WrapError(kernel.ErrConfigSignatureInvalid, "Kernel.ApplySignedConfigProposal", "proposal signer key is not in daemon trusted_config_pub_keys")
		}
	}
	revoked, revErr := k.IsRevoked(ctx, principal.TenantID, principal.VerticalID, kernel.RevocationPublicKey, prop.OfflineSignerPubKey)
	if revErr != nil {
		return kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ApplySignedConfigProposal", "fail-closed revocation lookup error: "+revErr.Error())
	}
	if revoked {
		return kernel.WrapError(kernel.ErrRevoked, "Kernel.ApplySignedConfigProposal", "config_admin signing key has been revoked")
	}
	return nil
}
