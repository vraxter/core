package runtime

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// RestoreConsistentBackup verifies a signed backup snapshot offline, copies
// state.db and audit.jsonl into targetHome, advances the external monotonic
// node_generation.state to max(host_gen, backup_gen)+1, actively invalidates all
// pending HITL approvals and pending_confirmation plans inside the restored DB,
// and appends AUDIT_BACKUP_RESTORED before the daemon starts.
func RestoreConsistentBackup(
	ctx context.Context,
	backupDir, targetHome string,
	masterKey []byte,
	auditPriv ed25519.PrivateKey,
	manifestPub ed25519.PublicKey,
) (RestoreReport, error) {
	rawMan, err := os.ReadFile(filepath.Join(backupDir, BackupManifestFilename))
	if err != nil {
		return RestoreReport{}, err
	}
	var man BackupManifest
	if err := json.Unmarshal(rawMan, &man); err != nil {
		return RestoreReport{}, err
	}
	if err := verifyBackupManifest(man, manifestPub); err != nil {
		return RestoreReport{}, err
	}
	srcDB := filepath.Join(backupDir, "state.db")
	srcJSONL := filepath.Join(backupDir, "audit.jsonl")
	if h, err := sha256File(srcDB); err != nil || h != man.SQLiteSHA256 {
		return RestoreReport{}, kernel.WrapError(kernel.ErrBackupInconsistent, "RestoreConsistentBackup", "state.db SHA-256 mismatch")
	}
	if h, err := sha256File(srcJSONL); err != nil || h != man.JSONLSHA256 {
		return RestoreReport{}, kernel.WrapError(kernel.ErrBackupInconsistent, "RestoreConsistentBackup", "audit.jsonl SHA-256 mismatch")
	}
	auditPub := auditPriv.Public().(ed25519.PublicKey)
	rep, err := audit.VerifyOffline(ctx, srcDB, srcJSONL, 0, auditPub)
	if err != nil || !rep.Valid || !rep.DualSinkConsistent {
		return RestoreReport{}, kernel.WrapError(kernel.ErrBackupInconsistent, "RestoreConsistentBackup", "backup dual-sink verification failed")
	}
	if err := os.MkdirAll(targetHome, 0o700); err != nil {
		return RestoreReport{}, err
	}

	hostGen, err := LoadNodeGeneration(targetHome)
	if err != nil {
		return RestoreReport{}, err
	}
	nextGen := hostGen.Generation
	if man.NodeGeneration > nextGen {
		nextGen = man.NodeGeneration
	}
	nextGen++

	dstDB := filepath.Join(targetHome, "state.db")
	dstJSONL := filepath.Join(targetHome, "audit.jsonl")
	for _, stale := range []string{dstDB + "-wal", dstDB + "-shm"} {
		_ = os.Remove(stale)
	}
	if err := copyFileAtomic(srcDB, dstDB); err != nil {
		return RestoreReport{}, err
	}
	if err := copyFileAtomic(srcJSONL, dstJSONL); err != nil {
		return RestoreReport{}, err
	}

	db, err := storage.Open(ctx, dstDB)
	if err != nil {
		return RestoreReport{}, err
	}
	defer func() { _ = db.Close() }()
	if err := db.QuickCheck(ctx); err != nil {
		return RestoreReport{}, err
	}
	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		return RestoreReport{}, err
	}
	kr, err := crypto.NewKeyRing(masterKey, salt)
	if err != nil {
		return RestoreReport{}, err
	}
	defer kr.Close()
	aead, err := kr.DBFieldAEAD()
	if err != nil {
		return RestoreReport{}, err
	}
	fc, err := storage.NewFieldCipher(aead, 1)
	if err != nil {
		return RestoreReport{}, err
	}
	inv, err := storage.InvalidatePendingApprovalsAndPlans(ctx, db, fc, "invalidated_by_restore_gen_"+strconv.FormatUint(nextGen, 10), time.Now().UTC())
	if err != nil {
		return RestoreReport{}, err
	}
	jsonlSink, err := audit.OpenJSONLSink(dstJSONL, 10<<20, 5)
	if err != nil {
		return RestoreReport{}, err
	}
	defer func() { _ = jsonlSink.Close() }()
	ledger, err := audit.NewLedger(ctx, db, jsonlSink, auditPriv, audit.NewRedactor())
	if err != nil {
		return RestoreReport{}, err
	}
	defer func() { _ = ledger.Close() }()
	payload, _ := json.Marshal(map[string]any{
		"prev_generation":       hostGen.Generation,
		"backup_generation":     man.NodeGeneration,
		"new_generation":        nextGen,
		"approvals_invalidated": inv.ApprovalsInvalidated,
		"plans_invalidated":     inv.PlansInvalidated,
	})
	if _, err := ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      man.TenantID,
		VerticalID:    man.VerticalID,
		PrincipalID:   "system:restore",
		PrincipalRole: kernel.RoleSecurityAdmin,
		Kind:          kernel.AuditBackupRestored,
		KernelVersion: DefaultKernelVersion,
		Summary:       fmt.Sprintf("backup restored (gen %d->%d); invalidated %d approval(s) and %d plan(s)", hostGen.Generation, nextGen, inv.ApprovalsInvalidated, inv.PlansInvalidated),
		Payload:       payload,
	}); err != nil {
		return RestoreReport{}, err
	}
	if err := SaveNodeGeneration(targetHome, NodeGeneration{Generation: nextGen, InstanceID: hostGen.InstanceID}); err != nil {
		return RestoreReport{}, err
	}
	return RestoreReport{
		PreviousGeneration:   hostGen.Generation,
		NewGeneration:        nextGen,
		ApprovalsInvalidated: inv.ApprovalsInvalidated,
		PlansInvalidated:     inv.PlansInvalidated,
		VerifiedLastSeq:      rep.LastSeq,
	}, nil
}
