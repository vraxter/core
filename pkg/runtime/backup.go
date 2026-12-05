package runtime

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	// NodeGenerationFilename is persisted OUTSIDE backup snapshots to guarantee
	// monotonic generation advancement across restores (preventing rollback).
	NodeGenerationFilename = "node_generation.state"
	BackupManifestFilename = "backup_manifest.json"
)

// NodeGeneration tracks the external monotonic recovery generation of a host.
type NodeGeneration struct {
	Generation uint64 `json:"generation"`
	InstanceID string `json:"instance_id"`
	UpdatedAt  string `json:"updated_at"`
}

// BackupManifest describes a verified, consistent dual-sink backup snapshot.
type BackupManifest struct {
	Version        int    `json:"version"`
	CreatedAt      string `json:"created_at"`
	TenantID       string `json:"tenant_id"`
	VerticalID     string `json:"vertical_id"`
	KernelVersion  string `json:"kernel_version"`
	NodeGeneration uint64 `json:"node_generation"`
	LastAuditSeq   uint64 `json:"last_audit_seq"`
	LastAuditHash  string `json:"last_audit_hash"`
	SQLiteSHA256   string `json:"sqlite_sha256"`
	JSONLSHA256    string `json:"jsonl_sha256"`
	ConfigSHA256   string `json:"config_sha256,omitempty"`
	Signature      string `json:"signature"`
}

// RestoreReport summarizes a completed restore and mandatory approval invalidation.
type RestoreReport struct {
	PreviousGeneration   uint64 `json:"previous_generation"`
	NewGeneration        uint64 `json:"new_generation"`
	ApprovalsInvalidated int    `json:"approvals_invalidated"`
	PlansInvalidated     int    `json:"plans_invalidated"`
	VerifiedLastSeq      uint64 `json:"verified_last_seq"`
}

// LoadNodeGeneration reads the external node_generation.state file (returns 0 if absent).
func LoadNodeGeneration(homeDir string) (NodeGeneration, error) {
	p := filepath.Join(homeDir, NodeGenerationFilename)
	raw, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return NodeGeneration{}, nil
	}
	if err != nil {
		return NodeGeneration{}, err
	}
	var ng NodeGeneration
	if err := json.Unmarshal(raw, &ng); err != nil {
		return NodeGeneration{}, err
	}
	return ng, nil
}

// SaveNodeGeneration atomically writes the external monotonic node_generation.state.
func SaveNodeGeneration(homeDir string, ng NodeGeneration) error {
	if ng.InstanceID == "" {
		id, _ := uuid.NewV7()
		ng.InstanceID = id.String()
	}
	ng.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.MarshalIndent(ng, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(homeDir, NodeGenerationFilename+".tmp")
	dst := filepath.Join(homeDir, NodeGenerationFilename)
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// CreateConsistentBackup creates a dual-sink consistent backup snapshot of the
// running kernel into outDir while quiescing the AuditLedger for the exact cut,
// verifying VerifyDualSink on the snapshot itself, and signing backup_manifest.json.
func (k *Kernel) CreateConsistentBackup(ctx context.Context, principal kernel.Principal, outDir string, signingKey ed25519.PrivateKey) (BackupManifest, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return BackupManifest{}, err
	}
	if !principal.Role.CanManageConfig() {
		return BackupManifest{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.CreateConsistentBackup", "security_admin role required")
	}
	if len(signingKey) != ed25519.PrivateKeySize {
		return BackupManifest{}, kernel.WrapError(kernel.ErrCryptoFailure, "Kernel.CreateConsistentBackup", "valid Ed25519 signing key required")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return BackupManifest{}, err
	}

	k.cfgMu.RLock()
	cfg := k.cfg
	k.cfgMu.RUnlock()
	homeDir := filepath.Dir(cfg.Security.Crypto.SQLitePath)
	gen, err := LoadNodeGeneration(homeDir)
	if err != nil {
		return BackupManifest{}, err
	}
	if gen.Generation == 0 {
		gen.Generation = 1
		_ = SaveNodeGeneration(homeDir, gen)
	}

	dstDB := filepath.Join(outDir, "state.db")
	dstJSONL := filepath.Join(outDir, "audit.jsonl")
	_ = os.Remove(dstDB)

	var cutSeq uint64
	var cutHash string
	err = k.ledger.Quiesce(ctx, func(lastSeq uint64, lastHash string) error {
		cutSeq = lastSeq
		cutHash = lastHash
		if err := k.db.VacuumInto(ctx, dstDB); err != nil {
			return err
		}
		return copyJSONLUpToSeq(cfg.Security.Crypto.AuditJSONLPath, dstJSONL, lastSeq)
	})
	if err != nil {
		return BackupManifest{}, err
	}

	// Verify dual-sink integrity directly on the captured snapshot BEFORE sealing manifest.
	rep, err := audit.VerifyOffline(ctx, dstDB, dstJSONL, 0, k.AuditPublicKey())
	if err != nil || !rep.Valid || !rep.DualSinkConsistent || rep.LastSeq != cutSeq {
		return BackupManifest{}, kernel.WrapError(
			kernel.ErrBackupInconsistent,
			"Kernel.CreateConsistentBackup",
			fmt.Sprintf("snapshot verification failed (valid=%v dual=%v seq=%d/%d err=%v)", rep.Valid, rep.DualSinkConsistent, rep.LastSeq, cutSeq, err),
		)
	}

	dbHash, err := sha256File(dstDB)
	if err != nil {
		return BackupManifest{}, err
	}
	jsonlHash, err := sha256File(dstJSONL)
	if err != nil {
		return BackupManifest{}, err
	}
	manifest := BackupManifest{
		Version:        1,
		CreatedAt:      k.clock().UTC().Format(time.RFC3339Nano),
		TenantID:       cfg.TenantID,
		VerticalID:     cfg.VerticalID,
		KernelVersion:  k.kernelVersion,
		NodeGeneration: gen.Generation,
		LastAuditSeq:   cutSeq,
		LastAuditHash:  cutHash,
		SQLiteSHA256:   dbHash,
		JSONLSHA256:    jsonlHash,
	}
	sig, err := signBackupManifest(manifest, signingKey)
	if err != nil {
		return BackupManifest{}, err
	}
	manifest.Signature = sig
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BackupManifest{}, err
	}
	if err := os.WriteFile(filepath.Join(outDir, BackupManifestFilename), append(raw, '\n'), 0o600); err != nil {
		return BackupManifest{}, err
	}

	hashes, _ := config.ComputeHashes(cfg, nil)
	_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:             cfg.TenantID,
		VerticalID:           cfg.VerticalID,
		PrincipalID:          principal.ID,
		PrincipalRole:        principal.Role,
		Kind:                 kernel.AuditBackupCreated,
		ConfigHash:           hashes.ConfigHash,
		PolicyHash:           hashes.PolicyHash,
		ExecutionContextHash: hashes.ExecutionContextHash,
		KernelVersion:        k.kernelVersion,
		Summary:              fmt.Sprintf("consistent backup created at seq=%d gen=%d", cutSeq, gen.Generation),
	})
	return manifest, nil
}

func signBackupManifest(m BackupManifest, priv ed25519.PrivateKey) (string, error) {
	m.Signature = ""
	h, err := crypto.CanonicalHashValue(m)
	if err != nil {
		return "", err
	}
	return crypto.SignEd25519Hex(priv, []byte(h))
}

func verifyBackupManifest(m BackupManifest, pub ed25519.PublicKey) error {
	sig := strings.TrimSpace(m.Signature)
	if sig == "" || len(pub) != ed25519.PublicKeySize {
		return kernel.WrapError(kernel.ErrBackupInconsistent, "verifyBackupManifest", "missing signature or invalid public key")
	}
	m.Signature = ""
	h, err := crypto.CanonicalHashValue(m)
	if err != nil {
		return err
	}
	if !crypto.VerifyEd25519Hex(pub, []byte(h), sig) {
		return kernel.WrapError(kernel.ErrBackupInconsistent, "verifyBackupManifest", "backup manifest Ed25519 signature invalid")
	}
	return nil
}

func copyJSONLUpToSeq(src, dst string, maxSeq uint64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e struct {
			Seq uint64 `json:"seq"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return err
		}
		if e.Seq > maxSeq {
			break
		}
		if _, err := out.WriteString(line + "\n"); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return out.Sync()
}

func sha256File(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func copyFileAtomic(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".restore.tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
