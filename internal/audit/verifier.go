package audit

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// GenesisHash is the fixed 64-zero-hex prev_hash anchor for sequence 1.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

type hashableAuditEntry struct {
	Seq                  uint64                `json:"seq"`
	ID                   string                `json:"id"`
	TimestampNS          int64                 `json:"timestamp_ns"`
	PrevHash             string                `json:"prev_hash"`
	TenantID             string                `json:"tenant_id"`
	VerticalID           string                `json:"vertical_id"`
	PrincipalID          string                `json:"principal_id"`
	PrincipalRole        kernel.Role           `json:"principal_role"`
	Kind                 kernel.AuditEventKind `json:"kind"`
	DecisionID           string                `json:"decision_id"`
	ApprovalID           string                `json:"approval_id"`
	ActionHash           string                `json:"action_hash"`
	ParentEventID        string                `json:"parent_event_id,omitempty"`
	CorrelationID        string                `json:"correlation_id,omitempty"`
	ConfigHash           string                `json:"config_hash,omitempty"`
	PolicyHash           string                `json:"policy_hash,omitempty"`
	ExecutionContextHash string                `json:"execution_context_hash,omitempty"`
	KernelVersion        string                `json:"kernel_version,omitempty"`
	ObjectiveID          string                `json:"objective_id,omitempty"`
	PlanHash             string                `json:"plan_hash,omitempty"`
	RequestedBy          string                `json:"requested_by,omitempty"`
	ApprovedBy           string                `json:"approved_by,omitempty"`
	SkillVersion         string                `json:"skill_version,omitempty"`
	WASMSHA256           string                `json:"wasm_sha256,omitempty"`
	Summary              string                `json:"summary"`
	Payload              json.RawMessage       `json:"payload,omitempty"`
}

// ComputeEntryHash computes the deterministic RFC 8785 (JCS) SHA-256 hash over
// all forensic fields of an AuditEntry, binding prev_hash + payload + metadata.
func ComputeEntryHash(e kernel.AuditEntry) (string, error) {
	payload := hashableAuditEntry{
		Seq:                  e.Seq,
		ID:                   e.ID,
		TimestampNS:          e.Timestamp.UTC().UnixNano(),
		PrevHash:             e.PrevHash,
		TenantID:             e.TenantID,
		VerticalID:           e.VerticalID,
		PrincipalID:          e.PrincipalID,
		PrincipalRole:        e.PrincipalRole,
		Kind:                 e.Kind,
		DecisionID:           e.DecisionID,
		ApprovalID:           e.ApprovalID,
		ActionHash:           e.ActionHash,
		ParentEventID:        e.ParentEventID,
		CorrelationID:        e.CorrelationID,
		ConfigHash:           e.ConfigHash,
		PolicyHash:           e.PolicyHash,
		ExecutionContextHash: e.ExecutionContextHash,
		KernelVersion:        e.KernelVersion,
		ObjectiveID:          e.ObjectiveID,
		PlanHash:             e.PlanHash,
		RequestedBy:          e.RequestedBy,
		ApprovedBy:           e.ApprovedBy,
		SkillVersion:         e.SkillVersion,
		WASMSHA256:           e.WASMSHA256,
		Summary:              e.Summary,
		Payload:              e.Payload,
	}
	return crypto.CanonicalHashValue(payload)
}

// VerifyChain validates sequential continuity, prev_hash chaining, canonical
// SHA-256 integrity, and Ed25519 signatures for a slice of AuditEntry records.
func VerifyChain(
	entries []kernel.AuditEntry,
	pubKey ed25519.PublicKey,
	expectedStartSeq uint64,
	initialPrevHash string,
) kernel.VerificationReport {
	if len(pubKey) != ed25519.PublicKeySize {
		return kernel.VerificationReport{
			Valid:         false,
			FailureReason: "invalid Ed25519 public key length",
		}
	}
	if len(entries) == 0 {
		return kernel.VerificationReport{
			Valid:              true,
			LastHash:           initialPrevHash,
			DualSinkConsistent: true,
		}
	}

	expectedSeq := expectedStartSeq
	expectedPrev := initialPrevHash
	report := kernel.VerificationReport{
		Valid:    true,
		FirstSeq: entries[0].Seq,
	}

	for _, e := range entries {
		if e.Seq != expectedSeq {
			report.Valid = false
			report.BrokenAtSeq = expectedSeq
			report.FailureReason = fmt.Sprintf("sequence gap or reorder: expected seq %d, found %d", expectedSeq, e.Seq)
			return report
		}
		if e.PrevHash != expectedPrev {
			report.Valid = false
			report.BrokenAtSeq = e.Seq
			report.FailureReason = fmt.Sprintf("broken prev_hash link at seq %d", e.Seq)
			return report
		}
		computedHash, err := ComputeEntryHash(e)
		if err != nil {
			report.Valid = false
			report.BrokenAtSeq = e.Seq
			report.FailureReason = fmt.Sprintf("canonical hash computation failed at seq %d: %v", e.Seq, err)
			return report
		}
		if !crypto.ConstantTimeEqual([]byte(computedHash), []byte(e.EntryHash)) {
			report.Valid = false
			report.BrokenAtSeq = e.Seq
			report.FailureReason = fmt.Sprintf("entry_hash tamper mismatch at seq %d", e.Seq)
			return report
		}
		if !crypto.VerifyEd25519Hex(pubKey, []byte(e.EntryHash), e.Signature) {
			report.Valid = false
			report.BrokenAtSeq = e.Seq
			report.FailureReason = fmt.Sprintf("invalid Ed25519 signature at seq %d", e.Seq)
			return report
		}

		report.EntriesChecked++
		report.LastSeq = e.Seq
		report.LastHash = e.EntryHash
		expectedSeq++
		expectedPrev = e.EntryHash
	}
	return report
}

// VerifyDualSink verifies both the SQLite WAL chain and the rotating JSONL
// chain cryptographically and confirms exact tail/overlap parity between sinks.
func VerifyDualSink(
	sqliteEntries []kernel.AuditEntry,
	jsonlEntries []kernel.AuditEntry,
	pubKey ed25519.PublicKey,
) kernel.VerificationReport {
	sqlReport := VerifyChain(sqliteEntries, pubKey, 1, GenesisHash)
	if !sqlReport.Valid {
		sqlReport.DualSinkConsistent = false
		sqlReport.FailureReason = "sqlite sink: " + sqlReport.FailureReason
		return sqlReport
	}

	if len(sqliteEntries) == 0 && len(jsonlEntries) == 0 {
		sqlReport.DualSinkConsistent = true
		return sqlReport
	}
	if len(sqliteEntries) == 0 || len(jsonlEntries) == 0 {
		return kernel.VerificationReport{
			Valid:              false,
			EntriesChecked:     sqlReport.EntriesChecked,
			FirstSeq:           sqlReport.FirstSeq,
			LastSeq:            sqlReport.LastSeq,
			LastHash:           sqlReport.LastHash,
			BrokenAtSeq:        1,
			FailureReason:      "dual-sink mismatch: one audit sink is empty while the other has records",
			DualSinkConsistent: false,
		}
	}
	if len(jsonlEntries) > len(sqliteEntries) {
		return kernel.VerificationReport{
			Valid:              false,
			EntriesChecked:     sqlReport.EntriesChecked,
			FirstSeq:           sqlReport.FirstSeq,
			LastSeq:            sqlReport.LastSeq,
			LastHash:           sqlReport.LastHash,
			BrokenAtSeq:        sqliteEntries[len(sqliteEntries)-1].Seq + 1,
			FailureReason:      "dual-sink mismatch: JSONL contains more entries than SQLite",
			DualSinkConsistent: false,
		}
	}

	// JSONL may contain a rotated suffix of SQLite entries, anchored to SQLite's preceding hash.
	offset := len(sqliteEntries) - len(jsonlEntries)
	startSeq := uint64(offset + 1)
	anchorHash := GenesisHash
	if offset > 0 {
		anchorHash = sqliteEntries[offset-1].EntryHash
	}
	jsonlReport := VerifyChain(jsonlEntries, pubKey, startSeq, anchorHash)
	if !jsonlReport.Valid {
		jsonlReport.DualSinkConsistent = false
		jsonlReport.FailureReason = "jsonl sink: " + jsonlReport.FailureReason
		return jsonlReport
	}

	for i := range jsonlEntries {
		se := sqliteEntries[offset+i]
		je := jsonlEntries[i]
		if se.Seq != je.Seq ||
			!crypto.ConstantTimeEqual([]byte(se.EntryHash), []byte(je.EntryHash)) ||
			!crypto.ConstantTimeEqual([]byte(se.Signature), []byte(je.Signature)) {
			return kernel.VerificationReport{
				Valid:              false,
				EntriesChecked:     sqlReport.EntriesChecked,
				FirstSeq:           sqlReport.FirstSeq,
				LastSeq:            sqlReport.LastSeq,
				LastHash:           sqlReport.LastHash,
				BrokenAtSeq:        se.Seq,
				FailureReason:      fmt.Sprintf("dual-sink divergence between SQLite and JSONL at seq %d", se.Seq),
				DualSinkConsistent: false,
			}
		}
	}

	sqlReport.DualSinkConsistent = true
	return sqlReport
}

// VerifyOffline opens SQLite in strict read-only mode and reads all rotated
// JSONL files to verify the forensic chain using only the Ed25519 public key.
func VerifyOffline(
	ctx context.Context,
	sqlitePath, jsonlPath string,
	maxBackups int,
	pubKey ed25519.PublicKey,
) (kernel.VerificationReport, error) {
	sqlDB, err := storage.OpenReadOnly(ctx, sqlitePath)
	if err != nil {
		return kernel.VerificationReport{}, err
	}
	defer sqlDB.Close()

	sqliteEntries, err := ReadAllFromSQL(ctx, sqlDB)
	if err != nil {
		return kernel.VerificationReport{}, err
	}
	jsonlEntries, err := ReadAllJSONL(jsonlPath, maxBackups)
	if err != nil {
		return kernel.VerificationReport{
			Valid:              false,
			FailureReason:      "jsonl sink read failed: " + err.Error(),
			DualSinkConsistent: false,
		}, nil
	}
	return VerifyDualSink(sqliteEntries, jsonlEntries, pubKey), nil
}
