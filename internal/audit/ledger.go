package audit

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// Ledger is the single fail-closed forensic AuditLedger instance per kernel
// lifecycle. Every Append is redacted, hash-chained, Ed25519-signed, and
// atomically persisted to SQLite WAL + fsynced JSONL.
type Ledger struct {
	mu            sync.Mutex
	verifyMu      sync.Mutex
	verifyFlights map[ledgerSnapshot]*verifyFlight
	verifySem     chan struct{}
	db            *storage.DB
	sqliteSink    *SQLiteSink
	jsonlSink     *JSONLSink
	signingKey    ed25519.PrivateKey
	publicKey     ed25519.PublicKey
	redactor      *Redactor
	lastSeq       uint64
	lastHash      string
	pendingJSONL  *kernel.AuditEntry
	closed        bool
}

// NewLedger initializes the forensic ledger and runs fail-closed cryptographic
// verification over existing dual-sink records before accepting new writes.
func NewLedger(
	ctx context.Context,
	db *storage.DB,
	jsonlSink *JSONLSink,
	signingKey ed25519.PrivateKey,
	redactor *Redactor,
) (*Ledger, error) {
	if db == nil || jsonlSink == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewLedger", "db and jsonlSink are required")
	}
	if len(signingKey) != ed25519.PrivateKeySize {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "NewLedger", "invalid Ed25519 signing key")
	}
	if redactor == nil {
		redactor = NewRedactor()
	}

	sqliteSink, err := NewSQLiteSink(db)
	if err != nil {
		return nil, err
	}

	privCopy := make(ed25519.PrivateKey, len(signingKey))
	copy(privCopy, signingKey)
	pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubCopy, privCopy.Public().(ed25519.PublicKey))

	// Fail-closed startup integrity verification across both sinks in O(1) RAM.
	sqlMaxSeq, err := sqliteSink.MaxSeq(ctx)
	if err != nil {
		crypto.Zeroize(privCopy)
		return nil, kernel.WrapError(kernel.ErrAuditFailure, "NewLedger", "failed to read sqlite audit tail")
	}
	jsonlCount, jsonlLastSeq, err := scanJSONLTailMeta(jsonlSink.basePath, jsonlSink.maxBackups)
	if err != nil {
		crypto.Zeroize(privCopy)
		return nil, kernel.WrapError(kernel.ErrAuditTampered, "NewLedger", "failed to parse jsonl audit log: "+err.Error())
	}

	// Crash-recovery reconciliation: if a prior crash occurred between SQLite
	// tx.Commit() and JSONL fsync, SQLite's tail sequence is exactly 1 ahead of
	// JSONL's tail sequence (even when JSONL only holds a rotated suffix).
	needReconcile := (sqlMaxSeq == 1 && jsonlCount == 0) ||
		(sqlMaxSeq > 0 && jsonlCount > 0 && sqlMaxSeq == jsonlLastSeq+1)
	if needReconcile {
		if syncErr := reconcileTrailingEntryStream(ctx, sqliteSink, jsonlSink, pubCopy, sqlMaxSeq); syncErr != nil {
			crypto.Zeroize(privCopy)
			return nil, syncErr
		}
	}

	sqlIter, err := sqliteSink.OpenStreamUpToSeq(ctx, 0)
	if err != nil {
		crypto.Zeroize(privCopy)
		return nil, kernel.WrapError(kernel.ErrAuditFailure, "NewLedger", "failed to open sqlite audit stream")
	}
	jsonlIter := openJSONLAllStream(jsonlSink.basePath, jsonlSink.maxBackups)
	report, vErr := verifyDualSinkStreams(ctx, sqlIter, jsonlIter, pubCopy, false)
	_ = sqlIter.Close()
	_ = jsonlIter.Close()
	if vErr != nil {
		crypto.Zeroize(privCopy)
		return nil, kernel.WrapError(kernel.ErrAuditFailure, "NewLedger", "failed to verify audit streams: "+vErr.Error())
	}
	if !report.Valid {
		crypto.Zeroize(privCopy)
		return nil, kernel.WrapError(
			kernel.ErrAuditTampered,
			"NewLedger",
			fmt.Sprintf("existing ledger integrity check failed at seq %d: %s", report.BrokenAtSeq, report.FailureReason),
		)
	}

	lastHash := GenesisHash
	if report.LastHash != "" {
		lastHash = report.LastHash
	}
	if report.LastSeq > 0 {
		jsonlSink.SetLastWrittenSeq(report.LastSeq)
	}

	return &Ledger{
		verifyFlights: make(map[ledgerSnapshot]*verifyFlight),
		verifySem:     make(chan struct{}, maxVerifyConcurrency),
		db:            db,
		sqliteSink:    sqliteSink,
		jsonlSink:     jsonlSink,
		signingKey:    privCopy,
		publicKey:     pubCopy,
		redactor:      redactor,
		lastSeq:       report.LastSeq,
		lastHash:      lastHash,
	}, nil
}

// Append redacts, hash-chains, signs, and durably persists an audit record to
// both SQLite WAL and fsynced JSONL. If either sink fails, SQLite rolls back
// and ErrAuditFailure is returned so callers abort fail-closed.
func (l *Ledger) Append(ctx context.Context, input kernel.AuditEntryInput) (kernel.AuditEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", "audit ledger is closed")
	}
	input.Normalize()
	if err := validateAuditInput(input); err != nil {
		return kernel.AuditEntry{}, err
	}

	// If a prior Append committed SQLite WAL but failed JSONL fsync, flush that
	// exact pending entry before opening a new SQLite tx so JSONL can never skip
	// a sequence number or fall 2+ entries behind SQLite.
	if l.pendingJSONL != nil {
		if flushErr := l.jsonlSink.Append(*l.pendingJSONL); flushErr != nil {
			return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", "pending jsonl flush failed: "+flushErr.Error())
		}
		l.pendingJSONL = nil
	}

	entryID, err := uuid.NewV7()
	if err != nil {
		return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", "failed to generate UUIDv7")
	}

	entry := kernel.AuditEntry{
		Seq:                  l.lastSeq + 1,
		ID:                   entryID.String(),
		Timestamp:            time.Now().UTC(),
		PrevHash:             l.lastHash,
		TenantID:             input.TenantID,
		VerticalID:           input.VerticalID,
		PrincipalID:          input.PrincipalID,
		PrincipalRole:        input.PrincipalRole,
		Kind:                 input.Kind,
		DecisionID:           input.DecisionID,
		ApprovalID:           input.ApprovalID,
		ActionHash:           input.ActionHash,
		ParentEventID:        input.ParentEventID,
		CorrelationID:        input.CorrelationID,
		ConfigHash:           input.ConfigHash,
		PolicyHash:           input.PolicyHash,
		ExecutionContextHash: input.ExecutionContextHash,
		KernelVersion:        input.KernelVersion,
		ObjectiveID:          input.ObjectiveID,
		PlanHash:             input.PlanHash,
		RequestedBy:          input.RequestedBy,
		ApprovedBy:           input.ApprovedBy,
		SkillVersion:         input.SkillVersion,
		WASMSHA256:           input.WASMSHA256,
		EventID:              input.EventID,
		Source:               input.Source,
		NodeID:               input.NodeID,
		OriginatingClient:    input.OriginatingClient,
		Summary:              l.redactor.RedactString(input.Summary),
		Payload:              l.redactor.RedactJSON(input.Payload),
	}

	entryHash, err := ComputeEntryHash(entry)
	if err != nil {
		return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", "compute entry hash failed")
	}
	entry.EntryHash = entryHash

	sigHex, err := crypto.SignEd25519Hex(l.signingKey, []byte(entry.EntryHash))
	if err != nil {
		return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", "Ed25519 signing failed")
	}
	entry.Signature = sigHex

	// Enforce JSONL line-size ceiling symmetrically BEFORE committing to SQLite
	// so an oversized record can never brick subsequent Verify/NewLedger startups.
	encodedLine, encErr := json.Marshal(entry)
	if encErr != nil || len(encodedLine)+1 > maxJSONLLineBytes {
		return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", fmt.Sprintf("audit entry exceeds %d-byte JSONL ceiling", maxJSONLLineBytes))
	}

	// Durable dual-sink write: commit SQLite WAL first inside serialized
	// BEGIN IMMEDIATE, then append+fsync JSONL. If JSONL fails after SQLite
	// commit, update the in-memory chain tip and fail closed with ErrAuditFailure;
	// on restart NewLedger reconciles the single validated trailing entry from SQLite.
	err = l.db.WriteTx(ctx, func(tx *sql.Tx) error {
		return l.sqliteSink.InsertTx(ctx, tx, entry)
	})
	if err != nil {
		return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", err.Error())
	}
	l.lastSeq = entry.Seq
	l.lastHash = entry.EntryHash

	if err := l.jsonlSink.Append(entry); err != nil {
		pending := entry
		l.pendingJSONL = &pending
		return kernel.AuditEntry{}, kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Append", err.Error())
	}
	return entry, nil
}

// Query retrieves filtered forensic entries from SQLite WAL storage.
func (l *Ledger) Query(ctx context.Context, filter kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	return l.sqliteSink.Query(ctx, filter)
}

// Verify performs full dual-sink cryptographic verification against a coherent
// committed snapshot without holding Ledger.mu across disk I/O or Ed25519 work.
func (l *Ledger) Verify(ctx context.Context) (kernel.VerificationReport, error) {
	return l.verifyNonBlocking(ctx)
}

// PublicKey returns a copy of the Ed25519 verification key for this ledger.
func (l *Ledger) PublicKey() ed25519.PublicKey {
	cp := make(ed25519.PublicKey, len(l.publicKey))
	copy(cp, l.publicKey)
	return cp
}

// Close marks the ledger closed, zeroizes the signing key, and flushes JSONL.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true
	crypto.Zeroize(l.signingKey)
	return l.jsonlSink.Close()
}

func reconcileTrailingEntryStream(
	ctx context.Context,
	sqliteSink *SQLiteSink,
	jsonlSink *JSONLSink,
	pubKey ed25519.PublicKey,
	tailSeq uint64,
) error {
	sqlIter, err := sqliteSink.OpenStreamUpToSeq(ctx, 0)
	if err != nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "NewLedger", "failed opening sqlite stream for reconciliation")
	}
	jsonlIter := openJSONLAllStream(jsonlSink.basePath, jsonlSink.maxBackups)
	rep, vErr := verifyDualSinkStreams(ctx, sqlIter, jsonlIter, pubKey, true)
	_ = sqlIter.Close()
	_ = jsonlIter.Close()
	if vErr != nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "NewLedger", "stream reconciliation check failed: "+vErr.Error())
	}
	if !rep.Valid {
		return kernel.WrapError(
			kernel.ErrAuditTampered,
			"NewLedger",
			fmt.Sprintf("dual-sink reconciliation check failed at seq %d: %s", rep.BrokenAtSeq, rep.FailureReason),
		)
	}
	tailEntry, ok, err := sqliteSink.ReadBySeq(ctx, tailSeq)
	if err != nil || !ok {
		return kernel.WrapError(kernel.ErrAuditFailure, "NewLedger", "failed reading trailing sqlite entry for reconciliation")
	}
	if err := jsonlSink.Append(tailEntry); err != nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "NewLedger", "failed reconciling trailing entry to jsonl: "+err.Error())
	}
	return nil
}

func validateAuditInput(in kernel.AuditEntryInput) error {
	if err := kernel.ValidateTenantID(in.TenantID); err != nil {
		return err
	}
	if err := kernel.ValidateVerticalID(in.VerticalID); err != nil {
		return err
	}
	if in.Kind == "" || in.Summary == "" {
		return kernel.WrapError(kernel.ErrInvalidInput, "Ledger.Append", "audit kind and summary are required")
	}
	return nil
}
