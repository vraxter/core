package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// SQLiteSink persists and queries AuditEntry rows in SQLite WAL storage.
type SQLiteSink struct {
	db *storage.DB
}

// NewSQLiteSink wraps an open durable storage.DB.
func NewSQLiteSink(db *storage.DB) (*SQLiteSink, error) {
	if db == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewSQLiteSink", "storage DB is required")
	}
	return &SQLiteSink{db: db}, nil
}

const auditSelectCols = `seq, id, timestamp_ns, prev_hash, entry_hash, signature,
	tenant_id, vertical_id, principal_id, principal_role,
	kind, decision_id, approval_id, action_hash, parent_event_id, correlation_id,
	config_hash, policy_hash, execution_context_hash, kernel_version,
	objective_id, plan_hash, requested_by, approved_by, skill_version, wasm_sha256,
	event_id, source, node_id, originating_client, summary, payload_json`

// InsertTx writes entry inside an active serialized WriteTx.
func (s *SQLiteSink) InsertTx(ctx context.Context, tx *sql.Tx, entry kernel.AuditEntry) error {
	const q = `INSERT INTO audit_entries (` + auditSelectCols + `) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := tx.ExecContext(
		ctx, q,
		entry.Seq, entry.ID, entry.Timestamp.UTC().UnixNano(), entry.PrevHash, entry.EntryHash, entry.Signature,
		entry.TenantID, entry.VerticalID, entry.PrincipalID, string(entry.PrincipalRole),
		string(entry.Kind), entry.DecisionID, entry.ApprovalID, entry.ActionHash, entry.ParentEventID, entry.CorrelationID,
		entry.ConfigHash, entry.PolicyHash, entry.ExecutionContextHash, entry.KernelVersion,
		entry.ObjectiveID, entry.PlanHash, entry.RequestedBy, entry.ApprovedBy, entry.SkillVersion, entry.WASMSHA256,
		entry.EventID, entry.Source, entry.NodeID, entry.OriginatingClient, entry.Summary, string(entry.Payload),
	)
	if err != nil {
		return fmt.Errorf("insert audit entry seq=%d: %w", entry.Seq, err)
	}
	return nil
}

// Query filters forensic audit records strictly by tenant/vertical/kind/correlation/time/seq.
func (s *SQLiteSink) Query(ctx context.Context, filter kernel.AuditFilter) ([]kernel.AuditEntry, error) {
	var clauses []string
	var args []any

	if filter.TenantID != "" {
		clauses = append(clauses, "tenant_id = ?")
		args = append(args, kernel.NormalizeTenantID(filter.TenantID))
	}
	if filter.VerticalID != "" {
		clauses = append(clauses, "vertical_id = ?")
		args = append(args, strings.TrimSpace(filter.VerticalID))
	}
	if filter.Kind != "" {
		clauses = append(clauses, "kind = ?")
		args = append(args, string(filter.Kind))
	}
	if strings.TrimSpace(filter.CorrelationID) != "" {
		clauses = append(clauses, "correlation_id = ?")
		args = append(args, strings.TrimSpace(filter.CorrelationID))
	}
	if filter.Since != nil {
		clauses = append(clauses, "timestamp_ns >= ?")
		args = append(args, filter.Since.UTC().UnixNano())
	}
	if filter.Until != nil {
		clauses = append(clauses, "timestamp_ns <= ?")
		args = append(args, filter.Until.UTC().UnixNano())
	}
	if filter.AfterSeq > 0 {
		clauses = append(clauses, "seq > ?")
		args = append(args, filter.AfterSeq)
	}

	var qb strings.Builder
	qb.WriteString("SELECT " + auditSelectCols + " FROM audit_entries")
	if len(clauses) > 0 {
		qb.WriteString(" WHERE ")
		qb.WriteString(strings.Join(clauses, " AND "))
	}
	qb.WriteString(" ORDER BY seq ASC")
	if filter.Limit > 0 {
		qb.WriteString(" LIMIT ?")
		args = append(args, filter.Limit)
	}

	return queryEntriesFromSQL(ctx, s.db.SQL(), qb.String(), args...)
}

// ReadAll returns every audit entry from SQLite ordered by seq ASC.
func (s *SQLiteSink) ReadAll(ctx context.Context) ([]kernel.AuditEntry, error) {
	return ReadAllFromSQL(ctx, s.db.SQL())
}

// ReadUpToSeq returns every audit entry with seq <= maxSeq ordered by seq ASC
// so live snapshot verification never observes uncommitted/newer writes past maxSeq.
func (s *SQLiteSink) ReadUpToSeq(ctx context.Context, maxSeq uint64) ([]kernel.AuditEntry, error) {
	return queryEntriesFromSQL(ctx, s.db.SQL(), "SELECT "+auditSelectCols+" FROM audit_entries WHERE seq <= ? ORDER BY seq ASC", maxSeq)
}

// MaxSeq returns the highest sequence number currently committed in SQLite.
func (s *SQLiteSink) MaxSeq(ctx context.Context) (uint64, error) {
	var maxSeq sql.NullInt64
	if err := s.db.SQL().QueryRowContext(ctx, `SELECT MAX(seq) FROM audit_entries`).Scan(&maxSeq); err != nil {
		return 0, fmt.Errorf("query max audit seq: %w", err)
	}
	if !maxSeq.Valid || maxSeq.Int64 <= 0 {
		return 0, nil
	}
	return uint64(maxSeq.Int64), nil
}

// ReadBySeq fetches a single audit entry by exact sequence number in O(1) RAM.
func (s *SQLiteSink) ReadBySeq(ctx context.Context, seq uint64) (kernel.AuditEntry, bool, error) {
	entries, err := queryEntriesFromSQL(ctx, s.db.SQL(), "SELECT "+auditSelectCols+" FROM audit_entries WHERE seq = ?", seq)
	if err != nil {
		return kernel.AuditEntry{}, false, err
	}
	if len(entries) == 0 {
		return kernel.AuditEntry{}, false, nil
	}
	return entries[0], true, nil
}

// OpenStreamUpToSeq opens an O(1)-RAM streaming cursor over SQLite audit entries
// with seq <= maxSeq (or all entries if maxSeq == 0) ordered by seq ASC.
func (s *SQLiteSink) OpenStreamUpToSeq(ctx context.Context, maxSeq uint64) (auditEntryIter, error) {
	return OpenStreamFromSQL(ctx, s.db.SQL(), maxSeq)
}

// OpenStreamFromSQL opens a streaming *sql.Rows iterator for any *sql.DB.
func OpenStreamFromSQL(ctx context.Context, sqlDB *sql.DB, maxSeq uint64) (auditEntryIter, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if maxSeq > 0 {
		rows, err = sqlDB.QueryContext(ctx, "SELECT "+auditSelectCols+" FROM audit_entries WHERE seq <= ? ORDER BY seq ASC", maxSeq)
	} else {
		rows, err = sqlDB.QueryContext(ctx, "SELECT "+auditSelectCols+" FROM audit_entries ORDER BY seq ASC")
	}
	if err != nil {
		return nil, fmt.Errorf("query audit_entries stream: %w", err)
	}
	return &sqliteEntryIter{rows: rows}, nil
}

type sqliteEntryIter struct {
	rows *sql.Rows
}

func (it *sqliteEntryIter) Next() (kernel.AuditEntry, bool, error) {
	if !it.rows.Next() {
		if err := it.rows.Err(); err != nil {
			return kernel.AuditEntry{}, false, fmt.Errorf("iterate audit_entries: %w", err)
		}
		return kernel.AuditEntry{}, false, nil
	}
	e, err := scanAuditRow(it.rows)
	if err != nil {
		return kernel.AuditEntry{}, false, err
	}
	return e, true, nil
}

func (it *sqliteEntryIter) Close() error {
	if it == nil || it.rows == nil {
		return nil
	}
	return it.rows.Close()
}

func scanAuditRow(rows *sql.Rows) (kernel.AuditEntry, error) {
	var (
		e           kernel.AuditEntry
		tsNano      int64
		roleStr     string
		kindStr     string
		payloadText string
	)
	err := rows.Scan(
		&e.Seq, &e.ID, &tsNano, &e.PrevHash, &e.EntryHash, &e.Signature,
		&e.TenantID, &e.VerticalID, &e.PrincipalID, &roleStr,
		&kindStr, &e.DecisionID, &e.ApprovalID, &e.ActionHash, &e.ParentEventID, &e.CorrelationID,
		&e.ConfigHash, &e.PolicyHash, &e.ExecutionContextHash, &e.KernelVersion,
		&e.ObjectiveID, &e.PlanHash, &e.RequestedBy, &e.ApprovedBy, &e.SkillVersion, &e.WASMSHA256,
		&e.EventID, &e.Source, &e.NodeID, &e.OriginatingClient, &e.Summary, &payloadText,
	)
	if err != nil {
		return kernel.AuditEntry{}, fmt.Errorf("scan audit entry: %w", err)
	}
	e.Timestamp = time.Unix(0, tsNano).UTC()
	e.PrincipalRole = kernel.Role(roleStr)
	e.Kind = kernel.AuditEventKind(kindStr)
	if payloadText != "" {
		e.Payload = json.RawMessage(payloadText)
	}
	return e, nil
}

// ReadAllFromSQL reads all audit entries from any *sql.DB (including read-only
// offline handles opened by VerifyOffline).
func ReadAllFromSQL(ctx context.Context, sqlDB *sql.DB) ([]kernel.AuditEntry, error) {
	return queryEntriesFromSQL(ctx, sqlDB, "SELECT "+auditSelectCols+" FROM audit_entries ORDER BY seq ASC")
}

func queryEntriesFromSQL(ctx context.Context, sqlDB *sql.DB, q string, args ...any) ([]kernel.AuditEntry, error) {
	rows, err := sqlDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("query audit_entries: %w", err)
	}
	defer rows.Close()

	var entries []kernel.AuditEntry
	for rows.Next() {
		e, err := scanAuditRow(rows)
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate audit_entries: %w", err)
	}
	return entries, nil
}
