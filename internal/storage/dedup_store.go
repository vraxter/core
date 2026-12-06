package storage

import (
	"context"
	"database/sql"
	"time"
)

// EventDedupStore persists OODA Event.ID deduplication leases in SQLite WAL
// with atomic Reserve -> Release semantics so concurrent duplicates never both
// execute, dedup survives restarts, and backpressure-rejected events release
// their key for safe retry.
type EventDedupStore struct {
	db *DB
}

// NewEventDedupStore constructs a persistent SQLite EventDedupStore.
func NewEventDedupStore(db *DB) *EventDedupStore {
	return &EventDedupStore{db: db}
}

// Reserve atomically claims dedupKey until expiresAt inside BEGIN IMMEDIATE.
// Returns duplicate=true if an unexpired lease already exists.
func (s *EventDedupStore) Reserve(ctx context.Context, dedupKey string, now, expiresAt time.Time) (bool, error) {
	nowNS := now.UTC().UnixNano()
	expNS := expiresAt.UTC().UnixNano()
	var dup bool
	err := s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		// Delete expired row for this key first (and periodically prune expired keys).
		if _, err := tx.ExecContext(ctx, `DELETE FROM event_dedup WHERE dedup_key = ? AND expires_ns <= ?`, dedupKey, nowNS); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO event_dedup (dedup_key, expires_ns, created_ns)
VALUES (?, ?, ?)`, dedupKey, expNS, nowNS)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		dup = affected == 0
		return nil
	})
	return dup, err
}

// Release removes dedupKey when event admission fails (e.g. queue full or
// rate limited) so a subsequent retry is not silently dropped.
func (s *EventDedupStore) Release(ctx context.Context, dedupKey string) error {
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM event_dedup WHERE dedup_key = ?`, dedupKey)
		return err
	})
}

// PruneExpired removes expired event_dedup rows to keep table size bounded.
func (s *EventDedupStore) PruneExpired(ctx context.Context, now time.Time) error {
	return s.db.WriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM event_dedup WHERE expires_ns <= ?`, now.UTC().UnixNano())
		return err
	})
}
