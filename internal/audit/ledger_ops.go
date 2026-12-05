package audit

import (
	"context"

	"github.com/vraxter/core/pkg/kernel"
)

// HeadStatus returns the O(1) incrementally verified ledger tip without running
// a full O(N) chain scan on every health poll.
func (l *Ledger) HeadStatus() (valid bool, lastSeq uint64, lastHash string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.pendingJSONL != nil {
		return false, l.lastSeq, l.lastHash
	}
	return true, l.lastSeq, l.lastHash
}

// Quiesce acquires the ledger's write mutex to establish an exact consistent
// cut (lastSeq, lastHash) across SQLite WAL and audit.jsonl during backups.
func (l *Ledger) Quiesce(ctx context.Context, fn func(lastSeq uint64, lastHash string) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Quiesce", "audit ledger is closed")
	}
	if l.pendingJSONL != nil {
		if err := l.jsonlSink.Append(*l.pendingJSONL); err != nil {
			return kernel.WrapError(kernel.ErrAuditFailure, "Ledger.Quiesce", "pending jsonl flush failed: "+err.Error())
		}
		l.pendingJSONL = nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(l.lastSeq, l.lastHash)
}
