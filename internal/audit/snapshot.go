package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	maxVerifyConcurrency = 4
	maxVerifyRotRetries  = 4
	verifyFlightTimeout  = 30 * time.Second
)

type ledgerSnapshot struct {
	seq        uint64
	hash       string
	activeSize int64
	rotGen     uint64
	pending    bool
}

type verifyFlight struct {
	done   chan struct{}
	report kernel.VerificationReport
	err    error
}

func (l *Ledger) takeSnapshot() ledgerSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	activeSize, rotGen := l.jsonlSink.SnapshotMeta()
	return ledgerSnapshot{
		seq:        l.lastSeq,
		hash:       l.lastHash,
		activeSize: activeSize,
		rotGen:     rotGen,
		pending:    l.pendingJSONL != nil,
	}
}

func (l *Ledger) currentSeq() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lastSeq
}

// verifyNonBlocking snapshots the committed ledger tip under l.mu in O(1),
// releases l.mu so Append writes are never stalled, coalesces only concurrently
// executing Verify calls for the exact same snapshot (zero stale caching across
// sequential calls), and verifies both SQLite WAL and JSONL up to snap.seq.
func (l *Ledger) verifyNonBlocking(ctx context.Context) (kernel.VerificationReport, error) {
	for attempt := 0; attempt <= maxVerifyRotRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return kernel.VerificationReport{}, err
		}
		snap := l.takeSnapshot()
		if snap.pending {
			return kernel.VerificationReport{
				Valid:              false,
				LastSeq:            snap.seq,
				LastHash:           snap.hash,
				BrokenAtSeq:        snap.seq,
				FailureReason:      "dual-sink divergence: pending JSONL entry not yet flushed",
				DualSinkConsistent: false,
			}, nil
		}

		report, err := l.joinOrStartVerifyFlight(ctx, snap)
		if errors.Is(err, errJSONLRotated) && attempt < maxVerifyRotRetries {
			continue
		}
		if errors.Is(err, errJSONLRotated) {
			return kernel.VerificationReport{
				Valid:              false,
				FailureReason:      "jsonl rotation prevented stable snapshot capture",
				DualSinkConsistent: false,
			}, nil
		}
		return report, err
	}
	return kernel.VerificationReport{
		Valid:              false,
		FailureReason:      "snapshot verification retries exhausted",
		DualSinkConsistent: false,
	}, nil
}

func (l *Ledger) joinOrStartVerifyFlight(ctx context.Context, snap ledgerSnapshot) (kernel.VerificationReport, error) {
	l.verifyMu.Lock()
	if f, ok := l.verifyFlights[snap]; ok {
		l.verifyMu.Unlock()
		select {
		case <-ctx.Done():
			return kernel.VerificationReport{}, ctx.Err()
		case <-f.done:
			return f.report, f.err
		}
	}
	f := &verifyFlight{done: make(chan struct{})}
	l.verifyFlights[snap] = f
	l.verifyMu.Unlock()

	go func() {
		defer func() {
			l.verifyMu.Lock()
			delete(l.verifyFlights, snap)
			l.verifyMu.Unlock()
			close(f.done)
		}()

		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), verifyFlightTimeout)
		defer cancel()

		select {
		case l.verifySem <- struct{}{}:
			defer func() { <-l.verifySem }()
		case <-flightCtx.Done():
			f.err = flightCtx.Err()
			return
		}
		f.report, f.err = l.executeSnapshotVerify(flightCtx, snap)
	}()

	select {
	case <-ctx.Done():
		return kernel.VerificationReport{}, ctx.Err()
	case <-f.done:
		return f.report, f.err
	}
}

func (l *Ledger) executeSnapshotVerify(ctx context.Context, snap ledgerSnapshot) (kernel.VerificationReport, error) {
	if snap.seq == 0 {
		maxSeq, maxErr := l.sqliteSink.MaxSeq(ctx)
		if maxErr != nil {
			return kernel.VerificationReport{}, maxErr
		}
		if maxSeq > 0 && l.currentSeq() == 0 {
			return kernel.VerificationReport{
				Valid:              false,
				BrokenAtSeq:        1,
				FailureReason:      "sqlite sink: unexpected entries present while ledger head is empty",
				DualSinkConsistent: false,
			}, nil
		}
	}

	jsonlIter, hasTrailing, err := openJSONLSnapshotStream(l.jsonlSink, snap.activeSize, snap.rotGen)
	if err != nil {
		if errors.Is(err, errJSONLRotated) {
			return kernel.VerificationReport{}, errJSONLRotated
		}
		return kernel.VerificationReport{
			Valid:              false,
			FailureReason:      "jsonl sink read failed: " + err.Error(),
			DualSinkConsistent: false,
		}, nil
	}
	defer jsonlIter.Close()

	if hasTrailing && l.currentSeq() == snap.seq {
		return kernel.VerificationReport{
			Valid:              false,
			BrokenAtSeq:        snap.seq + 1,
			FailureReason:      "jsonl sink: unexpected trailing bytes past committed snapshot",
			DualSinkConsistent: false,
		}, nil
	}

	// Open SQLite cursor bounded strictly to snap.seq (0 yields empty stream for empty snapshot).
	var sqlIter auditEntryIter
	if snap.seq == 0 {
		sqlIter = emptyAuditIter{}
	} else {
		sqlIter, err = l.sqliteSink.OpenStreamUpToSeq(ctx, snap.seq)
		if err != nil {
			return kernel.VerificationReport{}, err
		}
		defer sqlIter.Close()
	}

	report, err := verifyDualSinkStreams(ctx, sqlIter, jsonlIter, l.publicKey, false)
	if err != nil {
		return kernel.VerificationReport{}, err
	}
	if report.Valid {
		if report.LastSeq != snap.seq || (snap.seq > 0 && !crypto.ConstantTimeEqual([]byte(report.LastHash), []byte(snap.hash))) {
			report.Valid = false
			report.DualSinkConsistent = false
			report.BrokenAtSeq = snap.seq
			report.FailureReason = fmt.Sprintf("snapshot head mismatch: expected seq=%d, verified seq=%d", snap.seq, report.LastSeq)
		}
	}
	return report, nil
}

type emptyAuditIter struct{}

func (emptyAuditIter) Next() (kernel.AuditEntry, bool, error) { return kernel.AuditEntry{}, false, nil }
func (emptyAuditIter) Close() error                           { return nil }
