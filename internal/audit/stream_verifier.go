package audit

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"runtime"
	"sync"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	sigVerifyBatchSize   = 64
	sigVerifyMaxWorkers  = 4
	sigVerifyMinParallel = 8
)

type sigCheckItem struct {
	seq  uint64
	hash string
	sig  string
}

type sigBatchVerifier struct {
	pubKey ed25519.PublicKey
	items  []sigCheckItem
}

func newSigBatchVerifier(pubKey ed25519.PublicKey) *sigBatchVerifier {
	return &sigBatchVerifier{
		pubKey: pubKey,
		items:  make([]sigCheckItem, 0, sigVerifyBatchSize),
	}
}

func (v *sigBatchVerifier) add(seq uint64, entryHash, sig string) (brokenSeq uint64, ok bool) {
	v.items = append(v.items, sigCheckItem{seq: seq, hash: entryHash, sig: sig})
	if len(v.items) < sigVerifyBatchSize {
		return 0, true
	}
	return v.flush()
}

func (v *sigBatchVerifier) flush() (brokenSeq uint64, ok bool) {
	n := len(v.items)
	if n == 0 {
		return 0, true
	}
	defer func() { v.items = v.items[:0] }()

	workers := runtime.GOMAXPROCS(0)
	if workers > sigVerifyMaxWorkers {
		workers = sigVerifyMaxWorkers
	}
	if n < sigVerifyMinParallel || workers <= 1 {
		for i := 0; i < n; i++ {
			if !crypto.VerifyEd25519Hex(v.pubKey, []byte(v.items[i].hash), v.items[i].sig) {
				return v.items[i].seq, false
			}
		}
		return 0, true
	}

	results := make([]bool, n)
	var wg sync.WaitGroup
	chunk := (n + workers - 1) / workers
	for w := 0; w < workers; w++ {
		lo := w * chunk
		if lo >= n {
			break
		}
		hi := lo + chunk
		if hi > n {
			hi = n
		}
		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for i := start; i < end; i++ {
				results[i] = crypto.VerifyEd25519Hex(v.pubKey, []byte(v.items[i].hash), v.items[i].sig)
			}
		}(lo, hi)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		if !results[i] {
			return v.items[i].seq, false
		}
	}
	return 0, true
}

// verifyDualSinkStreams cryptographically verifies SQLite and JSONL audit streams
// in O(1) RAM: sequential continuity, prev_hash chaining, RFC 8785 canonical
// SHA-256 hashes, Ed25519 signatures, and constant-time dual-sink parity.
func verifyDualSinkStreams(
	ctx context.Context,
	sqlIter auditEntryIter,
	jsonlIter auditEntryIter,
	pubKey ed25519.PublicKey,
	allowOneSQLiteAhead bool,
) (kernel.VerificationReport, error) {
	if len(pubKey) != ed25519.PublicKeySize {
		return kernel.VerificationReport{Valid: false, FailureReason: "sqlite sink: invalid Ed25519 public key length"}, nil
	}

	je, hasJSONL, jErr := jsonlIter.Next()
	if jErr != nil {
		return kernel.VerificationReport{Valid: false, FailureReason: "jsonl sink read failed: " + jErr.Error()}, nil
	}

	report := kernel.VerificationReport{Valid: true}
	sigBatch := newSigBatchVerifier(pubKey)
	expectedSeq := uint64(1)
	expectedPrev := GenesisHash
	var jsonlMatched uint64
	var jsonlLastSeq uint64
	var expectedJSONLPrev string
	var jsonlFail *kernel.VerificationReport

	// failSQL flushes any earlier queued Ed25519 signature checks first so the
	// earliest failing sequence number is always reported deterministically.
	failSQL := func(seq uint64, reason string) (kernel.VerificationReport, error) {
		if badSeq, sigOK := sigBatch.flush(); !sigOK && (seq == 0 || badSeq < seq) {
			report.Valid = false
			report.DualSinkConsistent = false
			report.BrokenAtSeq = badSeq
			report.FailureReason = fmt.Sprintf("sqlite sink: invalid Ed25519 signature at seq %d", badSeq)
			return report, nil
		}
		report.Valid = false
		report.DualSinkConsistent = false
		report.BrokenAtSeq = seq
		report.FailureReason = "sqlite sink: " + reason
		return report, nil
	}
	recordJSONLFail := func(seq uint64, reason string) {
		if jsonlFail == nil {
			jsonlFail = &kernel.VerificationReport{
				Valid: false, BrokenAtSeq: seq, FailureReason: reason, DualSinkConsistent: false,
			}
		}
	}

	for {
		if report.EntriesChecked&1023 == 0 {
			if err := ctx.Err(); err != nil {
				return kernel.VerificationReport{}, err
			}
		}
		se, ok, sErr := sqlIter.Next()
		if sErr != nil {
			return kernel.VerificationReport{}, sErr
		}
		if !ok {
			break
		}
		if report.EntriesChecked == 0 {
			report.FirstSeq = se.Seq
		}
		if se.Seq != expectedSeq {
			return failSQL(expectedSeq, fmt.Sprintf("sequence gap or reorder: expected seq %d, found %d", expectedSeq, se.Seq))
		}
		if se.PrevHash != expectedPrev {
			return failSQL(se.Seq, fmt.Sprintf("broken prev_hash link at seq %d", se.Seq))
		}
		sqlHash, hErr := ComputeEntryHash(se)
		if hErr != nil {
			return failSQL(se.Seq, fmt.Sprintf("canonical hash computation failed at seq %d: %v", se.Seq, hErr))
		}
		if !crypto.ConstantTimeEqual([]byte(sqlHash), []byte(se.EntryHash)) {
			return failSQL(se.Seq, fmt.Sprintf("entry_hash tamper mismatch at seq %d", se.Seq))
		}
		if badSeq, sigOK := sigBatch.add(se.Seq, se.EntryHash, se.Signature); !sigOK {
			report.Valid = false
			report.DualSinkConsistent = false
			report.BrokenAtSeq = badSeq
			report.FailureReason = fmt.Sprintf("sqlite sink: invalid Ed25519 signature at seq %d", badSeq)
			return report, nil
		}

		report.EntriesChecked++
		report.LastSeq = se.Seq
		report.LastHash = se.EntryHash
		expectedSeq++
		expectedPrev = se.EntryHash

		// Dual-sink alignment (record first JSONL failure, continue SQLite checks so SQLite errors take priority).
		if jsonlFail == nil && hasJSONL {
			switch {
			case se.Seq < je.Seq:
				if jsonlMatched > 0 {
					recordJSONLFail(se.Seq, fmt.Sprintf("jsonl sink: sequence gap or reorder: expected seq %d, found %d", se.Seq, je.Seq))
				}
			case se.Seq == je.Seq:
				wantPrev := expectedJSONLPrev
				if jsonlMatched == 0 {
					wantPrev = se.PrevHash
				}
				if je.PrevHash != wantPrev {
					recordJSONLFail(je.Seq, fmt.Sprintf("jsonl sink: broken prev_hash link at seq %d", je.Seq))
				} else if jHash, err := ComputeEntryHash(je); err != nil {
					recordJSONLFail(je.Seq, fmt.Sprintf("jsonl sink: canonical hash computation failed at seq %d: %v", je.Seq, err))
				} else if !crypto.ConstantTimeEqual([]byte(jHash), []byte(je.EntryHash)) {
					recordJSONLFail(je.Seq, fmt.Sprintf("jsonl sink: entry_hash tamper mismatch at seq %d", je.Seq))
				} else if !crypto.ConstantTimeEqual([]byte(se.EntryHash), []byte(je.EntryHash)) ||
					!crypto.ConstantTimeEqual([]byte(se.Signature), []byte(je.Signature)) {
					recordJSONLFail(se.Seq, fmt.Sprintf("dual-sink divergence between SQLite and JSONL at seq %d", se.Seq))
				} else {
					jsonlMatched++
					jsonlLastSeq = je.Seq
					expectedJSONLPrev = je.EntryHash
					je, hasJSONL, jErr = jsonlIter.Next()
					if jErr != nil {
						recordJSONLFail(se.Seq+1, "jsonl sink read failed: "+jErr.Error())
					}
				}
			default: // se.Seq > je.Seq (duplicate or out-of-order seq in JSONL)
				recordJSONLFail(se.Seq, fmt.Sprintf("jsonl sink: sequence gap or reorder: expected seq %d, found %d", se.Seq, je.Seq))
			}
		}
	}

	if badSeq, sigOK := sigBatch.flush(); !sigOK {
		report.Valid = false
		report.DualSinkConsistent = false
		report.BrokenAtSeq = badSeq
		report.FailureReason = fmt.Sprintf("sqlite sink: invalid Ed25519 signature at seq %d", badSeq)
		return report, nil
	}
	if report.EntriesChecked == 0 && !hasJSONL && jsonlMatched == 0 {
		report.LastHash = GenesisHash
		report.DualSinkConsistent = true
		return report, nil
	}
	if jsonlFail != nil {
		jsonlFail.EntriesChecked = report.EntriesChecked
		jsonlFail.FirstSeq = report.FirstSeq
		jsonlFail.LastSeq = report.LastSeq
		jsonlFail.LastHash = report.LastHash
		return *jsonlFail, nil
	}
	if hasJSONL {
		report.Valid = false
		report.DualSinkConsistent = false
		report.BrokenAtSeq = report.LastSeq + 1
		if report.EntriesChecked == 0 {
			report.FailureReason = "dual-sink mismatch: one audit sink is empty while the other has records"
		} else {
			report.FailureReason = "dual-sink mismatch: JSONL contains more entries than SQLite"
		}
		return report, nil
	}
	if allowOneSQLiteAhead {
		ok1 := (report.EntriesChecked == 1 && jsonlMatched == 0) || (jsonlMatched > 0 && jsonlLastSeq+1 == report.LastSeq)
		if !ok1 {
			report.Valid = false
			report.DualSinkConsistent = false
			report.BrokenAtSeq = jsonlLastSeq + 1
			report.FailureReason = fmt.Sprintf("dual-sink mismatch: expected single trailing SQLite entry (sqlite=%d, jsonl=%d)", report.LastSeq, jsonlLastSeq)
			return report, nil
		}
		report.DualSinkConsistent = false
		return report, nil
	}
	if jsonlMatched == 0 {
		report.Valid = false
		report.DualSinkConsistent = false
		report.BrokenAtSeq = 1
		report.FailureReason = "dual-sink mismatch: one audit sink is empty while the other has records"
		return report, nil
	}
	if jsonlLastSeq != report.LastSeq {
		report.Valid = false
		report.DualSinkConsistent = false
		report.BrokenAtSeq = jsonlLastSeq + 1
		report.FailureReason = fmt.Sprintf("dual-sink mismatch: JSONL tail seq %d behind SQLite tail seq %d", jsonlLastSeq, report.LastSeq)
		return report, nil
	}

	report.DualSinkConsistent = true
	return report, nil
}
