// Package anchor implements optional external append-only/WORM ledger
// anchoring so local audit ledger truncations, rollbacks, or forks are
// cryptographically detected and reflected in EvidenceBundle assurance_level.
package anchor

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

// Sink receives tamper-evident ledger checkpoints and returns a signed
// AnchorReceipt (or ErrAnchorForkDetected if truncation/fork is observed).
type Sink interface {
	Anchor(payload kernel.AnchorPayload) (kernel.AnchorReceipt, error)
}

type nodeAnchorState struct {
	lastGen        uint64
	lastSeq        uint64
	lastEntryHash  string
	lastAnchorHash string
	seenBySeq      map[uint64]string
}

// LocalWORMSink is an in-process/append-only WORM anchor verifier suitable for
// standalone WORM daemons, mTLS anchor servers, and deterministic fork tests.
type LocalWORMSink struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey

	mu    sync.Mutex
	nodes map[string]*nodeAnchorState
}

// NewLocalWORMSink creates a WORM anchor sink signed by anchorPriv.
func NewLocalWORMSink(anchorPriv ed25519.PrivateKey) (*LocalWORMSink, error) {
	if len(anchorPriv) != ed25519.PrivateKeySize {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "NewLocalWORMSink", "valid Ed25519 anchor private key required")
	}
	cp := append(ed25519.PrivateKey(nil), anchorPriv...)
	return &LocalWORMSink{
		priv:  cp,
		pub:   cp.Public().(ed25519.PublicKey),
		nodes: make(map[string]*nodeAnchorState),
	}, nil
}

// PublicKey returns the anchor sink's Ed25519 public key.
func (s *LocalWORMSink) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.pub...)
}

// Anchor validates monotonicity and chain continuity for payload.NodeID and
// detects truncation, rollback, or hash forks fail-closed.
func (s *LocalWORMSink) Anchor(payload kernel.AnchorPayload) (kernel.AnchorReceipt, error) {
	if strings.TrimSpace(payload.NodeID) == "" || payload.Seq == 0 || strings.TrimSpace(payload.EntryHash) == "" {
		return kernel.AnchorReceipt{}, kernel.WrapError(kernel.ErrInvalidInput, "Anchor", "node_id, seq > 0, and entry_hash are required")
	}
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	st, exists := s.nodes[payload.NodeID]
	if !exists {
		st = &nodeAnchorState{seenBySeq: make(map[uint64]string)}
		s.nodes[payload.NodeID] = st
	}

	// Fork / truncation detection rules:
	var forkReason string
	switch {
	case payload.NodeGeneration < st.lastGen:
		forkReason = fmt.Sprintf("node_generation regressed (%d < %d)", payload.NodeGeneration, st.lastGen)
	case payload.Seq < st.lastSeq:
		forkReason = fmt.Sprintf("ledger truncation/rollback detected: seq %d < anchored seq %d", payload.Seq, st.lastSeq)
	case st.seenBySeq[payload.Seq] != "" && st.seenBySeq[payload.Seq] != payload.EntryHash:
		forkReason = fmt.Sprintf("ledger fork at seq %d: hash %s != anchored %s", payload.Seq, payload.EntryHash, st.seenBySeq[payload.Seq])
	case st.lastAnchorHash != "" && payload.PrevAnchorHash != st.lastAnchorHash:
		forkReason = fmt.Sprintf("prev_anchor_hash discontinuity: got %q, want %q", payload.PrevAnchorHash, st.lastAnchorHash)
	}
	if forkReason != "" {
		return kernel.AnchorReceipt{
			AnchorID:     uuid.NewString(),
			Payload:      payload,
			AnchorPubKey: hex.EncodeToString(s.pub),
			AnchoredAt:   now,
			ForkDetected: true,
			ForkDetail:   forkReason,
		}, kernel.WrapError(kernel.ErrAnchorForkDetected, "WORMSink.Anchor", forkReason)
	}

	receipt := kernel.AnchorReceipt{
		AnchorID:     uuid.NewString(),
		Payload:      payload,
		AnchorPubKey: hex.EncodeToString(s.pub),
		AnchoredAt:   now,
	}
	sigHex, err := signReceipt(s.priv, receipt)
	if err != nil {
		return kernel.AnchorReceipt{}, err
	}
	receipt.ReceiptSig = sigHex

	// Advance append-only WORM state.
	st.lastGen = payload.NodeGeneration
	st.lastSeq = payload.Seq
	st.lastEntryHash = payload.EntryHash
	st.seenBySeq[payload.Seq] = payload.EntryHash
	st.lastAnchorHash = ReceiptHash(receipt)
	return receipt, nil
}

// ReceiptHash returns the deterministic SHA-256 hex digest of an AnchorReceipt
// used as prev_anchor_hash for the next checkpoint.
func ReceiptHash(r kernel.AnchorReceipt) string {
	canon, _ := crypto.CanonicalMarshal(r)
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:])
}

// VerifyAnchorReceipt cryptographically verifies a WORM AnchorReceipt offline.
func VerifyAnchorReceipt(r kernel.AnchorReceipt, trustedPubKeys []ed25519.PublicKey) error {
	if r.ForkDetected {
		return kernel.WrapError(kernel.ErrAnchorForkDetected, "VerifyAnchorReceipt", r.ForkDetail)
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(r.ReceiptSig))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return kernel.WrapError(kernel.ErrCryptoFailure, "VerifyAnchorReceipt", "malformed anchor receipt signature")
	}
	unsigned := r
	unsigned.ReceiptSig = ""
	canon, err := crypto.CanonicalMarshal(unsigned)
	if err != nil {
		return err
	}
	if !crypto.VerifyWithTrustedKeys(trustedPubKeys, canon, sigBytes) {
		return kernel.WrapError(kernel.ErrCryptoFailure, "VerifyAnchorReceipt", "anchor receipt Ed25519 signature invalid")
	}
	return nil
}

func signReceipt(priv ed25519.PrivateKey, r kernel.AnchorReceipt) (string, error) {
	r.ReceiptSig = ""
	canon, err := crypto.CanonicalMarshal(r)
	if err != nil {
		return "", err
	}
	return crypto.SignEd25519Hex(priv, canon)
}
