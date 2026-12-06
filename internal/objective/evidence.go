package objective

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/kernel"
)

const localHostKeyAssuranceNote = "Signed with host-local Ed25519 audit.key; proves bundle integrity and local provenance against external tampering and non-root actors, but does not defend against full host root compromise without external WORM anchoring or HSM custody (P2)."

// EvidenceInput supplies all verified forensic inputs for building a signed
// EvidenceBundle (for completed, failed, aborted, or interrupted Objectives).
type EvidenceInput struct {
	Objective            kernel.Objective
	Plans                []kernel.PlanVersion
	NodesByPlan          map[int][]kernel.WorkflowNodeRecord
	Operations           map[string]kernel.OperationRecord
	CriteriaResults      []kernel.EvidenceCriterionResult
	KernelVersion        string
	ConfigHash           string
	PolicyHash           string
	ExecutionContextHash string
	AuditSeqTo           uint64
	AuditHeadHash        string
	SigningKey           ed25519.PrivateKey
	Now                  time.Time
	ExecutionKind        string
	EventID              string
	Source               string
	OriginatingClient    string
}

// BuildAndSignEvidenceBundle assembles and cryptographically signs an
// EvidenceBundle using RFC 8785 JCS canonical bytes + Ed25519.
func BuildAndSignEvidenceBundle(in EvidenceInput) (kernel.EvidenceBundle, error) {
	now := in.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	bundle := kernel.EvidenceBundle{
		BundleVersion:        1,
		BundleID:             uuid.NewString(),
		GeneratedAt:          now,
		AssuranceLevel:       kernel.AssuranceLocalHostKey,
		AssuranceNote:        localHostKeyAssuranceNote,
		ObjectiveID:          in.Objective.ObjectiveID,
		ExecutionKind:        in.ExecutionKind,
		EventID:              in.EventID,
		Source:               in.Source,
		OriginatingClient:    in.OriginatingClient,
		TenantID:             in.Objective.TenantID,
		VerticalID:           in.Objective.VerticalID,
		Title:                in.Objective.Title,
		Goal:                 in.Objective.Goal,
		FinalStatus:          in.Objective.Status,
		EvaluationSummary:    in.Objective.EvaluationSummary,
		FailureReason:        in.Objective.FailureReason,
		RequestedBy:          in.Objective.RequestedBy,
		KernelVersion:        in.KernelVersion,
		ConfigHash:           in.ConfigHash,
		PolicyHash:           in.PolicyHash,
		ExecutionContextHash: in.ExecutionContextHash,
		CriteriaResults:      in.CriteriaResults,
		AuditSeqFrom:         in.Objective.AuditSeqFrom,
		AuditSeqTo:           in.AuditSeqTo,
		AuditHeadHash:        in.AuditHeadHash,
	}

	var approvers []string
	specByPlanNode := make(map[string]kernel.WorkflowNodeSpec)
	for _, pv := range in.Plans {
		bundle.Plans = append(bundle.Plans, kernel.EvidencePlanRecord{
			PlanVersion:          pv.PlanVersion,
			ParentPlanHash:       pv.ParentPlanHash,
			PlanHash:             pv.PlanHash,
			PlannerID:            pv.PlannerID,
			PlannerVersion:       pv.PlannerVersion,
			PolicyHash:           pv.PolicyHash,
			ExecutionContextHash: pv.ExecutionContextHash,
			ConfigHash:           pv.ConfigHash,
			WorkflowStatus:       pv.WorkflowStatus,
			ApprovedBy:           pv.ApprovedBy,
			CreatedAt:            pv.CreatedAt,
		})
		for _, a := range pv.ApprovedBy {
			if a != "" && !slices.Contains(approvers, a) {
				approvers = append(approvers, a)
			}
		}
		for _, spec := range pv.DAG.Nodes {
			specByPlanNode[fmt.Sprintf("%d/%s", pv.PlanVersion, spec.NodeID)] = spec
		}
		for _, nr := range in.NodesByPlan[pv.PlanVersion] {
			spec := specByPlanNode[fmt.Sprintf("%d/%s", pv.PlanVersion, nr.NodeID)]
			en := kernel.EvidenceNodeRecord{
				PlanVersion:  nr.PlanVersion,
				NodeID:       nr.NodeID,
				Capability:   spec.Capability,
				Target:       spec.Target,
				Status:       nr.Status,
				OperationID:  nr.OperationID,
				SkillVersion: nr.SkillVersion,
				WASMSHA256:   nr.WASMSHA256,
				InputSHA256:  sha256HexBytes(nr.ResolvedInput),
				OutputSHA256: sha256HexBytes(nr.Output),
				Output:       nr.Output,
				Artifacts:    nr.Artifacts,
				Error:        nr.Error,
				Attempts:     nr.Attempts,
				Verifier:     spec.Verifier,
			}
			if nr.OperationID != "" {
				if op, ok := in.Operations[nr.OperationID]; ok {
					en.ExecutionState = op.ExecutionState
					en.ExternalEffectState = op.ExternalEffectState
					en.ReconciliationState = op.ReconciliationState
				}
			}
			bundle.Nodes = append(bundle.Nodes, en)
			bundle.Artifacts = append(bundle.Artifacts, nr.Artifacts...)
		}
	}
	bundle.ApprovedBy = approvers

	if len(in.SigningKey) == ed25519.PrivateKeySize {
		pub := in.SigningKey.Public().(ed25519.PublicKey)
		bundle.SignerPubKey = hex.EncodeToString(pub)
		signingBytes, err := canonicalEvidenceSigningBytes(bundle)
		if err != nil {
			return kernel.EvidenceBundle{}, err
		}
		sigHex, err := crypto.SignEd25519Hex(in.SigningKey, signingBytes)
		if err != nil {
			return kernel.EvidenceBundle{}, err
		}
		bundle.Signature = sigHex
	}
	return bundle, nil
}

// VerifyEvidenceBundle performs 100% offline cryptographic verification of an
// EvidenceBundle against trustedPubKeys (or its embedded signer_pub_key if
// trustedPubKeys is empty ONLY when caller explicitly passes the pinned key).
func VerifyEvidenceBundle(bundle kernel.EvidenceBundle, trustedPubKeys []ed25519.PublicKey) error {
	if bundle.BundleVersion != 1 || strings.TrimSpace(bundle.ObjectiveID) == "" {
		return kernel.WrapError(kernel.ErrEvidenceInvalid, "VerifyEvidenceBundle", "invalid bundle version or missing objective_id")
	}
	if len(trustedPubKeys) == 0 {
		return kernel.WrapError(kernel.ErrEvidenceInvalid, "VerifyEvidenceBundle", "at least one trusted Ed25519 public key is required")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(bundle.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return kernel.WrapError(kernel.ErrEvidenceInvalid, "VerifyEvidenceBundle", "malformed Ed25519 signature")
	}
	signingBytes, err := canonicalEvidenceSigningBytes(bundle)
	if err != nil {
		return kernel.WrapError(kernel.ErrEvidenceInvalid, "VerifyEvidenceBundle", err.Error())
	}
	if !crypto.VerifyWithTrustedKeys(trustedPubKeys, signingBytes, sigBytes) {
		return kernel.WrapError(kernel.ErrEvidenceInvalid, "VerifyEvidenceBundle", "Ed25519 signature did not verify against any trusted key")
	}
	// Verify internal output SHA-256 bindings for every node carrying embedded output.
	for _, n := range bundle.Nodes {
		if len(n.Output) > 0 && n.OutputSHA256 != "" {
			if got := sha256HexBytes(n.Output); !crypto.ConstantTimeEqual([]byte(got), []byte(strings.ToLower(n.OutputSHA256))) {
				return kernel.WrapError(kernel.ErrEvidenceInvalid, "VerifyEvidenceBundle", fmt.Sprintf("node %q output SHA-256 mismatch", n.NodeID))
			}
		}
	}
	return nil
}

func canonicalEvidenceSigningBytes(b kernel.EvidenceBundle) ([]byte, error) {
	b.Signature = ""
	return crypto.CanonicalMarshal(b)
}

func sha256HexBytes(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(raw, &v); err == nil {
		if canon, cErr := crypto.CanonicalMarshal(v); cErr == nil {
			sum := sha256.Sum256(canon)
			return hex.EncodeToString(sum[:])
		}
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
