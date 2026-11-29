package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

const maxPromotedResolutionBytes = 16 * 1024

// UpsertTopologySnapshot reconciles a discovery snapshot against the live
// tenant-isolated topology graph, updating the <1ms CEL oracle and returning DriftDelta.
func (k *Kernel) UpsertTopologySnapshot(ctx context.Context, snap kernel.TopologySnapshot) (kernel.DriftDelta, error) {
	return k.topologyStore.UpsertSnapshot(ctx, snap)
}

// QueryBlastRadius computes a bounded BFS reachability subgraph from rootNodeID
// strictly isolated to (tenantID, verticalID).
func (k *Kernel) QueryBlastRadius(ctx context.Context, tenantID, verticalID, rootNodeID string, maxDepth int) (kernel.BlastRadiusResult, error) {
	return k.topologyStore.QueryBlastRadius(ctx, tenantID, verticalID, rootNodeID, maxDepth)
}

// GetTopologyNode returns and decrypts a single AssetNode scoped to (tenantID, verticalID).
func (k *Kernel) GetTopologyNode(ctx context.Context, tenantID, verticalID, nodeID string) (kernel.AssetNode, error) {
	return k.topologyStore.GetNode(ctx, tenantID, verticalID, nodeID)
}

// PromoteSessionToPlaybook promotes a verified, CLOSED collaborative session
// into an encrypted, FTS5-indexed episodic Playbook and writes AUDIT_PLAYBOOK_SAVED
// fail-closed to AuditLedger.
func (k *Kernel) PromoteSessionToPlaybook(ctx context.Context, principal kernel.Principal, in kernel.PromoteSessionInput) (kernel.Playbook, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.Playbook{}, err
	}
	if principal.Role != kernel.RoleOperator && principal.Role != kernel.RoleSecurityAdmin {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.PromoteSessionToPlaybook", "role "+string(principal.Role)+" cannot promote playbooks")
		return kernel.Playbook{}, k.auditSessionDenialIfNeeded(ctx, principal, "PromoteSessionToPlaybook", err)
	}

	sess, err := k.GetSession(ctx, principal, in.SessionID, 200)
	if err != nil {
		return kernel.Playbook{}, err
	}
	if sess.Status != kernel.SessionStatusClosed {
		return kernel.Playbook{}, kernel.WrapError(
			kernel.ErrInvalidInput,
			"Kernel.PromoteSessionToPlaybook",
			"session must be closed before promoting to a verified playbook",
		)
	}

	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = strings.TrimSpace(sess.Title)
	}
	if title == "" {
		title = "Session " + sess.SessionID
	}

	resolution := strings.TrimSpace(in.ResolutionOverride)
	if resolution == "" {
		resolution = formatSessionResolution(sess.Turns)
	}
	if resolution == "" {
		return kernel.Playbook{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.PromoteSessionToPlaybook", "cannot promote empty session without resolution_override")
	}

	return k.SavePlaybook(ctx, principal, kernel.SavePlaybookInput{
		TenantID:        sess.TenantID,
		VerticalID:      sess.VerticalID,
		SourceSessionID: sess.SessionID,
		Title:           title,
		Tags:            in.Tags,
		Resolution:      resolution,
	})
}

// SavePlaybook pre-validates authorization and inputs, commits AUDIT_PLAYBOOK_SAVED
// fail-closed BEFORE persisting the encrypted FTS5 runbook, and saves it.
func (k *Kernel) SavePlaybook(ctx context.Context, principal kernel.Principal, in kernel.SavePlaybookInput) (kernel.Playbook, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.Playbook{}, k.auditSessionDenialIfNeeded(ctx, principal, "SavePlaybook", err)
	}
	if principal.Role != kernel.RoleOperator && principal.Role != kernel.RoleSecurityAdmin {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.SavePlaybook", "role "+string(principal.Role)+" cannot save playbooks")
		return kernel.Playbook{}, k.auditSessionDenialIfNeeded(ctx, principal, "SavePlaybook", err)
	}
	tID := kernel.NormalizeTenantID(in.TenantID)
	if in.TenantID == "" {
		tID = principal.TenantID
	}
	vID := strings.TrimSpace(in.VerticalID)
	if vID == "" {
		vID = principal.VerticalID
	}
	if tID != principal.TenantID || vID != principal.VerticalID {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.SavePlaybook", "cross-tenant or cross-vertical playbook creation denied")
		return kernel.Playbook{}, k.auditSessionDenialIfNeeded(ctx, principal, "SavePlaybook", err)
	}
	title := strings.TrimSpace(in.Title)
	resolution := strings.TrimSpace(in.Resolution)
	if title == "" || resolution == "" {
		return kernel.Playbook{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.SavePlaybook", "title and resolution are required")
	}

	payload, _ := json.Marshal(map[string]any{
		"source_session_id": strings.TrimSpace(in.SourceSessionID),
		"title":             title,
		"tags":              in.Tags,
	})
	if _, auditErr := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      tID,
		VerticalID:    vID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditPlaybookSaved,
		Summary:       fmt.Sprintf("playbook saved by %s: %s", principal.ID, title),
		Payload:       payload,
	}); auditErr != nil {
		return kernel.Playbook{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.SavePlaybook", auditErr.Error())
	}

	pb, err := k.playbookStore.SavePlaybook(ctx, principal, in)
	if err != nil {
		return kernel.Playbook{}, k.auditSessionDenialIfNeeded(ctx, principal, "SavePlaybook", err)
	}
	return pb, nil
}

// SearchPlaybooks performs offline SQLite FTS5 lexical recall scoped strictly
// to (tenantID, verticalID).
func (k *Kernel) SearchPlaybooks(ctx context.Context, tenantID, verticalID, query string, limit int) ([]kernel.Playbook, error) {
	return k.playbookStore.SearchPlaybooks(ctx, tenantID, verticalID, query, limit)
}

// EmitArtifact verifies session write ACL, writes a sanitized, quota-checked,
// SHA-256-hashed deliverable inside the confined session artifact directory,
// and audits AUDIT_ARTIFACT_EMITTED fail-closed.
func (k *Kernel) EmitArtifact(ctx context.Context, principal kernel.Principal, sessionID, correlationID string, spec kernel.ArtifactSpec) (kernel.ArtifactOutput, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ArtifactOutput{}, err
	}
	if principal.Role == kernel.RoleViewer {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.EmitArtifact", "viewer role cannot emit session artifacts")
		return kernel.ArtifactOutput{}, k.auditSessionDenialIfNeeded(ctx, principal, "EmitArtifact", err)
	}
	sess, err := k.sessionStore.GetSession(ctx, principal, sessionID, 0)
	if err != nil {
		return kernel.ArtifactOutput{}, k.auditSessionDenialIfNeeded(ctx, principal, "EmitArtifact", err)
	}
	if sess.Status == kernel.SessionStatusClosed {
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrSessionClosed, "Kernel.EmitArtifact", "session is closed")
	}
	if sess.Status == kernel.SessionStatusExpired || !k.clock().UTC().Before(sess.ExpiresAt) {
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrSessionExpired, "Kernel.EmitArtifact", "session has expired")
	}
	canWrite := false
	for _, part := range sess.Participants {
		if part.Principal == principal.ID && part.AccessLevel.CanWrite() {
			canWrite = true
			break
		}
	}
	if !canWrite {
		err := kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.EmitArtifact", "emitting artifacts requires session owner or collaborator access")
		return kernel.ArtifactOutput{}, k.auditSessionDenialIfNeeded(ctx, principal, "EmitArtifact", err)
	}
	return k.artifactWriter.Emit(ctx, principal, sess.SessionID, correlationID, spec)
}

func formatSessionResolution(turns []kernel.SessionTurn) string {
	var b strings.Builder
	for _, t := range turns {
		line := fmt.Sprintf("[#%d %s %s] %s\n", t.TurnSeq, t.Kind, t.AuthorPrincipal, strings.TrimSpace(t.Content))
		if b.Len()+len(line) > maxPromotedResolutionBytes {
			break
		}
		b.WriteString(line)
	}
	return strings.TrimSpace(b.String())
}
