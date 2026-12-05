package runtime

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// RegisterRevocationHook registers an active cancellation callback (e.g.
// closing live gRPC streams/sessions) invoked immediately when Revoke persists.
func (k *Kernel) RegisterRevocationHook(fn func(kind kernel.RevocationKind, subject string)) {
	if fn == nil {
		return
	}
	k.revokeHooksMu.Lock()
	k.revokeHooks = append(k.revokeHooks, fn)
	k.revokeHooksMu.Unlock()
}

// Revoke durably revokes an operator principal, mTLS cert serial, trusted key,
// or session, persists Audit-Before-Act, and actively cancels live streams/sessions.
func (k *Kernel) Revoke(ctx context.Context, principal kernel.Principal, kind kernel.RevocationKind, subject, reason string) (kernel.RevocationRecord, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.RevocationRecord{}, err
	}
	switch kind {
	case kernel.RevocationPrincipal, kernel.RevocationSession:
		if !principal.Role.CanManageIdentities() {
			return kernel.RevocationRecord{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.Revoke", "identity_admin or security_admin role required")
		}
	case kernel.RevocationCertSerial, kernel.RevocationPublicKey:
		if !principal.Role.CanManageCrypto() {
			return kernel.RevocationRecord{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.Revoke", "crypto_admin or security_admin role required")
		}
	default:
		return kernel.RevocationRecord{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.Revoke", "invalid revocation kind")
	}

	now := k.clock().UTC()
	rec := kernel.RevocationRecord{
		RevocationID: uuid.NewString(),
		TenantID:     principal.TenantID,
		VerticalID:   principal.VerticalID,
		Kind:         kind,
		Subject:      strings.TrimSpace(subject),
		RevokedBy:    principal.ID,
		Reason:       strings.TrimSpace(reason),
		RevokedAt:    now,
	}
	payload, _ := json.Marshal(rec)
	if _, err := k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      rec.TenantID,
		VerticalID:    rec.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditRevocationCreated,
		KernelVersion: k.kernelVersion,
		Summary:       fmt.Sprintf("revoked %s %q by %s: %s", kind, rec.Subject, principal.ID, rec.Reason),
		Payload:       payload,
	}); err != nil {
		return kernel.RevocationRecord{}, kernel.WrapError(kernel.ErrAuditFailure, "Kernel.Revoke", err.Error())
	}
	if err := k.revocationStore.Revoke(ctx, rec); err != nil {
		return kernel.RevocationRecord{}, err
	}
	if k.metrics != nil {
		_ = k.metrics.IncCounter("vraxter_revocations_total", map[string]string{"kind": string(kind)}, 1)
	}

	// Actively cancel live streams & sessions belonging to the revoked subject.
	k.revokeHooksMu.RLock()
	hooks := append([]func(kernel.RevocationKind, string){}, k.revokeHooks...)
	k.revokeHooksMu.RUnlock()
	for _, fn := range hooks {
		fn(kind, rec.Subject)
	}
	return rec, nil
}

// IsRevoked checks durable revocation state (survives daemon restarts).
func (k *Kernel) IsRevoked(ctx context.Context, tenantID, verticalID string, kind kernel.RevocationKind, subject string) (bool, error) {
	if k.revocationStore == nil {
		return false, nil
	}
	ok, _, err := k.revocationStore.IsRevoked(ctx, tenantID, verticalID, kind, subject)
	return ok, err
}

// ListRevocations enumerates persisted revocations for administrative audit.
func (k *Kernel) ListRevocations(ctx context.Context, principal kernel.Principal, kind kernel.RevocationKind) ([]kernel.RevocationRecord, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	return k.revocationStore.List(ctx, principal.TenantID, principal.VerticalID, kind)
}

func (k *Kernel) recordInitialConfigVersion(pers persistenceBundle) {
	if pers.configHistoryStore == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	existing, err := pers.configHistoryStore.ListVersions(ctx, k.cfg.TenantID, k.cfg.VerticalID, 1)
	if err == nil && len(existing) > 0 {
		return
	}
	yamlBytes, _ := yaml.Marshal(&k.cfg)
	cfgHash, _ := config.ComputeConfigHash(k.cfg)
	polHash, _ := config.ComputePolicyHash(k.cfg)
	execHash, _ := config.ComputeExecutionContextHash(k.cfg, nil)
	_, _ = pers.configHistoryStore.RecordVersion(ctx, kernel.ConfigVersionRecord{
		TenantID:             k.cfg.TenantID,
		VerticalID:           k.cfg.VerticalID,
		ConfigHash:           cfgHash,
		PolicyHash:           polHash,
		ExecutionContextHash: execHash,
		Author:               "system-boot",
		Reason:               "initial active configuration snapshot",
		ValidationStatus:     "valid",
		CanonicalYAML:        string(yamlBytes),
		CreatedAt:            k.clock().UTC(),
	})
}

// ConfigHistory returns immutable canonical configuration versions (newest first).
func (k *Kernel) ConfigHistory(ctx context.Context, principal kernel.Principal, limit int) ([]kernel.ConfigVersionRecord, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	return k.configHistoryStore.ListVersions(ctx, principal.TenantID, principal.VerticalID, limit)
}

// ConfigDiff computes a deterministic canonical path-by-path diff between v1 and v2.
func (k *Kernel) ConfigDiff(ctx context.Context, principal kernel.Principal, fromVersion, toVersion int) ([]kernel.ConfigDiffEntry, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return nil, err
	}
	a, err := k.configHistoryStore.GetVersion(ctx, principal.TenantID, principal.VerticalID, fromVersion)
	if err != nil {
		return nil, err
	}
	b, err := k.configHistoryStore.GetVersion(ctx, principal.TenantID, principal.VerticalID, toVersion)
	if err != nil {
		return nil, err
	}
	cfgA, err := config.DecodeYAMLStrict([]byte(a.CanonicalYAML))
	if err != nil {
		return nil, err
	}
	cfgB, err := config.DecodeYAMLStrict([]byte(b.CanonicalYAML))
	if err != nil {
		return nil, err
	}
	cfgA.Normalize()
	cfgB.Normalize()
	jsonA, _ := json.Marshal(cfgA)
	jsonB, _ := json.Marshal(cfgB)
	return storage.DiffCanonicalJSON(jsonA, jsonB)
}

// ConfigRollback restores a previous canonical version through UpdateConfig,
// recording a new monotonic version and fail-closed AUDIT_CONFIG_ROLLED_BACK.
func (k *Kernel) ConfigRollback(ctx context.Context, principal kernel.Principal, targetVersion int, reason string) (kernel.ConfigVersionRecord, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	if !principal.Role.CanManagePolicy() {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ConfigRollback", "policy_admin or security_admin role required")
	}
	target, err := k.configHistoryStore.GetVersion(ctx, principal.TenantID, principal.VerticalID, targetVersion)
	if err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	nextCfg, err := config.DecodeYAMLStrict([]byte(target.CanonicalYAML))
	if err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	if err := k.UpdateConfig(ctx, principal, nextCfg); err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	rec, err := k.configHistoryStore.RecordVersion(ctx, kernel.ConfigVersionRecord{
		TenantID:             principal.TenantID,
		VerticalID:           principal.VerticalID,
		ConfigHash:           target.ConfigHash,
		PolicyHash:           target.PolicyHash,
		ExecutionContextHash: target.ExecutionContextHash,
		Author:               principal.ID,
		Reason:               fmt.Sprintf("rollback to v%d: %s", targetVersion, strings.TrimSpace(reason)),
		ValidationStatus:     "valid",
		CanonicalYAML:        target.CanonicalYAML,
		CreatedAt:            k.clock().UTC(),
	})
	if err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	_, _ = k.ledger.Append(ctx, kernel.AuditEntryInput{
		TenantID:      principal.TenantID,
		VerticalID:    principal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditConfigRolledBack,
		ConfigHash:    target.ConfigHash,
		PolicyHash:    target.PolicyHash,
		KernelVersion: k.kernelVersion,
		Summary:       fmt.Sprintf("config rolled back to v%d (new v%d) by %s", targetVersion, rec.Version, principal.ID),
	})
	return rec, nil
}

// PrepareConfigProposal builds an unsigned canonical ConfigProposal for the
// production Prepare -> Sign Offline -> Apply workflow (config_admin.key off-host).
func PrepareConfigProposal(baseCfg, nextCfg config.VerticalConfig, author, reason string) (kernel.ConfigProposal, error) {
	baseCfg.Normalize()
	nextCfg.Normalize()
	if err := config.Validate(nextCfg); err != nil {
		return kernel.ConfigProposal{}, err
	}
	baseHash, err := config.ComputeConfigHash(baseCfg)
	if err != nil {
		return kernel.ConfigProposal{}, err
	}
	nextHash, err := config.ComputeConfigHash(nextCfg)
	if err != nil {
		return kernel.ConfigProposal{}, err
	}
	nextPolHash, err := config.ComputePolicyHash(nextCfg)
	if err != nil {
		return kernel.ConfigProposal{}, err
	}
	yamlBytes, err := yaml.Marshal(&nextCfg)
	if err != nil {
		return kernel.ConfigProposal{}, err
	}
	return kernel.ConfigProposal{
		ProposalID:         uuid.NewString(),
		TenantID:           nextCfg.TenantID,
		VerticalID:         nextCfg.VerticalID,
		BaseConfigHash:     baseHash,
		ProposedConfigHash: nextHash,
		ProposedPolicyHash: nextPolHash,
		Author:             strings.TrimSpace(author),
		Reason:             strings.TrimSpace(reason),
		CanonicalYAML:      string(yamlBytes),
		CreatedAt:          time.Now().UTC(),
	}, nil
}

// SignConfigProposalOffline signs a ConfigProposal offline using an external
// config_admin.key (never requiring the private key on the production host).
func SignConfigProposalOffline(prop kernel.ConfigProposal, configAdminPriv ed25519.PrivateKey) (kernel.ConfigProposal, error) {
	if len(configAdminPriv) != ed25519.PrivateKeySize {
		return kernel.ConfigProposal{}, kernel.WrapError(kernel.ErrCryptoFailure, "SignConfigProposalOffline", "valid Ed25519 config_admin private key required")
	}
	pub := configAdminPriv.Public().(ed25519.PublicKey)
	prop.OfflineSignerPubKey = hex.EncodeToString(pub)
	prop.OfflineSignatureHex = ""
	canon, err := crypto.CanonicalMarshal(prop)
	if err != nil {
		return kernel.ConfigProposal{}, err
	}
	sigHex, err := crypto.SignEd25519Hex(configAdminPriv, canon)
	if err != nil {
		return kernel.ConfigProposal{}, err
	}
	prop.OfflineSignatureHex = sigHex
	return prop, nil
}

// ApplySignedConfigProposal verifies an offline-signed ConfigProposal against
// trustedConfigPubKeys + current base_config_hash, applies it via UpdateConfig,
// and records an immutable ConfigVersionRecord without config_admin.key on host.
func (k *Kernel) ApplySignedConfigProposal(ctx context.Context, principal kernel.Principal, prop kernel.ConfigProposal, trustedConfigPubKeys []ed25519.PublicKey) (kernel.ConfigVersionRecord, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	if !principal.Role.CanManagePolicy() {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrPermissionDenied, "Kernel.ApplySignedConfigProposal", "policy_admin or security_admin role required")
	}
	if len(trustedConfigPubKeys) == 0 {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "Kernel.ApplySignedConfigProposal", "trusted config_admin public key required")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(prop.OfflineSignatureHex))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "Kernel.ApplySignedConfigProposal", "malformed offline proposal signature")
	}
	unsigned := prop
	unsigned.OfflineSignatureHex = ""
	canon, err := crypto.CanonicalMarshal(unsigned)
	if err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	if !crypto.VerifyWithTrustedKeys(trustedConfigPubKeys, canon, sigBytes) {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "Kernel.ApplySignedConfigProposal", "offline config_admin signature invalid")
	}
	// Check if signer pubkey has been revoked!
	if revoked, _ := k.IsRevoked(ctx, principal.TenantID, principal.VerticalID, kernel.RevocationPublicKey, prop.OfflineSignerPubKey); revoked {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrRevoked, "Kernel.ApplySignedConfigProposal", "config_admin signing key has been revoked")
	}
	curCfg := k.Config()
	curHash, _ := config.ComputeConfigHash(curCfg)
	if prop.BaseConfigHash != "" && curHash != prop.BaseConfigHash {
		return kernel.ConfigVersionRecord{}, kernel.WrapError(kernel.ErrInvalidInput, "Kernel.ApplySignedConfigProposal", "base_config_hash mismatch (concurrent config change)")
	}
	nextCfg, err := config.DecodeYAMLStrict([]byte(prop.CanonicalYAML))
	if err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	if err := k.UpdateConfig(ctx, principal, nextCfg); err != nil {
		return kernel.ConfigVersionRecord{}, err
	}
	execHash, _ := config.ComputeExecutionContextHash(nextCfg, nil)
	return k.configHistoryStore.RecordVersion(ctx, kernel.ConfigVersionRecord{
		TenantID:             nextCfg.TenantID,
		VerticalID:           nextCfg.VerticalID,
		ConfigHash:           prop.ProposedConfigHash,
		PolicyHash:           prop.ProposedPolicyHash,
		ExecutionContextHash: execHash,
		Author:               prop.Author,
		Reason:               prop.Reason,
		SignedBy:             prop.OfflineSignerPubKey,
		ValidationStatus:     "valid_offline_signed",
		CanonicalYAML:        prop.CanonicalYAML,
		SignatureHex:         prop.OfflineSignatureHex,
		CreatedAt:            k.clock().UTC(),
	})
}
