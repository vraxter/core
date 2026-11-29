package ooda

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	defaultMaxArtifactBytes int64 = 2 << 20  // 2 MiB per artifact
	defaultMaxSessionBytes  int64 = 16 << 20 // 16 MiB total per session
)

// ArtifactWriterConfig configures confined, SHA-256-verified artifact emission.
type ArtifactWriterConfig struct {
	BaseDir          string
	Audit            kernel.AuditLedger
	MaxArtifactBytes int64
	MaxSessionBytes  int64
	Clock            func() time.Time
}

// ArtifactWriter safely materializes typed deliverables (e.g. .tf patches,
// ISO 27001 reports, post-mortems) inside <BaseDir>/<tenant>/<vertical>/<session>/,
// rejecting path traversal fail-closed and recording AUDIT_ARTIFACT_EMITTED.
type ArtifactWriter struct {
	baseDir          string
	audit            kernel.AuditLedger
	maxArtifactBytes int64
	maxSessionBytes  int64
	clock            func() time.Time

	mu           sync.Mutex
	sessionBytes map[string]int64
}

// NewArtifactWriter validates BaseDir and AuditLedger (fail-closed) and builds ArtifactWriter.
func NewArtifactWriter(cfg ArtifactWriterConfig) (*ArtifactWriter, error) {
	if strings.TrimSpace(cfg.BaseDir) == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewArtifactWriter", "base_dir is required")
	}
	if cfg.Audit == nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewArtifactWriter", "AuditLedger is required (fail-closed)")
	}
	absBase, err := filepath.Abs(strings.TrimSpace(cfg.BaseDir))
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewArtifactWriter", "failed resolving base_dir")
	}
	if err := os.MkdirAll(absBase, 0o700); err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewArtifactWriter", "failed creating base_dir")
	}
	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewArtifactWriter", "failed resolving base_dir symlinks")
	}
	maxArt := cfg.MaxArtifactBytes
	if maxArt <= 0 {
		maxArt = defaultMaxArtifactBytes
	}
	maxSess := cfg.MaxSessionBytes
	if maxSess <= 0 {
		maxSess = defaultMaxSessionBytes
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	return &ArtifactWriter{
		baseDir:          realBase,
		audit:            cfg.Audit,
		maxArtifactBytes: maxArt,
		maxSessionBytes:  maxSess,
		clock:            clock,
		sessionBytes:     make(map[string]int64),
	}, nil
}

// SanitizeArtifactFilename enforces a strict single-segment safe filename,
// rejecting empty values, path separators, "..", drive prefixes, hidden files,
// NUL bytes, and characters outside [A-Za-z0-9._-].
func SanitizeArtifactFilename(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > 128 {
		return "", kernel.WrapError(kernel.ErrInvalidInput, "SanitizeArtifactFilename", "filename must be 1..128 chars")
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, `/\:`+"\x00") || strings.HasPrefix(name, ".") {
		return "", kernel.WrapError(kernel.ErrInvalidInput, "SanitizeArtifactFilename", "path traversal or forbidden filename character rejected")
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !ok {
			return "", kernel.WrapError(kernel.ErrInvalidInput, "SanitizeArtifactFilename", "filename contains disallowed character")
		}
	}
	if filepath.Base(name) != name {
		return "", kernel.WrapError(kernel.ErrInvalidInput, "SanitizeArtifactFilename", "filename must be a single path segment")
	}
	return name, nil
}

// Emit validates filename and quotas, writes the artifact atomically inside
// <BaseDir>/<tenant>/<vertical>/<session>/<filename>, computes SHA-256, and
// writes AUDIT_ARTIFACT_EMITTED fail-closed (deleting the file if audit fails).
func (w *ArtifactWriter) Emit(
	ctx context.Context,
	principal kernel.Principal,
	sessionID, correlationID string,
	spec kernel.ArtifactSpec,
) (kernel.ArtifactOutput, error) {
	if w == nil {
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrInvalidConfig, "ArtifactWriter.Emit", "ArtifactWriter is nil")
	}
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.ArtifactOutput{}, err
	}
	cleanSession, err := sanitizePathSegment(sessionID)
	if err != nil {
		return kernel.ArtifactOutput{}, err
	}
	safeName, err := SanitizeArtifactFilename(spec.Filename)
	if err != nil {
		if _, auditErr := w.audit.Append(ctx, kernel.AuditEntryInput{
			TenantID:      principal.TenantID,
			VerticalID:    principal.VerticalID,
			PrincipalID:   principal.ID,
			PrincipalRole: principal.Role,
			Kind:          kernel.AuditAccessDenied,
			CorrelationID: correlationID,
			Summary:       fmt.Sprintf("blocked unsafe artifact filename %q: %s", spec.Filename, err.Error()),
		}); auditErr != nil {
			return kernel.ArtifactOutput{}, errors.Join(err, kernel.WrapError(kernel.ErrAuditFailure, "ArtifactWriter.Emit", auditErr.Error()))
		}
		return kernel.ArtifactOutput{}, err
	}

	data := []byte(spec.Content)
	byteSize := int64(len(data))
	if byteSize > w.maxArtifactBytes {
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrQuotaExceeded, "ArtifactWriter.Emit", "artifact exceeds max_artifact_bytes")
	}

	sessionScope := principal.TenantID + "|" + principal.VerticalID + "|" + cleanSession
	w.mu.Lock()
	if w.sessionBytes[sessionScope]+byteSize > w.maxSessionBytes {
		w.mu.Unlock()
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrQuotaExceeded, "ArtifactWriter.Emit", "session artifact quota exceeded")
	}
	w.sessionBytes[sessionScope] += byteSize
	w.mu.Unlock()

	sessionDir := filepath.Join(w.baseDir, principal.TenantID, principal.VerticalID, cleanSession)
	if err := ensureNoSymlinksUnderBase(w.baseDir, []string{principal.TenantID, principal.VerticalID, cleanSession}); err != nil {
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, err
	}
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, fmt.Errorf("create artifact dir: %w", err)
	}
	realSessionDir, err := filepath.EvalSymlinks(sessionDir)
	if err != nil || !strings.HasPrefix(realSessionDir, w.baseDir+string(filepath.Separator)) {
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrInvalidInput, "ArtifactWriter.Emit", "resolved session directory escaped confined root")
	}
	absTarget := filepath.Join(realSessionDir, safeName)
	if !strings.HasPrefix(absTarget, realSessionDir+string(filepath.Separator)) {
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrInvalidInput, "ArtifactWriter.Emit", "resolved artifact path escaped confined directory")
	}
	if err := rejectSymlinkTarget(absTarget); err != nil {
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, err
	}

	tmpPath, err := writeArtifactTempFile(realSessionDir, data)
	if err != nil {
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, err
	}
	removeTmp := func() { _ = os.Remove(tmpPath) }

	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	artID, err := uuid.NewV7()
	if err != nil {
		removeTmp()
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrCryptoFailure, "ArtifactWriter.Emit", "UUIDv7 failed")
	}
	mediaType := strings.TrimSpace(spec.MediaType)
	if mediaType == "" {
		mediaType = "text/plain; charset=utf-8"
	}
	out := kernel.ArtifactOutput{
		ArtifactID:  artID.String(),
		Filename:    safeName,
		MediaType:   mediaType,
		SHA256:      shaHex,
		ByteSize:    byteSize,
		StoragePath: absTarget,
		CreatedAt:   w.clock().UTC(),
	}

	// Audit-Before-Act: commit AUDIT_ARTIFACT_EMITTED before atomically
	// promoting the temp file into absTarget so an audit failure never deletes
	// or corrupts any previously committed artifact at absTarget.
	payload, _ := json.Marshal(map[string]any{
		"artifact_id":  out.ArtifactID,
		"session_id":   cleanSession,
		"filename":     out.Filename,
		"media_type":   out.MediaType,
		"sha256":       out.SHA256,
		"byte_size":    out.ByteSize,
		"storage_path": out.StoragePath,
	})
	if _, auditErr := w.audit.Append(ctx, kernel.AuditEntryInput{
		TenantID:      principal.TenantID,
		VerticalID:    principal.VerticalID,
		PrincipalID:   principal.ID,
		PrincipalRole: principal.Role,
		Kind:          kernel.AuditArtifactEmitted,
		CorrelationID: correlationID,
		Summary:       fmt.Sprintf("artifact emitted: %s (%d bytes, sha256=%s)", out.Filename, out.ByteSize, out.SHA256[:12]),
		Payload:       payload,
	}); auditErr != nil {
		removeTmp()
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, kernel.WrapError(kernel.ErrAuditFailure, "ArtifactWriter.Emit", auditErr.Error())
	}

	if err := rejectSymlinkTarget(absTarget); err != nil {
		removeTmp()
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, err
	}
	if err := os.Rename(tmpPath, absTarget); err != nil {
		removeTmp()
		w.refundQuota(sessionScope, byteSize)
		return kernel.ArtifactOutput{}, fmt.Errorf("promote artifact temp file: %w", err)
	}
	return out, nil
}

func (w *ArtifactWriter) refundQuota(scope string, n int64) {
	w.mu.Lock()
	w.sessionBytes[scope] -= n
	w.mu.Unlock()
}

func sanitizePathSegment(seg string) (string, error) {
	s := strings.TrimSpace(seg)
	if s == "" || s == "." || s == ".." || strings.HasPrefix(s, ".") || strings.Contains(s, "..") || strings.ContainsAny(s, `/\:`+"\x00") {
		return "", kernel.WrapError(kernel.ErrInvalidInput, "ArtifactWriter", "invalid session directory segment")
	}
	return s, nil
}

func ensureNoSymlinksUnderBase(baseDir string, segments []string) error {
	cur := baseDir
	for _, seg := range segments {
		cur = filepath.Join(cur, seg)
		if err := rejectSymlinkTarget(cur); err != nil {
			return err
		}
	}
	return nil
}

func rejectSymlinkTarget(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return kernel.WrapError(kernel.ErrInvalidInput, "ArtifactWriter", "lstat check failed")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return kernel.WrapError(kernel.ErrInvalidInput, "ArtifactWriter", "symlinks are unconditionally forbidden in artifact storage")
	}
	return nil
}

func writeArtifactTempFile(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".vraxter-art-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create temp artifact: %w", err)
	}
	tmpPath := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod temp artifact: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write temp artifact: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("sync temp artifact: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close temp artifact: %w", err)
	}
	return tmpPath, nil
}
