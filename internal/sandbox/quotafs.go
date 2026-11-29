package sandbox

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/google/uuid"
	experimentalsys "github.com/tetratelabs/wazero/experimental/sys"
	"github.com/tetratelabs/wazero/experimental/sysfs"

	"github.com/vraxter/core/pkg/kernel"
)

type quotaNode struct {
	size      int64
	openCount int
	unlinked  bool
}

// QuotaFS enforces hard disk-byte, file-size, and file-count quotas over an
// ephemeral per-execution directory isolated at:
//
//	<workDir>/<tenant_id>/<vertical_id>/<exec_uuidv7>
//
// Symlinks, hard links, and path traversal ("..") are unconditionally blocked.
type QuotaFS struct {
	rootDir      string
	maxDiskBytes int64
	maxFileBytes int64
	maxFiles     int

	mu            sync.Mutex
	usedBytes     int64
	nodes         map[string]*quotaNode
	orphans       map[*quotaNode]struct{}
	quotaBreached bool
}

// NewQuotaFS creates an isolated ephemeral execution root under workDir.
func NewQuotaFS(workDir, tenantID, verticalID string, limits kernel.ResourceLimits) (*QuotaFS, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	if err := kernel.ValidateTenantID(tenantID); err != nil {
		return nil, err
	}
	if err := kernel.ValidateVerticalID(verticalID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(workDir) == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewQuotaFS", "sandbox work_dir is required")
	}
	if limits.MaxDiskBytes <= 0 || limits.MaxFileBytes <= 0 || limits.MaxFiles <= 0 {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewQuotaFS", "QuotaFS limits must be positive")
	}
	execID, err := uuid.NewV7()
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewQuotaFS", "failed to generate execution UUIDv7")
	}
	absWork, err := filepath.Abs(workDir)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewQuotaFS", "failed to resolve sandbox work_dir")
	}
	root := filepath.Join(absWork, tenantID, verticalID, execID.String())
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, kernel.WrapError(kernel.ErrQuotaExceeded, "NewQuotaFS", "failed to create ephemeral sandbox directory")
	}
	return &QuotaFS{
		rootDir:      root,
		maxDiskBytes: limits.MaxDiskBytes,
		maxFileBytes: limits.MaxFileBytes,
		maxFiles:     limits.MaxFiles,
		nodes:        make(map[string]*quotaNode),
		orphans:      make(map[*quotaNode]struct{}),
	}, nil
}

// RootDir returns the ephemeral isolated directory path.
func (q *QuotaFS) RootDir() string { return q.rootDir }

// UsedBytes returns the current accounted bytes written inside QuotaFS.
func (q *QuotaFS) UsedBytes() int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.usedBytes
}

// QuotaBreached reports whether a guest write was rejected for hitting a hard quota.
func (q *QuotaFS) QuotaBreached() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.quotaBreached
}

// WriteFile writes data to relPath enforcing path safety, MaxFiles, MaxFileBytes, and MaxDiskBytes.
func (q *QuotaFS) WriteFile(relPath string, data []byte) error {
	clean, fullPath, err := q.resolveSafePath(relPath)
	if err != nil {
		return err
	}
	size := int64(len(data))
	if size > q.maxFileBytes {
		q.markBreached()
		return kernel.WrapError(kernel.ErrQuotaExceeded, "QuotaFS.WriteFile", "file exceeds max_file_bytes")
	}

	key := quotaKey(clean)
	q.mu.Lock()
	defer q.mu.Unlock()

	existing, existed := q.nodes[key]
	var prevSize int64
	if existed {
		prevSize = existing.size
	}
	if !existed && q.entryCountLocked() >= q.maxFiles {
		q.quotaBreached = true
		return kernel.WrapError(kernel.ErrQuotaExceeded, "QuotaFS.WriteFile", "max_files quota exceeded")
	}
	projected := q.usedBytes - prevSize + size
	if projected > q.maxDiskBytes {
		q.quotaBreached = true
		return kernel.WrapError(kernel.ErrQuotaExceeded, "QuotaFS.WriteFile", "max_disk_bytes quota exceeded")
	}

	if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "QuotaFS.WriteFile", "mkdir failed")
	}
	if err := os.WriteFile(fullPath, data, 0o600); err != nil {
		return kernel.WrapError(kernel.ErrQuotaExceeded, "QuotaFS.WriteFile", "write failed")
	}

	if existing == nil {
		q.nodes[key] = &quotaNode{size: size}
	} else {
		existing.size = size
	}
	q.adjustUsedLocked(size - prevSize)
	return nil
}

// ReadFile reads a file strictly inside QuotaFS without following symlinks.
func (q *QuotaFS) ReadFile(relPath string) ([]byte, error) {
	_, fullPath, err := q.resolveSafePath(relPath)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(fullPath)
}

// Cleanup deterministically removes the entire ephemeral execution directory.
func (q *QuotaFS) Cleanup() error {
	if q == nil || q.rootDir == "" {
		return nil
	}
	return os.RemoveAll(q.rootDir)
}

// SysFS returns a wazero experimental/sys.FS enforcing QuotaFS limits and
// blocking symlinks and path traversal on every WASI filesystem call.
func (q *QuotaFS) SysFS() experimentalsys.FS {
	return &quotaSysFS{
		q:    q,
		base: sysfs.DirFS(q.rootDir),
	}
}

func (q *QuotaFS) entryCountLocked() int {
	return len(q.nodes) + len(q.orphans)
}

func (q *QuotaFS) adjustUsedLocked(delta int64) {
	q.usedBytes += delta
	if q.usedBytes < 0 {
		q.usedBytes = 0
	}
}

func (q *QuotaFS) markBreached() {
	q.mu.Lock()
	q.quotaBreached = true
	q.mu.Unlock()
}

func quotaKey(cleanPosix string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(cleanPosix)
	}
	return cleanPosix
}

func (q *QuotaFS) resolveSafePath(relPath string) (string, string, error) {
	if strings.ContainsRune(relPath, '\x00') || strings.ContainsRune(relPath, '\\') {
		return "", "", kernel.WrapError(kernel.ErrPolicyDenied, "QuotaFS.resolveSafePath", "forbidden path characters")
	}
	trimmed := strings.TrimPrefix(relPath, "/")
	if trimmed == "" || trimmed == "." {
		return ".", q.rootDir, nil
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." || strings.ContainsRune(seg, ':') || isWindowsReservedDevice(seg) {
			return "", "", kernel.WrapError(kernel.ErrPolicyDenied, "QuotaFS.resolveSafePath", "path traversal or reserved name blocked")
		}
		if seg != "" && seg != "." && strings.TrimRight(seg, ". ") != seg {
			return "", "", kernel.WrapError(kernel.ErrPolicyDenied, "QuotaFS.resolveSafePath", "trailing dot or space in path segment blocked")
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", "", kernel.WrapError(kernel.ErrPolicyDenied, "QuotaFS.resolveSafePath", "path escapes sandbox root")
	}

	fullPath := filepath.Join(q.rootDir, filepath.FromSlash(cleaned))
	rel, err := filepath.Rel(q.rootDir, fullPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", "", kernel.WrapError(kernel.ErrPolicyDenied, "QuotaFS.resolveSafePath", "resolved path escapes sandbox root")
	}
	if err := ensureNoSymlinks(q.rootDir, cleaned); err != nil {
		return "", "", err
	}
	return cleaned, fullPath, nil
}

func ensureNoSymlinks(rootDir, cleanPosix string) error {
	cur := rootDir
	for _, seg := range strings.Split(cleanPosix, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return kernel.WrapError(kernel.ErrPolicyDenied, "ensureNoSymlinks", "lstat failed")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return kernel.WrapError(kernel.ErrPolicyDenied, "ensureNoSymlinks", "symlinks are unconditionally forbidden inside QuotaFS")
		}
	}
	return nil
}

func isWindowsReservedDevice(seg string) bool {
	trimmed := strings.TrimRight(seg, ". ")
	base := strings.ToUpper(strings.Split(trimmed, ".")[0])
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}
