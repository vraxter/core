package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/vraxter/core/pkg/kernel"
)

const maxJSONLLineBytes = 4 << 20

var errJSONLRotated = errors.New("jsonl rotated during snapshot capture")

// JSONLSink appends forensic AuditEntry lines to a rotating JSONL log file
// with mandatory fsync() after every entry.
type JSONLSink struct {
	rotMu          sync.RWMutex
	rotGen         uint64
	basePath       string
	maxFileBytes   int64
	maxBackups     int
	file           *os.File
	size           int64
	lastWrittenSeq uint64
	dirtyRollback  bool
	syncFn         func(*os.File) error
}

// OpenJSONLSink opens (or creates) a rotating JSONL audit sink at basePath.
func OpenJSONLSink(basePath string, maxFileBytes int64, maxBackups int) (*JSONLSink, error) {
	trimmed := strings.TrimSpace(basePath)
	if trimmed == "" || maxFileBytes <= 0 || maxBackups <= 0 {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "OpenJSONLSink", "basePath, maxFileBytes, and maxBackups must be valid")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "OpenJSONLSink", "failed to resolve JSONL path")
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, kernel.WrapError(kernel.ErrAuditFailure, "OpenJSONLSink", "failed to create audit directory")
	}
	f, size, err := openAppendFile(absPath)
	if err != nil {
		return nil, err
	}
	return &JSONLSink{
		basePath:     absPath,
		maxFileBytes: maxFileBytes,
		maxBackups:   maxBackups,
		file:         f,
		size:         size,
		syncFn:       func(file *os.File) error { return file.Sync() },
	}, nil
}

// SetSyncFunc overrides the fsync implementation (intended for deterministic
// fail-closed fault injection tests). Passing nil restores os.File.Sync.
func (s *JSONLSink) SetSyncFunc(fn func(*os.File) error) {
	if fn == nil {
		s.syncFn = func(file *os.File) error { return file.Sync() }
		return
	}
	s.syncFn = fn
}

// BasePath returns the active JSONL file path.
func (s *JSONLSink) BasePath() string { return s.basePath }

// MaxBackups returns the configured backup retention count.
func (s *JSONLSink) MaxBackups() int { return s.maxBackups }

// SnapshotMeta returns the current active file byte offset and rotation generation.
// Must be called under Ledger.mu so it aligns atomically with lastSeq/lastHash.
func (s *JSONLSink) SnapshotMeta() (activeSize int64, rotGen uint64) {
	if s == nil {
		return 0, 0
	}
	return s.size, s.rotGen
}

// SetLastWrittenSeq seeds the highest sequence number already durably persisted
// in JSONL so pendingJSONL retries remain strictly idempotent.
func (s *JSONLSink) SetLastWrittenSeq(seq uint64) {
	if s != nil && seq > s.lastWrittenSeq {
		s.lastWrittenSeq = seq
	}
}

// Append marshals entry as a single JSON line, rotates if needed, writes all
// bytes, and executes fsync(). Any write or sync error aborts fail-closed.
func (s *JSONLSink) Append(entry kernel.AuditEntry) error {
	if s == nil || s.file == nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", "sink is closed")
	}
	if s.lastWrittenSeq > 0 && entry.Seq > 0 && entry.Seq <= s.lastWrittenSeq {
		return nil
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", "marshal audit entry failed")
	}
	line = append(line, '\n')
	if len(line) > maxJSONLLineBytes {
		return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", fmt.Sprintf("audit entry exceeds %d-byte JSONL line ceiling", maxJSONLLineBytes))
	}

	if s.dirtyRollback {
		if !s.rollback(s.size) {
			return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", "previous jsonl rollback recovery failed")
		}
		s.dirtyRollback = false
	}

	if s.size > 0 && s.size+int64(len(line)) > s.maxFileBytes {
		if err := s.rotate(); err != nil {
			return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", "log rotation failed: "+err.Error())
		}
	}

	prevSize := s.size
	n, err := s.file.Write(line)
	if err != nil {
		if n > 0 && !s.rollback(prevSize) {
			s.dirtyRollback = true
		}
		return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", "write failed: "+err.Error())
	}
	if n != len(line) {
		if !s.rollback(prevSize) {
			s.dirtyRollback = true
		}
		return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", "short write on audit JSONL")
	}
	if err := s.syncFn(s.file); err != nil {
		if !s.rollback(prevSize) {
			s.dirtyRollback = true
		}
		return kernel.WrapError(kernel.ErrAuditFailure, "JSONLSink.Append", "fsync failed: "+err.Error())
	}
	s.size += int64(n)
	if entry.Seq > s.lastWrittenSeq {
		s.lastWrittenSeq = entry.Seq
	}
	return nil
}

func (s *JSONLSink) rollback(prevSize int64) bool {
	if s.file == nil {
		return false
	}
	if err := s.file.Truncate(prevSize); err != nil {
		return false
	}
	pos, seekErr := s.file.Seek(prevSize, io.SeekStart)
	if seekErr != nil {
		return false
	}
	s.size = pos
	return true
}

// ReadAll reads all rotated backup files (oldest -> newest) followed by the
// active JSONL file.
func (s *JSONLSink) ReadAll() ([]kernel.AuditEntry, error) {
	return ReadAllJSONL(s.basePath, s.maxBackups)
}

// Close flushes and closes the active JSONL file handle.
func (s *JSONLSink) Close() error {
	if s == nil || s.file == nil {
		return nil
	}
	syncErr := s.syncFn(s.file)
	closeErr := s.file.Close()
	s.file = nil
	return errors.Join(syncErr, closeErr)
}

func (s *JSONLSink) rotate() error {
	s.rotMu.Lock()
	defer s.rotMu.Unlock()

	if err := s.syncFn(s.file); err != nil {
		return fmt.Errorf("pre-rotate sync: %w", err)
	}
	if err := s.file.Close(); err != nil {
		return fmt.Errorf("pre-rotate close: %w", err)
	}
	s.file = nil

	reopenActive := func() {
		if f, size, err := openAppendFile(s.basePath); err == nil {
			s.file = f
			s.size = size
		}
	}

	oldest := backupPath(s.basePath, s.maxBackups)
	if err := os.Remove(oldest); err != nil && !errors.Is(err, os.ErrNotExist) {
		reopenActive()
		return fmt.Errorf("remove oldest backup: %w", err)
	}
	for i := s.maxBackups - 1; i >= 1; i-- {
		src := backupPath(s.basePath, i)
		dst := backupPath(s.basePath, i+1)
		if _, err := os.Stat(src); err == nil {
			if err := os.Rename(src, dst); err != nil {
				reopenActive()
				return fmt.Errorf("rotate %d->%d: %w", i, i+1, err)
			}
		}
	}
	if err := os.Rename(s.basePath, backupPath(s.basePath, 1)); err != nil {
		reopenActive()
		return fmt.Errorf("rename active to .1: %w", err)
	}
	f, size, err := openAppendFile(s.basePath)
	if err != nil {
		_ = os.Rename(backupPath(s.basePath, 1), s.basePath)
		reopenActive()
		return err
	}
	s.file = f
	s.size = size
	s.rotGen++
	return nil
}

// ReadAllJSONL parses all chronological entries across rotated JSONL files.
func ReadAllJSONL(basePath string, maxBackups int) ([]kernel.AuditEntry, error) {
	paths := make([]string, 0, maxBackups+1)
	for i := maxBackups; i >= 1; i-- {
		p := backupPath(basePath, i)
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	if _, err := os.Stat(basePath); err == nil {
		paths = append(paths, basePath)
	}

	var entries []kernel.AuditEntry
	for _, p := range paths {
		fileEntries, err := readSingleJSONLFile(p)
		if err != nil {
			return nil, err
		}
		entries = append(entries, fileEntries...)
	}
	return entries, nil
}

func readSingleJSONLFile(path string) ([]kernel.AuditEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open jsonl %s: %w", path, err)
	}
	defer f.Close()

	var entries []kernel.AuditEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), maxJSONLLineBytes)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			continue
		}
		var e kernel.AuditEntry
		if err := json.Unmarshal([]byte(text), &e); err != nil {
			return nil, kernel.WrapError(
				kernel.ErrAuditTampered,
				"readSingleJSONLFile",
				fmt.Sprintf("corrupted JSONL at %s line %d", filepath.Base(path), lineNum),
			)
		}
		e.Timestamp = e.Timestamp.UTC()
		entries = append(entries, e)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan jsonl %s: %w", path, err)
	}
	return entries, nil
}

func openAppendFile(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, 0, kernel.WrapError(kernel.ErrAuditFailure, "openAppendFile", "failed to open JSONL audit file")
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		_ = f.Close()
		return nil, 0, kernel.WrapError(kernel.ErrAuditFailure, "openAppendFile", "failed to seek JSONL audit file")
	}
	return f, size, nil
}

func backupPath(basePath string, index int) string {
	return basePath + "." + strconv.Itoa(index)
}
