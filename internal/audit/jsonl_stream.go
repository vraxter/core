package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

type auditEntryIter interface {
	Next() (kernel.AuditEntry, bool, error)
	Close() error
}

type jsonlStreamSource struct {
	path      string
	byteLimit int64 // >= 0 limits reads via io.LimitReader; < 0 reads to EOF
}

// jsonlStreamIter streams AuditEntry records chronologically across rotated
// JSONL backup files and the active file using O(1) memory and at most 1 open FD.
type jsonlStreamIter struct {
	sources  []jsonlStreamSource
	idx      int
	curFile  *os.File
	scanner  *bufio.Scanner
	curName  string
	lineNum  int
	buf      []byte
	closed   bool
	unlockFn func()
}

func openJSONLAllStream(basePath string, maxBackups int) *jsonlStreamIter {
	sources := make([]jsonlStreamSource, 0, maxBackups+1)
	for i := maxBackups; i >= 1; i-- {
		p := backupPath(basePath, i)
		if _, err := os.Stat(p); err == nil {
			sources = append(sources, jsonlStreamSource{path: p, byteLimit: -1})
		}
	}
	if _, err := os.Stat(basePath); err == nil {
		sources = append(sources, jsonlStreamSource{path: basePath, byteLimit: -1})
	}
	return &jsonlStreamIter{sources: sources, buf: make([]byte, 64*1024)}
}

// openJSONLSnapshotStream opens a streaming JSONL iterator pinned to the exact
// committed prefix [0, activeSizeLimit) under s.rotMu.RLock. Normal non-rotating
// Append writes proceed concurrently without blocking.
func openJSONLSnapshotStream(s *JSONLSink, activeSizeLimit int64, expectedRotGen uint64) (*jsonlStreamIter, bool, error) {
	s.rotMu.RLock()
	if s.rotGen != expectedRotGen {
		s.rotMu.RUnlock()
		return nil, false, errJSONLRotated
	}

	sources := make([]jsonlStreamSource, 0, s.maxBackups+1)
	for i := s.maxBackups; i >= 1; i-- {
		p := backupPath(s.basePath, i)
		if _, err := os.Stat(p); err == nil {
			sources = append(sources, jsonlStreamSource{path: p, byteLimit: -1})
		}
	}

	info, err := os.Stat(s.basePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && activeSizeLimit == 0 {
			return &jsonlStreamIter{sources: sources, buf: make([]byte, 64*1024), unlockFn: s.rotMu.RUnlock}, false, nil
		}
		s.rotMu.RUnlock()
		return nil, false, fmt.Errorf("stat active jsonl %s: %w", s.basePath, err)
	}
	if info.Size() < activeSizeLimit {
		s.rotMu.RUnlock()
		return nil, false, kernel.WrapError(
			kernel.ErrAuditTampered,
			"JSONLSink.OpenSnapshotStream",
			fmt.Sprintf("active JSONL truncated: size %d < committed snapshot %d", info.Size(), activeSizeLimit),
		)
	}
	hasTrailing := info.Size() > activeSizeLimit
	if activeSizeLimit > 0 {
		sources = append(sources, jsonlStreamSource{path: s.basePath, byteLimit: activeSizeLimit})
	}
	return &jsonlStreamIter{sources: sources, buf: make([]byte, 64*1024), unlockFn: s.rotMu.RUnlock}, hasTrailing, nil
}

func (it *jsonlStreamIter) Next() (kernel.AuditEntry, bool, error) {
	for {
		if it.scanner == nil {
			if it.idx >= len(it.sources) {
				return kernel.AuditEntry{}, false, nil
			}
			src := it.sources[it.idx]
			it.idx++
			f, err := os.Open(src.path)
			if err != nil {
				return kernel.AuditEntry{}, false, fmt.Errorf("open jsonl %s: %w", src.path, err)
			}
			it.curFile = f
			it.curName = filepath.Base(src.path)
			it.lineNum = 0
			var r io.Reader = f
			if src.byteLimit >= 0 {
				r = io.LimitReader(f, src.byteLimit)
			}
			sc := bufio.NewScanner(r)
			sc.Buffer(it.buf, maxJSONLLineBytes)
			it.scanner = sc
		}

		if it.scanner.Scan() {
			it.lineNum++
			text := strings.TrimSpace(it.scanner.Text())
			if text == "" {
				continue
			}
			var e kernel.AuditEntry
			if err := json.Unmarshal([]byte(text), &e); err != nil {
				return kernel.AuditEntry{}, false, kernel.WrapError(
					kernel.ErrAuditTampered,
					"readSingleJSONLFile",
					fmt.Sprintf("corrupted JSONL at %s line %d", it.curName, it.lineNum),
				)
			}
			e.Timestamp = e.Timestamp.UTC()
			return e, true, nil
		}

		if err := it.scanner.Err(); err != nil {
			return kernel.AuditEntry{}, false, fmt.Errorf("scan jsonl %s: %w", it.curName, err)
		}
		_ = it.curFile.Close()
		it.curFile = nil
		it.scanner = nil
	}
}

func (it *jsonlStreamIter) Close() error {
	if it == nil || it.closed {
		return nil
	}
	it.closed = true
	var closeErr error
	if it.curFile != nil {
		closeErr = it.curFile.Close()
		it.curFile = nil
	}
	it.scanner = nil
	if it.unlockFn != nil {
		it.unlockFn()
		it.unlockFn = nil
	}
	return closeErr
}

// scanJSONLTailMeta streams all JSONL lines in O(1) RAM, returning total entry
// count and the final entry's sequence number (or ErrAuditTampered on corruption).
func scanJSONLTailMeta(basePath string, maxBackups int) (count uint64, lastSeq uint64, err error) {
	it := openJSONLAllStream(basePath, maxBackups)
	defer it.Close()
	for {
		e, ok, nErr := it.Next()
		if nErr != nil {
			return 0, 0, nErr
		}
		if !ok {
			return count, lastSeq, nil
		}
		count++
		lastSeq = e.Seq
	}
}
