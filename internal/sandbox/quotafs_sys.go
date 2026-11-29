package sandbox

import (
	"io"
	"io/fs"
	"math"
	"strings"

	experimentalsys "github.com/tetratelabs/wazero/experimental/sys"
	wzerosys "github.com/tetratelabs/wazero/sys"
)

type quotaSysFS struct {
	experimentalsys.UnimplementedFS
	q    *QuotaFS
	base experimentalsys.FS
}

func (s *quotaSysFS) OpenFile(name string, flag experimentalsys.Oflag, perm fs.FileMode) (experimentalsys.File, experimentalsys.Errno) {
	clean, _, err := s.q.resolveSafePath(name)
	if err != nil {
		return nil, experimentalsys.EPERM
	}
	if clean == "." {
		return s.base.OpenFile(clean, flag, perm)
	}
	creating := flag&experimentalsys.O_CREAT != 0
	truncating := flag&experimentalsys.O_TRUNC != 0
	if truncating && flag&(experimentalsys.O_WRONLY|experimentalsys.O_RDWR) == 0 {
		return nil, experimentalsys.EINVAL
	}

	key := quotaKey(clean)
	s.q.mu.Lock()
	defer s.q.mu.Unlock()

	node, existed := s.q.nodes[key]
	if creating && !existed && s.q.entryCountLocked() >= s.q.maxFiles {
		s.q.quotaBreached = true
		return nil, experimentalsys.EIO
	}

	f, errno := s.base.OpenFile(clean, flag, perm)
	if errno != 0 {
		return nil, errno
	}
	isDir, _ := f.IsDir()
	if isDir {
		return f, 0
	}

	var diskSize int64
	if st, stErr := f.Stat(); stErr == 0 && st.Size > 0 {
		diskSize = st.Size
	}

	if node == nil {
		node = &quotaNode{size: diskSize}
		s.q.nodes[key] = node
		s.q.adjustUsedLocked(diskSize)
	} else if diskSize != node.size {
		s.q.adjustUsedLocked(diskSize - node.size)
		node.size = diskSize
	}
	node.openCount++

	return &quotaSysFile{
		File:       f,
		q:          s.q,
		node:       node,
		appendMode: flag&experimentalsys.O_APPEND != 0,
	}, 0
}

func (s *quotaSysFS) Lstat(name string) (wzerosys.Stat_t, experimentalsys.Errno) {
	clean, _, err := s.q.resolveSafePath(name)
	if err != nil {
		return wzerosys.Stat_t{}, experimentalsys.EPERM
	}
	return s.base.Lstat(clean)
}

func (s *quotaSysFS) Stat(name string) (wzerosys.Stat_t, experimentalsys.Errno) {
	clean, _, err := s.q.resolveSafePath(name)
	if err != nil {
		return wzerosys.Stat_t{}, experimentalsys.EPERM
	}
	return s.base.Stat(clean)
}

func (s *quotaSysFS) Mkdir(name string, perm fs.FileMode) experimentalsys.Errno {
	clean, _, err := s.q.resolveSafePath(name)
	if err != nil {
		return experimentalsys.EPERM
	}
	key := quotaKey(clean)
	s.q.mu.Lock()
	defer s.q.mu.Unlock()

	_, existed := s.q.nodes[key]
	if !existed && s.q.entryCountLocked() >= s.q.maxFiles {
		s.q.quotaBreached = true
		return experimentalsys.EIO
	}
	errno := s.base.Mkdir(clean, perm)
	if errno == 0 && !existed {
		s.q.nodes[key] = &quotaNode{}
	}
	return errno
}

func (s *quotaSysFS) Rmdir(name string) experimentalsys.Errno {
	clean, _, err := s.q.resolveSafePath(name)
	if err != nil {
		return experimentalsys.EPERM
	}
	key := quotaKey(clean)
	s.q.mu.Lock()
	defer s.q.mu.Unlock()

	errno := s.base.Rmdir(clean)
	if errno == 0 {
		delete(s.q.nodes, key)
	}
	return errno
}

func (s *quotaSysFS) Unlink(name string) experimentalsys.Errno {
	clean, _, err := s.q.resolveSafePath(name)
	if err != nil {
		return experimentalsys.EPERM
	}
	key := quotaKey(clean)
	s.q.mu.Lock()
	defer s.q.mu.Unlock()

	errno := s.base.Unlink(clean)
	if errno != 0 {
		return errno
	}
	if node, ok := s.q.nodes[key]; ok {
		delete(s.q.nodes, key)
		if node.openCount > 0 {
			node.unlinked = true
			s.q.orphans[node] = struct{}{}
		} else {
			s.q.adjustUsedLocked(-node.size)
		}
	}
	return 0
}

func (s *quotaSysFS) Rename(from, to string) experimentalsys.Errno {
	cleanFrom, _, err1 := s.q.resolveSafePath(from)
	cleanTo, _, err2 := s.q.resolveSafePath(to)
	if err1 != nil || err2 != nil {
		return experimentalsys.EPERM
	}
	keyFrom := quotaKey(cleanFrom)
	keyTo := quotaKey(cleanTo)

	s.q.mu.Lock()
	defer s.q.mu.Unlock()

	errno := s.base.Rename(cleanFrom, cleanTo)
	if errno != 0 {
		return errno
	}
	if keyFrom == keyTo {
		return 0
	}

	fromPrefix := keyFrom + "/"
	toPrefix := keyTo + "/"
	type movedEntry struct {
		oldKey string
		newKey string
		node   *quotaNode
	}
	var moved []movedEntry
	for k, n := range s.q.nodes {
		if k == keyFrom {
			moved = append(moved, movedEntry{oldKey: k, newKey: keyTo, node: n})
		} else if strings.HasPrefix(k, fromPrefix) {
			moved = append(moved, movedEntry{oldKey: k, newKey: toPrefix + strings.TrimPrefix(k, fromPrefix), node: n})
		}
	}
	for _, m := range moved {
		delete(s.q.nodes, m.oldKey)
	}
	for _, m := range moved {
		if prevTo, okTo := s.q.nodes[m.newKey]; okTo && prevTo != m.node {
			if prevTo.openCount > 0 {
				prevTo.unlinked = true
				s.q.orphans[prevTo] = struct{}{}
			} else {
				s.q.adjustUsedLocked(-prevTo.size)
			}
		}
		s.q.nodes[m.newKey] = m.node
	}
	return 0
}

func (s *quotaSysFS) Link(string, string) experimentalsys.Errno     { return experimentalsys.EPERM }
func (s *quotaSysFS) Symlink(string, string) experimentalsys.Errno  { return experimentalsys.EPERM }
func (s *quotaSysFS) Readlink(string) (string, experimentalsys.Errno) { return "", experimentalsys.EPERM }

type quotaSysFile struct {
	experimentalsys.File
	q          *QuotaFS
	node       *quotaNode
	appendMode bool
	closed     bool
}

func (f *quotaSysFile) Close() experimentalsys.Errno {
	f.q.mu.Lock()
	defer f.q.mu.Unlock()

	errno := f.File.Close()
	if !f.closed {
		f.closed = true
		f.node.openCount--
		if f.node.unlinked && f.node.openCount <= 0 {
			f.q.adjustUsedLocked(-f.node.size)
			delete(f.q.orphans, f.node)
		}
	}
	return errno
}

func (f *quotaSysFile) SetAppend(enable bool) experimentalsys.Errno {
	f.q.mu.Lock()
	defer f.q.mu.Unlock()

	errno := f.File.SetAppend(enable)
	if errno == 0 {
		f.appendMode = enable
	}
	return errno
}

func (f *quotaSysFile) Write(buf []byte) (int, experimentalsys.Errno) {
	f.q.mu.Lock()
	defer f.q.mu.Unlock()

	var baseOff int64
	if f.appendMode || f.File.IsAppend() {
		baseOff = f.currentTrackedSizeLocked()
	} else {
		curOff, errno := f.File.Seek(0, io.SeekCurrent)
		if errno != 0 {
			baseOff = f.currentTrackedSizeLocked()
		} else {
			baseOff = curOff
		}
	}
	if baseOff < 0 || int64(len(buf)) > math.MaxInt64-baseOff {
		f.q.quotaBreached = true
		return 0, experimentalsys.EIO
	}
	if err := f.checkQuotaLocked(baseOff + int64(len(buf))); err != 0 {
		return 0, err
	}
	n, errno := f.File.Write(buf)
	if n > 0 {
		f.recordSizeLocked(baseOff + int64(n))
	}
	return n, errno
}

func (f *quotaSysFile) Pwrite(buf []byte, off int64) (int, experimentalsys.Errno) {
	if off < 0 {
		return 0, experimentalsys.EINVAL
	}
	f.q.mu.Lock()
	defer f.q.mu.Unlock()

	if int64(len(buf)) > math.MaxInt64-off {
		f.q.quotaBreached = true
		return 0, experimentalsys.EIO
	}
	if err := f.checkQuotaLocked(off + int64(len(buf))); err != 0 {
		return 0, err
	}
	n, errno := f.File.Pwrite(buf, off)
	if n > 0 {
		f.recordSizeLocked(off + int64(n))
	}
	return n, errno
}

func (f *quotaSysFile) Truncate(size int64) experimentalsys.Errno {
	if size < 0 {
		return experimentalsys.EINVAL
	}
	f.q.mu.Lock()
	defer f.q.mu.Unlock()

	if err := f.checkQuotaLocked(size); err != 0 {
		return err
	}
	errno := f.File.Truncate(size)
	if errno == 0 {
		prev := f.node.size
		f.node.size = size
		f.q.adjustUsedLocked(size - prev)
	}
	return errno
}

func (f *quotaSysFile) currentTrackedSizeLocked() int64 {
	cur := f.node.size
	if st, stErr := f.File.Stat(); stErr == 0 && st.Size > cur {
		return st.Size
	}
	return cur
}

func (f *quotaSysFile) checkQuotaLocked(projectedEnd int64) experimentalsys.Errno {
	prev := f.node.size
	newSize := prev
	if projectedEnd > newSize {
		newSize = projectedEnd
	}
	if newSize > f.q.maxFileBytes {
		f.q.quotaBreached = true
		return experimentalsys.EIO
	}
	if f.q.usedBytes-prev+newSize > f.q.maxDiskBytes {
		f.q.quotaBreached = true
		return experimentalsys.EIO
	}
	return 0
}

func (f *quotaSysFile) recordSizeLocked(endPos int64) {
	if endPos > f.node.size {
		delta := endPos - f.node.size
		f.node.size = endPos
		f.q.adjustUsedLocked(delta)
	}
}
