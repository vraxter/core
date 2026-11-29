package sandbox

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	wasmSecCustom    byte = 0
	wasmSecType      byte = 1
	wasmSecImport    byte = 2
	wasmSecFunction  byte = 3
	wasmSecTable     byte = 4
	wasmSecMemory    byte = 5
	wasmSecGlobal    byte = 6
	wasmSecExport    byte = 7
	wasmSecStart     byte = 8
	wasmSecElement   byte = 9
	wasmSecCode      byte = 10
	wasmSecData      byte = 11
	wasmSecDataCount byte = 12

	fuelGlobalExportName      = "__vraxter_fuel"
	fuelExhaustedExportName   = "__vraxter_fuel_exhausted"
	vraxterHostModuleName     = "vraxter_host"
	wasiSnapshotPreview1      = "wasi_snapshot_preview1"
	wasmHeaderLen             = 8
	maxWASMTableCount         = uint32(16)
	maxWASMTableElements      = uint32(10000)
)

type wasmSection struct {
	id      byte
	payload []byte
}

// CheckWASM performs static binary validation of raw WASM bytes prior to
// compilation: magic/version check, section boundary integrity, strict import
// allowlist (blocking raw sockets, symlinks, and unknown host modules), export
// name reservation for CPU fuel globals, and declared initial memory limits.
func CheckWASM(wasmBytes []byte, manifest kernel.SkillManifest) error {
	sections, err := parseWASMSections(wasmBytes)
	if err != nil {
		return err
	}

	extraAllowed := make(map[string]struct{}, len(manifest.AllowedImports))
	for _, imp := range manifest.AllowedImports {
		extraAllowed[strings.TrimSpace(imp)] = struct{}{}
	}

	for _, sec := range sections {
		switch sec.id {
		case wasmSecImport:
			if err := checkImportSection(sec.payload, manifest.Network, extraAllowed); err != nil {
				return err
			}
		case wasmSecTable:
			if err := checkTableSection(sec.payload); err != nil {
				return err
			}
		case wasmSecMemory:
			if err := checkMemorySection(sec.payload, manifest.Limits.MaxMemoryPages); err != nil {
				return err
			}
		case wasmSecExport:
			if err := checkExportSection(sec.payload); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseWASMSections(wasmBytes []byte) ([]wasmSection, error) {
	if len(wasmBytes) < wasmHeaderLen || !bytes.Equal(wasmBytes[:wasmHeaderLen], []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}) {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "parseWASMSections", "invalid WASM binary header or version")
	}
	pos := wasmHeaderLen
	var sections []wasmSection
	for pos < len(wasmBytes) {
		secID := wasmBytes[pos]
		pos++
		if secID > wasmSecDataCount {
			return nil, kernel.WrapError(kernel.ErrInvalidInput, "parseWASMSections", fmt.Sprintf("unsupported WASM section id %d", secID))
		}
		secSize, nextPos, err := readULEB128(wasmBytes, pos)
		if err != nil {
			return nil, kernel.WrapError(kernel.ErrInvalidInput, "parseWASMSections", "malformed section size")
		}
		pos = nextPos
		if uint64(len(wasmBytes)-pos) < uint64(secSize) {
			return nil, kernel.WrapError(kernel.ErrInvalidInput, "parseWASMSections", "truncated WASM section")
		}
		payload := wasmBytes[pos : pos+int(secSize)]
		pos += int(secSize)
		sections = append(sections, wasmSection{id: secID, payload: payload})
	}
	return sections, nil
}

func checkImportSection(payload []byte, netPol kernel.NetworkPolicy, extraAllowed map[string]struct{}) error {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return kernel.WrapError(kernel.ErrInvalidInput, "checkImportSection", "invalid import count")
	}
	for i := uint32(0); i < count; i++ {
		modName, next, err := readWASMName(payload, pos)
		if err != nil {
			return kernel.WrapError(kernel.ErrInvalidInput, "checkImportSection", "invalid import module name")
		}
		fieldName, next, err := readWASMName(payload, next)
		if err != nil {
			return kernel.WrapError(kernel.ErrInvalidInput, "checkImportSection", "invalid import field name")
		}
		if next >= len(payload) {
			return kernel.WrapError(kernel.ErrInvalidInput, "checkImportSection", "truncated import descriptor")
		}
		kind := payload[next]
		next++
		next, err = skipImportDescriptor(payload, next, kind)
		if err != nil {
			return err
		}
		pos = next

		if !isImportAllowed(modName, fieldName, netPol, extraAllowed) {
			return kernel.WrapError(
				kernel.ErrForbiddenImport,
				"checkImportSection",
				fmt.Sprintf("forbidden WASM import %s.%s", modName, fieldName),
			)
		}
	}
	return nil
}

func isImportAllowed(modName, fieldName string, netPol kernel.NetworkPolicy, extraAllowed map[string]struct{}) bool {
	if modName == wasiSnapshotPreview1 {
		switch fieldName {
		case "fd_read", "fd_write", "fd_close", "fd_seek", "fd_tell", "fd_sync", "fd_datasync",
			"fd_fdstat_get", "fd_fdstat_set_flags", "fd_filestat_get", "fd_filestat_set_size",
			"fd_prestat_get", "fd_prestat_dir_name", "fd_readdir",
			"path_open", "path_filestat_get", "path_create_directory", "path_unlink_file", "path_remove_directory", "path_rename",
			"environ_sizes_get", "environ_get", "args_sizes_get", "args_get",
			"clock_res_get", "clock_time_get", "random_get", "proc_exit", "sched_yield", "poll_oneoff":
			return true
		default:
			// Explicitly rejects sock_accept/recv/send/shutdown, path_symlink/link/readlink, proc_raise, etc.
			return false
		}
	}
	if modName == vraxterHostModuleName {
		full := modName + "." + fieldName
		switch fieldName {
		case "http_request":
			_, listed := extraAllowed[full]
			return netPol.Mode == kernel.NetworkModeAllowlist || listed
		case "tcp_probe", "tls_probe":
			_, listed := extraAllowed[full]
			return netPol.AllowTCPProbe || listed
		default:
			return false
		}
	}
	return false
}

func checkTableSection(payload []byte) error {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return kernel.WrapError(kernel.ErrInvalidInput, "checkTableSection", "invalid table count")
	}
	if count > maxWASMTableCount {
		return kernel.WrapError(kernel.ErrMemoryLimitExceeded, "checkTableSection", fmt.Sprintf("module declares %d tables exceeding limit %d", count, maxWASMTableCount))
	}
	for i := uint32(0); i < count; i++ {
		if pos >= len(payload) {
			return kernel.WrapError(kernel.ErrInvalidInput, "checkTableSection", "truncated table reftype")
		}
		pos++ // reftype
		minVal, maxVal, hasMax, next, err := readLimitsMinMax(payload, pos)
		if err != nil {
			return err
		}
		pos = next
		if minVal > maxWASMTableElements {
			return kernel.WrapError(kernel.ErrMemoryLimitExceeded, "checkTableSection", fmt.Sprintf("table initial size %d exceeds limit %d", minVal, maxWASMTableElements))
		}
		if hasMax && (maxVal > maxWASMTableElements || maxVal < minVal) {
			return kernel.WrapError(kernel.ErrMemoryLimitExceeded, "checkTableSection", fmt.Sprintf("table max size %d exceeds limit %d", maxVal, maxWASMTableElements))
		}
	}
	return nil
}

func checkMemorySection(payload []byte, maxPages uint32) error {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return kernel.WrapError(kernel.ErrInvalidInput, "checkMemorySection", "invalid memory count")
	}
	for i := uint32(0); i < count; i++ {
		initial, next, err := readLimitsMin(payload, pos)
		if err != nil {
			return err
		}
		pos = next
		if initial > maxPages {
			return kernel.WrapError(
				kernel.ErrMemoryLimitExceeded,
				"checkMemorySection",
				fmt.Sprintf("module declares %d initial pages exceeding limit %d", initial, maxPages),
			)
		}
	}
	return nil
}

func checkExportSection(payload []byte) error {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return kernel.WrapError(kernel.ErrInvalidInput, "checkExportSection", "invalid export count")
	}
	for i := uint32(0); i < count; i++ {
		name, next, err := readWASMName(payload, pos)
		if err != nil {
			return kernel.WrapError(kernel.ErrInvalidInput, "checkExportSection", "invalid export name")
		}
		if name == fuelGlobalExportName || name == fuelExhaustedExportName {
			return kernel.WrapError(kernel.ErrForbiddenImport, "checkExportSection", "reserved fuel export name used by guest: "+name)
		}
		if next >= len(payload) {
			return kernel.WrapError(kernel.ErrInvalidInput, "checkExportSection", "truncated export entry")
		}
		next++ // export kind
		_, next, err = readULEB128(payload, next)
		if err != nil {
			return kernel.WrapError(kernel.ErrInvalidInput, "checkExportSection", "invalid export index")
		}
		pos = next
	}
	return nil
}

func skipImportDescriptor(payload []byte, pos int, kind byte) (int, error) {
	switch kind {
	case 0x00: // func type index
		_, next, err := readULEB128(payload, pos)
		return next, err
	case 0x01: // table: reftype (1) + limits
		if pos >= len(payload) {
			return 0, kernel.WrapError(kernel.ErrInvalidInput, "skipImportDescriptor", "truncated table import")
		}
		_, next, err := readLimitsMin(payload, pos+1)
		return next, err
	case 0x02: // memory: limits
		_, next, err := readLimitsMin(payload, pos)
		return next, err
	case 0x03: // global: valtype (1) + mutability (1)
		if pos+2 > len(payload) {
			return 0, kernel.WrapError(kernel.ErrInvalidInput, "skipImportDescriptor", "truncated global import")
		}
		return pos + 2, nil
	default:
		return 0, kernel.WrapError(kernel.ErrInvalidInput, "skipImportDescriptor", fmt.Sprintf("unknown import kind 0x%02x", kind))
	}
}

func readLimitsMin(buf []byte, pos int) (uint32, int, error) {
	minVal, _, _, next, err := readLimitsMinMax(buf, pos)
	return minVal, next, err
}

func readLimitsMinMax(buf []byte, pos int) (minVal, maxVal uint32, hasMax bool, nextPos int, err error) {
	if pos >= len(buf) {
		return 0, 0, false, 0, kernel.WrapError(kernel.ErrInvalidInput, "readLimitsMinMax", "truncated limits flags")
	}
	flags := buf[pos]
	pos++
	minVal, pos, err = readULEB128(buf, pos)
	if err != nil {
		return 0, 0, false, 0, err
	}
	if flags&0x01 != 0 {
		hasMax = true
		maxVal, pos, err = readULEB128(buf, pos)
		if err != nil {
			return 0, 0, false, 0, err
		}
	}
	return minVal, maxVal, hasMax, pos, nil
}

func readWASMName(buf []byte, pos int) (string, int, error) {
	length, next, err := readULEB128(buf, pos)
	if err != nil {
		return "", 0, err
	}
	if uint64(len(buf)-next) < uint64(length) {
		return "", 0, kernel.WrapError(kernel.ErrInvalidInput, "readWASMName", "truncated WASM name")
	}
	return string(buf[next : next+int(length)]), next + int(length), nil
}

func readULEB128(buf []byte, pos int) (uint32, int, error) {
	var result uint32
	var shift uint
	for i := 0; i < 5; i++ {
		if pos >= len(buf) {
			return 0, 0, kernel.WrapError(kernel.ErrInvalidInput, "readULEB128", "truncated LEB128")
		}
		b := buf[pos]
		pos++
		result |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return result, pos, nil
		}
		shift += 7
	}
	return 0, 0, kernel.WrapError(kernel.ErrInvalidInput, "readULEB128", "LEB128 overflow")
}

func skipSLEB128(buf []byte, pos int, maxBytes int) (int, error) {
	for i := 0; i < maxBytes; i++ {
		if pos >= len(buf) {
			return 0, kernel.WrapError(kernel.ErrInvalidInput, "skipSLEB128", "truncated signed LEB128")
		}
		b := buf[pos]
		pos++
		if b&0x80 == 0 {
			return pos, nil
		}
	}
	return 0, kernel.WrapError(kernel.ErrInvalidInput, "skipSLEB128", "signed LEB128 overflow")
}
