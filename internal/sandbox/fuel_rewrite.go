package sandbox

import (
	"bytes"
	"math"

	"github.com/vraxter/core/pkg/kernel"
)

// InstrumentFuel rewrites a verified WASM module in pure Go to inject
// deterministic CPU fuel metering at every function entry, loop header, and
// control-flow basic block. Appending two mutable globals at the end of the
// Global section preserves all existing function, type, table, memory, and
// global indices across both hand-built and Go-compiled wasip1/wasm binaries.
func InstrumentFuel(wasmBytes []byte, maxFuel uint64) ([]byte, error) {
	if maxFuel == 0 || maxFuel > math.MaxInt64 {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "InstrumentFuel", "maxFuel must be in [1, MaxInt64]")
	}
	sections, err := parseWASMSections(wasmBytes)
	if err != nil {
		return nil, err
	}

	importedGlobals, err := countImportedGlobals(sections)
	if err != nil {
		return nil, err
	}
	definedGlobals, hasGlobalSec, err := countDefinedGlobals(sections)
	if err != nil {
		return nil, err
	}
	fuelIdx := importedGlobals + definedGlobals
	exhaustedIdx := fuelIdx + 1
	scratchIdx := fuelIdx + 2
	unboundedTbl, err := hasUnboundedTable(sections)
	if err != nil {
		return nil, err
	}

	hasExportSec := false
	for _, sec := range sections {
		if sec.id == wasmSecExport {
			hasExportSec = true
			break
		}
	}

	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})

	insertedGlobal := hasGlobalSec
	insertedExport := hasExportSec

	for _, sec := range sections {
		if !insertedGlobal && sec.id > wasmSecGlobal && sec.id != wasmSecCustom {
			writeSection(&out, wasmSecGlobal, buildNewGlobalSection(maxFuel))
			insertedGlobal = true
		}
		if !insertedExport && sec.id > wasmSecExport && sec.id != wasmSecCustom {
			writeSection(&out, wasmSecExport, buildNewExportSection(fuelIdx, exhaustedIdx))
			insertedExport = true
		}

		switch sec.id {
		case wasmSecGlobal:
			rewritten, err := appendFuelGlobals(sec.payload, maxFuel)
			if err != nil {
				return nil, err
			}
			writeSection(&out, wasmSecGlobal, rewritten)
		case wasmSecExport:
			rewritten, err := appendFuelExports(sec.payload, fuelIdx, exhaustedIdx)
			if err != nil {
				return nil, err
			}
			writeSection(&out, wasmSecExport, rewritten)
		case wasmSecCode:
			rewritten, err := instrumentCodeSection(sec.payload, fuelIdx, exhaustedIdx, scratchIdx, unboundedTbl)
			if err != nil {
				return nil, err
			}
			writeSection(&out, wasmSecCode, rewritten)
		default:
			writeSection(&out, sec.id, sec.payload)
		}
	}

	if !insertedGlobal {
		writeSection(&out, wasmSecGlobal, buildNewGlobalSection(maxFuel))
	}
	if !insertedExport {
		writeSection(&out, wasmSecExport, buildNewExportSection(fuelIdx, exhaustedIdx))
	}
	return out.Bytes(), nil
}

func countImportedGlobals(sections []wasmSection) (uint32, error) {
	var total uint32
	for _, sec := range sections {
		if sec.id != wasmSecImport {
			continue
		}
		count, pos, err := readULEB128(sec.payload, 0)
		if err != nil {
			return 0, err
		}
		for i := uint32(0); i < count; i++ {
			_, pos, err = readWASMName(sec.payload, pos)
			if err != nil {
				return 0, err
			}
			_, pos, err = readWASMName(sec.payload, pos)
			if err != nil {
				return 0, err
			}
			if pos >= len(sec.payload) {
				return 0, kernel.WrapError(kernel.ErrInvalidInput, "countImportedGlobals", "truncated import")
			}
			kind := sec.payload[pos]
			pos++
			if kind == 0x03 {
				total++
			}
			pos, err = skipImportDescriptor(sec.payload, pos, kind)
			if err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

func countDefinedGlobals(sections []wasmSection) (uint32, bool, error) {
	for _, sec := range sections {
		if sec.id == wasmSecGlobal {
			count, _, err := readULEB128(sec.payload, 0)
			return count, true, err
		}
	}
	return 0, false, nil
}

func appendFuelGlobals(payload []byte, maxFuel uint64) ([]byte, error) {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeULEB128(&buf, count+3)
	buf.Write(payload[pos:])
	writeFuelGlobalEntries(&buf, maxFuel)
	return buf.Bytes(), nil
}

func buildNewGlobalSection(maxFuel uint64) []byte {
	var buf bytes.Buffer
	writeULEB128(&buf, 3)
	writeFuelGlobalEntries(&buf, maxFuel)
	return buf.Bytes()
}

func writeFuelGlobalEntries(buf *bytes.Buffer, maxFuel uint64) {
	// Global 1: (mut i64) = i64.const maxFuel
	buf.Write([]byte{0x7e, 0x01, 0x42})
	writeSLEB128(buf, int64(maxFuel))
	buf.WriteByte(0x0b)
	// Global 2: (mut i32) = i32.const 0 (exhausted flag)
	buf.Write([]byte{0x7f, 0x01, 0x41, 0x00, 0x0b})
	// Global 3: (mut i32) = i32.const 0 (private non-exported scratch for dynamic bulk-op length)
	buf.Write([]byte{0x7f, 0x01, 0x41, 0x00, 0x0b})
}

func appendFuelExports(payload []byte, fuelIdx, exhaustedIdx uint32) ([]byte, error) {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeULEB128(&buf, count+2)
	buf.Write(payload[pos:])
	writeFuelExportEntries(&buf, fuelIdx, exhaustedIdx)
	return buf.Bytes(), nil
}

func buildNewExportSection(fuelIdx, exhaustedIdx uint32) []byte {
	var buf bytes.Buffer
	writeULEB128(&buf, 2)
	writeFuelExportEntries(&buf, fuelIdx, exhaustedIdx)
	return buf.Bytes()
}

func writeFuelExportEntries(buf *bytes.Buffer, fuelIdx, exhaustedIdx uint32) {
	writeWASMExport(buf, fuelGlobalExportName, 0x03, fuelIdx)
	writeWASMExport(buf, fuelExhaustedExportName, 0x03, exhaustedIdx)
}

func writeWASMExport(buf *bytes.Buffer, name string, kind byte, idx uint32) {
	writeULEB128(buf, uint32(len(name)))
	buf.WriteString(name)
	buf.WriteByte(kind)
	writeULEB128(buf, idx)
}

func instrumentCodeSection(payload []byte, fuelIdx, exhaustedIdx, scratchIdx uint32, unboundedTbl bool) ([]byte, error) {
	funcCount, pos, err := readULEB128(payload, 0)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	writeULEB128(&out, funcCount)

	for i := uint32(0); i < funcCount; i++ {
		bodySize, next, err := readULEB128(payload, pos)
		if err != nil {
			return nil, err
		}
		if uint64(len(payload)-next) < uint64(bodySize) {
			return nil, kernel.WrapError(kernel.ErrInvalidInput, "instrumentCodeSection", "truncated function body")
		}
		body := payload[next : next+int(bodySize)]
		pos = next + int(bodySize)

		rewrittenBody, err := instrumentFunctionBody(body, fuelIdx, exhaustedIdx, scratchIdx, unboundedTbl)
		if err != nil {
			return nil, err
		}
		writeULEB128(&out, uint32(len(rewrittenBody)))
		out.Write(rewrittenBody)
	}
	return out.Bytes(), nil
}

func instrumentFunctionBody(body []byte, fuelIdx, exhaustedIdx, scratchIdx uint32, unboundedTbl bool) ([]byte, error) {
	localDeclCount, pos, err := readULEB128(body, 0)
	if err != nil {
		return nil, err
	}
	for i := uint32(0); i < localDeclCount; i++ {
		_, pos, err = readULEB128(body, pos)
		if err != nil {
			return nil, err
		}
		if pos >= len(body) {
			return nil, kernel.WrapError(kernel.ErrInvalidInput, "instrumentFunctionBody", "truncated local valtype")
		}
		pos++ // valtype byte
	}

	var out bytes.Buffer
	out.Write(body[:pos]) // preserve locals header verbatim

	code := body[pos:]
	var insts []scannedInst
	for ip := 0; ip < len(code); {
		inst, err := scanInstruction(code, ip)
		if err != nil {
			return nil, err
		}
		if inst.opcode == 0x23 || inst.opcode == 0x24 { // global.get / global.set
			idx, _, idxErr := readULEB128(code, inst.start+1)
			if idxErr != nil {
				return nil, idxErr
			}
			if idx >= fuelIdx {
				return nil, kernel.WrapError(
					kernel.ErrForbiddenImport,
					"instrumentFunctionBody",
					"guest bytecode references reserved fuel global index",
				)
			}
		}
		if _, _, isTblGrow, ok := dynamicBulkSpec(inst); ok && isTblGrow && unboundedTbl {
			return nil, kernel.WrapError(
				kernel.ErrMemoryLimitExceeded,
				"instrumentFunctionBody",
				"table.grow is forbidden when module declares a table without explicit maximum",
			)
		}
		insts = append(insts, inst)
		ip = inst.end
	}
	if len(insts) == 0 {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "instrumentFunctionBody", "empty function code")
	}

	// Partition into basic blocks at control-flow boundaries and prepend a
	// stack-neutral fuel check to every executable segment (minimum 1 fuel per entry).
	if len(insts) == 1 && insts[0].opcode == 0x0b {
		writeFuelCheck(&out, 1, fuelIdx, exhaustedIdx)
		out.Write(code[insts[0].start:insts[0].end])
		return out.Bytes(), nil
	}

	segStart := 0
	var segCost uint64
	flushSegment := func(endExclusive int) {
		if endExclusive <= segStart {
			return
		}
		if segCost > 0 {
			writeFuelCheck(&out, segCost, fuelIdx, exhaustedIdx)
		}
		out.Write(code[insts[segStart].start:insts[endExclusive-1].end])
		segStart = endExclusive
		segCost = 0
	}

	for i, inst := range insts {
		if baseCost, shift, _, isDyn := dynamicBulkSpec(inst); isDyn {
			flushSegment(i)
			writeDynamicFuelCheck(&out, baseCost, shift, fuelIdx, exhaustedIdx, scratchIdx)
			out.Write(code[inst.start:inst.end])
			segStart = i + 1
			segCost = 0
			continue
		}
		switch inst.opcode {
		case 0x02, 0x03, 0x04, 0x05, 0x0b: // block, loop, if, else, end
			// Flush preceding instructions, emit the control delimiter itself,
			// then start a fresh metered segment right after it (e.g. loop entry).
			flushSegment(i)
			out.Write(code[inst.start:inst.end])
			segStart = i + 1
			segCost = 0
		case 0x0c, 0x0d, 0x0e, 0x0f, 0x00, 0x10, 0x11: // br, br_if, br_table, return, unreachable, call, call_indirect
			segCost += inst.cost
			flushSegment(i + 1)
		default:
			segCost += inst.cost
		}
	}
	flushSegment(len(insts))
	return out.Bytes(), nil
}
