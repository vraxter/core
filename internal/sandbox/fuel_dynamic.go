package sandbox

import (
	"bytes"

	"github.com/vraxter/core/pkg/kernel"
)

func dynamicBulkSpec(inst scannedInst) (baseCost uint64, shift uint32, isTableGrow bool, ok bool) {
	if inst.opcode != 0xfc {
		return 0, 0, false, false
	}
	switch inst.subOp {
	case 8, 10, 11: // memory.init, memory.copy, memory.fill: base 10 + n/64
		return 10, 6, false, true
	case 12, 14, 17: // table.init, table.copy, table.fill: base 8 + n/4
		return 8, 2, false, true
	case 15: // table.grow: high base cost 100 + n
		return 100, 0, true, true
	default:
		return 0, 0, false, false
	}
}

func hasUnboundedTable(sections []wasmSection) (bool, error) {
	for _, sec := range sections {
		if sec.id != wasmSecTable {
			continue
		}
		count, pos, err := readULEB128(sec.payload, 0)
		if err != nil {
			return false, kernel.WrapError(kernel.ErrInvalidInput, "hasUnboundedTable", "invalid table count")
		}
		for i := uint32(0); i < count; i++ {
			if pos >= len(sec.payload) {
				return false, kernel.WrapError(kernel.ErrInvalidInput, "hasUnboundedTable", "truncated table entry")
			}
			pos++ // reftype
			_, _, hasMax, next, err := readLimitsMinMax(sec.payload, pos)
			if err != nil {
				return false, err
			}
			if !hasMax {
				return true, nil
			}
			pos = next
		}
	}
	return false, nil
}

// writeDynamicFuelCheck preserves the top-of-stack dynamic length n (i32) via
// the private $scratch global and charges baseCost + (uint64(n) >> shift) fuel
// before executing bulk memory or table instructions.
func writeDynamicFuelCheck(buf *bytes.Buffer, baseCost uint64, shift uint32, fuelIdx, exhaustedIdx, scratchIdx uint32) {
	// Save dynamic length n from top of stack into private $scratch global.
	buf.WriteByte(0x24) // global.set $scratch
	writeULEB128(buf, scratchIdx)

	writeDynamicCost := func() {
		buf.WriteByte(0x23) // global.get $scratch
		writeULEB128(buf, scratchIdx)
		buf.WriteByte(0xad) // i64.extend_i32_u
		if shift > 0 {
			buf.WriteByte(0x42) // i64.const shift
			writeSLEB128(buf, int64(shift))
			buf.WriteByte(0x88) // i64.shr_u
		}
		buf.WriteByte(0x42) // i64.const baseCost
		writeSLEB128(buf, int64(baseCost))
		buf.WriteByte(0x7c) // i64.add
	}

	// if $fuel < dynamicCost { $exhausted = 1; unreachable }
	buf.WriteByte(0x23) // global.get $fuel
	writeULEB128(buf, fuelIdx)
	writeDynamicCost()
	buf.WriteByte(0x54) // i64.lt_u
	buf.Write([]byte{0x04, 0x40, 0x41, 0x01, 0x24})
	writeULEB128(buf, exhaustedIdx)
	buf.Write([]byte{0x00, 0x0b}) // unreachable; end

	// $fuel -= dynamicCost
	buf.WriteByte(0x23) // global.get $fuel
	writeULEB128(buf, fuelIdx)
	writeDynamicCost()
	buf.WriteByte(0x7d) // i64.sub
	buf.WriteByte(0x24) // global.set $fuel
	writeULEB128(buf, fuelIdx)

	// Restore dynamic length n onto top of stack.
	buf.WriteByte(0x23) // global.get $scratch
	writeULEB128(buf, scratchIdx)
}
