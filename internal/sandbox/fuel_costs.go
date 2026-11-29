package sandbox

import (
	"bytes"
	"fmt"

	"github.com/vraxter/core/pkg/kernel"
)

type scannedInst struct {
	opcode byte
	subOp  uint32
	start  int
	end    int
	cost   uint64
}

// scanInstruction decodes one WebAssembly instruction (MVP + Sign-Ext +
// Bulk Memory 0xFC + Reference Types + SIMD 0xFD) starting at code[pos],
// returning its byte span and deterministic CPU fuel cost.
func scanInstruction(code []byte, pos int) (scannedInst, error) {
	if pos >= len(code) {
		return scannedInst{}, kernel.WrapError(kernel.ErrInvalidInput, "scanInstruction", "unexpected end of WASM bytecode")
	}
	op := code[pos]
	next := pos + 1
	var err error
	cost := uint64(1)

	var subOp uint32
	switch {
	// Control flow
	case op == 0x00 || op == 0x01 || op == 0x05 || op == 0x0b || op == 0x0f:
		// unreachable, nop, else, end, return
	case op == 0x02 || op == 0x03 || op == 0x04:
		// block, loop, if: blocktype (s33)
		next, err = skipSLEB128(code, next, 5)
		cost = 2
	case op == 0x0c || op == 0x0d:
		// br, br_if: labelidx
		_, next, err = readULEB128(code, next)
		cost = 2
	case op == 0x0e:
		// br_table: vec(labelidx) + default labelidx
		var count uint32
		count, next, err = readULEB128(code, next)
		for i := uint32(0); err == nil && i <= count; i++ {
			_, next, err = readULEB128(code, next)
		}
		cost = 3
	case op == 0x10:
		// call: funcidx
		_, next, err = readULEB128(code, next)
		cost = 5
	case op == 0x11:
		// call_indirect: typeidx + tableidx
		_, next, err = readULEB128(code, next)
		if err == nil {
			_, next, err = readULEB128(code, next)
		}
		cost = 6

	// Parametric & reference
	case op == 0x1a || op == 0x1b:
		// drop, select
	case op == 0x1c:
		// select t*
		var count uint32
		count, next, err = readULEB128(code, next)
		if err == nil {
			if uint64(len(code)-next) < uint64(count) {
				err = kernel.WrapError(kernel.ErrInvalidInput, "scanInstruction", "truncated select types")
			} else {
				next += int(count)
			}
		}

	// Variable & table access
	case op >= 0x20 && op <= 0x26:
		// local.get/set/tee, global.get/set, table.get/set
		_, next, err = readULEB128(code, next)

	// Memory load/store (memarg = align u32 + offset u32)
	case op >= 0x28 && op <= 0x3e:
		_, next, err = readULEB128(code, next)
		if err == nil {
			_, next, err = readULEB128(code, next)
		}
		cost = 2
	case op == 0x3f || op == 0x40:
		// memory.size, memory.grow: memidx
		_, next, err = readULEB128(code, next)
		if op == 0x40 {
			cost = 15
		} else {
			cost = 2
		}

	// Constants
	case op == 0x41:
		// i32.const
		next, err = skipSLEB128(code, next, 5)
	case op == 0x42:
		// i64.const
		next, err = skipSLEB128(code, next, 10)
	case op == 0x43:
		// f32.const (4 bytes)
		if next+4 > len(code) {
			err = kernel.WrapError(kernel.ErrInvalidInput, "scanInstruction", "truncated f32.const")
		} else {
			next += 4
		}
	case op == 0x44:
		// f64.const (8 bytes)
		if next+8 > len(code) {
			err = kernel.WrapError(kernel.ErrInvalidInput, "scanInstruction", "truncated f64.const")
		} else {
			next += 8
		}

	// Numeric, conversions, sign extensions (0x45..0xc4): zero immediates
	case op >= 0x45 && op <= 0xc4:
		cost = numericOpCost(op)

	// Reference instructions
	case op == 0xd0:
		// ref.null heaptype
		if next >= len(code) {
			err = kernel.WrapError(kernel.ErrInvalidInput, "scanInstruction", "truncated ref.null")
		} else {
			next++
		}
	case op == 0xd1:
		// ref.is_null
	case op == 0xd2:
		// ref.func funcidx
		_, next, err = readULEB128(code, next)

	// 0xFC prefix: saturating float-to-int, bulk memory, table ops
	case op == 0xfc:
		next, subOp, cost, err = scanPrefixFC(code, next)

	// 0xFD prefix: SIMD 128-bit vector instructions
	case op == 0xfd:
		next, cost, err = scanPrefixFD(code, next)

	default:
		return scannedInst{}, kernel.WrapError(kernel.ErrInvalidInput, "scanInstruction", fmt.Sprintf("unsupported WASM opcode 0x%02x", op))
	}

	if err != nil {
		return scannedInst{}, err
	}
	return scannedInst{opcode: op, subOp: subOp, start: pos, end: next, cost: cost}, nil
}

func numericOpCost(op byte) uint64 {
	switch op {
	case 0x6d, 0x6e, 0x6f, 0x70, 0x7f, 0x80, 0x81, 0x82, 0x95, 0xa3:
		// Integer/float div and rem carry higher CPU weight.
		return 4
	default:
		return 1
	}
}

func scanPrefixFC(code []byte, pos int) (int, uint32, uint64, error) {
	sub, next, err := readULEB128(code, pos)
	if err != nil {
		return 0, 0, 0, err
	}
	switch {
	case sub <= 7:
		// i32/i64.trunc_sat_f32/f64_s/u
		return next, sub, 2, nil
	case sub == 8:
		// memory.init dataidx + memidx
		_, next, err = readULEB128(code, next)
		if err == nil {
			_, next, err = readULEB128(code, next)
		}
		return next, sub, 10, err
	case sub == 9:
		// data.drop dataidx
		_, next, err = readULEB128(code, next)
		return next, sub, 2, err
	case sub == 10:
		// memory.copy dstMem + srcMem
		_, next, err = readULEB128(code, next)
		if err == nil {
			_, next, err = readULEB128(code, next)
		}
		return next, sub, 10, err
	case sub == 11:
		// memory.fill memidx
		_, next, err = readULEB128(code, next)
		return next, sub, 10, err
	case sub == 12 || sub == 14:
		// table.init elemidx+tableidx / table.copy dst+src
		_, next, err = readULEB128(code, next)
		if err == nil {
			_, next, err = readULEB128(code, next)
		}
		return next, sub, 8, err
	case sub == 15:
		// table.grow tableidx (high dynamic cost enforced in fuel_dynamic.go)
		_, next, err = readULEB128(code, next)
		return next, sub, 100, err
	case sub == 13 || sub == 16 || sub == 17:
		// elem.drop / table.size / table.fill
		_, next, err = readULEB128(code, next)
		return next, sub, 6, err
	default:
		return 0, 0, 0, kernel.WrapError(kernel.ErrInvalidInput, "scanPrefixFC", fmt.Sprintf("unsupported 0xFC sub-opcode %d", sub))
	}
}

func scanPrefixFD(code []byte, pos int) (int, uint64, error) {
	sub, next, err := readULEB128(code, pos)
	if err != nil {
		return 0, 0, err
	}
	switch {
	case sub <= 11 || sub == 92 || sub == 93:
		// v128 load/store: memarg (align + offset)
		_, next, err = readULEB128(code, next)
		if err == nil {
			_, next, err = readULEB128(code, next)
		}
		return next, 3, err
	case sub == 12 || sub == 13:
		// v128.const / i8x16.shuffle: 16 raw bytes
		if next+16 > len(code) {
			return 0, 0, kernel.WrapError(kernel.ErrInvalidInput, "scanPrefixFD", "truncated 16-byte SIMD immediate")
		}
		return next + 16, 2, nil
	case sub >= 21 && sub <= 34:
		// lane extract/replace: 1-byte laneidx
		if next >= len(code) {
			return 0, 0, kernel.WrapError(kernel.ErrInvalidInput, "scanPrefixFD", "truncated laneidx")
		}
		return next + 1, 2, nil
	case sub >= 84 && sub <= 91:
		// load/store lane: memarg + 1-byte laneidx
		_, next, err = readULEB128(code, next)
		if err == nil {
			_, next, err = readULEB128(code, next)
		}
		if err == nil {
			if next >= len(code) {
				return 0, 0, kernel.WrapError(kernel.ErrInvalidInput, "scanPrefixFD", "truncated laneidx")
			}
			next++
		}
		return next, 3, err
	default:
		return next, 2, nil
	}
}

// writeFuelCheck emits stack-neutral ([] -> []) deterministic fuel metering:
//
//	global.get $fuel; i64.const cost; i64.lt_u;
//	if (void) i32.const 1; global.set $exhausted; unreachable; end;
//	global.get $fuel; i64.const cost; i64.sub; global.set $fuel
func writeFuelCheck(buf *bytes.Buffer, cost uint64, fuelIdx, exhaustedIdx uint32) {
	buf.WriteByte(0x23) // global.get
	writeULEB128(buf, fuelIdx)
	buf.WriteByte(0x42) // i64.const
	writeSLEB128(buf, int64(cost))
	buf.WriteByte(0x54) // i64.lt_u
	buf.Write([]byte{0x04, 0x40, 0x41, 0x01, 0x24})
	writeULEB128(buf, exhaustedIdx)
	buf.Write([]byte{0x00, 0x0b}) // unreachable; end

	buf.WriteByte(0x23) // global.get
	writeULEB128(buf, fuelIdx)
	buf.WriteByte(0x42) // i64.const
	writeSLEB128(buf, int64(cost))
	buf.WriteByte(0x7d) // i64.sub
	buf.WriteByte(0x24) // global.set
	writeULEB128(buf, fuelIdx)
}

func writeSection(buf *bytes.Buffer, id byte, payload []byte) {
	buf.WriteByte(id)
	writeULEB128(buf, uint32(len(payload)))
	buf.Write(payload)
}

func writeULEB128(buf *bytes.Buffer, v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if v == 0 {
			return
		}
	}
}

func writeSLEB128(buf *bytes.Buffer, v int64) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		done := (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0)
		if !done {
			b |= 0x80
		}
		buf.WriteByte(b)
		if done {
			return
		}
	}
}
