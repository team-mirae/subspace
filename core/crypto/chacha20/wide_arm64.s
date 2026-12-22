// SPDX-License-Identifier: BSD-2-Clause

//go:build !purego

#include "textflag.h"

// ChaCha20 (RFC 8439 §2.3) on eight blocks at once with NEON, which every
// arm64 CPU has. Written for this repository from the RFC.
//
// Each vector register holds the same state word of four blocks. Blocks 0
// to 3 live in V0-V15 and blocks 4 to 7 in V16-V31, so no register is left
// for the scratch value and the byte-rotation table that a round needs.
// They take the places of words 0 and 1 of the group that is not being
// worked on, which wait on the stack meanwhile (those two are ready long
// before their next use, so the detour costs no time).
//
// The function reads and writes fixed-size arrays only: no length, no
// pointer arithmetic that depends on input, and one loop with a constant
// count. No branch and no address depends on the key or on data.

// The table that rotates each 32-bit word left by 8 bits (as VTBL indexes),
// then the counter offsets of blocks 0-3 and of blocks 4-7.
DATA wideconst<>+0(SB)/8, $0x0605040702010003
DATA wideconst<>+8(SB)/8, $0x0e0d0c0f0a09080b
DATA wideconst<>+16(SB)/8, $0x0000000100000000
DATA wideconst<>+24(SB)/8, $0x0000000300000002
DATA wideconst<>+32(SB)/8, $0x0000000500000004
DATA wideconst<>+40(SB)/8, $0x0000000700000006
GLOBL wideconst<>(SB), NOPTR|RODATA, $48

// QUARTER4 is four quarter rounds (RFC 8439 §2.1) side by side, on the
// words a0 b0 c0 d0, a1 b1 c1 d1 and so on, for four blocks. t is scratch,
// r8 holds the rotation table. b is rotated by 12 and 7 with a shift left
// and a shift right that inserts; d by 16 and 8 by moving bytes.
#define QUARTER4(a0, a1, a2, a3, b0, b1, b2, b3, c0, c1, c2, c3, d0, d1, d2, d3, t, r8) \
	VADD b0.S4, a0.S4, a0.S4 \
	VADD b1.S4, a1.S4, a1.S4 \
	VADD b2.S4, a2.S4, a2.S4 \
	VADD b3.S4, a3.S4, a3.S4 \
	VEOR a0.B16, d0.B16, d0.B16 \
	VEOR a1.B16, d1.B16, d1.B16 \
	VEOR a2.B16, d2.B16, d2.B16 \
	VEOR a3.B16, d3.B16, d3.B16 \
	VREV32 d0.H8, d0.H8 \
	VREV32 d1.H8, d1.H8 \
	VREV32 d2.H8, d2.H8 \
	VREV32 d3.H8, d3.H8 \
	VADD d0.S4, c0.S4, c0.S4 \
	VADD d1.S4, c1.S4, c1.S4 \
	VADD d2.S4, c2.S4, c2.S4 \
	VADD d3.S4, c3.S4, c3.S4 \
	VEOR c0.B16, b0.B16, t.B16 \
	VSHL $12, t.S4, b0.S4 \
	VSRI $20, t.S4, b0.S4 \
	VEOR c1.B16, b1.B16, t.B16 \
	VSHL $12, t.S4, b1.S4 \
	VSRI $20, t.S4, b1.S4 \
	VEOR c2.B16, b2.B16, t.B16 \
	VSHL $12, t.S4, b2.S4 \
	VSRI $20, t.S4, b2.S4 \
	VEOR c3.B16, b3.B16, t.B16 \
	VSHL $12, t.S4, b3.S4 \
	VSRI $20, t.S4, b3.S4 \
	VADD b0.S4, a0.S4, a0.S4 \
	VADD b1.S4, a1.S4, a1.S4 \
	VADD b2.S4, a2.S4, a2.S4 \
	VADD b3.S4, a3.S4, a3.S4 \
	VEOR a0.B16, d0.B16, d0.B16 \
	VEOR a1.B16, d1.B16, d1.B16 \
	VEOR a2.B16, d2.B16, d2.B16 \
	VEOR a3.B16, d3.B16, d3.B16 \
	VTBL r8.B16, [d0.B16], d0.B16 \
	VTBL r8.B16, [d1.B16], d1.B16 \
	VTBL r8.B16, [d2.B16], d2.B16 \
	VTBL r8.B16, [d3.B16], d3.B16 \
	VADD d0.S4, c0.S4, c0.S4 \
	VADD d1.S4, c1.S4, c1.S4 \
	VADD d2.S4, c2.S4, c2.S4 \
	VADD d3.S4, c3.S4, c3.S4 \
	VEOR c0.B16, b0.B16, t.B16 \
	VSHL $7, t.S4, b0.S4 \
	VSRI $25, t.S4, b0.S4 \
	VEOR c1.B16, b1.B16, t.B16 \
	VSHL $7, t.S4, b1.S4 \
	VSRI $25, t.S4, b1.S4 \
	VEOR c2.B16, b2.B16, t.B16 \
	VSHL $7, t.S4, b2.S4 \
	VSRI $25, t.S4, b2.S4 \
	VEOR c3.B16, b3.B16, t.B16 \
	VSHL $7, t.S4, b3.S4 \
	VSRI $25, t.S4, b3.S4

// TRANSPOSE turns word w of blocks 0-3 (x0), word w+1 (x1), w+2 (x2) and
// w+3 (x3) into words w to w+3 of block 0 (x0), block 1 (x1), 2 and 3.
// It uses V16-V19.
#define TRANSPOSE(x0, x1, x2, x3) \
	VTRN1 x1.S4, x0.S4, V16.S4 \
	VTRN2 x1.S4, x0.S4, V17.S4 \
	VTRN1 x3.S4, x2.S4, V18.S4 \
	VTRN2 x3.S4, x2.S4, V19.S4 \
	VTRN1 V18.D2, V16.D2, x0.D2 \
	VTRN1 V19.D2, V17.D2, x1.D2 \
	VTRN2 V18.D2, V16.D2, x2.D2 \
	VTRN2 V19.D2, V17.D2, x3.D2

// XORBLOCK writes 64 bytes: the next of src (R1) xor the block x0 x1 x2 x3.
#define XORBLOCK(x0, x1, x2, x3) \
	VLD1.P 64(R1), [V16.B16, V17.B16, V18.B16, V19.B16] \
	VEOR x0.B16, V16.B16, V16.B16 \
	VEOR x1.B16, V17.B16, V17.B16 \
	VEOR x2.B16, V18.B16, V18.B16 \
	VEOR x3.B16, V19.B16, V19.B16 \
	VST1.P [V16.B16, V17.B16, V18.B16, V19.B16], 64(R0)

// FINISH4 ends four blocks whose 16 words are in V0-V15: it adds the input
// state (R2) with the counter offsets in V20, and xors the blocks onto the
// next 256 bytes. It uses V16-V20.
#define FINISH4 \
	MOVD R2, R5 \
	VADD V20.S4, V12.S4, V12.S4 \
	VLD4R.P 16(R5), [V16.S4, V17.S4, V18.S4, V19.S4] \
	VADD V16.S4, V0.S4, V0.S4 \
	VADD V17.S4, V1.S4, V1.S4 \
	VADD V18.S4, V2.S4, V2.S4 \
	VADD V19.S4, V3.S4, V3.S4 \
	VLD4R.P 16(R5), [V16.S4, V17.S4, V18.S4, V19.S4] \
	VADD V16.S4, V4.S4, V4.S4 \
	VADD V17.S4, V5.S4, V5.S4 \
	VADD V18.S4, V6.S4, V6.S4 \
	VADD V19.S4, V7.S4, V7.S4 \
	VLD4R.P 16(R5), [V16.S4, V17.S4, V18.S4, V19.S4] \
	VADD V16.S4, V8.S4, V8.S4 \
	VADD V17.S4, V9.S4, V9.S4 \
	VADD V18.S4, V10.S4, V10.S4 \
	VADD V19.S4, V11.S4, V11.S4 \
	VLD4R (R5), [V16.S4, V17.S4, V18.S4, V19.S4] \
	VADD V16.S4, V12.S4, V12.S4 \
	VADD V17.S4, V13.S4, V13.S4 \
	VADD V18.S4, V14.S4, V14.S4 \
	VADD V19.S4, V15.S4, V15.S4 \
	TRANSPOSE(V0, V1, V2, V3) \
	TRANSPOSE(V4, V5, V6, V7) \
	TRANSPOSE(V8, V9, V10, V11) \
	TRANSPOSE(V12, V13, V14, V15) \
	XORBLOCK(V0, V4, V8, V12) \
	XORBLOCK(V1, V5, V9, V13) \
	XORBLOCK(V2, V6, V10, V14) \
	XORBLOCK(V3, V7, V11, V15)

// func xorWide(dst, src *[512]byte, state *[16]uint32)
//
// The frame, from 16(RSP): 256 bytes for the words of blocks 4-7, of which
// the first 32 are also where their words 0 and 1 wait during the rounds,
// and 32 bytes where words 0 and 1 of blocks 0-3 wait.
TEXT ·xorWide(SB), 0, $312-24
	MOVD dst+0(FP), R0
	MOVD src+8(FP), R1
	MOVD state+16(FP), R2
	MOVD $wideconst<>(SB), R3

	// All eight blocks start from the state; only their counters differ.
	MOVD R2, R5
	VLD4R.P 16(R5), [V0.S4, V1.S4, V2.S4, V3.S4]
	VLD4R.P 16(R5), [V4.S4, V5.S4, V6.S4, V7.S4]
	VLD4R.P 16(R5), [V8.S4, V9.S4, V10.S4, V11.S4]
	VLD4R (R5), [V12.S4, V13.S4, V14.S4, V15.S4]
	MOVD R2, R5
	VLD4R.P 16(R5), [V16.S4, V17.S4, V18.S4, V19.S4]
	VLD4R.P 16(R5), [V20.S4, V21.S4, V22.S4, V23.S4]
	VLD4R.P 16(R5), [V24.S4, V25.S4, V26.S4, V27.S4]
	FSTPQ (F16, F17), 16(RSP)
	FLDPQ 16(R3), (F16, F17)
	VADD V17.S4, V12.S4, V28.S4
	VADD V16.S4, V12.S4, V12.S4
	VMOV V13.B16, V29.B16
	VMOV V14.B16, V30.B16
	VMOV V15.B16, V31.B16
	FMOVQ (R3), F17

	MOVD $10, R4
rounds:
	// A double round of blocks 0-3: the four columns, then the diagonals.
	QUARTER4(V0, V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17)
	QUARTER4(V0, V1, V2, V3, V5, V6, V7, V4, V10, V11, V8, V9, V15, V12, V13, V14, V16, V17)
	FSTPQ (F0, F1), 272(RSP)
	FLDPQ 16(RSP), (F16, F17)
	FMOVQ (R3), F1
	// The same for blocks 4-7.
	QUARTER4(V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26, V27, V28, V29, V30, V31, V0, V1)
	QUARTER4(V16, V17, V18, V19, V21, V22, V23, V20, V26, V27, V24, V25, V31, V28, V29, V30, V0, V1)
	FSTPQ (F16, F17), 16(RSP)
	FLDPQ 272(RSP), (F0, F1)
	FMOVQ (R3), F17
	SUB $1, R4
	CBNZ R4, rounds

	FSTPQ (F18, F19), 48(RSP)
	FSTPQ (F20, F21), 80(RSP)
	FSTPQ (F22, F23), 112(RSP)
	FSTPQ (F24, F25), 144(RSP)
	FSTPQ (F26, F27), 176(RSP)
	FSTPQ (F28, F29), 208(RSP)
	FSTPQ (F30, F31), 240(RSP)
	FMOVQ 16(R3), F20
	FINISH4

	FLDPQ 16(RSP), (F0, F1)
	FLDPQ 48(RSP), (F2, F3)
	FLDPQ 80(RSP), (F4, F5)
	FLDPQ 112(RSP), (F6, F7)
	FLDPQ 144(RSP), (F8, F9)
	FLDPQ 176(RSP), (F10, F11)
	FLDPQ 208(RSP), (F12, F13)
	FLDPQ 240(RSP), (F14, F15)
	FMOVQ 32(R3), F20
	FINISH4

	// Key and keystream are left neither on the stack nor in registers.
	VEOR V0.B16, V0.B16, V0.B16
	VEOR V1.B16, V1.B16, V1.B16
	FSTPQ (F0, F1), 16(RSP)
	FSTPQ (F0, F1), 48(RSP)
	FSTPQ (F0, F1), 80(RSP)
	FSTPQ (F0, F1), 112(RSP)
	FSTPQ (F0, F1), 144(RSP)
	FSTPQ (F0, F1), 176(RSP)
	FSTPQ (F0, F1), 208(RSP)
	FSTPQ (F0, F1), 240(RSP)
	FSTPQ (F0, F1), 272(RSP)
	VEOR V2.B16, V2.B16, V2.B16
	VEOR V3.B16, V3.B16, V3.B16
	VEOR V4.B16, V4.B16, V4.B16
	VEOR V5.B16, V5.B16, V5.B16
	VEOR V6.B16, V6.B16, V6.B16
	VEOR V7.B16, V7.B16, V7.B16
	VEOR V8.B16, V8.B16, V8.B16
	VEOR V9.B16, V9.B16, V9.B16
	VEOR V10.B16, V10.B16, V10.B16
	VEOR V11.B16, V11.B16, V11.B16
	VEOR V12.B16, V12.B16, V12.B16
	VEOR V13.B16, V13.B16, V13.B16
	VEOR V14.B16, V14.B16, V14.B16
	VEOR V15.B16, V15.B16, V15.B16
	VEOR V16.B16, V16.B16, V16.B16
	VEOR V17.B16, V17.B16, V17.B16
	VEOR V18.B16, V18.B16, V18.B16
	VEOR V19.B16, V19.B16, V19.B16
	VEOR V20.B16, V20.B16, V20.B16
	VEOR V21.B16, V21.B16, V21.B16
	VEOR V22.B16, V22.B16, V22.B16
	VEOR V23.B16, V23.B16, V23.B16
	VEOR V24.B16, V24.B16, V24.B16
	VEOR V25.B16, V25.B16, V25.B16
	VEOR V26.B16, V26.B16, V26.B16
	VEOR V27.B16, V27.B16, V27.B16
	VEOR V28.B16, V28.B16, V28.B16
	VEOR V29.B16, V29.B16, V29.B16
	VEOR V30.B16, V30.B16, V30.B16
	VEOR V31.B16, V31.B16, V31.B16
	RET
