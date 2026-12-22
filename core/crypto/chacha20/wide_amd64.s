// SPDX-License-Identifier: BSD-2-Clause

//go:build !purego

#include "textflag.h"

// ChaCha20 (RFC 8439 §2.3) on four blocks at once with SSE2, which every
// amd64 CPU has, so nothing has to be detected at run time. Written for this
// repository from the RFC.
//
// Each register holds the same state word of the four blocks: words 0-7 in
// X0-X7 and 12-15 in X12-X15. Of words 8-11 two are in X8 and X9 and the
// other two on the stack, which leaves X10 and X11 as scratch registers.
//
// The function reads and writes fixed-size arrays only: no length, no
// pointer arithmetic that depends on input, and one loop with a constant
// count. No branch and no address depends on the key or on data.

// The counter offsets of the four blocks.
DATA counters<>+0(SB)/8, $0x0000000100000000
DATA counters<>+8(SB)/8, $0x0000000300000002
GLOBL counters<>(SB), NOPTR|RODATA, $16

// ROTATE rotates the words of x and y left by n bits; m is 32-n.
#define ROTATE(n, m, x, y) \
	MOVO x, X10 \
	MOVO y, X11 \
	PSLLL $n, x \
	PSLLL $n, y \
	PSRLL $m, X10 \
	PSRLL $m, X11 \
	PXOR X10, x \
	PXOR X11, y

// QUARTER2 is two quarter rounds (RFC 8439 §2.1) side by side, on the words
// a b X8 d and e f X9 h, for four blocks. The rotation by 16 swaps the
// halves of each word.
#define QUARTER2(a, b, d, e, f, h) \
	PADDL b, a \
	PADDL f, e \
	PXOR a, d \
	PXOR e, h \
	PSHUFLW $0xb1, d, d \
	PSHUFLW $0xb1, h, h \
	PSHUFHW $0xb1, d, d \
	PSHUFHW $0xb1, h, h \
	PADDL d, X8 \
	PADDL h, X9 \
	PXOR X8, b \
	PXOR X9, f \
	ROTATE(12, 20, b, f) \
	PADDL b, a \
	PADDL f, e \
	PXOR a, d \
	PXOR e, h \
	ROTATE(8, 24, d, h) \
	PADDL d, X8 \
	PADDL h, X9 \
	PXOR X8, b \
	PXOR X9, f \
	ROTATE(7, 25, b, f)

// FINISH4 ends four words w to w+3 of the four blocks, in X0-X3: it adds
// the words of the input state (at off in DX), turns the registers into
// words w to w+3 of block 0, 1, 2 and 3, and xors them onto src (SI) into
// dst (DI) at offset off of each block. It uses X8-X11.
#define FINISH4(off) \
	MOVOU off(DX), X8 \
	PSHUFD $0x00, X8, X9 \
	PSHUFD $0x55, X8, X10 \
	PSHUFD $0xaa, X8, X11 \
	PSHUFD $0xff, X8, X8 \
	PADDL X9, X0 \
	PADDL X10, X1 \
	PADDL X11, X2 \
	PADDL X8, X3 \
	MOVO X0, X8 \
	MOVO X2, X9 \
	PUNPCKLLQ X1, X0 \
	PUNPCKLLQ X3, X2 \
	PUNPCKHLQ X1, X8 \
	PUNPCKHLQ X3, X9 \
	MOVO X0, X1 \
	MOVO X8, X3 \
	PUNPCKLQDQ X2, X0 \
	PUNPCKHQDQ X2, X1 \
	PUNPCKLQDQ X9, X8 \
	PUNPCKHQDQ X9, X3 \
	MOVOU (0+off)(SI), X9 \
	MOVOU (64+off)(SI), X10 \
	MOVOU (128+off)(SI), X11 \
	MOVOU (192+off)(SI), X2 \
	PXOR X9, X0 \
	PXOR X10, X1 \
	PXOR X11, X8 \
	PXOR X2, X3 \
	MOVOU X0, (0+off)(DI) \
	MOVOU X1, (64+off)(DI) \
	MOVOU X8, (128+off)(DI) \
	MOVOU X3, (192+off)(DI)

// func xorWide(dst, src *[256]byte, state *[16]uint32)
//
// The frame holds words 8-11 at 0-63(SP) (during the rounds, only the two
// that are not in X8 and X9), and then words 12-15 at 64-127(SP).
TEXT ·xorWide(SB), 0, $128-24
	MOVQ dst+0(FP), DI
	MOVQ src+8(FP), SI
	MOVQ state+16(FP), DX

	// All four blocks start from the state; only their counters differ.
	MOVOU 0(DX), X3
	PSHUFD $0x00, X3, X0
	PSHUFD $0x55, X3, X1
	PSHUFD $0xaa, X3, X2
	PSHUFD $0xff, X3, X3
	MOVOU 16(DX), X7
	PSHUFD $0x00, X7, X4
	PSHUFD $0x55, X7, X5
	PSHUFD $0xaa, X7, X6
	PSHUFD $0xff, X7, X7
	MOVOU 32(DX), X9
	PSHUFD $0xaa, X9, X10
	PSHUFD $0xff, X9, X11
	MOVOU X10, 32(SP)
	MOVOU X11, 48(SP)
	PSHUFD $0x00, X9, X8
	PSHUFD $0x55, X9, X9
	MOVOU 48(DX), X15
	PSHUFD $0x00, X15, X12
	PSHUFD $0x55, X15, X13
	PSHUFD $0xaa, X15, X14
	PSHUFD $0xff, X15, X15
	MOVOU counters<>(SB), X10
	PADDL X10, X12

	MOVQ $10, CX

rounds:
	// The four columns: 0 4 8 12 and 1 5 9 13, then 2 6 10 14 and 3 7 11 15.
	QUARTER2(X0, X4, X12, X1, X5, X13)
	MOVOU X8, 0(SP)
	MOVOU X9, 16(SP)
	MOVOU 32(SP), X8
	MOVOU 48(SP), X9
	QUARTER2(X2, X6, X14, X3, X7, X15)

	// The diagonals: 0 5 10 15 and 1 6 11 12, then 2 7 8 13 and 3 4 9 14.
	QUARTER2(X0, X5, X15, X1, X6, X12)
	MOVOU X8, 32(SP)
	MOVOU X9, 48(SP)
	MOVOU 0(SP), X8
	MOVOU 16(SP), X9
	QUARTER2(X2, X7, X13, X3, X4, X14)
	DECQ CX
	JNZ rounds

	MOVOU X8, 0(SP)
	MOVOU X9, 16(SP)
	MOVOU counters<>(SB), X10
	PADDL X10, X12
	MOVOU X12, 64(SP)
	MOVOU X13, 80(SP)
	MOVOU X14, 96(SP)
	MOVOU X15, 112(SP)
	FINISH4(0)
	MOVO X4, X0
	MOVO X5, X1
	MOVO X6, X2
	MOVO X7, X3
	FINISH4(16)
	MOVOU 0(SP), X0
	MOVOU 16(SP), X1
	MOVOU 32(SP), X2
	MOVOU 48(SP), X3
	FINISH4(32)
	MOVOU 64(SP), X0
	MOVOU 80(SP), X1
	MOVOU 96(SP), X2
	MOVOU 112(SP), X3
	FINISH4(48)

	// Key and keystream are left neither on the stack nor in registers.
	PXOR X0, X0
	MOVOU X0, 0(SP)
	MOVOU X0, 16(SP)
	MOVOU X0, 32(SP)
	MOVOU X0, 48(SP)
	MOVOU X0, 64(SP)
	MOVOU X0, 80(SP)
	MOVOU X0, 96(SP)
	MOVOU X0, 112(SP)
	PXOR X1, X1
	PXOR X2, X2
	PXOR X3, X3
	PXOR X4, X4
	PXOR X5, X5
	PXOR X6, X6
	PXOR X7, X7
	PXOR X8, X8
	PXOR X9, X9
	PXOR X10, X10
	PXOR X11, X11
	PXOR X12, X12
	PXOR X13, X13
	PXOR X14, X14
	PXOR X15, X15
	RET
