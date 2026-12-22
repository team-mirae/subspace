// SPDX-License-Identifier: BSD-2-Clause

//go:build !purego

#include "textflag.h"

// func Read(r *Residue)
//
// It has no frame, so what it copies is as it found it.
TEXT ·Read(SB), NOSPLIT, $0-8
	MOVQ r+0(FP), DI
	MOVOU X0, 0(DI)
	MOVOU X1, 16(DI)
	MOVOU X2, 32(DI)
	MOVOU X3, 48(DI)
	MOVOU X4, 64(DI)
	MOVOU X5, 80(DI)
	MOVOU X6, 96(DI)
	MOVOU X7, 112(DI)
	MOVOU X8, 128(DI)
	MOVOU X9, 144(DI)
	MOVOU X10, 160(DI)
	MOVOU X11, 176(DI)
	MOVOU X12, 192(DI)
	MOVOU X13, 208(DI)
	MOVOU X14, 224(DI)
	MOVOU X15, 240(DI)
	XORL AX, AX
	MOVQ $32, CX
zero:
	MOVQ AX, 256-8(DI)(CX*8)
	DECQ CX
	JNZ zero

	// 512 bytes that end at the stack pointer.
	LEAQ -512(SP), SI
	MOVQ $64, CX
copy:
	MOVQ -8(SI)(CX*8), AX
	MOVQ AX, 512-8(DI)(CX*8)
	DECQ CX
	JNZ copy
	RET
