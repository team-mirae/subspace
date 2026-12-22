// SPDX-License-Identifier: BSD-2-Clause

//go:build !purego

#include "textflag.h"

// func Read(r *Residue)
//
// It has no frame, so what it copies is as it found it.
TEXT ·Read(SB), NOSPLIT, $0-8
	MOVD r+0(FP), R0
	VST1.P [V0.B16, V1.B16, V2.B16, V3.B16], 64(R0)
	VST1.P [V4.B16, V5.B16, V6.B16, V7.B16], 64(R0)
	VST1.P [V8.B16, V9.B16, V10.B16, V11.B16], 64(R0)
	VST1.P [V12.B16, V13.B16, V14.B16, V15.B16], 64(R0)
	VST1.P [V16.B16, V17.B16, V18.B16, V19.B16], 64(R0)
	VST1.P [V20.B16, V21.B16, V22.B16, V23.B16], 64(R0)
	VST1.P [V24.B16, V25.B16, V26.B16, V27.B16], 64(R0)
	VST1.P [V28.B16, V29.B16, V30.B16, V31.B16], 64(R0)

	// 512 bytes that end at the stack pointer.
	SUB $512, RSP, R1
	MOVD $64, R2
copy:
	MOVD.P 8(R1), R3
	MOVD.P R3, 8(R0)
	SUB $1, R2
	CBNZ R2, copy
	RET
