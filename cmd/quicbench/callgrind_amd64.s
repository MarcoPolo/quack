#include "textflag.h"

// Valgrind amd64 client request ABI: AX points at six machine words,
// DX holds the default result, and BX identifies a client request.
TEXT ·callgrindRequest(SB), NOSPLIT, $48-8
	MOVQ request+0(FP), AX
	MOVQ AX, 0(SP)
	XORQ DX, DX
	MOVQ DX, 8(SP)
	MOVQ DX, 16(SP)
	MOVQ DX, 24(SP)
	MOVQ DX, 32(SP)
	MOVQ DX, 40(SP)
	LEAQ 0(SP), AX
	ROLQ $3, DI
	ROLQ $13, DI
	ROLQ $61, DI
	ROLQ $51, DI
	XCHGQ BX, BX
	RET
