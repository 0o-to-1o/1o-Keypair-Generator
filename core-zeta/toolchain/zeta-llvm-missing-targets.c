/* Stub the M68k and Xtensa LLVM initializers missing from the pinned compiler's LLVM library. */
#define STUB(name) void name(void) {}

/* LLVM 21 does not provide these targets in the selected package. */
STUB(LLVMInitializeM68kAsmParser)
STUB(LLVMInitializeM68kAsmPrinter)
STUB(LLVMInitializeM68kDisassembler)
STUB(LLVMInitializeM68kTarget)
STUB(LLVMInitializeM68kTargetInfo)
STUB(LLVMInitializeM68kTargetMC)

/* Xtensa — dito. */
STUB(LLVMInitializeXtensaAsmParser)
STUB(LLVMInitializeXtensaAsmPrinter)
STUB(LLVMInitializeXtensaDisassembler)
STUB(LLVMInitializeXtensaTarget)
STUB(LLVMInitializeXtensaTargetInfo)
STUB(LLVMInitializeXtensaTargetMC)
