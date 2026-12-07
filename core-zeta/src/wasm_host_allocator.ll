; Minimal WASM host: a bump allocator and the byte-access functions used by the Zeta module.
; The allocator starts at 16 MiB; the linker reserves enough initial memory for the module.
; The host calls `zeta_arena_reset` before each entry point, so the bump start is the only
; bookkeeping needed — and `runtime_free` really overwrites, because a released buffer may have
; carried a passphrase or a seed.
@zc_bump = internal global i64 16777216

; Exhausting the reserved linear memory traps instead of silently corrupting data.

define i64 @runtime_malloc(i64 %n) {
entry:
  %start = load i64, ptr @zc_bump
  %positive = icmp sgt i64 %n, 0
  %size = select i1 %positive, i64 %n, i64 1
  %user = add i64 %start, 16
  %header_addr = add i64 %user, -8
  %header = inttoptr i64 %header_addr to ptr
  store i64 %size, ptr %header, align 8
  %end = add i64 %user, %size
  %end16 = add i64 %end, 15
  %end_al = and i64 %end16, -16
  store i64 %end_al, ptr @zc_bump
  ret i64 %user
}

define void @runtime_free(i64 %p) {
entry:
  %is_null = icmp eq i64 %p, 0
  br i1 %is_null, label %done, label %load_size

load_size:
  %header_addr = add i64 %p, -8
  %header = inttoptr i64 %header_addr to ptr
  %size = load i64, ptr %header, align 8
  br label %wipe

wipe:
  %idx = phi i64 [ 0, %load_size ], [ %next, %body ]
  %finished = icmp uge i64 %idx, %size
  br i1 %finished, label %clear_header, label %body

body:
  %addr = add i64 %p, %idx
  %byte = inttoptr i64 %addr to ptr
  store volatile i8 0, ptr %byte, align 1
  %next = add i64 %idx, 1
  br label %wipe

clear_header:
  store volatile i64 0, ptr %header, align 8
  br label %done

done:
  ret void
}

define i64 @zeta_arena_reset() {
entry:
  store i64 16777216, ptr @zc_bump
  ret i64 0
}

define i64 @zeta_arena_live() {
entry:
  ret i64 0
}

define i64 @zeta_arena_keep(i64 %p) {
entry:
  ret i64 %p
}

; `mem_get8`/`mem_set8` live in `wasm_host_mem.ll` only — defining them here as well made
; `wasm-ld` stop with "duplicate symbol" (both objects are linked into the module).