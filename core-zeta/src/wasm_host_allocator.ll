; Minimal WASM host: a bump allocator and the byte-access functions used by the Zeta module.
; The allocator starts at 16 MiB; the linker reserves enough initial memory for the module.
@zc_bump = internal global i64 16777216

; Exhausting the reserved linear memory traps instead of silently corrupting data.

define i64 @runtime_malloc(i64 %n) {
entry:
  %start = load i64, ptr @zc_bump
  %end = add i64 %start, %n
  %end16 = add i64 %end, 15
  %end_al = and i64 %end16, -16
  store i64 %end_al, ptr @zc_bump
  ret i64 %start
}

; The compiler may declare runtime_free even though the generated code does not call it.
define void @runtime_free(i64 %p) {
entry:
  ret void
}

define i64 @zeta_arena_reset() {
entry:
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

; Keep byte accesses out of callers so native and WASM builds use equivalent call boundaries.
define i64 @mem_get8(i64 %base, i64 %idx) noinline {
entry:
  %p = add i64 %base, %idx
  %a = inttoptr i64 %p to ptr
  %v = load i8, ptr %a
  %r = zext i8 %v to i64
  ret i64 %r
}

; The generated declaration returns the written value as i64.
define i64 @mem_set8(i64 %base, i64 %idx, i64 %val) noinline {
entry:
  %p = add i64 %base, %idx
  %a = inttoptr i64 %p to ptr
  %b = trunc i64 %val to i8
  store i8 %b, ptr %a
  ret i64 %val
}