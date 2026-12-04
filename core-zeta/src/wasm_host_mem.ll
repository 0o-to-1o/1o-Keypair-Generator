; WASM implementations of the buffer access functions declared by the vendored Zeta modules.
; Keep their signatures aligned with the native helper in toolchain/zeta_rt_mem.c.

; Word access; index counts i64 elements.
define i64 @mem_get(i64 %base, i64 %index) {
entry:
  %isnull = icmp eq i64 %base, 0
  br i1 %isnull, label %null, label %load

null:
  ret i64 0

load:
  %sh = shl i64 %index, 3
  %addr = add i64 %base, %sh
  %a32 = trunc i64 %addr to i32
  %p = inttoptr i32 %a32 to ptr
  %v = load i64, ptr %p
  ret i64 %v
}

; Byte access uses a byte offset.
define i64 @mem_get8(i64 %base, i64 %offset) {
entry:
  %isnull = icmp eq i64 %base, 0
  br i1 %isnull, label %null, label %load

null:
  ret i64 -1

load:
  %addr = add i64 %base, %offset
  %a32 = trunc i64 %addr to i32
  %p = inttoptr i32 %a32 to ptr
  %b = load i8, ptr %p
  %v = zext i8 %b to i64
  ret i64 %v
}

define i64 @mem_set(i64 %base, i64 %index, i64 %value) {
entry:
  %isnull = icmp eq i64 %base, 0
  br i1 %isnull, label %done, label %store

store:
  %sh = shl i64 %index, 3
  %addr = add i64 %base, %sh
  %a32 = trunc i64 %addr to i32
  %p = inttoptr i32 %a32 to ptr
  store i64 %value, ptr %p
  ret i64 %value

done:
  ret i64 %value
}

define i64 @mem_set8(i64 %base, i64 %offset, i64 %value) {
entry:
  %isnull = icmp eq i64 %base, 0
  br i1 %isnull, label %done, label %store

store:
  %addr = add i64 %base, %offset
  %a32 = trunc i64 %addr to i32
  %p = inttoptr i32 %a32 to ptr
  %b = trunc i64 %value to i8
  store i8 %b, ptr %p
  ret i64 %value

done:
  ret i64 %value
}
