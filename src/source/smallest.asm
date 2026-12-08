; smallest-pwn 的等价汇编（根据 408 字节 ELF 反汇编还原）
; 编译：nasm -f elf64 smallest.asm -o smallest.o
;       ld -static -o smallest smallest.o
; 说明：题目原文件是 stripped 的静态 ELF，只有 .text 一段；
;       下面代码与 0x4000b0 处的 18 字节指令完全对应。

BITS 64
global _start

section .text
_start:
    xor     rax, rax        ; 0x4000b0: SYS_read = 0
    mov     edx, 0x400      ; 0x4000b3: count = 1024
    mov     rsi, rsp        ; 0x4000b8: buf = rsp
    mov     rdi, rax        ; 0x4000bb: fd = 0
    syscall                 ; 0x4000be: read(0, rsp, 0x400)
    ret                     ; 0x4000c0
