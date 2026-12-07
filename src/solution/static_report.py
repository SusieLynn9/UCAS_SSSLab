#!/usr/bin/env python3
"""收集静态分析证据：环境、checksec、符号、字符串、gadget、libc 偏移。"""

import os
import subprocess
import sys

from pwn import *

context.log_level = "error"
HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(os.path.join(HERE, "..", "..", "binaries"))
OUT = os.path.join(HERE, "..", "..", "evidence")


def sh(cmd):
    try:
        return subprocess.check_output(
            cmd, shell=True, stderr=subprocess.STDOUT, timeout=120
        ).decode(errors="replace").rstrip()
    except Exception as e:
        return "ERROR: %s" % e


def main():
    os.makedirs(OUT, exist_ok=True)
    lines = []

    def p(s=""):
        print(s)
        lines.append(str(s))

    p("=" * 72)
    p("实验 2A 静态分析证据")
    p("=" * 72)
    p("[环境]")
    p(sh("uname -a"))
    p(sh("ldd --version | head -1"))
    p(sh("python3 --version"))
    p("pwntools %s" % pwnlib.__version__)
    p(sh("gcc --version | head -1"))
    p(sh("gdb --version | head -1"))
    p("")

    bins = ["ret2text", "ret2shellcode", "ret2syscall",
            "ret2libc1", "ret2libc2", "ret2libc3", "level5", "smallest"]
    for name in bins:
        path = os.path.join(BIN, name)
        p("=" * 72)
        p("[%s]" % name)
        p("=" * 72)
        p(sh("file %s" % path))
        try:
            e = ELF(path, checksec=False)
            p(e.checksec().strip())
            p("Entry: %#x" % e.entry)
            for key in ("main", "secure", "vulnerable_function", "buf2"):
                if key in e.symbols:
                    p("SYM %-18s = %#x" % (key, e.symbols[key]))
            for key in sorted(e.plt):
                p("PLT %-18s = %#x" % (key, e.plt[key]))
            for key in sorted(e.got):
                p("GOT %-18s = %#x" % (key, e.got[key]))
            for s in e.search(b"/bin/sh"):
                p("STR /bin/sh         = %#x" % s)
            try:
                p("BSS                 = %#x" % e.bss())
            except Exception:
                p("BSS                 = n/a（无 section table）")
        except Exception as ex:
            p("ELF parse error: %s" % ex)
        p("")

    p("=" * 72)
    p("[ret2syscall gadgets]")
    p("=" * 72)
    p(sh("ROPgadget --binary %s --only 'pop|ret' | grep -E 'pop eax ; ret$|pop edx ; pop ecx ; pop ebx ; ret$' | head -5"
         % os.path.join(BIN, "ret2syscall")))
    p(sh("ROPgadget --binary %s --only 'int' | grep 'int 0x80' | head -3"
         % os.path.join(BIN, "ret2syscall")))
    p(sh("ROPgadget --binary %s --string '/bin/sh'"
         % os.path.join(BIN, "ret2syscall")))
    p("")

    p("=" * 72)
    p("[level5 csu gadgets]")
    p("=" * 72)
    p(sh("objdump -d -M intel %s | sed -n '/<__libc_csu_init>:/,/^$/p'"
         % os.path.join(BIN, "level5")))
    p("")

    p("=" * 72)
    p("[smallest: smallest-pwn / SROP]")
    p("=" * 72)
    p(sh("objdump -d -M intel %s" % os.path.join(BIN, "smallest")))
    p("")
    p(sh("ROPgadget --binary %s --only 'syscall|ret' | head -20"
         % os.path.join(BIN, "smallest")))
    p("")
    p(sh("readelf -l %s" % os.path.join(BIN, "smallest")))
    p("")

    p("=" * 72)
    p("[libc offsets]")
    p("=" * 72)
    p("[i386 %s]" % sh("readlink -f /lib32/libc.so.6"))
    l32 = ELF("/lib32/libc.so.6", checksec=False)
    p("puts    = %#x" % l32.symbols["puts"])
    p("system  = %#x" % l32.symbols["system"])
    p("binsh   = %#x" % next(l32.search(b"/bin/sh")))
    p(sh("/lib32/libc.so.6 2>/dev/null | head -1"))
    p("")
    p("[x86_64 %s]" % sh("readlink -f /lib/x86_64-linux-gnu/libc.so.6"))
    l64 = ELF("/lib/x86_64-linux-gnu/libc.so.6", checksec=False)
    p("write   = %#x" % l64.symbols["write"])
    p("execve  = %#x" % l64.symbols["execve"])
    p("/bin/sh = %#x" % next(l64.search(b"/bin/sh")))
    p(sh("/lib/x86_64-linux-gnu/libc.so.6 2>/dev/null | head -1"))

    text = "\n".join(lines)
    with open(os.path.join(OUT, "00_static_analysis.txt"), "w") as f:
        f.write(text + "\n")
    print("\n[+] 已写入 evidence/00_static_analysis.txt")


if __name__ == "__main__":
    main()
