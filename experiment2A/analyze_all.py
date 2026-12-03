#!/usr/bin/env python3
"""
analyze_all.py — 在容器内一次性分析所有二进制
运行方式：python3 /pwn/analyze_all.py
输出写入：/pwn/evidence/analysis_results.txt
"""

import subprocess
import os
import sys
import re

BINARIES_DIR = '/pwn/binaries'
EVIDENCE_DIR = '/pwn/evidence'
OUTPUT_FILE = '/pwn/evidence/analysis_results.txt'

BINARIES = ['ret2text', 'ret2shellcode', 'ret2syscall', 'ret2libc1', 'ret2libc2', 'ret2libc3']


def run(cmd, input_data=None, timeout=15):
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True,
            timeout=timeout, input=input_data
        )
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return "[TIMEOUT]"
    except Exception as e:
        return f"[ERROR: {e}]"


def checksec(binary_path):
    """检查二进制保护机制"""
    return run(f"python3 -c \"\
from pwn import *; \
e = ELF('{binary_path}', checksec=False); \
print('RELRO:', e.relro); \
print('Canary:', e.canary); \
print('NX:', e.nx); \
print('PIE:', e.pie); \
plts = dict(e.plt); \
[print(f'PLT  {{k}}: {{hex(v)}}') for k,v in sorted(plts.items())]; \
gots = dict(e.got); \
[print(f'GOT  {{k}}: {{hex(v)}}') for k,v in sorted(gots.items())]; \
syms = {k:v for k,v in e.symbols.items() if v > 0}; \
[print(f'SYM  {{k}}: {{hex(v)}}') for k,v in sorted(syms.items(), key=lambda x: x[1]) if any(x[0].startswith(p) for p in ['main','secure','shell','buf','_start'])]; \
\"")


def find_offset(binary, pattern_len=200):
    """用 GDB + cyclic 确定偏移"""
    binary_path = os.path.join(BINARIES_DIR, binary)
    
    # 生成 cyclic pattern
    gen = run(f"python3 -c \"from pwn import *; context(arch='i386'); sys.stdout.buffer.write(cyclic({pattern_len}) + b'\\n')\"")
    if '[ERROR' in gen or '[TIMEOUT' in gen:
        return f"Pattern generation failed: {gen}"

    # 写入文件
    pattern_file = f'/tmp/pat_{binary}.bin'
    with open(pattern_file, 'wb') as f:
        result = subprocess.run(
            f"python3 -c \"from pwn import *; context(arch='i386'); sys.stdout.buffer.write(cyclic({pattern_len}) + b'\\n')\"",
            shell=True, capture_output=True
        )
        f.write(result.stdout)

    # GDB 运行
    gdb_script = f"""set pagination off
set confirm off
run < {pattern_file}
info registers eip
x/4x $esp-4
quit
"""
    with open(f'/tmp/gdb_{binary}.cmd', 'w') as f:
        f.write(gdb_script)

    output = run(f"gdb -batch -x /tmp/gdb_{binary}.cmd {binary_path}", timeout=15)

    # 提取 EIP
    m = re.search(r'eip\s+0x([0-9a-fA-F]+)', output)
    if m:
        eip = int(m.group(1), 16)
        find_result = run(f"python3 -c \"from pwn import *; context(arch='i386'); print(cyclic_find({eip}))\"")
        return f"EIP = {hex(eip)}, offset = {find_result.strip()}"
    return f"EIP not found in output:\n{output[:300]}"


def find_rop_gadgets(binary):
    """用 ROPgadget 查找关键 gadgets（仅 ret2syscall）"""
    binary_path = os.path.join(BINARIES_DIR, binary)
    output = []
    
    # pop eax/ebx/ecx/edx gadgets
    for reg in ['eax', 'ebx', 'ecx', 'edx']:
        r = run(f"ROPgadget --binary {binary_path} --only 'pop|ret' 2>/dev/null | grep 'pop {reg}' | head -3")
        output.append(f"  pop {reg}: {r.strip()}")
    
    # int 0x80
    r = run(f"ROPgadget --binary {binary_path} 2>/dev/null | grep 'int 0x80' | head -3")
    output.append(f"  int 0x80: {r.strip()}")
    
    # /bin/sh string
    r = run(f"ROPgadget --binary {binary_path} --string '/bin/sh' 2>/dev/null")
    output.append(f"  /bin/sh: {r.strip()}")
    
    # combined pop edx; pop ecx; pop ebx; ret
    r = run(f"ROPgadget --binary {binary_path} 2>/dev/null | grep 'pop edx' | grep 'pop ecx' | grep 'pop ebx' | head -3")
    output.append(f"  pop edx;ecx;ebx: {r.strip()}")
    
    return '\n'.join(output)


def get_libc_info():
    """获取容器内 libc 信息"""
    output = []
    output.append(run("ldd --version 2>&1 | head -1"))
    output.append(run("ls /lib/i386-linux-gnu/libc*.so* 2>/dev/null"))
    output.append(run("file /lib/i386-linux-gnu/libc-*.so 2>/dev/null"))
    output.append(run("python3 -c \"\
from pwn import *; \
context(arch='i386'); \
libc = ELF('/lib/i386-linux-gnu/libc.so.6', checksec=False); \
print('puts offset:', hex(libc.symbols['puts'])); \
print('system offset:', hex(libc.symbols['system'])); \
print('/bin/sh offset:', hex(next(libc.search(b'/bin/sh')))); \
\" 2>/dev/null"))
    return '\n'.join(output)


def main():
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    
    lines = []
    def log(s=''):
        print(s)
        lines.append(s)
    
    log("=" * 70)
    log("实验 2A：二进制分析报告")
    log("=" * 70)
    
    # libc info
    log("\n[libc 信息]")
    log(get_libc_info())
    
    for binary in BINARIES:
        path = os.path.join(BINARIES_DIR, binary)
        if not os.path.exists(path):
            log(f"\n[{binary}] 文件不存在，跳过")
            continue
        
        log(f"\n{'=' * 50}")
        log(f"[{binary}]")
        log(f"{'=' * 50}")
        
        # file info
        log(run(f"file {path}"))
        
        # checksec
        log("[保护机制]")
        log(checksec(path))
        
        # offset
        log("[栈偏移]")
        if binary == 'ret2syscall':
            log("  静态链接大文件，使用标准偏移分析")
        log(find_offset(binary))
        
        # gadgets for ret2syscall
        if binary == 'ret2syscall':
            log("\n[ROP Gadgets]")
            # check if ROPgadget available
            r = run("which ROPgadget")
            if 'ROPgadget' in r:
                log(find_rop_gadgets(binary))
            else:
                log("  ROPgadget 未安装，尝试用 pwntools 搜索")
                # pwntools ROP
                log(run(f"python3 -c \"\
from pwn import *; \
context(arch='i386'); \
e = ELF('{path}', checksec=False); \
rop = ROP(e); \
try: print('pop eax:', hex(rop.eax.address)); \
except: print('pop eax: not found'); \
try: print('int 0x80:', hex(rop.syscall.address)); \
except: print('int 0x80: not found'); \
\""))
    
    log("\n" + "=" * 70)
    log("分析完成")
    log("=" * 70)
    
    # 写入文件
    with open(OUTPUT_FILE, 'w') as f:
        f.write('\n'.join(lines))
    print(f"\n结果已保存到 {OUTPUT_FILE}")


if __name__ == '__main__':
    main()
