#!/usr/bin/env python3
"""
auto_offset.py — 在容器内自动确认各二进制的栈溢出偏移
使用 pwntools 的 cyclic 模式，在 subprocess 中运行目标程序，捕获 SIGSEGV 信号。
"""

import subprocess
import struct
import sys
import os

def find_offset(binary_path, max_len=300):
    """用 cyclic pattern 确定栈溢出偏移"""
    from pwn import *
    
    context(arch='i386', os='linux', log_level='error')
    name = os.path.basename(binary_path)
    
    # 生成 cyclic 字符串
    pattern = cyclic(max_len)
    
    try:
        # 把 pattern 通过 stdin 发给程序，捕获崩溃
        proc = process(binary_path, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.sendline(pattern)
        proc.wait(timeout=5)
        
        # 通过 core dump 或 coredump 解析 EIP
        core = proc.corefile
        if core:
            eip = core.eip
            offset = cyclic_find(eip)
            if offset >= 0:
                print(f"{name}: offset = {offset} (EIP = {hex(eip)})")
                return offset
            else:
                print(f"{name}: EIP = {hex(eip)} (不在 pattern 中，尝试增大 max_len)")
        else:
            print(f"{name}: 未生成 core dump")
    except Exception as e:
        print(f"{name}: 分析失败: {e}")
    
    return None


def find_offset_gdb(binary_path, max_len=300):
    """用 GDB 确定栈溢出偏移（更可靠）"""
    from pwn import *
    
    context(arch='i386', os='linux', log_level='error')
    name = os.path.basename(binary_path)
    
    pattern = cyclic(max_len)
    
    try:
        p = gdb.debug(
            binary_path,
            gdbscript=f'''
set pagination off
set print pretty off
run
info registers
quit
''',
            stdin=subprocess.PIPE,
            level='error'
        )
        p.sendline(pattern)
        output = p.recvall(timeout=5).decode('utf-8', 'replace')
        
        # 从 GDB 输出中提取 eip
        import re
        m = re.search(r'eip\s+0x([0-9a-f]+)', output)
        if m:
            eip = int(m.group(1), 16)
            offset = cyclic_find(eip)
            print(f"{name}: GDB EIP = {hex(eip)}, offset = {offset}")
        else:
            print(f"{name}: 未找到 EIP")
    except Exception as e:
        print(f"{name}: GDB 分析失败: {e}")


if __name__ == '__main__':
    binaries = [
        './binaries/ret2text',
        './binaries/ret2shellcode',
        './binaries/ret2libc1',
        './binaries/ret2libc2',
        './binaries/ret2libc3',
    ]
    
    print("=== 自动偏移分析 ===\n")
    
    # 允许 core dump
    import resource
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    except:
        pass
    
    for b in binaries:
        if os.path.exists(b):
            find_offset(b)
        else:
            print(f"SKIP: {b} not found")
    
    print("\n=== 完成 ===")
