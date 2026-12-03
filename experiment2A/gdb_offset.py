#!/usr/bin/env python3
"""
gdb_offset.py — 在容器内通过 GDB 确认栈偏移并分析所有二进制
在 Docker 容器内运行：
  python3 /pwn/gdb_offset.py
"""

import subprocess
import os
import re

BINARIES_DIR = '/pwn/binaries'

BINARIES = {
    'ret2text': {'expected_offset': 112},
    'ret2shellcode': {'expected_offset': 112},
    'ret2libc1': {'expected_offset': 112},
    'ret2libc2': {'expected_offset': 112},
    'ret2libc3': {'expected_offset': 112},
    'ret2syscall': {'expected_offset': 112},
}

def run_gdb_analysis(binary, pattern_len=200):
    """使用 GDB + cyclic 确定栈偏移"""
    # 生成 cyclic pattern
    gen = subprocess.run(
        ['python3', '-c', f'''
from pwn import *
context(arch='i386', os='linux')
p = cyclic({pattern_len})
sys.stdout.buffer.write(p + b"\\n")
'''],
        capture_output=True
    )
    pattern = gen.stdout
    
    # 写入临时文件
    input_file = f'/tmp/pattern_{binary}.bin'
    with open(input_file, 'wb') as f:
        f.write(pattern)
    
    binary_path = os.path.join(BINARIES_DIR, binary)
    
    # 运行 GDB
    gdb_script = f'''
set pagination off
set confirm off
ulimit -c unlimited
run < {input_file}
info registers eip
x/4x $esp
quit
'''
    
    gdb_script_file = f'/tmp/gdb_{binary}.script'
    with open(gdb_script_file, 'w') as f:
        f.write(gdb_script)
    
    result = subprocess.run(
        ['gdb', '-batch', '-x', gdb_script_file, binary_path],
        capture_output=True, text=True, timeout=15
    )
    
    output = result.stdout + result.stderr
    
    # 提取 EIP
    m = re.search(r'eip\s+0x([0-9a-f]+)\s+', output, re.IGNORECASE)
    if not m:
        m = re.search(r'Program received signal SIGSEGV.*\neip\s+0x([0-9a-f]+)', output, re.IGNORECASE | re.DOTALL)
    
    if m:
        eip_val = int(m.group(1), 16)
        
        # 用 pwntools 计算偏移
        find = subprocess.run(
            ['python3', '-c', f'''
from pwn import *
context(arch='i386', os='linux')
offset = cyclic_find({eip_val})
print(f"offset={offset}")
'''],
            capture_output=True, text=True
        )
        
        offset_m = re.search(r'offset=(\d+)', find.stdout)
        if offset_m:
            offset = int(offset_m.group(1))
            return {'eip': hex(eip_val), 'offset': offset, 'output': output[:500]}
        else:
            return {'eip': hex(eip_val), 'offset': -1, 'raw_find': find.stdout}
    
    return {'error': 'No EIP found', 'output': output[:500]}


def run_checksec(binary):
    """运行 checksec 分析保护机制"""
    binary_path = os.path.join(BINARIES_DIR, binary)
    result = subprocess.run(
        ['python3', '-c', f'''
from pwn import *
e = ELF("{binary_path}", checksec=False)
print("RELRO:", e.relro)
print("Canary:", e.canary)
print("NX:", e.nx)
print("PIE:", e.pie)
print("system in plt:", "system" in e.plt)
print("system in got:", "system" in e.got)
print("gets in plt:", "gets" in e.plt)
for name, addr in sorted(e.plt.items()):
    print(f"  PLT {name}: {hex(addr)}")
'''],
        capture_output=True, text=True, timeout=15
    )
    return result.stdout


def main():
    print("=" * 60)
    print("自动偏移与保护机制分析")
    print("=" * 60)
    
    for binary in BINARIES:
        path = os.path.join(BINARIES_DIR, binary)
        if not os.path.exists(path):
            print(f"\n[SKIP] {binary}: 文件不存在")
            continue
        
        print(f"\n{'=' * 40}")
        print(f"[*] {binary}")
        print(f"{'=' * 40}")
        
        # checksec
        print("[checksec]")
        print(run_checksec(binary))
        
        # 偏移分析（ret2syscall 单独处理）
        if binary == 'ret2syscall':
            print("[偏移] ret2syscall 是静态链接大文件，跳过自动偏移分析")
            print("       已知偏移通常为 112（0x70），需手动确认")
        else:
            print("[偏移分析]")
            try:
                result = run_gdb_analysis(binary)
                if 'offset' in result and result['offset'] >= 0:
                    print(f"  EIP = {result.get('eip', 'N/A')}")
                    print(f"  偏移 = {result['offset']} 字节")
                elif 'error' in result:
                    print(f"  错误: {result['error']}")
                    print(f"  GDB 输出: {result.get('output', '')[:300]}")
                else:
                    print(f"  EIP = {result.get('eip', 'N/A')} (偏移未找到，可能不在 pattern 范围内)")
            except subprocess.TimeoutExpired:
                print("  超时：程序可能等待输入")
            except Exception as e:
                print(f"  分析异常: {e}")
    
    print("\n" + "=" * 60)
    print("分析完成")
    print("=" * 60)


if __name__ == '__main__':
    main()
