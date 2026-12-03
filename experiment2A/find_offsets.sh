#!/bin/bash
# find_offsets.sh
# 在 Docker 容器内运行，用 GDB + cyclic/pattern 确认各二进制的栈偏移
# 使用方式：docker run --rm -v $(pwd):/pwn sss-lab2a bash /pwn/find_offsets.sh

set -e
cd /pwn

echo "=== GDB 偏移分析 ==="
echo ""

# 检查工具可用性
python3 -c "import pwn; print('pwntools OK, version:', pwn.__version__)" 2>/dev/null || {
    echo "ERROR: pwntools 未安装"
    exit 1
}

# cyclic 生成函数（使用 pwntools）
run_gdb_cyclic() {
    local bin=$1
    local len=${2:-200}
    local name=$(basename $bin)
    
    echo "--- $name ---"
    
    # 生成 cyclic 字符串
    python3 -c "
from pwn import *
context(arch='i386', os='linux')
pattern = cyclic(${len})
with open('/tmp/pattern_${name}.txt', 'wb') as f:
    f.write(pattern + b'\\n')
print(f'Pattern length: ${len}')
"
    
    # 用 GDB 运行，捕获 SIGSEGV 时的 EIP
    timeout 10 gdb -batch \
        -ex "set pagination off" \
        -ex "run < /tmp/pattern_${name}.txt" \
        -ex "info registers eip" \
        -ex "bt" \
        -ex "quit" \
        "$bin" 2>/dev/null | grep -E "(eip|EIP|Stopped|SIGSEGV|cyclic)" || true
    
    echo ""
}

# 分析各二进制
for bin in ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3; do
    if [ -f "binaries/$bin" ]; then
        run_gdb_cyclic "binaries/$bin"
    else
        echo "WARNING: binaries/$bin not found"
    fi
done

echo "=== 分析完成 ==="
