#!/bin/bash
# 一键复现全部 8 个案例，并把完整输出写入 evidence/。
# 用法：bash collect_evidence.sh
# SROP 依赖原生 x86_64 的栈布局；在 Docker/Rosetta 中可 SKIP_SROP=1 跳过。
set -u

cd "$(dirname "$0")"
EVID=../../evidence
mkdir -p "$EVID"

CMD='echo PWNED; id; uname -m; exit'

run_case () {
    local name="$1"; shift
    echo "================================================================"
    echo "[*] $name"
    echo "================================================================"
    "$@" 2>&1 | tee "$EVID/${name}.log"
}

run_case ret2text \
    python3 exp_ret2text.py --cmd "$CMD"

# 原生 x86_64 Linux 上用 setarch -X 打开 READ_IMPLIES_EXEC，
# 复现“数据段可执行”的 NX 关闭语义；Docker/qemu 用户态不支持该 personality。
run_case ret2shellcode \
    python3 exp_ret2shellcode.py --compat --cmd "$CMD"

run_case ret2syscall \
    python3 exp_ret2syscall.py --cmd "$CMD"

run_case ret2libc1 \
    python3 exp_ret2libc1.py --cmd "$CMD"

run_case ret2libc2 \
    python3 exp_ret2libc2.py --scheme a --cmd "$CMD"

run_case ret2libc2_pop \
    python3 exp_ret2libc2.py --scheme b --cmd "$CMD"

run_case ret2libc3 \
    python3 exp_ret2libc3.py --cmd "$CMD"

run_case ret2csu \
    python3 exp_ret2csu.py --cmd "$CMD"

# SROP 需要在原生 x86_64 上运行；Apple Silicon 的 Rosetta 栈可能贴近映射末端。
if [ "${SKIP_SROP:-0}" != "1" ]; then
    run_case ret2srop_native \
        python3 exp_srop.py --cmd "$CMD"
fi

echo
echo "[*] 全部输出已保存到 $EVID/"
