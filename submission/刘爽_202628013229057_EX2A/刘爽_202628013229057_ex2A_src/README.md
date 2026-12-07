# Lab 2A — ROP 与栈溢出利用

《软件与系统安全》实验 2A：6 个 32 位 ROP 基础案例 + 2 个附加题（64 位 ret2csu、SROP/smallest-pwn）。全部在真实二进制上跑通，并保留日志、报告和演示视频。

## 结果

| 案例 | 结果 | 关键点 |
|---|---|---|
| ret2text | 通过 | 返回 `0x0804863a`，程序自带 `system("/bin/sh")` |
| ret2shellcode | 通过（原生 x86_64） | `buf2=0x804a080`，44 字节 shellcode |
| ret2syscall | 通过 | `pop eax` / `pop edx,ecx,ebx` / `int 0x80` |
| ret2libc1 | 通过 | 手工构造 `system@plt` 的 cdecl 栈帧 |
| ret2libc2 | 通过 | `gets` 写入 `/bin/sh`，方案 A/B 均成功 |
| ret2libc3 | 通过 | 泄漏 `puts@got`，计算 libc 基址后两阶段 getshell |
| ret2csu（附加一，中级） | 通过 | `write` 泄漏 → `read` 写 bss → `execve` |
| SROP（附加二，高级） | 通过（原生 x86_64） | `rt_sigreturn` 恢复全部寄存器，栈迁移后 `execve("/bin/sh")` |

偏移：基础题 `112`，ret2libc3 第二次进入 `main` 为 `104`，level5 为 `136`。

## 目录

```text
.                          # 仓库根目录就是 Lab 2A 项目
├── Dockerfile
├── README.md
├── binaries/              # 8 个题目 ELF；legacy/ 保留修复前损坏文件
├── src/solution/          # 最终 exploit、公共库、gdb/证据脚本
│   └── source/            # 题目官方 C 源码 + smallest 还原汇编
├── evidence/              # checksec、gdb 偏移、真实运行日志
├── docs/
│   ├── experiment2A.md    # 实验要求整理
│   ├── report.md
│   ├── report.pdf         # 中文报告（含两个附加题）
│   └── demo.mp4           # 演示视频（8 个案例）
├── tools/                 # 报告 PDF / 视频生成脚本
└── submission/            # 按课程命名规则打好的提交文件
```

`src/` 下只有 `solution/`，不再保留早期 `_v2.py`、`exp_*.py` 草稿和临时分析脚本。

## 环境

- 主要复现：macOS + Docker Desktop，`linux/amd64` 容器，Ubuntu 20.04 / glibc 2.31。
- ret2shellcode、gdb 偏移测量与 SROP：原生 x86_64 Linux（glibc 2.35）。Apple Silicon 的 qemu/Rosetta 不实现 `READ_IMPLIES_EXEC`，gdb 读寄存器会报 I/O error；SROP 的初始栈又可能贴近映射末端，frame 写入会越界，因此这三项放到原生环境完成。
- 镜像：`docker build --platform linux/amd64 -t sss-lab2a .`

## 复现

在仓库根目录构建并运行：

```bash
docker build --platform linux/amd64 -t sss-lab2a .

docker run --rm --platform linux/amd64 -e TERM=xterm \
  -v "$PWD":/pwn -w /pwn/src/solution sss-lab2a \
  bash -c 'python3 exp_ret2text.py --cmd "echo PWNED; id; uname -m; exit"'
```

其余案例把脚本名替换为 `exp_ret2syscall.py`、`exp_ret2libc1.py`、`exp_ret2libc2.py`、`exp_ret2libc3.py`、`exp_ret2csu.py`。ret2shellcode 在原生 x86_64 上：

```bash
python3 exp_ret2shellcode.py --compat --cmd 'echo PWNED; id; uname -m; exit'
```

SROP 也建议在原生 x86_64 上运行（容器/Rosetta 的栈边界可能导致 SIGSEGV）：

```bash
python3 exp_srop.py --cmd 'echo PWNED; id; uname -m; exit'
```

一键复现全部案例（ret2shellcode 需原生内核语义；Docker 中可 `SKIP_SROP=1` 跳过 SROP）：

```bash
cd src/solution
bash collect_evidence.sh
```

## 提交文件

`submission/刘爽_202628013229057_EX2A/` 已按课程要求组织：

```text
刘爽_202628013229057_EX2A/
├── 刘爽_202628013229057_ex2A_src/
├── 刘爽_202628013229057_ex2A_play.mp4
└── 刘爽_202628013229057_ex2A_report.pdf
```

同名 `.zip` 可直接上传。

## 说明

- 容器内 6 个基础案例和 ret2csu 的日志以 glibc 2.31 的偏移为准；原生环境的 libc 数值不同，但方法一致。
- SROP 的日志是原生 x86_64 结果；报告第 5.8 节单独说明了 Docker/Rosetta 的栈边界差异。
- 题目二进制与 C 源码来自 CTF-Wiki `ctf-challenges`（BambooFox）和 HITCON Training；`src/solution/source` 是题目源码，不是我们的 solution。
- 仓库分支：`lab-2a-rop-stack-overflow-exploitation`。
