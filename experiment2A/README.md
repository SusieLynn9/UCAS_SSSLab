# 实验 2A：栈溢出与 ROP 利用

中国科学院大学 · 软件与系统安全课程 · 2026 年秋季

## 目录结构

```
experiment2A/
├── AGENTS.md           # 代理工作指南（内部使用）
├── README.md           # 本文件
├── Dockerfile          # 实验环境镜像定义
├── run.sh              # 快速启动脚本
├── binaries/           # CTF 二进制文件（6 个基础案例）
│   ├── ret2text
│   ├── ret2shellcode
│   ├── ret2syscall
│   ├── ret2libc1
│   ├── ret2libc2
│   └── ret2libc3
├── src/                # Exploit 脚本（Python + pwntools）
│   ├── exp_ret2text.py
│   ├── exp_ret2shellcode.py
│   ├── exp_ret2syscall.py
│   ├── exp_ret2libc1.py
│   ├── exp_ret2libc2.py
│   ├── exp_ret2libc3.py
│   └── exp_ret2csu.py         # 附加题：中高级 ROP
├── evidence/           # 调试日志、截图、GDB 输出
└── docs/               # 文档与报告
    ├── experiment2A.md # 完整实验要求与知识点摘要
    └── report.md       # 实验报告（待完善）
```

## 快速开始

### 1. 构建 Docker 环境

```bash
./run.sh build
```

### 2. 进入实验环境

```bash
./run.sh shell
```

进入容器后：

```bash
# 检查二进制保护
cd /pwn/binaries
checksec ret2text

# 运行 exploit
cd /pwn
python3 src/exp_ret2text.py
```

### 3. 自检（验证环境）

```bash
./run.sh test
```

## 实验任务

### 基础实验（6 选 4~5）

1. **ret2text** — 控制流劫持，跳转到已有 `system("/bin/sh")` 代码
2. **ret2shellcode** — 注入 shellcode 到可写可执行内存区域
3. **ret2syscall** — ROP gadget 构造系统调用 `execve("/bin/sh")`
4. **ret2libc1** — 调用 PLT 中的 `system()`
5. **ret2libc2** — 连续两次函数调用（写入 + system）
6. **ret2libc3** — 泄漏 GOT 绕过 ASLR

### 附加题（中高级 ROP）

- **ret2csu** — 利用 `__libc_csu_init` 通用 gadget，64 位程序

## 技术栈

- **环境**：Docker + Ubuntu 18.04 (i386 Linux)
- **工具**：Python 3, pwntools, GDB + pwndbg, ROPgadget, checksec
- **架构**：32 位 i386 (ret2text~ret2libc3), 64 位 x86-64 (ret2csu)

## 参考资料

- CTF-Wiki: https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/
- 课件：《实验 2 讲解 2026.pdf》P26-P75

## 提交要求

- 截止时间：2026-12-10 23:55
- 提交格式：`姓名_学号_EX2A/`，包含 `src/`, `play.mp4`, `report.pdf`
- Git 仓库链接需在报告中明确标注
- 所有代码必须开源，完整 git 历史

## 当前进度

- [x] 项目结构初始化
- [x] Docker 环境定义
- [x] 二进制文件下载（6 个基础案例）
- [x] Exploit 脚本框架（7 个）
- [ ] Docker 镜像构建（进行中）
- [ ] 二进制分析与调试
- [ ] Exploit 验证与调优
- [ ] 附加题实现
- [ ] 实验报告撰写
- [ ] 视频录制
