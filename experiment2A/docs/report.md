# 实验 2A 报告：栈溢出与 ROP 利用

姓名：____
学号：____
Git 仓库：____（完成后填写）

## 第一章 实验目的

（研究栈溢出、控制流、函数调用机制、二进制保护与 ROP 基础知识）

## 第二章 实验环境

- 宿主机：macOS（Apple Silicon arm64），Docker Desktop
- 实验环境：Ubuntu 18.04 x86_64 容器（Docker），内核版本说明
- 工具：Python 3 + pwntools、GDB + pwndbg、checksec、ROPgadget、objdump、readelf
- libc 版本：（待容器内 `ldd` 确认）

## 第三章 基础实验

### 3.1 ret2text
- checksec 结果
- 漏洞分析（gets）
- 栈帧偏移计算
- exploit 过程
- 截图/日志（见 evidence/）

### 3.2 ret2shellcode
（同上结构，比较与 ret2text 的机制差异：执行注入数据 vs 复用已有代码）

### 3.3 ret2syscall
（ROP gadget 链、int 0x80、execve ABI）

### 3.4 ret2libc1
（cdecl 调用约定、PLT、.rodata 字符串）

### 3.5 ret2libc2
（两次函数调用、两种栈组织方案对比 — 课件 P53/P56）

### 3.6 ret2libc3
（GOT 泄漏、libc 基地址计算、ASLR 绕过、两段式 exploit）

## 第四章 中高级 ROP：ret2csu（附加题）

- 题目：level5（HITCON Training，via CTF-Wiki）
- 64 位调用约定 vs 32 位 cdecl
- __libc_csu_init gadget 分析
- 三段式利用：泄漏 → 写入 → execve
- 改进方案讨论（减少 payload 长度、多次利用）

## 第五章 实验总结与方法论

- 六个案例安全条件对比表
- 各保护机制的覆盖范围与局限
- 内存安全漏洞分析的一般流程（Best Practice）

## 第六章 Git 仓库与参考资料

- Git 仓库链接
- CTF-Wiki 基本/中级/高级 ROP
- 课件 P75 推荐：Nightmare、红队笔记
