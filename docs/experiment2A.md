# 实验 2A 要求及课件知识点整理

课程：中国科学院大学《软件与系统安全》
实验：实验 2A——基于栈溢出的 ROP 利用（Linux）
教师：刘鹏
日期：2026 年 11 月 26 日
提交截止：2026 年 12 月 10 日 23:55

---

## 1. 实验任务与目标

本实验围绕 Linux 环境下的二进制程序安全展开。通过分析具有栈溢出漏洞的 CTF 二进制程序，理解：
- ELF/PE 二进制程序的结构及装入过程
- 现代操作系统的虚拟内存空间
- 编译/链接阶段引入的二进制程序保护机制
- x86 体系结构下的函数调用约定和栈帧组织
- 栈溢出导致控制流异常的原因
- ROP 的基本思想
- libc、PLT、GOT 和动态链接机制
- 对比不同二进制程序的安全条件，形成分析方法论

---

## 2. 六个基础案例

| 编号 | 实验名称 | 课件页码 |
|------|----------|----------|
| 1 | ret2text | P17～P25 |
| 2 | ret2shellcode | P26～P30 |
| 3 | ret2syscall | P31～P38 |
| 4 | ret2libc1 | P39～P48 |
| 5 | ret2libc2 | P49～P58 |
| 6 | ret2libc3 | P59～P71 |

**要求**：复现课堂讲授的 4～5 种，并撰写 Writeup。

**附加题**：从 CTF-Wiki 中高级 ROP 题目中任选一道，撰写正文不少于 4 页的报告。本次实际完成两个：ret2csu（中级）与 SROP/smallest-pwn（高级）。

---

## 3. 保护机制速查

| 保护 | 全称 | 意义 |
|------|------|------|
| RELRO | Relocation Read-Only | 限制 GOT 等重定位区域写权限 |
| Stack Canary | — | 在栈帧中插入保护值，返回前检查完整性 |
| ASLR | Address Space Layout Randomization | 随机化堆、栈、共享库的加载地址 |
| PIE | Position Independent Executable | 允许主程序被装入不同虚拟地址 |
| NX | No-eXecute | 禁止在特定内存页执行指令（类似 DEP） |

---

## 4. 六个案例详解

### 4.1 ret2text（P17-P25）
- **原理**：返回到程序自身 .text 段已有的敏感代码
- **程序特征**：main() 中有 gets()，程序中有 secure() 函数含 system() 调用
- **保护状态**：Partial RELRO、No Canary、NX enabled、No PIE
- **关键点**：NX 只防止执行新注入数据，不防止跳转到已有代码
- **利用方法**：溢出覆盖返回地址 → 跳转到 secure() 中 system("/bin/sh") 附近

### 4.2 ret2shellcode（P26-P30）
- **原理**：将 shellcode 写入可执行内存区域，然后跳转执行
- **程序特征**：存在 buf2（bss 段），使用 strncpy 将输入复制到 buf2，NX 关闭
- **保护状态**：Partial RELRO、No Canary、**NX disabled**、No PIE、**有 RWX 段**
- **关键点**：NX 关闭 + 可写可执行区域 → 可直接执行写入的 shellcode
- **利用方法**：shellcode 写入 buf2 → 溢出返回地址到 buf2 地址

### 4.3 ret2syscall（P31-P38）
- **原理**：通过 ROP gadget 设置寄存器，触发 int 0x80 执行 execve 系统调用
- **程序特征**：NX 开启，无现成 system() 调用，.rodata 有 "/bin/sh" 字符串
- **保护状态**：Partial RELRO、No Canary、NX enabled、No PIE
- **关键点**：通过程序中已有的 gadget 链构造 execve("/bin/sh", NULL, NULL)
- **系统调用参数（i386）**：
  - eax = 11 (SYS_execve)
  - ebx = addr("/bin/sh")
  - ecx = 0
  - edx = 0
  - 触发：int 0x80
- **工具**：ROPgadget

### 4.4 ret2libc1（P39-P48）
- **原理**：调用 libc 中的 system()，参数使用 .rodata 中已有的字符串
- **程序特征**：有 system() PLT 引用，.rodata 中有目标字符串
- **保护状态**：Partial RELRO、No Canary、NX enabled、No PIE
- **关键点**：IA-32 cdecl 调用约定——参数通过栈传递
- **栈布局**：`[system地址][返回地址][参数地址]`

### 4.5 ret2libc2（P49-P58）
- **原理**：先用 gets() 在 bss 段写入 "/bin/sh"，再调用 system()
- **程序特征**：有 system() 和 gets()，但无 "/bin/sh" 字符串
- **保护状态**：Partial RELRO、No Canary、NX enabled、No PIE
- **关键点**：多次函数调用的栈布局，每次调用后栈状态的变化
- **课件给出两种方案**：需要在报告中比较两种方案的差异

### 4.6 ret2libc3（P59-P71）
- **原理**：ASLR 开启，通过泄漏 GOT 表项计算 libc 基地址，再调用 system()
- **程序特征**：无 system() 直接引用，无 "/bin/sh"，有 puts()/printf() 等可用于泄漏
- **保护状态**：Partial RELRO、No Canary、NX enabled、No PIE（但 ASLR 开启）
- **关键知识**：
  - PLT（Procedure Linkage Table）：代码，负责外部函数调用
  - GOT（Global Offset Table）：数据，保存运行时解析的地址
  - Lazy Binding：首次调用时才解析外部函数地址
  - libc 内部各符号偏移固定
  - `A_symbol = B_module + O_symbol`
- **利用步骤**：
  1. 第一次溢出：调用 puts(puts@got) 泄漏 puts 运行时地址
  2. 计算 libc 基地址：`libc_base = puts_runtime - puts_offset`
  3. 计算 system 地址和 "/bin/sh" 地址
  4. 第二次溢出：调用 system("/bin/sh")

---

## 5. 知识递进关系

| 实验 | 主要学习内容 | 新增难点 |
|------|-------------|----------|
| ret2text | 代码段、返回地址、栈帧 | 基本控制流完整性 |
| ret2shellcode | 内存读写执行权限 | 区分数据与指令 |
| ret2syscall | 系统调用、寄存器、Gadget | 底层 ABI 和指令状态 |
| ret2libc1 | libc、cdecl 调用约定 | 库函数及参数传递 |
| ret2libc2 | 连续函数调用、运行时数据 | 多次调用与栈状态 |
| ret2libc3 | PLT、GOT、ASLR、动态链接 | 共享库及运行时地址分析 |

---

## 6. 中高级 ROP 扩展题选题建议

CTF-Wiki 中高级 ROP 参考方向：
- **ret2csu**：利用 __libc_csu_init 中的 gadget，适用于 64 位程序（gadget 有限时）
- **ret2reg**：当特定寄存器指向可控内存时，直接 jmp reg
- **SROP（Sigreturn ROP）**：利用 sigreturn 系统调用，通过伪造 sigcontext 结构控制所有寄存器
- **ret2VDSO**：利用 VDSO 中的 gadget

**推荐选 ret2csu**，原因：
1. 课件中已讲解 32 位 x86，ret2csu 是 64 位扩展，可在报告中形成对比
2. CTF-Wiki 有详细文档，题目资源丰富
3. 知识点清晰（利用固定 gadget 结构），适合分析对比

---

## 7. 实验环境需求

六个基础案例均为 i386 32 位 Linux ELF，需要：
- x86_64 Linux 环境（支持运行 i386 程序，需 ia32-libs / multilib）
- 或专用 32 位 Linux 虚拟机
- Apple Silicon Mac **不能**直接原生运行这些程序

工具清单：
| 工具 | 用途 |
|------|------|
| Python 3 + pwntools | 编写 exploit |
| GDB + pwndbg/GEF | 动态调试 |
| IDA Free / Ghidra | 反汇编/反编译 |
| checksec | 检查保护状态 |
| ROPgadget / ropper | 搜索 gadget |
| readelf / objdump | 分析 ELF 结构 |

---

## 8. 报告结构建议

1. 实验目的
2. 实验环境（OS、架构、工具版本、libc 版本）
3. 基础实验（每个案例：分析 → 漏洞 → 知识点 → 过程 → 对比 → 防护）
4. 中高级 ROP 扩展题（正文≥4页）
5. 实验总结与方法论
6. Git 仓库链接 + 参考资料

报告语言：中文，技术术语保留英文。
