# 实验 2A 阶段性分析结果

## 二进制程序静态分析（macOS 环境 ELF 解析）

### 1. ret2text
- **架构**: i386 (32-bit) ELF
- **PLT 表**:
  - `system@PLT` = 0x8048490
  - `gets@PLT` = 0x8048460
  - `puts@PLT` = 0x8048480
- **.rodata 字符串**:
  - `"/bin/sh"` = 0x8048763
- **利用思路**: 栈溢出覆盖返回地址为 `system@PLT`，参数指向 `"/bin/sh"` 字符串

---

### 2. ret2shellcode
- **架构**: i386 (32-bit) ELF
- **PLT 表**:
  - `gets@PLT` = 0x80483d0
  - `strncpy@PLT` = 0x8048420
  - **没有** `system`
- **.rodata 字符串**:
  - 包含 `"No system for you this time !!!"`
  - **没有** `"/bin/sh"` 字符串
- **利用思路**: 
  - 需要在可写可执行区域写入 shellcode（.bss 或栈）
  - 返回地址指向 shellcode 起始地址
  - 检查 NX 保护（通常 ret2shellcode 题目会关闭 NX）

---

### 3. ret2libc1
- **架构**: i386 (32-bit) ELF
- **PLT 表**:
  - `system@PLT` = 0x8048460
  - `gets@PLT` = 0x8048430
- **.rodata 字符串**:
  - `"/bin/sh"` = 0x8048720
- **利用思路**: 经典 ret2libc，直接调用 `system("/bin/sh")`

---

### 4. ret2libc2
- **架构**: i386 (32-bit) ELF
- **PLT 表**:
  - `system@PLT` = 0x8048490
  - `gets@PLT` = 0x8048460
- **.rodata 字符串**:
  - **没有** `"/bin/sh"` 字符串
- **全局变量**:
  - `buf2` (.bss) = 0x804a080
- **利用思路**: 两次 ROP 调用
  1. 调用 `gets(buf2)`，从 stdin 读入 `"/bin/sh"`
  2. 调用 `system(buf2)`

---

### 5. ret2libc3
- **架构**: i386 (32-bit) ELF
- **PLT 表**:
  - **没有** `system@PLT`
  - `puts@PLT` = 0x8048460
  - `printf@PLT` = 0x8048430
  - `__libc_start_main@PLT` = 0x80484a0
- **.rodata 字符串**:
  - **没有** `"/bin/sh"` 字符串
- **利用思路**: 两阶段 ROP
  1. 泄漏 libc 基址：调用 `puts(puts_got)` 或 `puts(__libc_start_main_got)`
  2. 返回 `main`，重新触发栈溢出
  3. 利用泄漏的 libc 地址计算 `system` 和 `"/bin/sh"` 的真实地址
  4. 调用 `system("/bin/sh")`

---

### 6. ret2syscall
- **架构**: i386 (32-bit) ELF，**静态链接**
- **文件大小**: ~266KB（原始二进制可能损坏，section header 不可读）
- **PLT 表**: 无（静态链接无需 PLT）
- **利用思路**: 
  - 在二进制中搜索 ROP gadgets
  - 构造系统调用 `execve("/bin/sh", NULL, NULL)`
  - 寄存器设置（32-bit Linux）：
    - `eax` = 11 (syscall number for execve)
    - `ebx` = `/bin/sh` 字符串地址
    - `ecx` = 0 (argv)
    - `edx` = 0 (envp)
    - `int 0x80`

---

## 待容器环境验证的项

1. **偏移量确认**：用 GDB + cyclic pattern 确认各二进制的栈溢出偏移（预估 112 字节）
2. **保护机制检查**：运行 `checksec` 确认 NX、PIE、Canary 状态
3. **GOT 表确认**：用 `readelf -r` 或 `objdump -R` 确认各函数的 GOT 地址（ret2libc3 需要）
4. **libc 版本**：在 Ubuntu 20.04 容器中确认 libc 版本和偏移（`ldd --version`, `/lib/i386-linux-gnu/libc.so.6`）
5. **ROP gadgets**：用 `ROPgadget` 在 ret2syscall 中查找系统调用相关 gadgets

---

## 下一步工作
1. 等 Docker 镜像构建完成
2. 运行 `gdb_offset.py` 确认所有偏移
3. 运行各 `exp_*_v2.py` 脚本，逐个调通
4. 记录实验过程和截图到 `evidence/`
5. 完成 ret2csu 扩展题（level5, 64-bit x86_64）
6. 撰写完整实验报告
