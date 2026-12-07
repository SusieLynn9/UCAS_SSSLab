FROM --platform=linux/amd64 ubuntu:20.04

ENV DEBIAN_FRONTEND=noninteractive

# 基础工具链：
#   binutils        —— as/objdump/readelf/nm（pwntools asm 与 ELF 静态分析）
#   gcc-multilib    —— 编译 32 位 i386 程序（-m32），用于复现题目与验证
#   libc6-i386      —— 32 位运行时
#   libc6-dbg       —— libc 调试符号（可选）
#   patchelf        —— 调整 interpreter / rpath
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        python3 \
        python3-pip \
        gdb \
        file \
        binutils \
        gcc-multilib \
        g++-multilib \
        libc6-i386 \
        libc6-dbg \
        patchelf \
        netcat-openbsd \
        vim \
        less \
        git \
        ca-certificates \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir pwntools ROPgadget

WORKDIR /pwn
CMD ["/bin/bash"]
