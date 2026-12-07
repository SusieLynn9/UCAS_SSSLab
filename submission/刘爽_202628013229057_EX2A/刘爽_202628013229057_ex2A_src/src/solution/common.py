#!/usr/bin/env python3
"""公共工具：路径、参数、拿到 shell 后的统一验证。"""

import argparse
import os
import sys

from pwn import *


HERE = os.path.dirname(os.path.abspath(__file__))
BIN_DIR = os.path.abspath(os.path.join(HERE, "..", "..", "binaries"))


def bin_path(name: str) -> str:
    return os.path.join(BIN_DIR, name)


def init(arch: str = "i386") -> None:
    context.clear(arch=arch, os="linux", endian="little")
    context.log_level = "info"
    context.encoding = "utf-8"


def build_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--cmd",
        default=None,
        help="拿到 shell 后执行的命令；不填则进入交互模式",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="等待命令输出的秒数（默认 3）",
    )
    return parser


def check(cond: bool, message: str) -> None:
    if not cond:
        log.failure(message)
        sys.exit(1)
    log.success(message)


def finish(p, args, marker: bytes = b"PWNED") -> bool:
    """有 --cmd 时执行命令并回显；否则进入交互。返回是否看到 marker。"""
    if args.cmd:
        # 等 system()/execve() 真正把 shell 拉起来，再把命令送进它的 stdin
        time.sleep(0.2)
        p.sendline(args.cmd.encode())
        data = p.recvall(timeout=args.timeout)
        # 32 位程序在 Apple Silicon 的 qemu 用户态模拟下，shell 退出后
        # 栈帧已被破坏，qemu 会额外打印一行崩溃提示；过滤掉以免干扰证据。
        data = b"\n".join(
            line for line in data.splitlines() if not line.startswith(b"qemu:")
        )
        sys.stdout.buffer.write(data + b"\n")
        sys.stdout.flush()
        ok = marker in data
        if ok:
            log.success("验证标记 %s 已出现，exploit 成功" % marker.decode())
        else:
            log.failure("未看到验证标记 %s" % marker.decode())
        return ok
    p.interactive()
    return True
