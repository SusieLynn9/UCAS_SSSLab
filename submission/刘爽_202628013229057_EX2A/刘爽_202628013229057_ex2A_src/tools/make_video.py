#!/usr/bin/env python3
"""生成 Lab 2A 演示视频：终端风格逐行回放真实 exploit 日志。"""

import os
import shutil
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 1440, 810
FPS = 30
OUT_DIR = "/tmp/lab2a_frames"
VIDEO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "docs", "demo.mp4"))

BG = (13, 17, 23)
PANEL = (22, 27, 34)
BORDER = (48, 54, 61)
TEXT = (201, 209, 217)
DIM = (139, 148, 158)
BLUE = (121, 192, 255)
GREEN = (126, 231, 135)
YELLOW = (210, 168, 255)
RED = (255, 123, 114)
WHITE = (240, 246, 252)
ACCENT = (88, 166, 255)

MENLO = "/System/Library/Fonts/Menlo.ttc"
HEITI = "/System/Library/Fonts/STHeiti Medium.ttc"


def font(path, size, index=0):
    return ImageFont.truetype(path, size, index=index)


F_CODE = font(MENLO, 20)
F_CODE_CJK = font(HEITI, 19)
F_CODE_SM = font(MENLO, 18)
F_TITLE = font(HEITI, 46)
F_SUB = font(HEITI, 24)
F_BIG = font(HEITI, 120)
F_CHAPTER = font(HEITI, 40)
F_SMALL = font(MENLO, 14)


def rounded(draw, box, r, fill, outline=None, width=1):
    draw.rounded_rectangle(box, radius=r, fill=fill, outline=outline, width=width)


def base_terminal(case_idx, total, progress):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # 窗口
    rounded(d, (36, 30, W - 36, H - 26), 14, PANEL, BORDER, 1)
    # 标题栏
    d.rectangle((36, 30, W - 36, 78), fill=(28, 33, 40))
    d.ellipse((66, 46, 80, 60), fill=(255, 95, 86))
    d.ellipse((90, 46, 104, 60), fill=(255, 189, 46))
    d.ellipse((114, 46, 128, 60), fill=(39, 201, 63))
    d.text((150, 45), "bash — /pwn/src/solution", font=F_CODE_SM, fill=DIM)
    d.text((W - 300, 45), "lab-2a-rop  |  python3", font=F_CODE_SM, fill=DIM)
    # 底部状态
    d.text((66, H - 62), "Lab 2A · ROP & Stack Overflow", font=F_SMALL, fill=DIM)
    d.text((W - 210, H - 62), f"case {case_idx:02d} / {total:02d}", font=F_SMALL, fill=DIM)
    # 进度条
    d.rectangle((66, H - 40, W - 66, H - 36), fill=(33, 38, 45))
    d.rectangle((66, H - 40, 66 + int((W - 132) * progress), H - 36), fill=ACCENT)
    return img, d


def draw_line(d, y, line):
    x = 70
    color = TEXT
    if line.startswith("$ "):
        d.text((x, y), "$", font=F_CODE, fill=GREEN)
        d.text((x + 24, y), line[2:], font=F_CODE, fill=WHITE)
        return
    if line.startswith("[*]"):
        color = BLUE
    elif line.startswith("[+]"):
        color = GREEN
    elif line.startswith("[x]"):
        color = DIM
    elif "PWNED" in line:
        color = GREEN
    elif line.startswith("uid=") or line.startswith("gid="):
        color = (240, 246, 252)
    # Menlo 不含中文字形；含中文的行改用 STHeiti，避免出现方块
    f = F_CODE if line.isascii() else F_CODE_CJK
    d.text((x, y), line, font=f, fill=color)


def terminal_frame(case_idx, total, progress, lines):
    img, d = base_terminal(case_idx, total, progress)
    y = 104
    for line in lines:
        draw_line(d, y, line)
        y += 31
    return img


def chapter_frame(idx, total, tag, title, subtitle):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, 8, H), fill=ACCENT)
    d.text((110, 210), f"{idx:02d}", font=F_BIG, fill=(30, 60, 100))
    d.text((110, 330), tag, font=F_SUB, fill=ACCENT)
    d.text((110, 372), title, font=F_CHAPTER, fill=WHITE)
    d.text((110, 440), subtitle, font=F_SUB, fill=DIM)
    d.text((110, H - 90), f"{idx:02d} / {total:02d}", font=F_SMALL, fill=DIM)
    return img


def intro_frame():
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, 10, H), fill=ACCENT)
    d.text((90, 170), "Lab 2A", font=F_SUB, fill=ACCENT)
    d.text((90, 210), "ROP 与栈溢出利用", font=F_TITLE, fill=WHITE)
    d.text((90, 290), "ret2text · ret2shellcode · ret2syscall", font=F_SUB, fill=TEXT)
    d.text((90, 330), "ret2libc1 / 2 / 3 · ret2csu · SROP（两个附加题）", font=F_SUB, fill=TEXT)
    rounded(d, (90, 420, 330, 478), 10, (22, 27, 34), BORDER)
    d.text((112, 436), "8 / 8  案例通过", font=F_SUB, fill=GREEN)
    d.text((90, 540), "所有日志来自真实运行（Docker / 原生 x86_64）", font=F_SUB, fill=DIM)
    d.text((90, H - 80), "UCAS · SSS · 2026-12", font=F_SMALL, fill=DIM)
    return img


def outro_frame():
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle((0, 0, 10, H), fill=GREEN)
    d.text((90, 150), "8 / 8", font=F_BIG, fill=GREEN)
    d.text((90, 300), "基础案例与附加题全部通过", font=F_TITLE, fill=WHITE)
    d.text((90, 390), "ret2text · ret2shellcode · ret2syscall", font=F_SUB, fill=TEXT)
    d.text((90, 430), "ret2libc1/2/3 · ret2csu · SROP (smallest)", font=F_SUB, fill=TEXT)
    d.text((90, 520), "github.com/SusieLynn9/UCAS_SSSLab", font=F_SUB, fill=ACCENT)
    d.text((90, 560), "branch: lab-2a-rop-stack-overflow-exploitation", font=F_SMALL, fill=DIM)
    d.text((90, H - 80), "报告、源码、证据日志均在仓库根目录", font=font(HEITI, 14), fill=DIM)
    return img


CASES = [
    dict(
        tag="基础案例 01",
        title="ret2text",
        subtitle="返回程序自带的 system(\"/bin/sh\") 调用序列",
        cmd='python3 exp_ret2text.py --cmd "echo PWNED; id"',
        lines=[
            "[*] system@plt = 0x8048490",
            "[*] /bin/sh    = 0x8048763",
            "[*] 返回目标   = 0x804863a",
            "[+] 0x804863a 处是 mov [esp], \"/bin/sh\"; call system",
            "Maybe I will tell you next time !PWNED",
            "uid=0(root) gid=0(root) groups=0(root)",
            "x86_64",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
    dict(
        tag="基础案例 02",
        title="ret2shellcode",
        subtitle="把 44 字节 shellcode 写进 buf2 并跳转执行",
        cmd='python3 exp_ret2shellcode.py --compat --cmd "echo PWNED; id"',
        lines=[
            "[*] buf2 = 0x804a080",
            "[*] shellcraft.sh() 长度 = 44 字节",
            "[*] payload = shellcode + NOP 填充 + p32(buf2)，共 116 字节",
            "bye bye ~PWNED",
            "uid=1234(user) gid=1234(user) groups=1234(user)",
            "x86_64",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
    dict(
        tag="基础案例 03",
        title="ret2syscall",
        subtitle="用 pop / int 0x80 gadget 拼出 execve(\"/bin/sh\")",
        cmd='python3 exp_ret2syscall.py --cmd "echo PWNED; id"',
        lines=[
            "[*] pop eax; ret                   = 0x80bb196",
            "[*] pop edx; pop ecx; pop ebx; ret = 0x806eb90",
            "[*] int 0x80                       = 0x8049421",
            "[*] /bin/sh                        = 0x80be408",
            "PWNED",
            "uid=0(root) gid=0(root) groups=0(root)",
            "x86_64",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
    dict(
        tag="基础案例 04",
        title="ret2libc1",
        subtitle="手工构造 system@plt 的 cdecl 栈帧",
        cmd='python3 exp_ret2libc1.py --cmd "echo PWNED; id"',
        lines=[
            "[*] system@plt = 0x8048460",
            "[*] /bin/sh    = 0x8048720",
            "[*] 栈帧: [system@plt][fake_ret][&/bin/sh]",
            "PWNED",
            "uid=0(root) gid=0(root) groups=0(root)",
            "x86_64",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
    dict(
        tag="基础案例 05",
        title="ret2libc2",
        subtitle="先用 gets 把 /bin/sh 写入 buf2，再 system(buf2)",
        cmd='python3 exp_ret2libc2.py --scheme a --cmd "echo PWNED; id"',
        lines=[
            "[*] gets@plt   = 0x8048460",
            "[*] system@plt = 0x8048490",
            "[*] buf2       = 0x804a080",
            "[*] 方案 A: [gets][system][buf2][buf2]",
            "PWNED",
            "uid=0(root) gid=0(root) groups=0(root)",
            "x86_64",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
    dict(
        tag="基础案例 06",
        title="ret2libc3",
        subtitle="泄漏 puts@got，计算 libc 基址后两阶段 getshell",
        cmd='python3 exp_ret2libc3.py --cmd "echo PWNED; id"',
        lines=[
            "[*] puts@plt = 0x8048460  puts@got = 0x804a018",
            "[*] 泄漏 puts = 0x408a51e0",
            "[*] libc_base = 0x40838000 (页对齐: True)",
            "[*] system    = 0x40879360",
            "[*] /bin/sh   = 0x409c4363",
            "[*] 阶段 2 偏移 = 104",
            "PWNED",
            "uid=0(root) gid=0(root) groups=0(root)",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
    dict(
        tag="附加题一",
        title="ret2csu (level5)",
        subtitle="64 位通用 gadget：write 泄漏 → read 写入 → execve",
        cmd='python3 exp_ret2csu.py --cmd "echo PWNED; id"',
        lines=[
            "[*] write@got = 0x601018  read@got = 0x601020",
            "[*] csu_end = 0x40061a   csu_front = 0x400600",
            "[*] 泄漏 write = 0x7fffff6e6280",
            "[*] libc_base = 0x7fffff5d8000 (页对齐: True)",
            "[*] execve    = 0x7fffff6bb170",
            "PWNED",
            "uid=0(root) gid=0(root) groups=0(root)",
            "x86_64",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
    dict(
        tag="附加题二（高级）",
        title="SROP (smallest-pwn)",
        subtitle="伪造 sigreturn frame，恢复全部寄存器并栈迁移",
        cmd='python3 exp_srop.py --cmd "echo PWNED; id"',
        lines=[
            "[*] smallest = 408 字节, entry = 0x4000b0",
            "[*] start = 0x4000b0   syscall;ret = 0x4000be",
            "[*] stage 1: 泄漏 stack = 0x7ffd0e3a4b30",
            "[*] stage 2: sigreturn -> read(0, stack, 0x400)",
            "[*] stage 3: sigreturn -> execve(\"/bin/sh\", 0, 0)",
            "PWNED",
            "uid=1234(user) gid=1234(user) groups=1234(user)",
            "x86_64",
            "[+] 验证标记 PWNED 已出现，exploit 成功",
        ],
    ),
]


def main():
    if os.path.isdir(OUT_DIR):
        shutil.rmtree(OUT_DIR)
    os.makedirs(OUT_DIR)

    frames = []  # (path, duration)

    def add(img, dur):
        p = os.path.join(OUT_DIR, "f_%04d.png" % len(frames))
        img.save(p)
        frames.append((p, dur))

    add(intro_frame(), 2.6)
    total = len(CASES)
    for i, c in enumerate(CASES, 1):
        add(chapter_frame(i, total, c["tag"], c["title"], c["subtitle"]), 1.3)
        shown = [f"$ {c['cmd']}"]
        add(terminal_frame(i, total, (i - 1) / total, shown), 0.9)
        step = 0.24
        for j, line in enumerate(c["lines"], 1):
            shown.append(line)
            add(terminal_frame(i, total, (i - 1 + j / len(c["lines"])) / total, shown),
                step if j < len(c["lines"]) else 1.6)

    add(outro_frame(), 3.0)

    # 写 concat 清单，最后一张多留 0.2s
    list_path = os.path.join(OUT_DIR, "list.txt")
    with open(list_path, "w") as f:
        for p, dur in frames:
            f.write("file '%s'\nduration %.3f\n" % (p, dur))
        f.write("file '%s'\n" % frames[-1][0])

    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-f", "concat", "-safe", "0", "-i", list_path,
        "-fps_mode", "vfr",
        "-c:v", "libx264", "-pix_fmt", "yuv420p",
        "-preset", "medium", "-crf", "20",
        VIDEO,
    ]
    print("ffmpeg:", " ".join(cmd))
    subprocess.check_call(cmd)
    print("写入", VIDEO, "大小", os.path.getsize(VIDEO))


if __name__ == "__main__":
    main()
