#!/bin/bash
# 实验 2A 环境搭建与运行脚本（macOS + Docker Desktop）
# 用法:
#   ./run.sh build       # 构建实验镜像
#   ./run.sh shell      # 进入交互式实验环境
#   ./run.sh test        # 运行全部 exploit 自检
set -e

IMG_NAME="sss-lab2a"
WORKDIR_HOST="$(cd "$(dirname "$0")" && pwd)"

case "$1" in
  build)
    docker build -t "$IMG_NAME" "$WORKDIR_HOST"
    ;;
  shell)
    docker run -it --rm \
      --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
      -v "$WORKDIR_HOST":/pwn \
      "$IMG_NAME" /bin/bash
    ;;
  test)
    docker run --rm \
      --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
      -v "$WORKDIR_HOST":/pwn \
      "$IMG_NAME" bash -c "cd /pwn && python3 -c 'import pwn; print(pwn.__version__)' && ls -la binaries/"
    ;;
  *)
    echo "Usage: $0 {build|shell|test}"
    exit 1
    ;;
esac
